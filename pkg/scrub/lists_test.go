package scrub

import (
	"reflect"
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/plan"
)

func TestScrubSecretLists(t *testing.T) {
	const r = "[REDACTED:secret-key]"
	type l = []any
	for name, c := range map[string]struct{ in, want any }{
		"strings":             {obj{"password": l{"hunter2", "hunter3"}}, obj{"password": l{r, r}}},
		"numbers":             {obj{"password": l{12345678.0, true, nil}}, obj{"password": l{r, true, nil}}},
		"list in a list":      {obj{"password": l{l{"hunter2"}, "x"}}, obj{"password": l{l{r}, r}}},
		"known token":         {obj{"token": l{"AKIAIOSFODNN7EXAMPLE"}}, obj{"token": l{"[REDACTED:aws-access-key]"}}},
		"references":          {obj{"password": l{"${var.a}", "", "hunter2"}}, obj{"password": l{"${var.a}", "", r}}},
		"objects":             {obj{"password": l{obj{"length": 16.0, "value": "hunter2"}, "x"}}, obj{"password": l{obj{"length": 16.0, "value": r}, r}}},
		"plural":              {obj{"db_passwords": l{"hunter2"}, "apiKeys": l{"hunter2"}, "AUTH_TOKENS": l{"hunter2"}}, obj{"db_passwords": l{r}, "apiKeys": l{r}, "AUTH_TOKENS": l{r}}},
		"values under plural": {obj{"api_keys": l{obj{"id": "a", "value": "hunter2"}}}, obj{"api_keys": l{obj{"id": "a", "value": r}}}},
		"name next to it":     {obj{"name": "DB_PASSWORD", "value": l{"hunter2", l{"hunter3"}, obj{"a": "b"}}}, obj{"name": "DB_PASSWORD", "value": l{r, l{r}, obj{"a": "b"}}}},
		"plural of secret":    {obj{"client_secrets": l{"hunter2"}, "webhookSecrets": l{"hunter2"}}, obj{"client_secrets": l{r}, "webhookSecrets": l{r}}},
		"values next to it":   {obj{"http_header_name": "X-API-Key", "values": l{"hunter2"}}, obj{"http_header_name": "X-API-Key", "values": l{r}}},
		"values in it":        {obj{"DB_PASSWORD": obj{"values": l{"hunter2"}}}, obj{"DB_PASSWORD": obj{"values": l{r}}}},
		"plural next to it":   {obj{"name": "auth.passwords", "value": l{"hunter2"}}, obj{"name": "auth.passwords", "value": l{r}}},
		"JSON":                {`{"n":1,"password":["hunter2"]}`, `{"n":1,"password":["` + r + `"]}`},
		"YAML":                {"n: 1\npassword:\n  - hunter2\n", "\"n\": 1\npassword:\n  - '" + r + "'\n"},
		"JSON under the name": {obj{"api_keys": `["hunter2"]`}, obj{"api_keys": `["` + r + `"]`}},

		"placeholders only":      {obj{"password": l{"${var.a}", "<token>"}}, nil},
		"addresses":              {obj{"credentials": l{"arn:aws:secretsmanager:eu-west-1:123456789012:secret:db"}}, nil},
		"names of secrets":       {obj{"secrets": l{"db-password"}, "image_pull_secrets": l{"regcred"}, "externalSecrets": l{"a"}}, nil},
		"plural without a list":  {obj{"http_tokens": "required", "tokens": 5.0}, nil},
		"other lists":            {obj{"args": l{"a"}, "pass": l{"x"}, "public_keys": l{"x"}, "hash_keys": l{"id"}, "password_ids": l{"x"}}, nil},
		"name of the other list": {obj{"name": "DB_HOSTS", "value": l{"db1"}}, nil},
		"what it can be":         {obj{"name": "AUTH_TOKEN", "allowed_values": l{"a"}, "max_values": l{"x"}}, nil},
		"values of a release":    {obj{"name": "vault-token", "values": l{"a: b\nc: d\n", `{"a":"b"}`}}, nil},
		"other names":            {obj{"name": "tag:Name", "values": l{"a"}}, nil},
		"empty":                  {obj{"password": l{}, "tokens": l{}}, nil},
	} {
		if c.want == nil {
			c.want = c.in
		}
		_, created := scrubValues(nil, obj{"x": c.in})
		before, after := scrubValues(obj{"x": c.in}, obj{"x": c.in})
		for _, got := range []any{created["x"], before["x"], after["x"]} {
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("%s: scrubbed to\n%#v, want\n%#v", name, got, c.want)
			}
		}
	}

	res := Plan(&plan.Plan{OutputChanges: map[string]plan.Change{"db_passwords": {Actions: []string{"create"}, After: l{"hunter2"}}}}, Options{})
	if got := res.Plan.OutputChanges["db_passwords"].After; !reflect.DeepEqual(got, l{r}) {
		t.Errorf("output: got %v", got)
	}
}

func TestScrubSecretListChanges(t *testing.T) {
	const r, c = "[REDACTED:secret-key]", "[REDACTED:secret-key:changed]"
	type l = []any
	for _, tc := range []struct {
		name                                 string
		before, after, wantBefore, wantAfter any
	}{
		{"rotated", l{"hunter2", "hunter3"}, l{"hunter2", "hunter4"}, l{r, r}, l{r, c}},
		{"added", l{"hunter2"}, l{"hunter2", "hunter3"}, l{r}, l{r, r}},
		{"removed", l{"hunter2", "hunter3"}, l{"hunter3"}, l{r, r}, l{c}},
		{"was a string", "hunter2", l{"hunter2"}, r, l{r}},
		{"object in it", l{obj{"password": "hunter2"}}, l{obj{"password": "hunter3"}}, l{obj{"password": r}}, l{obj{"password": c}}},
	} {
		for name, fields := range map[string]func(any) obj{
			"list":            func(v any) obj { return obj{"password": v} },
			"name next to it": func(v any) obj { return obj{"name": "DB_PASSWORD", "value": v} },
		} {
			before, after := scrubValues(fields(tc.before), fields(tc.after))
			if wantBefore, wantAfter := fields(tc.wantBefore), fields(tc.wantAfter); !reflect.DeepEqual(before, wantBefore) || !reflect.DeepEqual(after, wantAfter) {
				t.Errorf("%s, %s:\n got %v -> %v\nwant %v -> %v", name, tc.name, before, after, wantBefore, wantAfter)
			}
		}
	}

	// The same list under another name is still the secret.
	before, after := scrubValues(obj{"name": "DB_PASSWORD", "value": l{"hunter2"}}, obj{"name": "DB_LOGIN", "value": l{"hunter2"}})
	if !reflect.DeepEqual(before["value"], l{r}) || !reflect.DeepEqual(after["value"], l{r}) {
		t.Errorf("renamed: got %v -> %v", before, after)
	}
	before, after = scrubValues(obj{"name": "DB_PASSWORD", "value": l{"hunter2"}}, obj{"name": "DB_HOSTS", "value": l{"db1"}})
	if !reflect.DeepEqual(before["value"], l{r}) || !reflect.DeepEqual(after["value"], l{"db1"}) {
		t.Errorf("other element: got %v -> %v", before, after)
	}
}

func TestScrubSecretListsInText(t *testing.T) {
	const r = "[REDACTED:inline-secret-assignment]"
	for _, c := range []struct{ in, want string }{
		{`password = ["hunter2"]`, `password = ["` + r + `"]`},
		{`password = ["hunter2", "hunter3"] next`, `password = ["` + r + `"] next`},
		{`password = [ 'hunter2' , 'hunter3' ]`, `password = [ '` + r + `' ]`},
		{"password = [\n  \"hunter2\", # old\n  // new\n  \"hunter3\",\n]\nport = 80", "password = [\n  \"" + r + "\",\n]\nport = 80"},
		{"password = [\n  hunter2,\n  \"hunter3\"\n]", "password = [\n  " + r + "\n]"},
		{`password = [["hunter2"], ["hunter3"]]`, `password = [["` + r + `"]]`},
		{`password = ["${var.a}", "hunter2"]`, `password = ["` + r + `"]`},
		{`password = ["a'=b", "user: x"]`, `password = ["` + r + `"]`},
		{`password = ["hunter2", { a = "b" }]`, `password = ["` + r + `", { a = "b" }]`},
		{"password = [\"hunter2\nport = 80", "password = [" + r + "\nport = 80"},
		{"password = [\"hunter2\"\nport = 80", "password = [\"" + r + "\"\nport = 80"},
		{`$ x "{\"password\":[\"hunter2\",\"hunter3\"],\"n\":1}"`, `$ x "{\"password\":[\"` + r + `\"],\"n\":1}"`},
		{`$ x "{\"password\":[\n  \"hunter2\"\n]}"`, `$ x "{\"password\":[\n  \"` + r + `\"\n]}"`},
		{`$ x '{"api_keys":["hunter2"],"keys":["a"]}'`, `$ x '{"api_keys":["` + r + `"],"keys":["a"]}'`},
		{"db_passwords = [hunter2]", "db_passwords = [" + r + "]"},
		{"tokens => ['hunter2']", "tokens => ['" + r + "']"},
		{`client_secrets = ["hunter2"]`, `client_secrets = ["` + r + `"]`},
		{`filter { name = "DB_PASSWORD", values = ["hunter2"] }`, `filter { name = "DB_PASSWORD", values = ["` + r + `"] }`},
		{`env { name = "DB_PASSWORD", value = ["hunter2"] }`, `env { name = "DB_PASSWORD", value = ["` + r + `"] }`},
		{"set_list {\n  name  = \"db.password\"\n  value = [\n    \"hunter2\"\n  ]\n}", "set_list {\n  name  = \"db.password\"\n  value = [\n    \"" + r + "\"\n  ]\n}"},

		// YAML that is not valid because of its templates.
		{"{{ x }}\npassword:\n  - hunter2\n  - hunter3\nport: 80", "{{ x }}\npassword:\n  - " + r + "\nport: 80"},
		{"{{ x }}\npassword:\n- hunter2 # old\nport: 80", "{{ x }}\npassword:\n- " + r + " # old\nport: 80"},
		{"{{ x }}\npassword:\n  - \"hunter2\"\n  {{- if y }}\n  # new\n\n  - \"hunter3\"\n  {{- end }}\nport: 80", "{{ x }}\npassword:\n  - \"" + r + "\"\n  {{- end }}\nport: 80"},
		{"{{ x }}\npassword:\n  - correct horse\n    battery\nport: 80", "{{ x }}\npassword:\n  - " + r + "\nport: 80"},
		{"{{ x }}\npassword:\n  - |\n    hunter2\nport: 80", "{{ x }}\npassword:\n  - " + r + "\nport: 80"},
		{"{{ x }}\npassword:\n  - aHVudGVyMg=\n", "{{ x }}\npassword:\n  - " + r + "\n"},
		{"{{ x }}\napi_keys:\n  - hunter2\n", "{{ x }}\napi_keys:\n  - " + r + "\n"},
		{"{{ x }}\n- name: DB_PASSWORD\n  values:\n    - hunter2\n  a: b", "{{ x }}\n- name: DB_PASSWORD\n  values:\n    - " + r + "\n  a: b"},
		{"{{ x }}\n- name: DB_PASSWORD\n  value:\n    - hunter2\n- name: A\n  value: b", "{{ x }}\n- name: DB_PASSWORD\n  value:\n    - " + r + "\n- name: A\n  value: b"},
	} {
		if got, _, _ := scrubNote(t, "note", c.in, c.in); got != c.want {
			t.Errorf("%q scrubbed to\n%q, want\n%q", c.in, got, c.want)
		}
		if !strings.Contains(c.in, "hunter2") {
			continue
		}
		if _, after, _ := scrubNote(t, "note", c.in, strings.ReplaceAll(c.in, "hunter2", "hunter4")); !strings.Contains(after, ":changed]") {
			t.Errorf("%q: the change is hidden in %q", c.in, after)
		}
	}
	for _, in := range []string{
		"password = [\n]", "password = [\n  var.a,\n  \"${var.b}\",\n]", `password = ["arn:aws:iam::123456789012:role/a", "$PASSWORD"]`,
		"password = [\n  for s in var.s : \"x-${s}\"\n]", "password = [\n  { a = \"b\" },\n]", `password = [{"a": ["b"]}]`,
		`tokens = 5, keys = ["a"], secrets = ["db-password"], pull_secrets = ["regcred"]`, "{{ x }}\nkeys:\n  - a",
		"{{ x }}\npassword:\n  - name: a\n    n: 1\n  - name: b", "{{ x }}\npassword:\n  - {a: b}\n", "{{ x }}\npassword:\n  - \"a\": b\n",
		"{{ x }}\npassword:\n  - {{ .Values.password }}\n  - ${B}\n", "{{ x }}\npassword:\n{{- range .p }}\n  - {{ . }}\n{{- end }}",
		"name: my-secret\n\nIt accepts two values: `raw`", "PASSWORD=\n- next", "{{ x }}\npassword:\n  -\n",
	} {
		if got, _, _ := scrubNote(t, "note", in, in); got != in {
			t.Errorf("%q scrubbed to\n%q", in, got)
		}
	}
}

// Terraform writes [false] or [] as the mask of a list without sensitive elements.
func TestScrubSecretListsWithMasks(t *testing.T) {
	const r, c = "[REDACTED:secret-key]", "[REDACTED:secret-key:changed]"
	type l = []any
	for _, tc := range []struct {
		name                                                        string
		before, after, beforeSens, afterSens, wantBefore, wantAfter any
	}{
		{"created", nil, l{"hunter2"}, nil, l{false}, nil, l{r}},
		{"deleted", l{"hunter2"}, nil, l{false}, nil, l{r}, nil},
		{"no elements in the mask", l{"hunter2"}, l{"hunter3"}, l{}, l{}, l{r}, l{c}},
		{"rotated", l{"hunter2", "a"}, l{"hunter3", "a"}, l{false, false}, l{false, false}, l{r, r}, l{c, r}},
		{"one is sensitive", l{"hunter2", "a"}, l{"hunter3", "b"}, l{true, false}, l{false, false}, l{SensitiveSentinel, r}, l{SensitiveChangedSentinel, c}},
		{"list in a list", nil, l{l{"hunter2"}}, nil, l{l{false}}, nil, l{l{r}}},
		{"object in a list", nil, l{obj{"a": "b", "c": "x"}, "hunter2"}, nil, l{obj{"c": true}, false}, nil, l{obj{"a": "b", "c": SensitiveChangedSentinel}, r}},
		{"all of it is sensitive", l{"hunter2"}, l{"hunter2"}, false, true, SensitiveSentinel, SensitiveSentinel},
		{"mask of a map", nil, l{"hunter2"}, nil, obj{}, nil, SensitiveChangedSentinel},
		{"mask is too short", nil, l{"hunter2", "hunter3"}, nil, l{false}, nil, l{r, SensitiveChangedSentinel}},
	} {
		fields := func(v any) any {
			if v == nil {
				return nil
			}
			return obj{"name": "DB_PASSWORD", "value": v}
		}
		res := Plan(&plan.Plan{ResourceChanges: []plan.ResourceChange{{Address: "example_app.a", Change: plan.Change{
			Actions: []string{"update"}, Before: fields(tc.before), After: fields(tc.after),
			BeforeSensitive: obj{"value": tc.beforeSens}, AfterSensitive: obj{"value": tc.afterSens},
		}}}}, Options{})
		ch := res.Plan.ResourceChanges[0].Change
		if want := fields(tc.wantBefore); !reflect.DeepEqual(ch.Before, want) {
			t.Errorf("%s: before is %v, want %v", tc.name, ch.Before, want)
		}
		if want := fields(tc.wantAfter); !reflect.DeepEqual(ch.After, want) {
			t.Errorf("%s: after is %v, want %v", tc.name, ch.After, want)
		}
	}
}
