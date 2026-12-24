package scrub

import (
	"reflect"
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/plan"
)

func TestScrubSecretMaps(t *testing.T) {
	const r = "[REDACTED:secret-key]"
	type l = []any
	for name, c := range map[string]struct{ in, want any }{
		"plural":            {obj{"passwords": obj{"a": "hunter2", "b": 12345678.0}, "apiKeys": obj{"c": "hunter2"}}, obj{"passwords": obj{"a": r, "b": r}, "apiKeys": obj{"c": r}}},
		"plural of secret":  {obj{"secrets": obj{"a": "hunter2"}, "app_secrets": obj{"a": "hunter2"}}, obj{"secrets": obj{"a": r}, "app_secrets": obj{"a": r}}},
		"key with a dot":    {obj{"passwords": obj{"a.example.com": "hunter2", "b/c": "hunter2"}}, obj{"passwords": obj{"a.example.com": r, "b/c": r}}},
		"known token":       {obj{"tokens": obj{"a": "AKIAIOSFODNN7EXAMPLE"}}, obj{"tokens": obj{"a": "[REDACTED:aws-access-key]"}}},
		"lists in it":       {obj{"passwords": obj{"a": l{"hunter2", l{"hunter3"}}}}, obj{"passwords": obj{"a": l{r, l{r}}}}},
		"objects in it":     {obj{"passwords": obj{"a": obj{"value": "hunter2", "stage": "b"}}}, obj{"passwords": obj{"a": obj{"value": r, "stage": "b"}}}},
		"value in it":       {obj{"passwords": obj{"value": obj{"a": "hunter2"}, "type": "map"}}, obj{"passwords": obj{"value": obj{"a": r}, "type": "map"}}},
		"value":             {obj{"passwords": obj{"value": "hunter2"}}, obj{"passwords": obj{"value": r}}},
		"name next to it":   {obj{"name": "db_passwords", "value": obj{"a": "hunter2", "b": obj{"c": "d"}}}, obj{"name": "db_passwords", "value": obj{"a": r, "b": obj{"c": "d"}}}},
		"fields about them": {obj{"tokens": obj{"a": "hunter2", "type": "jwt", "token_ttl": 60.0, "max_age": 5.0}}, obj{"tokens": obj{"a": r, "type": "jwt", "token_ttl": 60.0, "max_age": 5.0}}},
		"JSON":              {`{"n":1,"passwords":{"a":"hunter2"}}`, `{"n":1,"passwords":{"a":"` + r + `"}}`},
		"JSON under it":     {obj{"passwords": `{"a":"hunter2"}`}, obj{"passwords": `{"a":"` + r + `"}`}},
		"YAML":              {"n: 1\npasswords:\n  a: hunter2\n  1: hunter3\n", "\"n\": 1\npasswords:\n  1: '" + r + "'\n  a: '" + r + "'\n"},

		"manifest": {
			obj{"kind": "Secret", "metadata": obj{"name": "a"}, "type": "Opaque", "data": obj{"a": "aHVudGVyMg==", "type": "hunter2"}, "stringData": obj{"b.c": "hunter2"}},
			obj{"kind": "Secret", "metadata": obj{"name": "a"}, "type": "Opaque", "data": obj{"a": r, "type": r}, "stringData": obj{"b.c": r}},
		},
		"YAML manifest": {
			"kind: ConfigMap\ndata:\n  a: b\n---\nkind: Secret\ndata:\n  a: hunter2\n",
			"data:\n  a: b\nkind: ConfigMap\n---\ndata:\n  a: '" + r + "'\nkind: Secret\n",
		},
		"part of a manifest": {obj{"stringData": obj{"a": "hunter2"}}, obj{"stringData": obj{"a": r}}},

		"references":          {obj{"passwords": obj{"a": "${var.a}", "b": "", "c": nil, "d": true}, "secrets": obj{"a": "arn:aws:secretsmanager:eu-west-1:123456789012:secret:db"}}, nil},
		"names of secrets":    {obj{"image_pull_secrets": obj{"a": "regcred"}, "externalSecrets": obj{"a": "b"}}, nil},
		"files":               {obj{"secrets": obj{"db": obj{"file": "./db.txt"}}}, nil},
		"maps in it":          {obj{"tokens": obj{"a": obj{"stage": "prod"}}}, nil},
		"objects in a list":   {obj{"api_keys": l{obj{"stage": "prod"}}, "secrets": l{obj{"key": "a", "stage": "b"}}, "name": "tokens", "value": l{obj{"a": "b"}}}, nil},
		"other maps":          {obj{"password": obj{"special": "x"}, "keys": obj{"a": "b"}, "labels": obj{"a": "b"}, "public_keys": obj{"a": "b"}}, nil},
		"ConfigMap":           {obj{"kind": "ConfigMap", "data": obj{"a": "b"}}, nil},
		"SecretProviderClass": {obj{"kind": "SecretProviderClass", "data": obj{"a": "b"}}, nil},
		"data without a map":  {obj{"kind": "Secret", "data": "b"}, nil},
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

	res := Plan(&plan.Plan{
		OutputChanges: map[string]plan.Change{
			"db_passwords": {After: obj{"a": "hunter2"}},
			"tokens":       {After: obj{"value": obj{"a": "hunter2"}}},
			"other":        {After: obj{"a": "b"}},
		},
		ResourceChanges: []plan.ResourceChange{{Address: "random_password.passwords", Change: plan.Change{After: obj{"length": 5.0, "keepers": "a"}}}},
	}, Options{}).Plan
	for name, want := range map[string]any{"db_passwords": obj{"a": r}, "tokens": obj{"value": obj{"a": r}}, "other": obj{"a": "b"}} {
		if got := res.OutputChanges[name].After; !reflect.DeepEqual(got, want) {
			t.Errorf("output %s: got %v, want %v", name, got, want)
		}
	}
	if got := res.ResourceChanges[0].Change.After; !reflect.DeepEqual(got, obj{"length": 5.0, "keepers": "a"}) {
		t.Errorf("the name of a resource is no map: got %v", got)
	}
}

func TestScrubSecretMapChanges(t *testing.T) {
	const r, c = "[REDACTED:secret-key]", "[REDACTED:secret-key:changed]"
	for name, fields := range map[string]func(any) obj{
		"plural":   func(v any) obj { return obj{"passwords": v} },
		"manifest": func(v any) obj { return obj{"kind": "Secret", "data": v} },
	} {
		for _, tc := range []struct {
			name                                 string
			before, after, wantBefore, wantAfter any
		}{
			{"rotated", obj{"a": "hunter2", "b": "x"}, obj{"a": "hunter3", "b": "x"}, obj{"a": r, "b": r}, obj{"a": c, "b": r}},
			{"added", obj{}, obj{"a": "hunter2"}, obj{}, obj{"a": r}},
			{"removed", obj{"a": "hunter2"}, nil, obj{"a": r}, nil},
			{"list", obj{"a": []any{"hunter2"}}, obj{"a": []any{"hunter3"}}, obj{"a": []any{r}}, obj{"a": []any{c}}},
			{"dot", obj{"a.b": "hunter2"}, obj{"a.b": "hunter3"}, obj{"a.b": r}, obj{"a.b": c}},
		} {
			before, after := scrubValues(fields(tc.before), fields(tc.after))
			if !reflect.DeepEqual(before, fields(tc.wantBefore)) || !reflect.DeepEqual(after, fields(tc.wantAfter)) {
				t.Errorf("%s, %s: got %v -> %v", name, tc.name, before, after)
			}
		}
	}

	// One side is enough.
	before, after := scrubValues(obj{"kind": "Secret", "data": obj{"a": "hunter2"}}, obj{"kind": "ConfigMap", "data": obj{"a": "hunter2"}})
	if want := (obj{"a": r}); !reflect.DeepEqual(before["data"], want) || !reflect.DeepEqual(after["data"], want) {
		t.Errorf("got %v -> %v", before, after)
	}

	scrub := func(sens any, opts Options) any {
		return Plan(&plan.Plan{ResourceChanges: []plan.ResourceChange{{Address: "example_app.a", Change: plan.Change{
			After: obj{"passwords": obj{"a": "hunter2", "b": "hunter3"}}, AfterSensitive: sens,
		}}}}, opts).Plan.ResourceChanges[0].Change.After.(obj)["passwords"]
	}
	for _, tc := range []struct {
		sens any
		opts Options
		want any
	}{
		{obj{"passwords": obj{}}, Options{}, obj{"a": r, "b": r}},
		{obj{"passwords": obj{"a": true}}, Options{}, obj{"a": SensitiveChangedSentinel, "b": r}},
		{obj{"passwords": true}, Options{}, SensitiveChangedSentinel},
		{nil, Options{Paranoid: true}, obj{"a": "[string:7]", "b": "[string:7]"}},
		{nil, Options{DisableSecondaryScanner: true}, obj{"a": "hunter2", "b": "hunter3"}},
	} {
		if got := scrub(tc.sens, tc.opts); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%v with %+v: got %v, want %v", tc.sens, tc.opts, got, tc.want)
		}
	}
}

func TestScrubSecretMapsInText(t *testing.T) {
	const r = "[REDACTED:inline-secret-assignment]"
	for _, c := range []struct{ in, want string }{
		{`passwords = { a = "hunter2", b = "hunter3" }`, `passwords = { a = "` + r + `", b = "` + r + `" }`},
		{"passwords = {\n  a = \"hunter2\"\n  # old\n  \"b.c\" = \"hunter3\"\n}\nport = 80", "passwords = {\n  a = \"" + r + "\"\n  # old\n  \"b.c\" = \"" + r + "\"\n}\nport = 80"},
		{`$ x '{"api_keys":{"a":"hunter2","b c":"x"},"keys":{"a":"b"}}'`, `$ x '{"api_keys":{"a":"` + r + `","b c":"` + r + `"},"keys":{"a":"b"}}'`},
		{`$ x "{\"passwords\":{\"a\":\"hunter2\"},\"n\":\"b\"}"`, `$ x "{\"passwords\":{\"a\":\"` + r + `\"},\"n\":\"b\"}"`},
		{`passwords => { 'a' => 'hunter2' }, port => 80`, `passwords => { 'a' => '` + r + `' }, port => 80`},
		{`secrets = { a = ["hunter2", "b"], c = { d = "e" }, f = "g" }`, `secrets = { a = ["` + r + `"], c = { d = "e" }, f = "` + r + `" }`},
		{`tokens = { type = "x: y", a = "hunter2: z" }`, `tokens = { type = "x: y", a = "` + r + `" }`},
		{`tokens = { url = "https://example.com/a", a = "https://hunter2" }`, `tokens = { url = "https://example.com/a", a = "` + r + `" }`},
		{"{{ x }}\npasswords:\n  a: hunter2\n  b/c: \"hunter3\"\nport: 80", "{{ x }}\npasswords:\n  a: " + r + "\n  b/c: \"" + r + "\"\nport: 80"},
		{"{{ x }}\npasswords:\n  a: correct horse: battery # old\n  {{- if y }}\n  b: x\n  {{- end }}\nport: 80", "{{ x }}\npasswords:\n  a: " + r + " # old\n  {{- if y }}\n  b: " + r + "\n  {{- end }}\nport: 80"},
		{"{{ x }}\npasswords:\n  a:\n    - hunter2\n  b: |\n    hunter3\n  c:\n    d: e\nf: g", "{{ x }}\npasswords:\n  a:\n    - " + r + "\n  b: |\n    " + r + "\n  c:\n    d: e\nf: g"},
		{"{{ x }}\npasswords: {a: hunter2, b: x}\nc: d", "{{ x }}\npasswords: {a: " + r + ", b: " + r + "}\nc: d"},

		{"{{ x }}\nkind: Secret\nmetadata:\n  name: a\ntype: Opaque\ndata:\n  a: aHVudGVyMg==\n  type: hunter2\nstringData:\n  b: hunter2",
			"{{ x }}\nkind: Secret\nmetadata:\n  name: a\ntype: Opaque\ndata:\n  a: " + r + "\n  type: " + r + "\nstringData:\n  b: " + r},
		{"{{ x }}\ndata:\n  a: hunter2\nkind: Secret", "{{ x }}\ndata:\n  a: " + r + "\nkind: Secret"},
		{"{{ x }}\nkind: ConfigMap\ndata:\n  a: b\n---\nkind: Secret\ndata:\n  a: hunter2\n---\nkind: ConfigMap\ndata:\n  a: b", "{{ x }}\nkind: ConfigMap\ndata:\n  a: b\n---\nkind: Secret\ndata:\n  a: " + r + "\n---\nkind: ConfigMap\ndata:\n  a: b"},
		// Another rule has redacted the value before.
		{"{{ x }}\npasswords:\n  [hunter2]\na: b", "{{ x }}\npasswords:\n  [" + r + "]\na: b"},
		{"{{ x }}\npasswords:\n  password: hunter2\n  a: hunter2", "{{ x }}\npasswords:\n  password: " + r + "\n  a: " + r},
		{"kubectl apply -f - <<EOF\nkind: \"Secret\"\nstringData:\n  a: hunter2\nEOF\nx: y", "kubectl apply -f - <<EOF\nkind: \"Secret\"\nstringData:\n  a: " + r + "\nEOF\nx: y"},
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
		`passwords = { a = var.a, b = "${var.b}", c = "" }`, "passwords = {}", `api_keys = [{ id = "a", stage = "b" }]`, `keys = { a = "b" }`,
		`image_pull_secrets = { a = "regcred" }`, `passwords { a = "b" }`, "the passwords: see the wiki", `resource "x" "passwords" { a = "b" }`,
		"{{ x }}\ntokens:\n  - id: a\n    stage: b\n  - id: c\n    stage: d", "{{ x }}\ntokens:\n  type: a\n  ttl: 5m", "{{ x }}\ntokens:\na: b",
		"{{ x }}\npasswords:\n  a: {{ .Values.a }}\n  b: ${B}", "{{ x }}\nkind: ConfigMap\ndata:\n  a: b", "{{ x }}\nkind: SecretStore\ndata:\n  a: b",
		"{{ x }}\ntokens:\n  [REDACTED:secret-key:changed]", "{{ x }}\ntokens:\n  a: [REDACTED:secret-key:changed]\n  b: [SENSITIVE:changed]",
		"{{ x }}\nkind: Secret\nmetadata:\n  labels:\n    a: b",
	} {
		if got, _, _ := scrubNote(t, "note", in, in); got != in {
			t.Errorf("%q scrubbed to\n%q", in, got)
		}
	}
}
