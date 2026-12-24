package scrub

import (
	"reflect"
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/plan"
)

type obj = map[string]any

func TestScrubNamedValues(t *testing.T) {
	const r = "[REDACTED:secret-key]"
	for name, c := range map[string]struct{ in, want any }{
		"kubernetes env block": {
			[]any{obj{"name": "DB_PASSWORD", "value": "hunter2", "value_from": []any{}}, obj{"name": "DB_HOST", "value": "db1"}},
			[]any{obj{"name": "DB_PASSWORD", "value": r, "value_from": []any{}}, obj{"name": "DB_HOST", "value": "db1"}},
		},
		"key and value":          {obj{"key": "API_TOKEN", "value": "hunter2", "type": "PLAINTEXT"}, obj{"key": "API_TOKEN", "value": r, "type": "PLAINTEXT"}},
		"number":                 {obj{"name": "DB_PASSWORD", "value": 12345.0}, obj{"name": "DB_PASSWORD", "value": r}},
		"HTTP header":            {obj{"name": "X-Api-Key", "value": "hunter2"}, obj{"name": "X-Api-Key", "value": r}},
		"Helm value":             {obj{"name": "auth.rootPassword", "value": "hunter2"}, obj{"name": "auth.rootPassword", "value": r}},
		"prefixed fields":        {obj{"option_name": "DBPassword", "option_value": "hunter2"}, obj{"option_name": "DBPassword", "option_value": r}},
		"path":                   {obj{"op": "add", "path": "/stringData/password", "value": "hunter2"}, obj{"op": "add", "path": "/stringData/password", "value": r}},
		"known token":            {obj{"name": "API_TOKEN", "value": "AKIAIOSFODNN7EXAMPLE"}, obj{"name": "API_TOKEN", "value": "[REDACTED:aws-access-key]"}},
		"name of the object":     {obj{"DB_PASSWORD": obj{"value": "hunter2"}, "DB_HOST": obj{"value": "db1"}}, obj{"DB_PASSWORD": obj{"value": r}, "DB_HOST": obj{"value": "db1"}}},
		"name of the block":      {obj{"admin_password": []any{obj{"value": "hunter2"}}}, obj{"admin_password": []any{obj{"value": r}}}},
		"ECS containers":         {`[{"environment":[{"name":"DB_PASSWORD","value":"hunter2"}]}]`, `[{"environment":[{"name":"DB_PASSWORD","value":"` + r + `"}]}]`},
		"CloudFormation":         {`[{"ParameterKey":"DbPassword","ParameterValue":"hunter2"}]`, `[{"ParameterKey":"DbPassword","ParameterValue":"` + r + `"}]`},
		"ARM parameters":         {`{"adminPassword":{"value":"hunter2"}}`, `{"adminPassword":{"value":"` + r + `"}}`},
		"YAML":                   {"env:\n  - name: DB_PASSWORD\n    value: hunter2\n", "env:\n  - name: DB_PASSWORD\n    value: '" + r + "'\n"},
		"YAML with number keys":  {"a:\n  1: x\n  name: DB_PASSWORD\n  value: hunter2\n", "a:\n  1: x\n  name: DB_PASSWORD\n  value: '" + r + "'\n"},
		"other text next to it":  {obj{"name": "DB_PASSWORD", "value": "hunter2", "note": "token=abcdefgh1"}, obj{"name": "DB_PASSWORD", "value": r, "note": "token=[REDACTED:inline-secret-assignment]"}},
		"secret in another item": {[]any{obj{"name": "A", "value": "1"}, obj{"name": "PGPASSWORD", "value": "hunter2"}}, []any{obj{"name": "A", "value": "1"}, obj{"name": "PGPASSWORD", "value": r}}},
	} {
		_, created := scrubValues(nil, obj{"x": c.in})
		if !reflect.DeepEqual(created["x"], c.want) {
			t.Errorf("%s: created as\n%#v, want\n%#v", name, created["x"], c.want)
		}
		before, after := scrubValues(obj{"x": c.in}, obj{"x": c.in})
		if !reflect.DeepEqual(before["x"], c.want) || !reflect.DeepEqual(after["x"], c.want) {
			t.Errorf("%s: scrubbed to\n%#v and\n%#v, want\n%#v", name, before["x"], after["x"], c.want)
		}
		// A string next to an object is scrubbed on its own.
		if before, _ = scrubValues(obj{"x": c.in}, obj{"x": true}); !reflect.DeepEqual(before["x"], c.want) {
			t.Errorf("%s: scrubbed alone to\n%#v, want\n%#v", name, before["x"], c.want)
		}
	}
}

func TestScrubKeepsValuesThatAreNoSecrets(t *testing.T) {
	for _, in := range []any{
		obj{"name": "DB_USER", "value": "app"},
		obj{"name": "DB_PASSWORD_FILE", "value": "/run/secrets/db"},
		obj{"name": "password_encryption", "value": "scram"},
		obj{"name": "DB_PASSWORD", "value": "${var.db_password}"},
		obj{"name": "DB_PASSWORD", "value": "arn:aws:secretsmanager:eu-west-1:123456789012:secret:db"},
		obj{"name": "DB_PASSWORD", "value": ""},
		obj{"name": "DB_PASSWORD", "value": true},
		obj{"name": "DB_PASSWORD", "valueFrom": "prod-db"},
		obj{"name": "DB_PASSWORD", "min_value": 8.0},
		obj{"name": "DB_PASSWORD", "description": "for the database"},
		obj{"name": "PWD", "value": "/app"},
		obj{"DB_PASSWORD": obj{"min_value": 8.0, "description": "x"}},
		obj{"db": obj{"value": "app"}},
		obj{"note": "password", "value": "x"},
		`[{"name":"DB_PASSWORD","valueFrom":"prod-db"},{"name":"A","value":"b"}]`,
		"- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef: {name: db, key: password}\n",
	} {
		if _, after := scrubValues(obj{"x": in}, obj{"x": in}); !reflect.DeepEqual(after["x"], in) {
			t.Errorf("%#v scrubbed to\n%#v", in, after["x"])
		}
	}
}

func TestScrubNamedValueChanges(t *testing.T) {
	const (
		r       = "[REDACTED:secret-key]"
		changed = "[REDACTED:secret-key:changed]"
		aws     = "[REDACTED:aws-access-key]"
	)
	field := func(name string, value any) obj { return obj{"name": name, "value": value} }
	for name, c := range map[string]struct {
		before, after         obj
		wantBefore, wantAfter any
	}{
		"rotated":                 {field("DB_PASSWORD", "hunter2"), field("DB_PASSWORD", "hunter3"), r, changed},
		"number becomes a string": {field("DB_PASSWORD", 1.0), field("DB_PASSWORD", "1"), r, changed},
		"becomes a reference":     {field("DB_PASSWORD", "hunter2"), field("DB_PASSWORD", "${X}"), r, "${X}"},
		"was a reference":         {field("DB_PASSWORD", "${X}"), field("DB_PASSWORD", "hunter2"), "${X}", r},
		// The same value under another name is still the secret.
		"renamed":      {field("DB_PASSWORD", "hunter2"), field("DB_LOGIN", "hunter2"), r, r},
		"renamed back": {field("DB_LOGIN", "hunter2"), field("DB_PASSWORD", "hunter2"), r, r},
		// Another element of the list that moved to this index.
		"other element":        {field("DB_PASSWORD", "hunter2"), field("DB_HOST", "db1"), r, "db1"},
		"other element before": {field("DB_HOST", "db1"), field("DB_PASSWORD", "hunter2"), "db1", r},
		"other element with the same kind of token": {
			field("API_TOKEN", "AKIAIOSFODNN7EXAMPLE"), field("NOTE", "AKIAIOSFODNN7EXAMPL2"), aws, "[REDACTED:aws-access-key:changed]",
		},
		"becomes a list": {field("DB_PASSWORD", "hunter2"), obj{"name": "HOSTS", "value": []any{"a"}}, r, []any{"a"}},
	} {
		before, after := scrubValues(obj{"env": []any{c.before}}, obj{"env": []any{c.after}})
		b, a := before["env"].([]any)[0].(obj)["value"], after["env"].([]any)[0].(obj)["value"]
		if !reflect.DeepEqual(b, c.wantBefore) || !reflect.DeepEqual(a, c.wantAfter) {
			t.Errorf("%s: scrubbed to %#v and %#v, want %#v and %#v", name, b, a, c.wantBefore, c.wantAfter)
		}
	}
}

func TestScrubNamedValuesWithOptionsAndMasks(t *testing.T) {
	env := func(sens any, opts Options) (any, Report) {
		value := obj{"env": []any{obj{"name": "DB_PASSWORD", "value": "hunter2"}}}
		res := Plan(&plan.Plan{ResourceChanges: []plan.ResourceChange{{
			Address: "example_app.cfg",
			Change:  plan.Change{Actions: []string{"create"}, After: value, AfterSensitive: sens},
		}}}, opts)
		return res.Plan.ResourceChanges[0].Change.After.(obj)["env"].([]any)[0].(obj)["value"], res.Report
	}
	mask := func(v any) any { return obj{"env": []any{obj{"value": v}}} }

	got, rep := env(nil, Options{})
	if got != "[REDACTED:secret-key]" || rep.SecondaryRedactions != 1 {
		t.Errorf("got %v with %+v", got, rep)
	}
	if want := []Finding{{Resource: "example_app.cfg", Path: "env[0].value", RuleID: "secret-key"}}; !reflect.DeepEqual(rep.Findings, want) {
		t.Errorf("findings %+v, want %+v", rep.Findings, want)
	}
	if got, rep = env(mask(true), Options{}); got != SensitiveChangedSentinel || rep.SecondaryRedactions != 0 {
		t.Errorf("sensitive: got %v with %+v", got, rep)
	}
	if got, rep = env(mask("odd"), Options{}); got != SensitiveChangedSentinel || rep.FailClosedRedactions != 1 {
		t.Errorf("unexpected mask: got %v with %+v", got, rep)
	}
	if got, _ = env(nil, Options{Paranoid: true}); got != "[string:7]" {
		t.Errorf("paranoid: got %v", got)
	}
	if got, _ = env(nil, Options{DisableSecondaryScanner: true}); got != "hunter2" {
		t.Errorf("without the scanner: got %v", got)
	}

	res := Plan(&plan.Plan{OutputChanges: map[string]plan.Change{"db_password": {Actions: []string{"create"}, After: obj{"value": "hunter2"}}}}, Options{})
	if got := res.Plan.OutputChanges["db_password"].After.(obj)["value"]; got != "[REDACTED:secret-key]" {
		t.Errorf("output: got %v", got)
	}
}

// %s stands for the secret and ordinary1 for a value that must stay.
func TestScrubNamedValuesInText(t *testing.T) {
	const r = "[REDACTED:inline-secret-assignment]"
	for _, text := range []string{
		// YAML that is not valid because of its templates.
		"{{ if x }}\nenv:\n  - name: DB_PASSWORD\n    value: %s\n  - name: DB_HOST\n    value: ordinary1\n",
		"{{ if x }}\nenv:\n- name: DB_HOST\n  value: ordinary1\n- name: DB_PASSWORD\n  value: \"%s\"\n",
		"{{ if x }}\n- value: %s\n  name: DB_PASSWORD\n- value: ordinary1\n  name: DB_HOST\n",
		"{{ if x }}\n- name: {{ .Release.Name }}-password\n  value: %s\n",
		"{{ if x }}\n- name: \"{{ include \"x\" . }}-password\"\n  value: %s\n",
		"{{ if x }}\n- name: DB_PASSWORD # rotated\n  value: %s # really\n",
		"{{ if x }}\n- name: DB_PASSWORD\n  # name: old\n\n{{- if y }}\n  value: '%s'\n",
		"{{ if x }}\n- name: DB_PASSWORD\n#- name: DB_HOST\n#  value: ordinary1\n  value: %s\n",
		"{{ if x }}\n- name: DB_HOST\n  value: ordinary1\n# - name: DB_PASSWORD\n#   value: %s\n",
		"{{ if x }}\n- name: DB_PASSWORD\n  extra:\n    value: ordinary1\n  value: %s\n",
		"{{ if x }}\n- name: DB_PASSWORD\n  value: |\n    %s\n- name: DB_HOST\n  value: ordinary1\n",
		"{{ if x }}\n- name: DB_PASSWORD\n  value:\n    %s\n",
		"{{ if x }}\n- name: DB_PASSWORD\n  {{ if a }}\n  value: \"%s\"\n  {{ else }}\n  value: \"%s\"\n",
		"{{ if x }}\n- {name: DB_PASSWORD, value: %s}\n- {name: DB_HOST, value: ordinary1}\n",
		"{{ if x }}\nDB_PASSWORD:\n  type: string\n  value: %s\nDB_HOST:\n  value: ordinary1\n",
		"{{ if x }}\nDB_PASSWORD:\n  - value: %s\n  - value: \"%s\"\nDB_HOST:\n  - value: ordinary1\n",
		// HCL
		"env {\n  name  = \"DB_HOST\"\n  value = \"ordinary1\"\n}\nenv {\n  name  = \"DB_PASSWORD\"\n  value = \"%s\"\n}",
		"env = [{ name = \"DB_PASSWORD\", value = \"%s\" }, { name = \"DB_HOST\", value = \"ordinary1\" }]",
		"env {\n  name = \"DB_PASSWORD\"\n  opts {\n    value = \"ordinary1\"\n  }\n  value = \"%s\"\n}",
		"DB_PASSWORD = { value = \"%s\" }\nDB_HOST = { value = \"ordinary1\" }",
		"x = \"${jsonencode([{ name = \"DB_PASSWORD\", value = \"%s\" }, { name = \"DB_HOST\", value = \"ordinary1\" }])}\"",
		// JSON inside other text
		`$ x '[{"name":"DB_PASSWORD","value":"%s"},{"name":"DB_HOST","value":"ordinary1"}]'`,
		`$ x '[{"value":"%s","tags":[{"a":"}"}],"name":"DB_PASSWORD"},{"value":"ordinary1","name":"DB_HOST"}]'`,
		`$ x "[{\"name\":\"DB_PASSWORD\",\"note\":\"}\",\"value\":\"%s\"},{\"name\":\"DB_HOST\",\"value\":\"ordinary1\"}]"`,
		`$ x '{"adminPassword":{"type":"string","value":"%s"},"adminName":{"value":"ordinary1"}}'`,
		"$ cat <<EOF\n{\n  \"name\": \"DB_PASSWORD\",\n  \"value\": \"%s\"\n}\nEOF\nVALUE=ordinary1",
		// Options, attributes and arguments
		"aws x --environment Name=DB_PASSWORD,Value=%s Name=DB_HOST,Value=ordinary1",
		"aws x --environment 'Value=ordinary1,Name=DB_HOST' 'Value=%s,Name=DB_PASSWORD'",
		"helm x --set env[0].name=DB_PASSWORD --set env[0].value=%s --set env[1].name=A --set env[1].value=ordinary1",
		"app.env[0].name=DB_PASSWORD\napp.env[0].value=%s\napp.env[1].name=A\napp.env[1].value=ordinary1",
		`<add key="DbPassword" value="%s" /><add key="Host" value="ordinary1" />`,
		"<add key=\"Host\"\n     value=\"ordinary1\"/>\n<add key=\"DbPassword\"\n     value=\"%s\"/>",
		"EnvVar(name=\"DB_PASSWORD\",\n       value=\"%s\"),\nEnvVar(name=\"DB_HOST\",\n       value=\"ordinary1\")",
		"[{:name => \"DB_PASSWORD\", :value => \"%s\"}, {:name => \"A\", :value => \"ordinary1\"}]",
		"Name=Authorization,Value=Bearer %s",
	} {
		for _, secret := range []string{"hunter2", "s3cr3t#hunter2", "12345678"} {
			in, want := strings.ReplaceAll(text, "%s", secret), strings.ReplaceAll(text, "%s", r)
			want = strings.Replace(want, "Bearer "+r, r, 1)
			if got, _, _ := scrubNote(t, "note", in, in); got != want {
				t.Errorf("%q scrubbed to\n%q, want\n%q", in, got, want)
			}
		}
		_, after, _ := scrubNote(t, "note", strings.ReplaceAll(text, "%s", "hunter2"), strings.ReplaceAll(text, "%s", "hunter3"))
		if !strings.Contains(after, r[:len(r)-1]+":changed]") || strings.Contains(after, "hunter3") {
			t.Errorf("%q: the change is hidden in %q", text, after)
		}
		in := strings.ReplaceAll(strings.ReplaceAll(text, "Bearer %s", "%s"), "%s", "${DB_PASSWORD}")
		if got, _, _ := scrubNote(t, "note", in, in); got != in {
			t.Errorf("%q scrubbed to\n%q", in, got)
		}
	}

	for _, c := range []struct{ in, want string }{
		{"{{ x }}\n- name: DB_PASSWORD\n  value: correct horse battery\n  a: b", "{{ x }}\n- name: DB_PASSWORD\n  value: " + r + "\n  a: b"},
		{"{{ x }}\n- name: DB_PASSWORD\n  value: {{ .a }}hunter2\n", "{{ x }}\n- name: DB_PASSWORD\n  value: " + r + "\n"},
		{"$ x '{\"name\":\"API_TOKEN\",\"value\":\"AKIAIOSFODNN7EXAMPLE x\"}'", "$ x '{\"name\":\"API_TOKEN\",\"value\":\"" + r + "\"}'"},

		{"{{ x }}\n- name: DB_PASSWORD\n  value:\n- name: B\n  value: b", "{{ x }}\n- name: DB_PASSWORD\n  value:\n- name: B\n  value: b"},
		{"{{ x }}\n- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      name: db\n      key: password", "{{ x }}\n- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      name: db\n      key: password"},
		{"{{ x }}\n- name: DB_PASSWORD\n  value: {{ .Values.password | quote }} # x", "{{ x }}\n- name: DB_PASSWORD\n  value: {{ .Values.password | quote }} # x"},
		{"{{ x }}\n- name: DB_PASSWORD_FILE\n  value: /run/x", "{{ x }}\n- name: DB_PASSWORD_FILE\n  value: /run/x"},
		{"{{ x }}\npassword:\n  length: 16\nvalue: a", "{{ x }}\npassword:\n  length: 16\nvalue: a"},
		{"The name: password. The value: high", "The name: password. The value: " + r},
		{"evaluation: password", "evaluation: password"},
	} {
		if got, _, _ := scrubNote(t, "note", c.in, c.in); got != c.want {
			t.Errorf("%q scrubbed to\n%q, want\n%q", c.in, got, c.want)
		}
	}
}

// The diff compares the text of a JSON or YAML string. A secret that changed must not look like the old
// one there, even if it moved to another index.
func TestScrubShowsChangeOfMovedSecret(t *testing.T) {
	const r, changed = "[REDACTED:secret-key]", "[REDACTED:secret-key:changed]"
	for name, c := range map[string]struct{ before, after, want string }{
		"variable added, secret rotated": {
			`[{"name":"DB_PASSWORD","value":"hunter2"}]`,
			`[{"name":"A","value":"1"},{"name":"DB_PASSWORD","value":"hunter3"}]`,
			`[{"name":"A","value":"1"},{"name":"DB_PASSWORD","value":"` + changed + `"}]`,
		},
		"variable added, secret kept": {
			`[{"name":"DB_PASSWORD","value":"hunter2"}]`,
			`[{"name":"A","value":"1"},{"name":"DB_PASSWORD","value":"hunter2"}]`,
			`[{"name":"A","value":"1"},{"name":"DB_PASSWORD","value":"` + r + `"}]`,
		},
		"variable removed, secret rotated": {
			`[{"name":"A","value":"1"},{"name":"DB_PASSWORD","value":"hunter2"}]`,
			`[{"name":"DB_PASSWORD","value":"hunter3"}]`,
			`[{"name":"DB_PASSWORD","value":"` + changed + `"}]`,
		},
		"new secret": {
			`[{"name":"DB_PASSWORD","value":"hunter2"}]`,
			`[{"name":"DB_PASSWORD","value":"hunter2"},{"name":"API_TOKEN","value":"hunter3"}]`,
			`[{"name":"DB_PASSWORD","value":"` + r + `"},{"name":"API_TOKEN","value":"` + r + `"}]`,
		},
		"variable added, one of two secrets rotated": {
			`[{"name":"API_TOKEN","value":"a1"},{"name":"DB_PASSWORD","value":"hunter2"}]`,
			`[{"name":"A","value":"1"},{"name":"API_TOKEN","value":"a1"},{"name":"DB_PASSWORD","value":"hunter3"}]`,
			`[{"name":"A","value":"1"},{"name":"API_TOKEN","value":"` + r + `"},{"name":"DB_PASSWORD","value":"` + changed + `"}]`,
		},
		"other secret at the same index": {
			`[{"name":"API_TOKEN","value":"a1"}]`,
			`[{"name":"DB_PASSWORD","value":"hunter2"}]`,
			`[{"name":"DB_PASSWORD","value":"` + changed + `"}]`,
		},
		"container added, secret rotated": {
			`[{"env":[{"name":"DB_PASSWORD","value":"hunter2"}]}]`,
			`[{"env":[]},{"env":[{"name":"DB_PASSWORD","value":"hunter3"}]}]`,
			`[{"env":[]},{"env":[{"name":"DB_PASSWORD","value":"` + changed + `"}]}]`,
		},
		// It cannot be told which of the two moved.
		"container added, two values for the name": {
			`[{"env":[{"name":"DB_PASSWORD","value":"hunter2"}]},{"env":[{"name":"DB_PASSWORD","value":"hunter3"}]}]`,
			`[{"env":[]},{"env":[{"name":"A","value":"1"},{"name":"DB_PASSWORD","value":"hunter2"}]}]`,
			`[{"env":[]},{"env":[{"name":"A","value":"1"},{"name":"DB_PASSWORD","value":"` + changed + `"}]}]`,
		},
		"secret key": {
			`[{"password":"hunter2","user":"a"}]`,
			`[{"user":"b"},{"password":"hunter3","user":"a"}]`,
			`[{"user":"b"},{"password":"` + changed + `","user":"a"}]`,
		},
		"secret inside a text": {
			`["--password=hunter2"]`, `["-v","--password=hunter3"]`,
			`["-v","--password=[REDACTED:inline-secret-assignment:changed]"]`,
		},
		"YAML": {
			"- name: DB_PASSWORD\n  value: hunter2\n",
			"- name: A\n  value: b\n- name: DB_PASSWORD\n  value: hunter3\n",
			"- name: A\n  value: b\n- name: DB_PASSWORD\n  value: '" + changed + "'\n",
		},
	} {
		if _, got, _ := scrubNote(t, "note", c.before, c.after); got != c.want {
			t.Errorf("%s: scrubbed to\n%s, want\n%s", name, got, c.want)
		}
	}
}
