package scrub

import (
	"reflect"
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/plan"
)

func TestScrubArgumentsInAnotherField(t *testing.T) {
	const r, i = "[REDACTED:secret-key]", "[REDACTED:inline-secret-assignment]"
	type l = []any
	for name, c := range map[string]struct{ in, want any }{
		"container":          {obj{"name": "a", "command": l{"curl"}, "args": l{"-u", "app:hunter2", "x"}}, obj{"name": "a", "command": l{"curl"}, "args": l{"-u", "app:" + r, "x"}}},
		"command is a text":  {obj{"command": "/usr/bin/curl -s", "args": l{"-u", "app:hunter2"}}, obj{"command": "/usr/bin/curl -s", "args": l{"-u", "app:" + r}}},
		"command is JSON":    {obj{"command": `["curl"]`, "args": `["-u","app:hunter2"]`}, obj{"command": `["curl"]`, "args": `["-u","app:` + r + `"]`}},
		"entry point":        {obj{"entryPoint": l{"curl"}, "command": l{"-u", "app:hunter2"}}, obj{"entryPoint": l{"curl"}, "command": l{"-u", "app:" + r}}},
		"three parts":        {obj{"entrypoint": l{"docker"}, "cmd": l{"login"}, "args": l{"-p", "hunter2"}}, obj{"entrypoint": l{"docker"}, "cmd": l{"login"}, "args": l{"-p", r}}},
		"both are texts":     {obj{"entrypoint": "curl", "command": "-u app:hunter2 x"}, obj{"entrypoint": "curl", "command": "-u app:" + i + " x"}},
		"option before":      {obj{"command": l{"x", "--password"}, "args": l{"hunter2", "y"}}, obj{"command": l{"x", "--password"}, "args": l{r, "y"}}},
		"option before text": {obj{"command": l{"x", "--password"}, "args": "hunter2 y"}, obj{"command": l{"x", "--password"}, "args": i + " y"}},
		"user before text":   {obj{"command": "curl -u", "args": "app:hunter2 y"}, obj{"command": "curl -u", "args": "app:" + i + " y"}},
		"sshpass":            {obj{"command": l{"sshpass"}, "args": "-p hunter2 ssh -p 22 x"}, obj{"command": l{"sshpass"}, "args": "-p " + i + " ssh -p 22 x"}},
		"login in a text":    {obj{"command": l{"docker", "login"}, "args": "-p hunter2"}, obj{"command": l{"docker", "login"}, "args": "-p " + i}},
		"longer names":       {obj{"init_command": l{"curl"}, "extraArgs": l{"-u", "app:hunter2"}}, obj{"init_command": l{"curl"}, "extraArgs": l{"-u", "app:" + r}}},
		"YAML":               {"a: 1\ncommand: [curl]\nargs: [-u, 'app:hunter2']\n", "a: 1\nargs:\n  - -u\n  - app:" + r + "\ncommand:\n  - curl\n"},
		"known token":        {obj{"command": "curl", "args": "-H AKIAIOSFODNN7EXAMPLE -u a:hunter2"}, obj{"command": "curl", "args": "-H [REDACTED:aws-access-key] -u a:" + i}},

		"other command":     {obj{"command": l{"id"}, "args": l{"-u", "app:x"}}, nil},
		"port":              {obj{"command": l{"docker"}, "args": l{"run", "-p", "80:80"}}, nil},
		"reference":         {obj{"command": l{"curl"}, "args": l{"-u", "$(USER):$(PASSWORD)"}}, nil},
		"other object":      {obj{"a": obj{"command": l{"curl"}}, "b": obj{"args": l{"-u", "app:x"}}}, nil},
		"inside the object": {obj{"command": l{"curl"}, "args": l{obj{"x": l{"-u", "app:x"}}}}, nil},
		"wrong order":       {obj{"args": l{"curl"}, "command": l{"-u", "app:x"}}, nil},
		"other fields":      {obj{"command": l{"curl"}, "ports": l{"-u", "app:x"}, "args": nil}, nil},
		"empty":             {obj{"command": "", "args": ""}, nil},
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
}

func TestScrubChangedArgumentsInAnotherField(t *testing.T) {
	const r, c = "[REDACTED:secret-key]", "[REDACTED:secret-key:changed]"
	const ir, ic = "[REDACTED:inline-secret-assignment]", "[REDACTED:inline-secret-assignment:changed]"
	type l = []any
	for _, tc := range []struct {
		name                                 string
		before, after, wantBefore, wantAfter obj
	}{
		{"rotated", obj{"command": l{"curl"}, "args": l{"-u", "app:hunter2"}}, obj{"command": l{"curl"}, "args": l{"-u", "app:hunter3"}},
			obj{"command": l{"curl"}, "args": l{"-u", "app:" + r}}, obj{"command": l{"curl"}, "args": l{"-u", "app:" + c}}},
		{"rotated in a text", obj{"command": "curl", "args": "-u app:hunter2"}, obj{"command": "curl", "args": "-u app:hunter3"},
			obj{"command": "curl", "args": "-u app:" + ir}, obj{"command": "curl", "args": "-u app:" + ic}},
		{"other command after", obj{"command": l{"curl"}, "args": l{"-u", "app:hunter2"}}, obj{"command": l{"wget"}, "args": l{"-u", "app:hunter2"}},
			obj{"command": l{"curl"}, "args": l{"-u", "app:" + r}}, obj{"command": l{"wget"}, "args": l{"-u", "app:" + r}}},
		{"other command before", obj{"command": "id", "args": "-u app:x"}, obj{"command": "curl", "args": "-u app:hunter2"},
			obj{"command": "id", "args": "-u app:x"}, obj{"command": "curl", "args": "-u app:" + ir}},
		{"from a text to a list", obj{"command": "id", "args": "-u app:x"}, obj{"command": "curl", "args": l{"-u", "app:hunter2"}},
			obj{"command": "id", "args": "-u app:x"}, obj{"command": "curl", "args": l{"-u", "app:" + r}}},
	} {
		before, after := scrubValues(tc.before, tc.after)
		if !reflect.DeepEqual(before, map[string]any(tc.wantBefore)) || !reflect.DeepEqual(after, map[string]any(tc.wantAfter)) {
			t.Errorf("%s:\n got %v -> %v\nwant %v -> %v", tc.name, before, after, tc.wantBefore, tc.wantAfter)
		}
	}

	in := obj{"command": l{"curl"}, "args": l{"-u", "app:hunter2"}}
	for _, tc := range []struct {
		sens any
		opts Options
		want any
	}{
		{obj{"args": l{false, false}}, Options{}, l{"-u", "app:" + r}},
		{obj{"args": l{false, true}}, Options{}, l{"-u", SensitiveChangedSentinel}},
		{nil, Options{Paranoid: true}, l{"[string:2]", "[string:11]"}},
		{nil, Options{DisableSecondaryScanner: true}, l{"-u", "app:hunter2"}},
	} {
		got := Plan(&plan.Plan{ResourceChanges: []plan.ResourceChange{{Address: "example_app.a", Change: plan.Change{
			After: in, AfterSensitive: tc.sens,
		}}}}, tc.opts).Plan.ResourceChanges[0].Change.After.(obj)["args"]
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%v with %+v: got %v, want %v", tc.sens, tc.opts, got, tc.want)
		}
	}
}

func TestScrubArgumentsInAnotherFieldOfAText(t *testing.T) {
	const r = "[REDACTED:inline-secret-assignment]"
	// %s stands for the secret.
	for _, text := range []string{
		"{{ x }}\ncommand: [\"curl\"]\nargs: [\"-u\", \"app:%s\", \"x\"]", "{{ x }}\ncommand: [curl]\nargs: [-u, app:%s, x]", "{{ x }}\ncommand: [curl, -u, app:%s]",
		"{{ x }}\nargs: ['-u', 'app:%s']\ncommand: ['curl']", "{{ x }}\ncommand:\n  - curl\nargs:\n  - -u\n  - app:%s\n  - x", "{{ x }}\nargs:\n- -u\n- \"app:%s\"\ncommand:\n- curl",
		"{{ x }}\ncommand: curl -s\nargs: -u app:%s x\nport: 80", "{{ x }}\ncommand: curl\nargs: >-\n  -u app:%s\n  x", "{{ x }}\ncommand: [\"x\", \"--password\"]\nargs: [\"%s\"]",
		"{{ x }}\n- name: a\n  command: [curl]\n  {{- if y }}\n  # z\n  args: [-u, app:%s]\n  {{- end }}\n- name: b\n  args: [-u, app:x]",
		"config {\n  command = \"curl\"\n  args = [\n    \"-u\", # x\n    \"app:%s\",\n  ]\n}", "entrypoint = [\"docker\"]\ncommand = [\"login\", \"-p\", \"%s\"]",
		`$ x '{"entryPoint":["curl"],"command":["-u","app:%s"]}'`, `$ x "{\"command\":[\"curl\"],\"args\":[\"-u\",\"app:%s\"]}"`, "$ x\nCOMMAND=curl\nARGS=\"-u app:%s x\"\ny",
	} {
		for _, secret := range []string{"hunter2", "s3cr3t#hunter2"} {
			in, want := strings.ReplaceAll(text, "%s", secret), strings.ReplaceAll(text, "%s", r)
			if got, _, _ := scrubNote(t, "note", in, in); got != want {
				t.Errorf("%q scrubbed to\n%q, want\n%q", in, got, want)
			}
		}
		_, after, _ := scrubNote(t, "note", strings.ReplaceAll(text, "%s", "hunter2"), strings.ReplaceAll(text, "%s", "hunter3"))
		if want := strings.ReplaceAll(text, "%s", r[:len(r)-1]+":changed]"); after != want {
			t.Errorf("%q: the change shows as\n%q, want\n%q", text, after, want)
		}
	}
	for _, in := range []string{
		"{{ x }}\ncommand: [id]\nargs: [-u, app:x]", "{{ x }}\n- command: [curl]\n- args: [-u, app:x]", "a {\n  command = \"curl\"\n}\nb {\n  args = [\"-u\", \"app:x\"]\n}",
		"{{ x }}\ncommand: [curl]\nargs: [-u, $(USER):$(PASSWORD)]", "{{ x }}\ncommand: [docker]\nargs: [run, -p, 80:80]", "{{ x }}\ncommand: [curl]\nports: [-u, app:x]",
		"command:", "args=[", "command: {", "{{ x }}\ncommand:\n  a: b\nargs:\n", "{{ x }}\ncommand: |",
	} {
		if got, _, _ := scrubNote(t, "note", in, in); got != in {
			t.Errorf("%q scrubbed to\n%q", in, got)
		}
	}
}
