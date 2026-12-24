package scrub

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lutine-dev/lutine/pkg/plan"
)

// %s stands for the secret.
func TestScrubSecretArgumentsInText(t *testing.T) {
	const r = "[REDACTED:inline-secret-assignment]"
	for _, text := range []string{
		// Options of any command
		"mysql -h db --password %s app", "x --db-password %s", "x -password %s", "x --api-key %s --port 80", "x --token %s; y", "x --token %s | y",
		"x --password '%s' y", `x --password "%s"`, "x --password \\\n    %s \\\n    --port 80", "x --password\t%s", "X=$(x --token %s)", "`x --token %s`",
		"(x --token %s)", "x --pass %s", "x -storepass %s -keypass %s", "redis-server --requirepass %s --port 1", "openssl rsa -passin %s -in a",
		`sh -c "x --password %s"`, `sh -c "x --password \"%s\" y"`, `sh -c 'x --password %s' y`, `$ x '{"cmd":"x --password %s","n":1}'`,
		"x\\n--password %s", "<code>x --password %s</code> y", "ExecStart=/bin/x --password %s\nUser=app", "# x --password %s",
		// Options of one command
		"curl -u app:%s https://example.com", "curl -fsSu app:%s x", "curl -uapp:%s x", "curl --user app:%s x", "curl -U app:%s x", "curl --proxy-user app:%s x",
		"curl -u 'app:%s' x", `curl -u "app:%s" x`, `curl -u "app":"%s" x`, `curl -u app:"%s" x`, "curl -u ${USER}:%s x", "curl -u %s: x", `sh -c "curl -u app:%s"`,
		"curl -X POST -H 'A: b' -d '{\n  \"a\": 1\n}' -u app:%s x", "curl x \\\n  -u app:%s \\\n  -o y", "/usr/bin/curl -u app:%s x", "curl.exe -u app:%s x",
		"curl https://example.com/?a=1&b=2 -u app:%s", "curl -o mysql -u app:%s x", "x && curl -u app:%s y || z", "y=`curl -u app:%s x`", "y=$(curl -u app:%s x)",
		"curl a\ncurl -u app:%s x", "{{ x }}\ncommand: >\n  curl\n  -u app:%s\n  x", `$ x "curl -u \"app:%s\" x"`, "curl -H \"$(x \"a b\")\" -u app:%s x",
		"sshpass -p %s ssh -p 22 host", "sshpass -p%s ssh host", "sshpass -v -p '%s' scp -P 22 a b", `sshpass -p %s ssh host "mysql -p%s app"`,
		"mysql -uroot -p%s app", "mysqldump -u root -p'%s' app > x", `mysqladmin -p"%s" ping`, "mariadb-dump -p%s app", "docker exec db mysql -p%s app",
		"docker login -u app -p %s example.com", "helm registry login example.com -p %s", "docker --config x login -p=%s", "az login --service-principal -u a -p %s",
		"redis-cli -h db -a %s ping", "mongosh -u root -p %s", "mongodump -p%s", "ldapsearch -x -D cn=a -w %s -b dc=b", "ldapadd -xw %s",
		// Lists
		`CMD ["x", "--password", "%s"]`, `CMD ["x","--password","%s","y"]`, `command = ["curl", "-u", "app:%s", "x"]`, `$ x "[\"--password\",\"%s\"]"`,
		"args = [\n  \"--password\",\n  \"%s\",\n]", "['--password', '%s']",
		"{{ x }}\nargs:\n  - --password\n  - %s\n  - --port", "{{ x }}\nargs:\n  - \"--password\"\n  - \"%s\"\n", "{{ x }}\ncommand:\n  - curl\n  - -u\n  - app:%s\n  - x",
	} {
		for _, secret := range []string{"hunter2", "s3cr3t#hunter2", "12345678", "-hunter2"} {
			if secret[0] == '-' && strings.Contains(text, "%s:") {
				continue
			}
			in, want := strings.ReplaceAll(text, "%s", secret), strings.ReplaceAll(text, "%s", r)
			if got, _, _ := scrubNote(t, "note", in, in); got != want {
				t.Errorf("%q scrubbed to\n%q, want\n%q", in, got, want)
			}
		}
		_, after, _ := scrubNote(t, "note", strings.ReplaceAll(text, "%s", "hunter2"), strings.ReplaceAll(text, "%s", "hunter3"))
		if want := strings.ReplaceAll(text, "%s", r[:len(r)-1]+":changed]"); after != want {
			t.Errorf("%q: the change shows as\n%q, want\n%q", text, after, want)
		}
		for _, reference := range []string{"${DB_PW}", "$DB_PW"} {
			in := strings.ReplaceAll(text, "%s", reference)
			if got, _, _ := scrubNote(t, "note", in, in); got != in {
				t.Errorf("%q scrubbed to\n%q", in, got)
			}
		}
	}

	for _, c := range []struct{ in, want string }{
		{"x --password 'correct horse' y", "x --password '" + r + "' y"},
		{`x --password correct\ horse y`, "x --password " + r + " y"},
		{"x --password a'b c'd y", "x --password " + r + " y"},
		{"x --password \"hunter2\n  a\" y", "x --password \"" + r + "\" y"},
		{"x --token hunter2's\nit's", "x --token " + r + "\nit's"},
		{"x --token ghp_" + strings.Repeat("a", 36), "x --token [REDACTED:github-token]"},
		{"x --secret hunter2 --token=hunter3", "x --secret " + r + " --token=" + r},
		{"curl -u app:hunter2:b x", "curl -u app:" + r + " x"},
	} {
		if got, _, _ := scrubNote(t, "note", c.in, c.in); got != c.want {
			t.Errorf("%q scrubbed to\n%q, want\n%q", c.in, got, c.want)
		}
	}

	for _, in := range []string{
		"x --password", "x --password --user app", "x --password -u app", "x --password | y", "x --password; y", "x --password\ny", "x --password \"\"",
		"x --with-token < token.txt", "x --token <token>", "x --password $(cat /run/x y)", "x --password-file /run/x", "x --password-stdin y", "x --token-ttl 5",
		"x --no-token true", "x --show-token y", "x -p hunter", "x --port 80", "x --key name", "[--password] [--token]", `sh -c "x --password" y`,
		"curl -u app x", "curl -u : x", "curl -o out:put x", "curl -H a:b x", "id -u app:x", "docker run -u 1000:1000 curl", "curl x; y -u a:b",
		"docker run -p 80:80 x", "docker login x && docker run -p 80:80 y", "mkdir -p /srv/app", "ssh -p 22 login", "sshpass -f x ssh -p 22 host", "sshpass -e ssh -p 22 host",
		"mysql -u root -p app", "mysql -P 3306 -h db", "redis-cli -p 6379", "ldapsearch -W -x", "helm install x -p y",
		"use --password.", "a--password b", "- password reset", "var(--token) x", `["--password", {"a": "b"}]`, `["x --password", "y"]`,
	} {
		if got, _, _ := scrubNote(t, "note", in, in); got != in {
			t.Errorf("%q scrubbed to\n%q", in, got)
		}
	}
}

func TestScrubSecretArgumentsInLists(t *testing.T) {
	const r, c = "[REDACTED:secret-key]", "[REDACTED:secret-key:changed]"
	type l = []any
	for _, tc := range []struct {
		name                  string
		before, after         any
		wantBefore, wantAfter any
	}{
		{"created", nil, l{"mysql", "--password", "hunter2", "app"}, nil, l{"mysql", "--password", r, "app"}},
		{"deleted", l{"--password", "hunter2"}, nil, l{"--password", r}, nil},
		{"unchanged", l{"--password", "hunter2"}, l{"--password", "hunter2"}, l{"--password", r}, l{"--password", r}},
		{"rotated", l{"--password", "hunter2"}, l{"--password", "hunter3"}, l{"--password", r}, l{"--password", c}},
		{"number", l{"--password", 1234.0}, l{"--password", "1234"}, l{"--password", r}, l{"--password", c}},
		{"user", l{"curl", "-u", "app:hunter2"}, l{"curl", "-u", "app:hunter3"}, l{"curl", "-u", "app:" + r}, l{"curl", "-u", "app:" + c}},
		{"other user", l{"curl", "-u", "a:hunter2"}, l{"curl", "-u", "b:hunter2"}, l{"curl", "-u", "a:" + r}, l{"curl", "-u", "b:" + r}},
		{"attached", l{"mysql", "-phunter2"}, l{"mysql", "-phunter3"}, l{"mysql", "-p" + r}, l{"mysql", "-p" + c}},
		{"moved", l{"--password", "hunter2"}, l{"-v", "--password", "hunter2"}, l{"--password", r}, l{"-v", "--password", r}},
		{"without its option", l{"--password", "hunter2"}, l{"-v", "hunter2"}, l{"--password", r}, l{"-v", r}},
		{"other argument", l{"--password", "hunter2"}, l{"--user", "app"}, l{"--password", r}, l{"--user", "app"}},
		{"known token", l{"--token", "AKIAIOSFODNN7EXAMPLE"}, l{"--token", "AKIAIOSFODNN7EXAMPL2"}, l{"--token", "[REDACTED:aws-access-key]"}, l{"--token", "[REDACTED:aws-access-key:changed]"}},
		{"token as the user", l{"curl", "-u", "AKIAIOSFODNN7EXAMPLE:hunter2"}, nil, l{"curl", "-u", "[REDACTED:aws-access-key]:" + r}, nil},
		{"script", l{"sh", "-c", "x --password hunter2"}, nil, l{"sh", "-c", "x --password [REDACTED:inline-secret-assignment]"}, nil},
		{"JSON", `["--password","hunter2"]`, `["-v","--password","hunter3"]`, `["--password","` + r + `"]`, `["-v","--password","` + c + `"]`},
		{"YAML", "args:\n  - --password\n  - hunter2\n", "args:\n  - --password\n  - hunter3\n", "args:\n  - --password\n  - '" + r + "'\n", "args:\n  - --password\n  - '" + c + "'\n"},

		{"no secrets", l{"docker", "run", "-p", "80:80", "--password", "--user", "a", "--token", nil, "b"}, l{"--password", "${var.a}", "--token", l{"b"}}, l{"docker", "run", "-p", "80:80", "--password", "--user", "a", "--token", nil, "b"}, l{"--password", "${var.a}", "--token", l{"b"}}},
	} {
		before, after := scrubValues(obj{"args": tc.before}, obj{"args": tc.after})
		if !reflect.DeepEqual(before["args"], tc.wantBefore) || !reflect.DeepEqual(after["args"], tc.wantAfter) {
			t.Errorf("%s:\n got %#v -> %#v\nwant %#v -> %#v", tc.name, before["args"], after["args"], tc.wantBefore, tc.wantAfter)
		}
	}

	args := func(sens any, opts Options) (l, Report) {
		res := Plan(&plan.Plan{ResourceChanges: []plan.ResourceChange{{Address: "example_app.a", Change: plan.Change{
			Actions: []string{"create"}, After: obj{"args": l{"--password", "hunter2"}, "password": l{"-p", "--token", "x"}}, AfterSensitive: sens,
		}}}}, opts)
		return res.Plan.ResourceChanges[0].Change.After.(obj)["args"].(l), res.Report
	}
	got, rep := args(nil, Options{})
	if !reflect.DeepEqual(got, l{"--password", r}) || rep.Findings[0] != (Finding{Resource: "example_app.a", Path: "args[1]", RuleID: "secret-key"}) || rep.SecondaryRedactions != 4 {
		t.Errorf("got %v with %+v", got, rep)
	}
	if got, _ = args(obj{"args": l{false, true}}, Options{}); !reflect.DeepEqual(got, l{"--password", SensitiveChangedSentinel}) {
		t.Errorf("sensitive: got %v", got)
	}
	if got, _ = args(nil, Options{Paranoid: true}); !reflect.DeepEqual(got, l{"[string:10]", "[string:7]"}) {
		t.Errorf("paranoid: got %v", got)
	}
	if got, _ = args(nil, Options{DisableSecondaryScanner: true}); !reflect.DeepEqual(got, l{"--password", "hunter2"}) {
		t.Errorf("without the scanner: got %v", got)
	}
}

// Text that repeats what the scanner looks for must not take quadratic time. Four times the text may take
// about four times as long, not sixteen times. A limit in seconds would depend on the machine.
func TestScrubListsAndArgumentsInLinearTime(t *testing.T) {
	scan := func(unit string, size int) time.Duration {
		text := strings.Repeat(unit, size/len(unit))
		start := time.Now()
		findSecretArguments(text)
		findInlineSecretAssignments(text)
		findSecretMapValues(text)
		return time.Since(start)
	}
	for _, unit := range []string{
		"curl ", "x=curl ", "curl 'curl ", `"curl `, "curl \"a' ", "--password ", "--password '", "--password \"x' ", `\`, `curl \`, `--password \\\"`,
		"password=[", `password=["`, "password=['a',", "password=[\n", "password:\n- ", "password:\n- a\n", "- --password\n", "curl ${", "--password {{", "passwords=[a",
		"passwords={a=", "passwords={a=\"", "passwords={a=b ", "passwords:\n a: ", "passwords:\n a: b\n", "secrets:\n- a: b: ",
		"kind: Secret\ndata:\n a: b\n", "---\nkind: Secret\n", "---\ndata:\n a: b\n",
		"args=", "command=args=", "command=curl args=", "command=[args=[", "command: [a, ", "args=[-u, b:c] ", "command:\n- a\nargs:\n- b\n", "a_command=curl ", "args='",
	} {
		var growth float64
		// Other work on the machine can slow down one measurement, but hardly all of them.
		for range 5 {
			if growth = float64(scan(unit, 8<<10)) / float64(scan(unit, 2<<10)); growth < 9 {
				break
			}
		}
		if growth >= 9 {
			t.Errorf("%q: four times the text takes %.1f times as long", unit, growth)
		}
	}
}
