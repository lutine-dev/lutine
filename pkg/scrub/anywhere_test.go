package scrub

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/plan"
)

const (
	alphanumeric = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	hexadecimal  = "0123456789abcdef"
)

// testSecret returns a made-up secret. It is not in the source, because scanners would take it for real.
func testSecret(r *rand.Rand, prefix, alphabet string, n int) string {
	b := []byte(prefix)
	for range n {
		b = append(b, alphabet[r.Intn(len(alphabet))])
	}
	return string(b)
}

func marshalPlan(t *testing.T, p *plan.Plan, opts Options) string {
	t.Helper()
	b, err := json.Marshal(Plan(p, opts))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func vendorSecrets(r *rand.Rand) map[string]string {
	upper, digits := alphanumeric[:26], hexadecimal[:10]
	return map[string]string{
		"stripe":       testSecret(r, "sk_"+"live_", alphanumeric, 24),
		"sendgrid":     testSecret(r, "S"+"G.", alphanumeric, 22) + testSecret(r, ".", alphanumeric, 43),
		"twilio":       testSecret(r, "S"+"K", hexadecimal, 32),
		"mailgun":      testSecret(r, "key"+"-", hexadecimal, 32),
		"mailchimp":    testSecret(r, "", hexadecimal, 32) + "-us" + "12",
		"npm":          testSecret(r, "npm"+"_", alphanumeric, 36),
		"pypi":         testSecret(r, "pypi"+"-", alphanumeric, 90),
		"gitlab":       testSecret(r, "glp"+"at-", alphanumeric, 20),
		"grafana":      testSecret(r, "gls"+"a_", alphanumeric, 32) + "_" + testSecret(r, "", hexadecimal, 8),
		"digitalocean": testSecret(r, "do"+"p_v1_", hexadecimal, 64),
		"databricks":   testSecret(r, "da"+"pi", hexadecimal, 32),
		"anthropic":    testSecret(r, "sk-"+"ant-api03-", alphanumeric, 90),
		"openai":       testSecret(r, "sk-"+"proj-", alphanumeric, 48),
		"google":       testSecret(r, "GOC"+"SPX-", alphanumeric, 28),
		"tailscale":    testSecret(r, "ts"+"key-auth-", alphanumeric, 12) + testSecret(r, "-", alphanumeric, 32),
		"terraform":    testSecret(r, "", alphanumeric, 14) + ".atlas" + "v1." + testSecret(r, "", alphanumeric, 60),
		"telegram":     testSecret(r, "", digits[1:], 10) + ":A" + "A" + testSecret(r, "", alphanumeric, 33),
		"age":          testSecret(r, "AGE-SECRET-"+"KEY-1", upper, 58),
		"new relic":    testSecret(r, "NR"+"AK-", upper, 27),
		"aws":          testSecret(r, "AK"+"IA", upper, 16),
		"github":       testSecret(r, "gh"+"p_", alphanumeric, 36),
		"bcrypt":       "$2" + "y$10$" + testSecret(r, "", alphanumeric, 53),
	}
}

// TestScrubTokensAnywhere puts tokens where nothing around them says that they are secrets.
func TestScrubTokensAnywhere(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for vendor, secret := range vendorSecrets(r) {
		for place, value := range map[string]any{
			"value":        secret,
			"text":         "see " + secret + ", or ask",
			"after a dash": "x-" + secret,
			"list":         []any{"a", secret},
			"key":          map[string]any{secret: "a"},
			"JSON":         `{"note":"` + secret + `"}`,
			"key in JSON":  `{"` + secret + `":1,"note":"b"}`,
			"YAML":         "note: " + secret + "\nb: c\n",
			"key in YAML":  secret + ": a\nb: c\n",
			"HCL":          "note = \"" + secret + "\"\n",
		} {
			if place == "after a dash" && (vendor == "mailchimp" || vendor == "terraform" || vendor == "telegram") {
				continue
			}
			out := marshalPlan(t, &plan.Plan{ResourceChanges: []plan.ResourceChange{{
				Address: "a.b", Change: plan.Change{Before: map[string]any{"note": "old"}, After: map[string]any{"note": value}},
			}}}, Options{})
			if strings.Contains(out, secret) || !strings.Contains(out, "[REDACTED:") {
				t.Errorf("%s in a %s: %s", vendor, place, out)
			}
		}
	}
}

// TestScrubNamesOfThings puts a token into every place that is no value.
func TestScrubNamesOfThings(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	token, other := testSecret(r, "gh"+"p_", alphanumeric, 36), testSecret(r, "gh"+"p_", alphanumeric, 36)
	rc := plan.ResourceChange{
		Address: `module.a["` + token + `"].b.c["` + token + `"]`, ModuleAddress: `module.a["` + token + `"]`, Index: token,
		Change: plan.Change{
			Before:          map[string]any{"m": map[string]any{token: "1", other: "2"}, "password": "hunter2"},
			After:           map[string]any{"m": map[string]any{token: "1", other: "3"}, "password": "hunter3"},
			AfterUnknown:    map[string]any{"m": map[string]any{token: true}},
			BeforeSensitive: map[string]any{"m": map[string]any{token: true}},
			AfterSensitive:  map[string]any{"m": map[string]any{token: true}},
			ReplacePaths:    [][]any{{"m", token}},
		},
	}
	p := &plan.Plan{
		ResourceChanges: []plan.ResourceChange{rc}, ResourceDrift: []plan.ResourceChange{rc},
		OutputChanges:   map[string]plan.Change{token: {After: "a"}},
		DeferredChanges: []plan.DeferredChange{{Reason: "x"}},
	}
	p.DeferredChanges[0].ResourceChange.Address = rc.Address
	for name, opts := range map[string]Options{"default": {}, "paranoid": {Paranoid: true}} {
		out := marshalPlan(t, p, opts)
		if strings.Contains(out, token) || strings.Contains(out, other) {
			t.Errorf("%s: %s", name, out)
		}
	}
	m := Plan(p, Options{}).Plan.ResourceChanges[0].Change.After.(map[string]any)["m"].(map[string]any)
	if len(m) != 2 {
		t.Errorf("two keys became %v", m)
	}
	if !strings.Contains(rc.Address, token) || len(p.OutputChanges) != 1 || p.OutputChanges[token].After != "a" {
		t.Error("the plan was changed")
	}
}

// TestScrubRandomStrings checks how many random strings are found without a name and with a weak one.
func TestScrubRandomStrings(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	for _, c := range []struct {
		name, text string
		n, min     int // of 500
	}{
		{"20 characters", "see %s there", 20, 450},
		{"24 characters", "see %s there", 24, 475},
		{"32 characters", "see %s there", 32, 490},
		{"weak name", "encryption: {key: %s}\nx: y\n", 20, 475},
	} {
		found := 0
		for range 500 {
			secret := testSecret(r, "", alphanumeric, c.n)
			if _, after, _ := scrubNote(t, "note", "", fmt.Sprintf(c.text, secret)); !strings.Contains(after, secret) {
				found++
			}
		}
		if found < c.min {
			t.Errorf("%s: found %d of 500, want at least %d", c.name, found, c.min)
		}
	}
}

func TestScrubKeepsNamesAndHashes(t *testing.T) {
	r := rand.New(rand.NewSource(4))
	hash, id := testSecret(r, "", hexadecimal, 64), testSecret(r, "", alphanumeric, 22)
	for _, text := range []string{
		"image: a/b@sha256:" + hash,
		"uses: actions/checkout@" + hash[:40],
		"4f54b346-894f-42a9-a125-5e609f11e21a",
		"arn:aws:iam::123456789012:role/Prod-" + id,
		"AmazonEC2ContainerRegistryReadOnly",
		"ELBSecurityPolicy-TLS13-1-2-2021-06",
		"ApiGatewayRestApiDeployment" + hash[:32],
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + id + id[:21] + " ops@example.com",
		"client_id = " + id,
		"zone_id: Z" + strings.ToUpper(id[:20]),
		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
		"https://docs.google.com/document/d/1" + id + id + "/edit",
		"sun:10:30-sun:14:30",
		"ecr:GetAuthorizationToken\", \"ecr:BatchCheckLayerAvailability",
		"s3://my-bucket/builds/2026-12-24T10-15-00Z/service-api-1.24.3-rc1.tar.gz",
	} {
		for _, key := range []string{"note", "user_data"} {
			if _, after, _ := scrubNote(t, key, "", text); after != text {
				t.Errorf("%s: %q became %q", key, text, after)
			}
		}
	}
}

func TestScrubEncodedSecrets(t *testing.T) {
	script := "#!/bin/bash\nexport DB_PASSWORD=hunter2-Gravel\n/opt/run --region eu-west-1\n"
	var zipped bytes.Buffer
	w := gzip.NewWriter(&zipped)
	_, _ = w.Write([]byte(script))
	_ = w.Close()
	encode := base64.StdEncoding.EncodeToString
	lines := regexp.MustCompile(`.{1,64}`).FindAllString(encode([]byte(strings.Repeat("# padding\n", 9)+script)), -1)
	for name, text := range map[string]string{
		"base64":          encode([]byte(script)),
		"twice":           encode([]byte(encode([]byte(script)))),
		"gzip":            encode(zipped.Bytes()),
		"several lines":   strings.Join(lines, "\n") + "\n",
		"in JSON":         `{"user_data":"` + encode([]byte(script)) + `"}`,
		"data URL":        "data:text/plain;base64," + encode([]byte(script)),
		"percent encoded": "data:," + url.PathEscape(script),
		"basic auth":      "proxy: Basic " + encode([]byte("app:hunter2-Gravel")),
	} {
		_, after, rep := scrubNote(t, "note", "", text)
		if !strings.Contains(after, "[REDACTED:") || rep.SecondaryRedactions == 0 {
			t.Errorf("%s: %q", name, after)
		}
	}
	for name, text := range map[string]string{
		"no secret": encode([]byte("#!/bin/bash\n/opt/run --region eu-west-1\n")),
		"reference": encode([]byte("#!/bin/bash\nexport DB_PASSWORD=${DB_PASSWORD}\n")),
	} {
		if _, after, _ := scrubNote(t, "note", "", text); after != text {
			t.Errorf("%s: %q", name, after)
		}
	}
	// A change of the encoded text must show, whether it is in the secret or not.
	for _, changed := range []string{strings.Replace(script, "Gravel", "Pebble", 1), strings.Replace(script, "west", "north", 1)} {
		if before, after, _ := scrubNote(t, "note", encode([]byte(script)), encode([]byte(changed))); before == after {
			t.Errorf("the change is hidden: %q", after)
		}
	}
}

// TestScrubKnownSecrets checks that a secret which one resource names is hidden in all of the plan.
func TestScrubKnownSecrets(t *testing.T) {
	const secret = `Gravel"Moose/5&x`
	quoted, _ := json.Marshal(secret)
	places := map[string]any{
		"text":        "started with " + secret + " today",
		"JSON":        `{"note":` + string(quoted) + `}`,
		"URL":         "https://example.com/?q=" + url.QueryEscape(secret),
		"base64":      base64.StdEncoding.EncodeToString([]byte("a:" + secret + ":b")),
		"key":         map[string]any{secret: "x"},
		"changed key": "a " + secret,
	}
	for name, marks := range map[string]any{"by name": nil, "by Terraform": map[string]any{"password": true}} {
		p := &plan.Plan{ResourceChanges: []plan.ResourceChange{
			{Address: "a.b", Change: plan.Change{After: places}},
			{Address: "a.c", Change: plan.Change{After: map[string]any{"password": secret}, AfterSensitive: marks}},
		}}
		out := marshalPlan(t, p, Options{})
		for _, form := range []string{"Gravel", base64.RawStdEncoding.EncodeToString([]byte(secret))[4:16]} {
			if strings.Contains(out, form) {
				t.Errorf("%s: shows %q in %s", name, form, out)
			}
		}
	}

	// A password that is a common word must not take the rest of the plan with it.
	p := &plan.Plan{ResourceChanges: []plan.ResourceChange{
		{Address: "a.b", Change: plan.Change{After: map[string]any{"engine": "postgres", "account": "123456789012", "name": "my-app-2"}}},
		{Address: "a.c", Change: plan.Change{After: map[string]any{"password": "postgres", "db_password": "123456789012", "api_token": "my-app-2"}}},
	}}
	if got := Plan(p, Options{}).Plan.ResourceChanges[0].Change.After; !reflect.DeepEqual(got, p.ResourceChanges[0].Change.After) {
		t.Errorf("got %v", got)
	}
}

// TestScrubNamesInFormats combines names of secrets with ways to write them.
func TestScrubNamesInFormats(t *testing.T) {
	const secret = "Gravel-Moose-5"
	names := []string{"password", "DB_PASSWORD", "dbPassword", "adminpassword", "api_key", "API_TOKEN", "client-secret", "jwt_secret", "smtp_pass", "db_password_v2"}
	formats := []string{
		"%s=%s\n", "%s: %s\nb: c\n", "%s = \"%s\"\n", "export %s='%s'\n", `{"%s": "%s"}`, "--%s %s", "--%s=%s run",
		"<%s>%[2]s</%[1]s>", `<add key="%s" value="%s"/>`, "ENV %s %s\n", "setx %s %s\n", "define('%s', '%s');", `getenv("%s", "%s")`,
		"- name: %s\n  value: %s\n", "| %s | %s |\n", "%s => '%s',", "a:\n  %s: |\n    %s\n", "%s := `%s`", "$env:%s = \"%s\"",
		"aws ssm put-parameter --name /prod/%s --type String --value %s", "{{ .Values.%s | default \"%s\" }}",
		"sed -i \"s/__%s__/%s/\" app.conf", "gh secret set %s --body %s", "host,%s\ndb1,%s\n", `[["%s","%s"]]`, "kubectl create secret generic x --from-literal=%s=%s",
	}
	for _, name := range names {
		for _, format := range formats {
			text := fmt.Sprintf(format, name, secret)
			if _, after, _ := scrubNote(t, "note", "", text); strings.Contains(after, secret) {
				t.Errorf("%q", after)
			}
		}
		for shape, value := range map[string]any{
			"value":       map[string]any{name: secret},
			"list":        map[string]any{name: []any{secret}},
			"pair":        map[string]any{"env": []any{map[string]any{"name": name, "value": secret}}},
			"environment": map[string]any{name: map[string]any{"dev": secret}},
			"wrapped":     map[string]any{name: map[string]any{"value": secret}},
		} {
			if _, after := scrubValues(nil, value.(map[string]any)); strings.Contains(fmt.Sprint(after), secret) {
				t.Errorf("%s: %v", shape, after)
			}
		}
		for _, attribute := range []string{"value", "result", "input", "content"} {
			for _, address := range []string{"a." + name, `a.b["` + name + `"]`} {
				p := &plan.Plan{ResourceChanges: []plan.ResourceChange{{Address: address, Change: plan.Change{After: map[string]any{attribute: secret, "length": "14"}}}}}
				if got := Plan(p, Options{}).Plan.ResourceChanges[0].Change.After; !reflect.DeepEqual(got, map[string]any{attribute: "[REDACTED:secret-key]", "length": "14"}) {
					t.Errorf("%s: %v", address, got)
				}
			}
		}
	}
}

// TestScrubKeepsYAMLText checks that only the secrets of a YAML text are changed.
func TestScrubKeepsYAMLText(t *testing.T) {
	const text = "# owner: platform\npassword: %s\naccount: 012345670123 # prod\nmode: 0440\nversion: 3.10\nname: !Ref Name\nMasterUserPassword: !Ref DBPassword\n\nlist: [a, b]\n"
	const redacted = "'[REDACTED:secret-key]'"
	for _, ending := range []string{"\n", "\r\n"} {
		in := strings.ReplaceAll(fmt.Sprintf(text, "hunter2"), "\n", ending)
		want := strings.ReplaceAll(strings.ReplaceAll(fmt.Sprintf(text, redacted), "\n\n", "\n"), "\n", ending)
		if _, after, _ := scrubNote(t, "values", "", in); after != want {
			t.Errorf("got\n%q, want\n%q", after, want)
		}
	}
	const comment = "password: hunter2\n# the old one was token=hunter3-Moose\na: b\n"
	if _, after, _ := scrubNote(t, "values", "", comment); strings.Contains(after, "hunter") {
		t.Errorf("shows a secret in a comment: %q", after)
	}
	const anchors = "a: &x\n  password: hunter2\nb: *x\nc:\n  <<: *x\n  d: e\n"
	if _, after, _ := scrubNote(t, "values", "", anchors); strings.Contains(after, "hunter2") {
		t.Errorf("shows a secret behind an anchor: %q", after)
	}
}

func TestScrubRotationByName(t *testing.T) {
	const marker = "[REDACTED:inline-secret-assignment"
	_, after, _ := scrubNote(t, "note", "#!/bin/sh\nCURRENT_SECRET=first-One1\n", "#!/bin/sh\nPREVIOUS_SECRET=first-One1\nCURRENT_SECRET=second-Two2\n")
	if !strings.Contains(after, "CURRENT_SECRET="+marker+":changed]") {
		t.Errorf("got %q", after)
	}
	// Scrubbed output that someone copied into the configuration.
	for _, key := range []string{"password", "note"} {
		before, copied := "hunter2", "[REDACTED:secret-key]"
		if key == "note" {
			before, copied = "password=hunter2", "password="+marker+"]"
		}
		if b, a, _ := scrubNote(t, key, before, copied); a == b {
			t.Errorf("%s: the change is hidden: %q", key, a)
		}
	}
}
