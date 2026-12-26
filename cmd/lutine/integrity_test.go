package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/scrub"
)

func sampleRawPlanJSON(tfVersion, val string) string {
	return `{
  "format_version": "1.2",
  "terraform_version": "` + tfVersion + `",
  "resource_changes": [
    {
      "address": "nomad_job.web",
      "type": "nomad_job",
      "name": "web",
      "change": {
        "actions": ["update"],
        "before": {"image": "app:1.0"},
        "after": {"image": "` + val + `"},
        "after_unknown": {},
        "before_sensitive": false,
        "after_sensitive": false
      }
    }
  ]
}`
}

func TestParseConftestOutputFailClosedAndScrubsSecrets(t *testing.T) {
	// 1. Empty output with exit 0 must still fail-closed as error.
	st, sum, _ := parseConftestOutput(nil, 0, "@secops")
	if st != "error" || !strings.Contains(sum, "empty") {
		t.Fatalf("empty exit 0: got (%q, %q), want error", st, sum)
	}

	// 2. Malformed JSON with exit 1 reports error and scrubs secrets.
	st, sum, _ = parseConftestOutput([]byte(`not json DATABASE_URL=postgres://u:Secret99!@db/prod`), 1, "@secops")
	if st != "error" || strings.Contains(sum, "Secret99!") {
		t.Fatalf("malformed: got (%q, %q)", st, sum)
	}

	// 3. Valid JSON with 0 failures and 0 successes with non-zero exit code reports error (crash).
	st, _, _ = parseConftestOutput([]byte(`[{"filename":"plan.json","failures":[]}]`), 2, "@secops")
	if st != "error" {
		t.Fatalf("non-zero exit with 0 failures: got %q, want error", st)
	}

	// 4. Valid JSON with 0 evaluated rules (wrong namespace / empty policy dir) and exit 0 must fail-closed as error.
	st, sum, _ = parseConftestOutput([]byte(`[{"filename":"plan.json","successes":0,"failures":[]}]`), 0, "@secops")
	if st != "error" || !strings.Contains(sum, "0 rules") {
		t.Fatalf("zero evaluated rules: got (%q, %q), want error mentioning 0 rules", st, sum)
	}

	// 4b. Valid JSON with successes > 0 and exit 0 reports pass.
	st, _, _ = parseConftestOutput([]byte(`[{"filename":"plan.json","successes":2,"failures":[]}]`), 0, "@secops")
	if st != "pass" {
		t.Fatalf("clean conftest with successes: got %q, want pass", st)
	}

	// 4c. --all-namespaces emits multiple entries per filename; pass when aggregated rules > 0 per unique file.
	multiNS := `[
		{"filename":"plan.json","namespace":"other","successes":0,"failures":[]},
		{"filename":"plan.json","namespace":"terraform","successes":3,"failures":[]}
	]`
	st, sum, _ = parseConftestOutput([]byte(multiNS), 0, "@secops")
	if st != "pass" || !strings.Contains(sum, "1 file(s)") {
		t.Fatalf("multi-namespace aggregate: got (%q, %q), want pass for 1 file", st, sum)
	}

	// 4d. Warn-only or exception-only policy sets count as evaluated rules and pass.
	st, _, _ = parseConftestOutput([]byte(`[{"filename":"plan.json","successes":0,"warnings":[{"msg":"advisory"}]}]`), 0, "@secops")
	if st != "pass" {
		t.Fatalf("warn-only conftest: got %q, want pass", st)
	}
	st, _, _ = parseConftestOutput([]byte(`[{"filename":"plan.json","successes":0,"exceptions":[{"msg":"waived"}]}]`), 0, "@secops")
	if st != "pass" {
		t.Fatalf("exception-only conftest: got %q, want pass", st)
	}

	// 5. Valid JSON with failure extracts rule/file/owner and scrubs secret in message.
	conftestDeny := `[{
		"filename": "jobs/svc-b.hcl",
		"failures": [{
			"msg": "missing owner for pool_b; leaked token ghp_1234567890abcdef1234567890abcdef1234",
			"metadata": {"rule": "require_owner", "owner": "@devops"}
		}]
	}]`
	st, _, findings := parseConftestOutput([]byte(conftestDeny), 1, "@secops")
	if st != "deny" || len(findings) != 1 {
		t.Fatalf("deny: status=%q findings=%+v", st, findings)
	}
	if findings[0].Rule != "require_owner" || findings[0].File != "jobs/svc-b.hcl" || findings[0].Owner != "@devops" {
		t.Errorf("unexpected finding metadata: %+v", findings[0])
	}
	if strings.Contains(findings[0].Message, "ghp_1234567890abcdef1234567890abcdef1234") {
		t.Errorf("secret leaked in conftest finding: %q", findings[0].Message)
	}
}

func TestCLIReportPolicyConftestAndPlanBinding(t *testing.T) {
	var gotBody map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/policy-results" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer lut_test" {
			t.Errorf("unexpected auth header %q", r.Header.Get("Authorization"))
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"seq":1,"status":"deny","policy_set":"conftest-plan","project":"prod-eu"}`))
	}))
	defer ts.Close()

	dir := t.TempDir()
	planFile := filepath.Join(dir, "plan.json")
	conftestFile := filepath.Join(dir, "conftest.json")
	keyFile := filepath.Join(dir, "hmac.key")
	_ = os.WriteFile(planFile, []byte(sampleRawPlanJSON("1.13.12", "app:2.0")), 0o600)
	_ = os.WriteFile(conftestFile, []byte(`[{"filename":"plan.json","failures":[{"msg":"denied rule","metadata":{"rule":"no_root"}}]}]`), 0o600)
	_ = os.WriteFile(keyFile, []byte("0123456789abcdef0123456789abcdef"), 0o600)

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"report-policy",
		"--server", ts.URL,
		"--token", "lut_test",
		"--repo", "acme/infra",
		"--pr", "42",
		"--project", "prod-eu",
		"--commit", "abc1234",
		"--policy-set", "conftest-plan",
		"--owner", "@secops",
		"--plan", planFile,
		"--plan-digest-key-file", keyFile,
		"--conftest-json", conftestFile,
		"--exit-code", "1",
		"--fail-on-deny",
	}, strings.NewReader(""), &stdout, &stderr)

	if code != 2 {
		t.Fatalf("expected exit 2 with --fail-on-deny, got %d (stderr=%s)", code, stderr.String())
	}
	if gotBody["status"] != "deny" || gotBody["policy_set"] != "conftest-plan" {
		t.Fatalf("unexpected posted payload: %+v", gotBody)
	}
	if !strings.HasPrefix(gotBody["changes_hash"].(string), "sha256:") {
		t.Errorf("expected changes_hash bound to plan, got %+v", gotBody["changes_hash"])
	}
	if !strings.HasPrefix(gotBody["plan_digest"].(string), "hmac-sha256:") {
		t.Errorf("expected keyed plan_digest bound to plan, got %+v", gotBody["plan_digest"])
	}
}

func TestCLIVerifyAllowedAndBlocked(t *testing.T) {
	var (
		gotReq map[string]any
		allow  = true
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/verify" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotReq)
		w.Header().Set("Content-Type", "application/json")
		if allow {
			_, _ = w.Write([]byte(`{"allowed":true,"repo":"acme/infra","pr_number":42,"project":"prod-eu","checks":[{"name":"approval","status":"pass","message":"approved by alice"}]}`))
		} else {
			_, _ = w.Write([]byte(`{"allowed":false,"repo":"acme/infra","pr_number":42,"project":"prod-eu","reasons":["plan changed after approval"],"checks":[{"name":"approval","status":"fail","message":"plan changed after approval"}]}`))
		}
	}))
	defer ts.Close()

	keyFile := filepath.Join(t.TempDir(), "hmac.key")
	_ = os.WriteFile(keyFile, []byte("0123456789abcdef0123456789abcdef"), 0o600)

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"verify",
		"--server", ts.URL,
		"--token", "lut_test",
		"--repo", "acme/infra",
		"--pr", "42",
		"--project", "prod-eu",
		"--commit", "abc1234",
		"--cli-version", "1.13.12",
		"--plan-digest-key-file", keyFile,
		"--require-digest",
	}, strings.NewReader(sampleRawPlanJSON("1.13.12", "app:2.0")), &stdout, &stderr)

	if code != 0 {
		t.Fatalf("expected exit 0 on allowed verify, got %d (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "ALLOWED") {
		t.Fatalf("expected ALLOWED output, got %q", stdout.String())
	}
	if gotReq["terraform_version"] != "1.13.12" || gotReq["cli_version"] != "1.13.12" || gotReq["require_digest"] != true {
		t.Fatalf("unexpected verify request: %+v", gotReq)
	}
	if !strings.HasPrefix(gotReq["changes_hash"].(string), "sha256:") || !strings.HasPrefix(gotReq["plan_digest"].(string), "hmac-sha256:") {
		t.Fatalf("missing hashes in verify request: %+v", gotReq)
	}

	// Blocked verdict must exit 2.
	allow = false
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"verify",
		"--server", ts.URL,
		"--token", "lut_test",
		"--repo", "acme/infra",
		"--pr", "42",
		"--project", "prod-eu",
		"--format", "json",
	}, strings.NewReader(sampleRawPlanJSON("1.13.12", "app:2.0")), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2 on blocked verify, got %d (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"allowed": false`) {
		t.Fatalf("expected JSON verdict on stdout, got %q", stdout.String())
	}
}

func TestScrubTextAndProjectChangesHash(t *testing.T) {
	if got := scrub.Text("token=ghp_1234567890abcdef1234567890abcdef1234"); strings.Contains(got, "ghp_1234567890") {
		t.Fatalf("scrub.Text leaked token: %q", got)
	}
	art1, err := loadSinglePlanArtifact("-", "prod-eu", "eu-west-1", "prod", false, nil, strings.NewReader(sampleRawPlanJSON("1.13.12", "app:2.0")))
	if err != nil {
		t.Fatal(err)
	}
	art2, err := loadSinglePlanArtifact("-", "prod-eu", "eu-west-1", "prod", false, nil, strings.NewReader(sampleRawPlanJSON("1.13.12", "app:2.1")))
	if err != nil {
		t.Fatal(err)
	}
	h1, h2 := scrub.ProjectChangesHash(art1), scrub.ProjectChangesHash(art2)
	if !strings.HasPrefix(h1, "sha256:") || h1 == h2 {
		t.Fatalf("unexpected project changes hashes: %q vs %q", h1, h2)
	}
}
