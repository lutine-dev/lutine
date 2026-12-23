package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/bundle"
	"github.com/lutine-dev/lutine/pkg/github"
	"github.com/lutine-dev/lutine/pkg/scrub"
)

func fixturePaths(t *testing.T) (string, string) {
	t.Helper()
	return filepath.Join("..", "..", "testdata", "prod-eu-west-1.json"),
		filepath.Join("..", "..", "testdata", "prod-us-east-1.json")
}

func TestRunVersionAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("version exited %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "lutine") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"help"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("help exited %d", code)
	}
	if !strings.Contains(errBuf.String(), "push") {
		t.Fatalf("expected push command in usage: %s", errBuf.String())
	}
}

func TestRunRenderFailOnValidationAndGate(t *testing.T) {
	f1, f2 := fixturePaths(t)

	// Invalid --fail-on must return error (exit 1), not silently succeed.
	var out, errBuf bytes.Buffer
	code := run([]string{"render", "--fail-on", "typo", f1}, strings.NewReader(""), &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 for invalid --fail-on, got %d (stderr: %s)", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "invalid --fail-on") {
		t.Fatalf("expected validation message, got: %s", errBuf.String())
	}

	// Valid --fail-on high against critical multi-region prod fixtures exits 2.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"render", "--fail-on", "high", f1, f2}, strings.NewReader(""), &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 for risk gate, got %d (stderr: %s)", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "risk gate triggered") {
		t.Fatalf("expected risk gate message, got: %s", errBuf.String())
	}
}

func TestRunRenderWithConfigAndGitHubComment(t *testing.T) {
	f1, f2 := fixturePaths(t)
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "lutine.yaml")
	cfgYAML := `
defaults:
  max_bytes: 20000
risk:
  overrides:
    - resource_type: "grafana_dashboard"
      risk: "low"
      reason: "Dashboards are non-critical"
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	var postedBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/infra/issues/42/comments":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/infra/issues/42/comments":
			var p struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&p)
			postedBody = p.Body
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":777,"html_url":"https://github.com/acme/infra/pull/42#issuecomment-777"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	code := run([]string{
		"render",
		"--config", cfgPath,
		"--repo", "acme/infra",
		"--pr", "42",
		"--github-comment",
		"--github-token", "test-tok",
		"--github-api-url", srv.URL,
		"--comment-key", "prod-plans",
		f1, f2,
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr: %s)", code, errBuf.String())
	}
	if !strings.Contains(postedBody, github.CommentMarker("prod-plans")) {
		t.Fatalf("expected custom comment marker in posted body: %s", postedBody)
	}
	if !strings.Contains(postedBody, "multi-region-prod-change") {
		t.Fatalf("expected risk finding in posted body: %s", postedBody)
	}
	if !strings.Contains(errBuf.String(), "github comment created: id=777") {
		t.Fatalf("expected comment status log, got: %s", errBuf.String())
	}
}

func TestRunPushWithOIDCAndToken(t *testing.T) {
	f1, f2 := fixturePaths(t)

	var (
		gotAuth     string
		gotAuthType string
		gotBundle   bundle.Bundle
	)
	reviewSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/bundles" {
			http.NotFound(w, r)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		gotAuthType = r.Header.Get("X-Lutine-Auth-Type")
		_ = json.NewDecoder(r.Body).Decode(&gotBundle)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"bundle_id":"bnd_123","view_url":"https://review.example.com/b/bnd_123","status":"accepted"}`))
	}))
	defer reviewSrv.Close()

	oidcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer actions-req-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("audience") != reviewSrv.URL {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"value":"oidc-jwt-token-xyz"}`))
	}))
	defer oidcSrv.Close()

	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", oidcSrv.URL)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "actions-req-tok")

	var out, errBuf bytes.Buffer
	code := run([]string{
		"push",
		"--server", reviewSrv.URL,
		"--oidc",
		"--repo", "acme/infra",
		"--pr", "42",
		f1, f2,
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("push --oidc exited %d (stderr: %s)", code, errBuf.String())
	}
	if gotAuth != "Bearer oidc-jwt-token-xyz" || gotAuthType != "oidc" {
		t.Fatalf("unexpected OIDC auth headers: auth=%q type=%q", gotAuth, gotAuthType)
	}
	if gotBundle.Context.Repo != "acme/infra" || gotBundle.Summary.ProjectsTotal != 2 {
		t.Fatalf("unexpected pushed bundle: %+v", gotBundle.Summary)
	}
	if !strings.Contains(out.String(), `"view_url": "https://review.example.com/b/bnd_123"`) {
		t.Fatalf("unexpected push stdout: %s", out.String())
	}
}

func TestRunScrubStdin(t *testing.T) {
	f1, _ := fixturePaths(t)
	raw, err := os.ReadFile(f1)
	if err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := run([]string{"scrub"}, bytes.NewReader(raw), &out, &errBuf)
	if code != 0 {
		t.Fatalf("scrub exited %d: %s", code, errBuf.String())
	}
	if strings.Contains(out.String(), "AKIAIOSFODNN7EXAMPLE") || strings.Contains(out.String(), "super-secret-prod-token") {
		t.Fatalf("secret leaked in scrub output")
	}
	if !strings.Contains(errBuf.String(), "scrubbed:") {
		t.Fatalf("expected scrub summary on stderr, got: %s", errBuf.String())
	}
}

func TestRunRenderMasksUnmarkedSecretsAcrossAllFormats(t *testing.T) {
	rawPlan := `{
		"format_version": "1.2",
		"terraform_version": "1.9.0",
		"resource_changes": [
			{
				"address": "example_service.api",
				"type": "example_service",
				"name": "api",
				"change": {
					"actions": ["update"],
					"before": {
						"nested": {"password": "probe-map-pass-old"},
						"payload": "{\"password\":\"probe-json-pass-old\"}",
						"env": "API_TOKEN=probe-api-token-old\nDATABASE_URL=postgres://app:probe-dsn-pass-old@db.internal:5432/prod\n"
					},
					"after": {
						"nested": {"password": "probe-map-pass-new"},
						"payload": "{\"password\":\"probe-json-pass-new\"}",
						"env": "API_TOKEN=probe-api-token-new\nDATABASE_URL=postgres://app:probe-dsn-pass-new@db.internal:5432/prod\n"
					},
					"before_sensitive": {},
					"after_sensitive": {}
				}
			}
		]
	}`

	tmpDir := t.TempDir()
	planPath := filepath.Join(tmpDir, "prod-eu-west-1.json")
	if err := os.WriteFile(planPath, []byte(rawPlan), 0o644); err != nil {
		t.Fatal(err)
	}

	probes := []string{
		"probe-map-pass-old", "probe-map-pass-new",
		"probe-json-pass-old", "probe-json-pass-new",
		"probe-api-token-old", "probe-api-token-new",
		"probe-dsn-pass-old", "probe-dsn-pass-new",
	}

	for _, format := range []string{"markdown", "html", "json"} {
		var out, errBuf bytes.Buffer
		code := run([]string{"render", "--format", format, planPath}, strings.NewReader(""), &out, &errBuf)
		if code != 0 {
			t.Fatalf("render --format %s exited %d: %s", format, code, errBuf.String())
		}
		rendered := out.String()
		for _, probe := range probes {
			if strings.Contains(rendered, probe) {
				t.Errorf("format %s leaked unmarked secret %q", format, probe)
			}
		}
		if !strings.Contains(rendered, "[REDACTED:") {
			t.Errorf("format %s missing redaction marker", format)
		}
	}
}

func TestRunScrubAndFanInUploadBoundaryAndParity(t *testing.T) {
	euPlan := `{
		"format_version": "1.2",
		"terraform_version": "1.9.0",
		"variables": {
			"db_admin_password": {"value": "MARKER_VAR_EU_SECRET"}
		},
		"prior_state": {
			"values": {"root_module": {"resources": [{"values": {"master_password": "MARKER_PRIOR_STATE_EU"}}]}}
		},
		"planned_values": {
			"root_module": {"resources": [{"values": {"master_password": "MARKER_PLANNED_VALUES_EU"}}]}
		},
		"configuration": {
			"root_module": {"variables": {"db_admin_password": {"default": "MARKER_CONFIG_EU"}}}
		},
		"resource_changes": [
			{
				"address": "nomad_job.api_gateway",
				"type": "nomad_job",
				"name": "api_gateway",
				"change": {
					"actions": ["update"],
					"before": {
						"image": "ghcr.io/acme/api:v1.0.0",
						"region": "eu-west-1",
						"nested": {"password": "MARKER_UNMARKED_MAP_EU_OLD"},
						"payload": "{\"password\":\"MARKER_UNMARKED_JSON_EU_OLD\"}",
						"env": "API_TOKEN=MARKER_UNMARKED_TOKEN_EU_OLD\nDATABASE_URL=postgres://app:MARKER_UNMARKED_DSN_EU_OLD@db.eu-west-1.internal:5432/prod\n"
					},
					"after": {
						"image": "ghcr.io/acme/api:v2.0.0",
						"region": "eu-west-1",
						"nested": {"password": "MARKER_UNMARKED_MAP_EU_NEW"},
						"payload": "{\"password\":\"MARKER_UNMARKED_JSON_EU_NEW\"}",
						"env": "API_TOKEN=MARKER_UNMARKED_TOKEN_EU_NEW\nDATABASE_URL=postgres://app:MARKER_UNMARKED_DSN_EU_NEW@db.eu-west-1.internal:5432/prod\n"
					},
					"before_sensitive": {},
					"after_sensitive": {}
				}
			},
			{
				"address": "vault_generic_secret.webhook",
				"type": "vault_generic_secret",
				"name": "webhook",
				"change": {
					"actions": ["update"],
					"before": {
						"path": "secret/eu-west-1/webhook",
						"data_json": "MARKER_SENSITIVE_ROTATED_EU_OLD",
						"unchanged": "MARKER_SENSITIVE_SAME_EU"
					},
					"after": {
						"path": "secret/eu-west-1/webhook",
						"data_json": "MARKER_SENSITIVE_ROTATED_EU_NEW",
						"unchanged": "MARKER_SENSITIVE_SAME_EU"
					},
					"before_sensitive": {"data_json": true, "unchanged": true},
					"after_sensitive":  {"data_json": true, "unchanged": true}
				}
			}
		],
		"output_changes": {
			"webhook_secret": {
				"actions": ["update"],
				"before": "MARKER_OUTPUT_SENSITIVE_EU_OLD",
				"after":  "MARKER_OUTPUT_SENSITIVE_EU_NEW",
				"before_sensitive": true,
				"after_sensitive":  true
			}
		}
	}`

	usPlan := `{
		"format_version": "1.2",
		"terraform_version": "1.9.0",
		"variables": {
			"db_admin_password": {"value": "MARKER_VAR_US_SECRET"}
		},
		"prior_state": {
			"values": {"root_module": {"resources": [{"values": {"master_password": "MARKER_PRIOR_STATE_US"}}]}}
		},
		"resource_changes": [
			{
				"address": "nomad_job.api_gateway",
				"type": "nomad_job",
				"name": "api_gateway",
				"change": {
					"actions": ["update"],
					"before": {
						"image": "ghcr.io/acme/api:v1.0.0",
						"region": "us-east-1",
						"nested": {"password": "MARKER_UNMARKED_MAP_US_OLD"},
						"payload": "{\"password\":\"MARKER_UNMARKED_JSON_US_OLD\"}",
						"env": "API_TOKEN=MARKER_UNMARKED_TOKEN_US_OLD\nDATABASE_URL=postgres://app:MARKER_UNMARKED_DSN_US_OLD@db.us-east-1.internal:5432/prod\n"
					},
					"after": {
						"image": "ghcr.io/acme/api:v2.0.0",
						"region": "us-east-1",
						"nested": {"password": "MARKER_UNMARKED_MAP_US_NEW"},
						"payload": "{\"password\":\"MARKER_UNMARKED_JSON_US_NEW\"}",
						"env": "API_TOKEN=MARKER_UNMARKED_TOKEN_US_NEW\nDATABASE_URL=postgres://app:MARKER_UNMARKED_DSN_US_NEW@db.us-east-1.internal:5432/prod\n"
					},
					"before_sensitive": {},
					"after_sensitive": {}
				}
			}
		]
	}`

	tmpDir := t.TempDir()
	rawEU := filepath.Join(tmpDir, "prod-eu-west-1.json")
	rawUS := filepath.Join(tmpDir, "prod-us-east-1.json")
	if err := os.WriteFile(rawEU, []byte(euPlan), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rawUS, []byte(usPlan), 0o644); err != nil {
		t.Fatal(err)
	}

	// Stage 1: Each worker scrubs locally and writes a scrubbed-plan.v1 artifact.
	// Use generic artifact filenames to verify project identity comes from the artifact itself.
	workerDirA := filepath.Join(tmpDir, "worker-a")
	workerDirB := filepath.Join(tmpDir, "worker-b")
	if err := os.MkdirAll(workerDirA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workerDirB, 0o755); err != nil {
		t.Fatal(err)
	}
	scrubEU := filepath.Join(workerDirA, "artifact.json")
	scrubUS := filepath.Join(workerDirB, "artifact.json")

	var out, errBuf bytes.Buffer
	if code := run([]string{"scrub", "--project", "prod-eu-west-1", "--out", scrubEU}, strings.NewReader(euPlan), &out, &errBuf); code != 0 {
		t.Fatalf("scrub EU exited %d: %s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"scrub", "--project", "prod-us-east-1", "--out", scrubUS}, strings.NewReader(usPlan), &out, &errBuf); code != 0 {
		t.Fatalf("scrub US exited %d: %s", code, errBuf.String())
	}

	// Upload boundary check: ZERO synthetic markers or raw state/variable sections may exist in uploaded artifacts.
	for _, pth := range []string{scrubEU, scrubUS} {
		data, err := os.ReadFile(pth)
		if err != nil {
			t.Fatal(err)
		}
		s := string(data)
		if strings.Contains(s, "MARKER_") {
			t.Fatalf("synthetic secret marker crossed upload boundary in %s:\n%s", pth, s)
		}
		for _, forbiddenKey := range []string{`"prior_state"`, `"variables"`, `"planned_values"`, `"configuration"`} {
			if strings.Contains(s, forbiddenKey) {
				t.Errorf("forbidden raw plan section %s found in scrubbed artifact %s", forbiddenKey, pth)
			}
		}
		art, ok, err := scrub.ParseArtifact(data)
		if err != nil || !ok || art.SchemaVersion != scrub.ArtifactSchemaVersion {
			t.Fatalf("expected valid scrubbed-plan.v1 artifact in %s: ok=%v err=%v", pth, ok, err)
		}
	}

	// Stage 2: Combine scrubbed artifacts centrally and compare against direct raw rendering.
	var directOut, fanInOut bytes.Buffer
	errBuf.Reset()
	if code := run([]string{"render", "--format", "json", rawEU, rawUS}, strings.NewReader(""), &directOut, &errBuf); code != 0 {
		t.Fatalf("direct render exited %d: %s", code, errBuf.String())
	}
	errBuf.Reset()
	if code := run([]string{"render", "--format", "json", scrubEU, scrubUS}, strings.NewReader(""), &fanInOut, &errBuf); code != 0 {
		t.Fatalf("fan-in render exited %d: %s", code, errBuf.String())
	}

	var directBundle, fanInBundle bundle.Bundle
	if err := json.Unmarshal(directOut.Bytes(), &directBundle); err != nil {
		t.Fatalf("unmarshal direct bundle: %v", err)
	}
	if err := json.Unmarshal(fanInOut.Bytes(), &fanInBundle); err != nil {
		t.Fatalf("unmarshal fan-in bundle: %v", err)
	}

	if directBundle.PlanHash != fanInBundle.PlanHash {
		t.Errorf("plan_hash mismatch: direct=%s fanin=%s", directBundle.PlanHash, fanInBundle.PlanHash)
	}
	if directBundle.Summary.CompactBytes <= 0 || fanInBundle.Summary.CompactBytes <= 0 {
		t.Errorf("expected compact_bytes > 0, got direct=%d fanin=%d", directBundle.Summary.CompactBytes, fanInBundle.Summary.CompactBytes)
	}
	// CompactBytes includes GeneratedAt (RFC3339Nano can vary in length by trailing zero trimming).
	directSummary := directBundle.Summary
	fanInSummary := fanInBundle.Summary
	directSummary.CompactBytes = 0
	fanInSummary.CompactBytes = 0
	if !reflect.DeepEqual(directSummary, fanInSummary) {
		t.Errorf("summary mismatch:\ndirect: %+v\nfanin:  %+v", directSummary, fanInSummary)
	}
	if !reflect.DeepEqual(directBundle.ScrubReport, fanInBundle.ScrubReport) {
		t.Errorf("scrub_report mismatch:\ndirect: %+v\nfanin:  %+v", directBundle.ScrubReport, fanInBundle.ScrubReport)
	}
	if !reflect.DeepEqual(directBundle.RiskFindings, fanInBundle.RiskFindings) {
		t.Errorf("risk_findings mismatch:\ndirect: %+v\nfanin:  %+v", directBundle.RiskFindings, fanInBundle.RiskFindings)
	}
	if !reflect.DeepEqual(directBundle.DiffGroups, fanInBundle.DiffGroups) {
		t.Errorf("diff_groups mismatch:\ndirect: %+v\nfanin:  %+v", directBundle.DiffGroups, fanInBundle.DiffGroups)
	}
	if !reflect.DeepEqual(directBundle.OutputChanges, fanInBundle.OutputChanges) {
		t.Errorf("output_changes mismatch:\ndirect: %+v\nfanin:  %+v", directBundle.OutputChanges, fanInBundle.OutputChanges)
	}
	if !reflect.DeepEqual(directBundle.Projects, fanInBundle.Projects) {
		t.Errorf("projects mismatch:\ndirect: %+v\nfanin:  %+v", directBundle.Projects, fanInBundle.Projects)
	}

	// Verify multi-region prod rollout finding and rotation signals survived fan-in.
	if fanInBundle.Summary.MaxRisk != "critical" {
		t.Errorf("expected max_risk=critical, got %s", fanInBundle.Summary.MaxRisk)
	}
	if fanInBundle.Summary.SensitiveChanges != 2 {
		t.Errorf("expected sensitive_changes=2 (vault secret + sensitive output), got %d", fanInBundle.Summary.SensitiveChanges)
	}
	if fanInBundle.Summary.SecondaryRedactions == 0 {
		t.Errorf("expected secondary_redactions > 0 to be preserved after fan-in")
	}
	foundMultiRegion := false
	for _, rf := range fanInBundle.RiskFindings {
		if rf.RuleID == "multi-region-prod-change" && rf.Severity == "critical" {
			foundMultiRegion = true
		}
	}
	if !foundMultiRegion {
		t.Errorf("expected critical multi-region-prod-change finding, got %+v", fanInBundle.RiskFindings)
	}
	if !strings.Contains(fanInOut.String(), scrub.SensitiveChangedSentinel) {
		t.Errorf("expected %s rotation signal in fan-in bundle", scrub.SensitiveChangedSentinel)
	}
	if !strings.Contains(fanInOut.String(), "[REDACTED:connection-string-credential:changed]") {
		t.Errorf("expected connection-string rotation signal in fan-in bundle")
	}

	// Risk gate must still exit 2 on critical multi-region rollout from scrubbed artifacts.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"render", "--fail-on", "critical", scrubEU, scrubUS}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for critical multi-region fan-in, got %d (stderr: %s)", code, errBuf.String())
	}
}

func TestRunRenderFanInParanoidUpgradeAndInvalidArtifact(t *testing.T) {
	f1, _ := fixturePaths(t)
	tmpDir := t.TempDir()
	scrubPath := filepath.Join(tmpDir, "prod-eu-west-1.scrubbed.json")

	var out, errBuf bytes.Buffer
	if code := run([]string{"scrub", "--out", scrubPath, f1}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("scrub exited %d: %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"render", "--format", "json", "--paranoid", scrubPath}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("render --paranoid on scrubbed artifact exited %d: %s", code, errBuf.String())
	}
	if strings.Contains(out.String(), "acme-artifacts") || strings.Contains(out.String(), "v2.5.0") {
		t.Fatalf("paranoid upgrade on scrubbed artifact leaked raw values:\n%s", out.String())
	}

	badPath := filepath.Join(tmpDir, "bad.scrubbed.json")
	if err := os.WriteFile(badPath, []byte(`{"schema_version":"scrubbed-plan.v99","plan":{"format_version":"1.2"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"render", badPath}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 for unsupported artifact schema_version, got %d", code)
	}
}

func TestExampleGitHubActionsWorkflowScrubsBeforeUpload(t *testing.T) {
	wfPath := filepath.Join("..", "..", "examples", "github-actions", "terraform-plan-review.yml")
	raw, err := os.ReadFile(wfPath)
	if err != nil {
		t.Fatalf("read workflow: %v", err)
	}
	s := string(raw)

	scrubIdx := strings.Index(s, "lutine scrub")
	uploadIdx := strings.Index(s, "actions/upload-artifact@")
	if scrubIdx < 0 || uploadIdx < 0 || scrubIdx > uploadIdx {
		t.Fatalf("expected workflow to run `lutine scrub` before uploading artifacts (scrubIdx=%d, uploadIdx=%d)", scrubIdx, uploadIdx)
	}
	if strings.Contains(s, "tofu show -json plan.tfplan >") {
		t.Fatalf("workflow must not write raw `tofu show -json` directly to an uploadable file")
	}
	if !strings.Contains(s, ".scrubbed.json") {
		t.Fatalf("expected workflow to upload and consume `.scrubbed.json` artifacts")
	}
}
