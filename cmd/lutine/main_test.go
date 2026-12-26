package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"text/template"
	"time"

	"github.com/lutine-dev/lutine/internal/github"
	"github.com/lutine-dev/lutine/pkg/bundle"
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
	if strings.Contains(s, "uses: ./") {
		t.Fatalf("example workflow must not reference local `uses: ./`; pin a released lutine-dev/lutine commit")
	}
	if !strings.Contains(s, "uses: lutine-dev/lutine@") {
		t.Fatalf("expected example workflow to use the lutine-dev/lutine action")
	}
	pinned := regexp.MustCompile(`@[0-9a-f]{40} # v\d+\.\d+\.\d+$`)
	for _, line := range strings.Split(s, "\n") {
		if strings.Contains(line, "uses: ") && !pinned.MatchString(line) {
			t.Errorf("action must be pinned as `@<commit SHA> # vX.Y.Z`: %s", strings.TrimSpace(line))
		}
	}
}

func TestRunRenderAllFourReplacementVariantsAndUnsupportedActions(t *testing.T) {
	variants := []struct {
		name           string
		actions        []string
		wantForgetHint bool
	}{
		{name: "delete-create", actions: []string{"delete", "create"}, wantForgetHint: false},
		{name: "create-delete", actions: []string{"create", "delete"}, wantForgetHint: false},
		{name: "forget-create", actions: []string{"forget", "create"}, wantForgetHint: true},
		{name: "create-forget", actions: []string{"create", "forget"}, wantForgetHint: true},
	}

	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			actionsJSON, _ := json.Marshal(tc.actions)
			rawPlan := `{
				"format_version": "1.2",
				"terraform_version": "1.9.0",
				"resource_changes": [
					{
						"address": "aws_db_instance.primary",
						"type": "aws_db_instance",
						"name": "primary",
						"change": {
							"actions": ` + string(actionsJSON) + `,
							"before": {"engine_version": "14.6"},
							"after": {"engine_version": "15.4"}
						}
					}
				]
			}`

			// JSON output + --fail-on high must exit 2 and classify as critical replace.
			var jsonOut, errBuf bytes.Buffer
			code := run([]string{"render", "--format", "json", "--project", "staging-eu-west-1", "--fail-on", "high"}, strings.NewReader(rawPlan), &jsonOut, &errBuf)
			if code != 2 {
				t.Fatalf("variant %s: expected exit 2 with --fail-on high, got %d (stderr: %s)", tc.name, code, errBuf.String())
			}

			var b bundle.Bundle
			if err := json.Unmarshal(jsonOut.Bytes(), &b); err != nil {
				t.Fatalf("unmarshal bundle: %v", err)
			}
			if b.Summary.Replace != 1 || b.Summary.Add != 0 || b.Summary.Destroy != 0 {
				t.Fatalf("variant %s: expected replace=1 add=0 destroy=0, got %+v", tc.name, b.Summary)
			}
			if b.Summary.MaxRisk != "critical" {
				t.Fatalf("variant %s: expected max_risk=critical, got %q", tc.name, b.Summary.MaxRisk)
			}
			if len(b.DiffGroups) != 1 || b.DiffGroups[0].Action != "replace" || !reflect.DeepEqual(b.DiffGroups[0].Actions, tc.actions) {
				t.Fatalf("variant %s: unexpected DiffGroups: %+v", tc.name, b.DiffGroups)
			}
			foundStateful := false
			for _, rf := range b.RiskFindings {
				if rf.RuleID == "stateful-destructive-change" && rf.Severity == "critical" {
					foundStateful = true
				}
			}
			if !foundStateful {
				t.Fatalf("variant %s: expected critical stateful-destructive-change finding, got %+v", tc.name, b.RiskFindings)
			}

			// Markdown output distinguishes forget-based state removal from destroy-based replacement.
			var mdOut bytes.Buffer
			errBuf.Reset()
			code = run([]string{"render", "--format", "markdown", "--project", "staging-eu-west-1", "--fail-on", "critical"}, strings.NewReader(rawPlan), &mdOut, &errBuf)
			if code != 2 {
				t.Fatalf("variant %s: expected exit 2 with --fail-on critical, got %d", tc.name, code)
			}
			wantLabel := "replace: " + strings.Join(tc.actions, " → ")
			if !strings.Contains(mdOut.String(), wantLabel) {
				t.Errorf("variant %s: expected markdown to contain %q\ngot:\n%s", tc.name, wantLabel, mdOut.String())
			}
			hasForgetNote := strings.Contains(mdOut.String(), "forget from state")
			if hasForgetNote != tc.wantForgetHint {
				t.Errorf("variant %s: forget note present=%v, want %v", tc.name, hasForgetNote, tc.wantForgetHint)
			}
		})
	}

	t.Run("unsupported action sequence fails high gate", func(t *testing.T) {
		rawPlan := `{
			"format_version": "1.2",
			"terraform_version": "1.9.0",
			"resource_changes": [
				{
					"address": "aws_instance.custom",
					"type": "aws_instance",
					"name": "custom",
					"change": {
						"actions": ["refresh", "update"],
						"before": {"ami": "ami-1"},
						"after": {"ami": "ami-2"}
					}
				}
			]
		}`
		var out, errBuf bytes.Buffer
		code := run([]string{"render", "--format", "json", "--project", "dev-eu-west-1", "--fail-on", "high"}, strings.NewReader(rawPlan), &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected exit 2 for unsupported action sequence under --fail-on high, got %d (stderr: %s)", code, errBuf.String())
		}
		if !strings.Contains(out.String(), `"unsupported-action-sequence"`) {
			t.Fatalf("expected unsupported-action-sequence finding in JSON output:\n%s", out.String())
		}
	})
}

func TestRunRenderRejectsIncompatibleInputsAndFlagsDeferredPlans(t *testing.T) {
	rejected := []struct {
		name    string
		input   string
		wantErr string
	}{
		{
			name:    "state snapshot",
			input:   `{"format_version":"1.0","terraform_version":"1.9.0","values":{"root_module":{"resources":[]}}}`,
			wantErr: "state snapshot",
		},
		{
			name:    "unsupported major format_version 2.0",
			input:   `{"format_version":"2.0","terraform_version":"2.0.0","resource_changes":[]}`,
			wantErr: "unsupported Terraform/OpenTofu plan format_version",
		},
		{
			name:    "errored plan",
			input:   `{"format_version":"1.2","terraform_version":"1.9.0","errored":true,"resource_changes":[]}`,
			wantErr: "errored",
		},
	}

	for _, tc := range rejected {
		t.Run("reject "+tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := run([]string{"render", "--fail-on", "medium"}, strings.NewReader(tc.input), &out, &errBuf)
			if code != 1 {
				t.Fatalf("expected exit 1 for %s, got %d (stdout=%q stderr=%q)", tc.name, code, out.String(), errBuf.String())
			}
			if !strings.Contains(errBuf.String(), tc.wantErr) {
				t.Errorf("stderr = %q, want substring %q", errBuf.String(), tc.wantErr)
			}
		})
	}

	t.Run("legitimate no-op, output-only, and drift-only plans stay clean", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
		}{
			{
				name: "no-op",
				raw:  `{"format_version":"1.2","terraform_version":"1.9.0","applyable":false,"complete":true,"errored":false,"resource_changes":[]}`,
			},
			{
				name: "output-only",
				raw:  `{"format_version":"1.2","output_changes":{"endpoint":{"actions":["create"],"before":null,"after":"https://api.example.com"}}}`,
			},
			{
				name: "drift-only",
				raw:  `{"format_version":"1.2","resource_drift":[{"address":"aws_instance.app","type":"aws_instance","name":"app","change":{"actions":["update"],"before":{"tags":{"a":"1"}},"after":{"tags":{"a":"2"}}}}]}`,
			},
		}
		for _, tc := range cases {
			var out, errBuf bytes.Buffer
			code := run([]string{"render", "--format", "json", "--fail-on", "medium"}, strings.NewReader(tc.raw), &out, &errBuf)
			if code != 0 {
				t.Fatalf("%s: expected exit 0, got %d (stderr: %s)", tc.name, code, errBuf.String())
			}
			var b bundle.Bundle
			if err := json.Unmarshal(out.Bytes(), &b); err != nil {
				t.Fatalf("%s: unmarshal: %v", tc.name, err)
			}
			if b.Summary.Incomplete {
				t.Errorf("%s: expected incomplete=false", tc.name)
			}
		}
	})

	t.Run("deferred plan flagged through direct render and scrub fan-in", func(t *testing.T) {
		deferredPlan := `{
			"format_version": "1.2",
			"terraform_version": "1.9.0",
			"complete": false,
			"resource_changes": [],
			"deferred_changes": [
				{
					"reason": "provider_config_unknown",
					"resource_change": {
						"address": "kubernetes_deployment.api",
						"type": "kubernetes_deployment",
						"name": "api",
						"change": {
							"actions": ["create"],
							"after": {"secret": "DEFERRED_MARKER_MUST_NOT_LEAK"}
						}
					}
				}
			]
		}`

		tmpDir := t.TempDir()
		scrubPath := filepath.Join(tmpDir, "prod-eu-west-1.scrubbed.json")
		var out, errBuf bytes.Buffer
		if code := run([]string{"scrub", "--project", "prod-eu-west-1", "--out", scrubPath}, strings.NewReader(deferredPlan), &out, &errBuf); code != 0 {
			t.Fatalf("scrub deferred plan exited %d: %s", code, errBuf.String())
		}
		artBytes, err := os.ReadFile(scrubPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(artBytes), "DEFERRED_MARKER_MUST_NOT_LEAK") {
			t.Fatalf("raw deferred change payload leaked into scrubbed artifact")
		}

		// Render scrubbed artifact with --fail-on medium must flag incomplete-plan and exit 2.
		out.Reset()
		errBuf.Reset()
		code := run([]string{"render", "--format", "json", "--fail-on", "medium", scrubPath}, strings.NewReader(""), &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected exit 2 for deferred plan under --fail-on medium, got %d (stderr: %s)", code, errBuf.String())
		}
		var b bundle.Bundle
		if err := json.Unmarshal(out.Bytes(), &b); err != nil {
			t.Fatalf("unmarshal bundle: %v", err)
		}
		if !b.Summary.Incomplete || b.Summary.DeferredChanges != 1 || b.Summary.MaxRisk != "medium" {
			t.Fatalf("unexpected deferred bundle summary: %+v", b.Summary)
		}
		foundIncomplete := false
		for _, rf := range b.RiskFindings {
			if rf.RuleID == "incomplete-plan" && rf.Severity == "medium" {
				foundIncomplete = true
			}
		}
		if !foundIncomplete {
			t.Fatalf("expected incomplete-plan risk finding, got %+v", b.RiskFindings)
		}
	})
}

func TestRunRenderExplicitPlanNamesAndDuplicateRejection(t *testing.T) {
	f1, f2 := fixturePaths(t)
	raw1, err := os.ReadFile(f1)
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := os.ReadFile(f2)
	if err != nil {
		t.Fatal(err)
	}

	// Copy the two fixtures into nested directories using identical basenames (plan.json).
	tmpDir := t.TempDir()
	euDir := filepath.Join(tmpDir, "prod-eu-west-1")
	usDir := filepath.Join(tmpDir, "prod-us-east-1")
	if err := os.MkdirAll(euDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(usDir, 0o755); err != nil {
		t.Fatal(err)
	}
	euPlan := filepath.Join(euDir, "plan.json")
	usPlan := filepath.Join(usDir, "plan.json")
	if err := os.WriteFile(euPlan, raw1, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(usPlan, raw2, 0o644); err != nil {
		t.Fatal(err)
	}

	t.Run("rejects duplicate derived project names", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := run([]string{"render", "--fail-on", "critical", euPlan, usPlan}, strings.NewReader(""), &out, &errBuf)
		if code != 1 {
			t.Fatalf("expected exit 1 for duplicate project name 'plan', got %d (stderr: %s)", code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), `duplicate project name "plan"`) {
			t.Fatalf("expected duplicate project name error, got: %s", errBuf.String())
		}
	})

	t.Run("rejects --project with multiple inputs", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := run([]string{"render", "--project", "prod-eu-west-1", f1, f2}, strings.NewReader(""), &out, &errBuf)
		if code != 1 {
			t.Fatalf("expected exit 1 for --project with multiple inputs, got %d (stderr: %s)", code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "--project cannot be used with multiple plan inputs") {
			t.Fatalf("unexpected error: %s", errBuf.String())
		}
	})

	t.Run("rejects malformed --plan name=path and --project conflict", func(t *testing.T) {
		badCases := []struct {
			args    []string
			wantSub string
		}{
			{[]string{"render", "--plan", "=foo.json"}, "project name before '=' cannot be empty"},
			{[]string{"render", "--plan", "prod-eu-west-1="}, "plan path after '=' cannot be empty"},
			{[]string{"render", "--project", "a", "--plan", "b=" + euPlan}, "--project cannot be combined"},
			{[]string{"render", "--plan", "dup=" + euPlan, "--plan", "dup=" + usPlan}, `duplicate project name "dup"`},
		}
		for _, tc := range badCases {
			var out, errBuf bytes.Buffer
			code := run(tc.args, strings.NewReader(""), &out, &errBuf)
			if code != 1 || !strings.Contains(errBuf.String(), tc.wantSub) {
				t.Errorf("args=%v -> code=%d stderr=%q, want exit 1 containing %q", tc.args, code, errBuf.String(), tc.wantSub)
			}
		}
	})

	t.Run("explicit --plan name=path matches basename layout identically", func(t *testing.T) {
		var baseOut, baseErr, namedOut, namedErr bytes.Buffer
		baseCode := run([]string{"render", "--format", "json", "--fail-on", "critical", f1, f2}, strings.NewReader(""), &baseOut, &baseErr)
		namedCode := run([]string{
			"render", "--format", "json", "--fail-on", "critical",
			"--plan", "prod-eu-west-1=" + euPlan,
			"--plan", "prod-us-east-1=" + usPlan,
		}, strings.NewReader(""), &namedOut, &namedErr)

		if baseCode != 2 || namedCode != 2 {
			t.Fatalf("expected exit 2 for both layouts, got base=%d (%s) named=%d (%s)", baseCode, baseErr.String(), namedCode, namedErr.String())
		}

		var baseBundle, namedBundle bundle.Bundle
		if err := json.Unmarshal(baseOut.Bytes(), &baseBundle); err != nil {
			t.Fatalf("unmarshal base bundle: %v", err)
		}
		if err := json.Unmarshal(namedOut.Bytes(), &namedBundle); err != nil {
			t.Fatalf("unmarshal named bundle: %v", err)
		}

		if baseBundle.PlanHash != namedBundle.PlanHash {
			t.Errorf("plan_hash mismatch: base=%s named=%s", baseBundle.PlanHash, namedBundle.PlanHash)
		}
		if !reflect.DeepEqual(baseBundle.RiskFindings, namedBundle.RiskFindings) {
			t.Errorf("risk_findings mismatch:\nbase:  %+v\nnamed: %+v", baseBundle.RiskFindings, namedBundle.RiskFindings)
		}
		if !reflect.DeepEqual(baseBundle.Projects, namedBundle.Projects) {
			t.Errorf("projects mismatch:\nbase:  %+v\nnamed: %+v", baseBundle.Projects, namedBundle.Projects)
		}
	})
}

func TestRunRenderCustomProductionEnvAndPreprodNonprod(t *testing.T) {
	f1, f2 := fixturePaths(t)
	tmpDir := t.TempDir()

	// Config naming the production environment "prod" with production: true and regex "^prd-.*".
	cfgPath := filepath.Join(tmpDir, "lutine.yaml")
	cfgYAML := `
environments:
  - name: prod
    production: true
    match:
      - '^prd-.*'
      - prod
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	// Sample plans named prd-eu-west-1 and prd-us-east-1 must trigger critical multi-region-prod-change and exit 2.
	var out, errBuf bytes.Buffer
	code := run([]string{
		"render", "--format", "json", "--config", cfgPath, "--fail-on", "critical",
		"--plan", "prd-eu-west-1=" + f1,
		"--plan", "prd-us-east-1=" + f2,
	}, strings.NewReader(""), &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 for custom production env 'prod', got %d (stderr: %s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"multi-region-prod-change"`) {
		t.Fatalf("expected multi-region-prod-change finding:\n%s", out.String())
	}

	// Same plans named preprod-eu-west-1 and nonprod-us-east-1 must NOT exit 2 on --fail-on critical.
	exCfg := filepath.Join("..", "..", "examples", ".lutine.yaml")
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"render", "--format", "json", "--config", exCfg, "--fail-on", "critical",
		"--plan", "preprod-eu-west-1=" + f1,
		"--plan", "nonprod-us-east-1=" + f2,
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 for preprod/nonprod under --fail-on critical, got %d (stderr: %s)", code, errBuf.String())
	}
	if strings.Contains(out.String(), `"multi-region-prod-change"`) {
		t.Fatalf("preprod/nonprod must not trigger multi-region-prod-change:\n%s", out.String())
	}
}

func TestRunRenderStrictConfigAndFailOnNoneOff(t *testing.T) {
	f1, f2 := fixturePaths(t)
	tmpDir := t.TempDir()

	// Misspelled keys in .lutine.yaml must fail with exit 1 rather than silently disabling the gate.
	for _, tc := range []struct {
		name string
		yaml string
	}{
		{"defaults.fail-on", "defaults:\n  fail-on: low\n"},
		{"top-level default", "default:\n  fail_on: low\n"},
		{"risk.override", "risk:\n  override:\n    - resource_type: aws_iam_policy\n      risk: low\n"},
	} {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(tmpDir, strings.ReplaceAll(tc.name, " ", "_")+".yaml")
			if err := os.WriteFile(cfgPath, []byte(tc.yaml), 0o644); err != nil {
				t.Fatal(err)
			}
			var out, errBuf bytes.Buffer
			code := run([]string{"render", "--config", cfgPath, f1, f2}, strings.NewReader(""), &out, &errBuf)
			if code != 1 {
				t.Fatalf("expected exit 1 for %s, got %d (stderr: %s)", tc.name, code, errBuf.String())
			}
			if !strings.Contains(errBuf.String(), "not found") {
				t.Errorf("expected unknown-field error, got: %s", errBuf.String())
			}
		})
	}

	// Config with defaults.fail_on: critical triggers exit 2 by default,
	// while --fail-on none and --fail-on off explicitly clear the inherited threshold.
	exCfg := filepath.Join("..", "..", "examples", ".lutine.yaml")
	var out, errBuf bytes.Buffer
	if code := run([]string{"render", "--config", exCfg, f1, f2}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 inheriting defaults.fail_on: critical, got %d (stderr: %s)", code, errBuf.String())
	}

	for _, offVal := range []string{"none", "off", "NONE", "Off"} {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"render", "--config", exCfg, "--fail-on", offVal, f1, f2}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("expected exit 0 with --fail-on %s overriding config fail_on, got %d (stderr: %s)", offVal, code, errBuf.String())
		}
	}
}

func TestRunRenderWhitespaceInvariantHashAndOptionalFields(t *testing.T) {
	f1, _ := fixturePaths(t)
	raw, err := os.ReadFile(f1)
	if err != nil {
		t.Fatal(err)
	}

	var compactBuf, prettyBuf bytes.Buffer
	if err := json.Compact(&compactBuf, raw); err != nil {
		t.Fatal(err)
	}
	if err := json.Indent(&prettyBuf, raw, "", "    "); err != nil {
		t.Fatal(err)
	}

	tmpDir := t.TempDir()
	compactPath := filepath.Join(tmpDir, "compact.json")
	prettyPath := filepath.Join(tmpDir, "pretty.json")
	if err := os.WriteFile(compactPath, compactBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prettyPath, prettyBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	var outCompact, outPretty, errBuf bytes.Buffer
	if code := run([]string{
		"render", "--format", "json", "--author", "octocat", "--paranoid",
		"--plan", "prod-eu-west-1=" + compactPath,
	}, strings.NewReader(""), &outCompact, &errBuf); code != 0 {
		t.Fatalf("compact render exited %d: %s", code, errBuf.String())
	}
	errBuf.Reset()
	if code := run([]string{
		"render", "--format", "json", "--author", "octocat", "--paranoid",
		"--plan", "prod-eu-west-1=" + prettyPath,
	}, strings.NewReader(""), &outPretty, &errBuf); code != 0 {
		t.Fatalf("pretty render exited %d: %s", code, errBuf.String())
	}

	bCompact, err := bundle.Parse(outCompact.Bytes())
	if err != nil {
		t.Fatalf("bundle.Parse(compact): %v", err)
	}
	bPretty, err := bundle.Parse(outPretty.Bytes())
	if err != nil {
		t.Fatalf("bundle.Parse(pretty): %v", err)
	}

	if bCompact.PlanHash != bPretty.PlanHash {
		t.Errorf("plan_hash depended on input whitespace: compact=%s pretty=%s", bCompact.PlanHash, bPretty.PlanHash)
	}
	if bCompact.Projects[0].RawBytes == bPretty.Projects[0].RawBytes {
		t.Errorf("expected distinct raw_bytes between compact and pretty inputs")
	}
	// Without a digest key configured, plan_digest is omitted by default.
	if bCompact.Projects[0].PlanDigest != "" || strings.Contains(outCompact.String(), `"plan_digest"`) {
		t.Errorf("expected default compact plan_digest omitted, got %q", bCompact.Projects[0].PlanDigest)
	}
	if bPretty.Projects[0].PlanDigest != "" || strings.Contains(outPretty.String(), `"plan_digest"`) {
		t.Errorf("expected default pretty plan_digest omitted, got %q", bPretty.Projects[0].PlanDigest)
	}
	if bCompact.Context.Author != "octocat" || !bCompact.Paranoid {
		t.Errorf("expected author=octocat paranoid=true, got author=%q paranoid=%v", bCompact.Context.Author, bCompact.Paranoid)
	}
}

func TestPlanDigestDefaultAndKeyedOptIn(t *testing.T) {
	f1, f2 := fixturePaths(t)
	raw1, err := os.ReadFile(f1)
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := os.ReadFile(f2)
	if err != nil {
		t.Fatal(err)
	}

	var compactBuf, prettyBuf bytes.Buffer
	if err := json.Compact(&compactBuf, raw1); err != nil {
		t.Fatal(err)
	}
	if err := json.Indent(&prettyBuf, raw1, "", "    "); err != nil {
		t.Fatal(err)
	}

	tmpDir := t.TempDir()
	compactPath := filepath.Join(tmpDir, "compact.json")
	prettyPath := filepath.Join(tmpDir, "pretty.json")
	if err := os.WriteFile(compactPath, compactBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prettyPath, prettyBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	key1 := []byte("0123456789abcdef-runner-key-1")
	key2 := []byte("fedcba9876543210-runner-key-2")
	keyFileLF := filepath.Join(tmpDir, "digest.key")
	keyFileCRLF := filepath.Join(tmpDir, "digest-crlf.key")
	if err := os.WriteFile(keyFileLF, append(append([]byte(nil), key1...), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFileCRLF, append(append([]byte(nil), key1...), '\r', '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	wantCompactK1, err := bundle.KeyedDigestBytes(key1, compactBuf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	wantPrettyK1, err := bundle.KeyedDigestBytes(key1, prettyBuf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	wantCompactK2, err := bundle.KeyedDigestBytes(key2, compactBuf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	wantRaw1K1, err := bundle.KeyedDigestBytes(key1, raw1)
	if err != nil {
		t.Fatal(err)
	}
	wantRaw2K1, err := bundle.KeyedDigestBytes(key1, raw2)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("default render scrub and push omit plan_digest", func(t *testing.T) {
		t.Setenv(planDigestKeyEnv, "")

		var out, errBuf bytes.Buffer
		if code := run([]string{"render", "--format", "json", f1}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("render exited %d: %s", code, errBuf.String())
		}
		if strings.Contains(out.String(), `"plan_digest"`) {
			t.Fatalf("default render JSON must omit plan_digest:\n%s", out.String())
		}
		b, err := bundle.Parse(out.Bytes())
		if err != nil {
			t.Fatalf("bundle.Parse: %v", err)
		}
		if b.Projects[0].PlanDigest != "" {
			t.Errorf("default render PlanDigest = %q, want empty", b.Projects[0].PlanDigest)
		}

		out.Reset()
		errBuf.Reset()
		if code := run([]string{"scrub", f1}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("scrub exited %d: %s", code, errBuf.String())
		}
		if strings.Contains(out.String(), `"plan_digest"`) {
			t.Fatalf("default scrub JSON must omit plan_digest:\n%s", out.String())
		}
		art, ok, err := scrub.ParseArtifact(out.Bytes())
		if err != nil || !ok || art.PlanDigest != "" {
			t.Fatalf("default scrub ParseArtifact = (%v, %v, %v), want empty plan_digest", art, ok, err)
		}

		var pushedRaw []byte
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			pushedRaw, _ = io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"bundle_id":"bnd_default"}`))
		}))
		defer srv.Close()

		out.Reset()
		errBuf.Reset()
		if code := run([]string{"push", "--server", srv.URL, f1}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("push exited %d: %s", code, errBuf.String())
		}
		if strings.Contains(string(pushedRaw), `"plan_digest"`) {
			t.Fatalf("default push payload must omit plan_digest:\n%s", string(pushedRaw))
		}
	})

	t.Run("keyed plan_digest via env var and key file", func(t *testing.T) {
		t.Setenv(planDigestKeyEnv, string(key1))

		var outCompact, outPretty, errBuf bytes.Buffer
		if code := run([]string{"render", "--format", "json", "--plan", "prod-eu-west-1=" + compactPath}, strings.NewReader(""), &outCompact, &errBuf); code != 0 {
			t.Fatalf("env compact render exited %d: %s", code, errBuf.String())
		}
		errBuf.Reset()
		if code := run([]string{"render", "--format", "json", "--plan", "prod-eu-west-1=" + prettyPath}, strings.NewReader(""), &outPretty, &errBuf); code != 0 {
			t.Fatalf("env pretty render exited %d: %s", code, errBuf.String())
		}

		bCompact, err := bundle.Parse(outCompact.Bytes())
		if err != nil {
			t.Fatalf("bundle.Parse(compact): %v", err)
		}
		bPretty, err := bundle.Parse(outPretty.Bytes())
		if err != nil {
			t.Fatalf("bundle.Parse(pretty): %v", err)
		}
		if bCompact.PlanHash != bPretty.PlanHash {
			t.Errorf("plan_hash changed between compact and pretty: %s vs %s", bCompact.PlanHash, bPretty.PlanHash)
		}
		if bCompact.Projects[0].PlanDigest != wantCompactK1 {
			t.Errorf("env compact plan_digest = %q, want %q", bCompact.Projects[0].PlanDigest, wantCompactK1)
		}
		if bPretty.Projects[0].PlanDigest != wantPrettyK1 {
			t.Errorf("env pretty plan_digest = %q, want %q", bPretty.Projects[0].PlanDigest, wantPrettyK1)
		}
		if bCompact.Projects[0].PlanDigest == bPretty.Projects[0].PlanDigest {
			t.Errorf("expected compact and pretty keyed plan_digest to differ")
		}

		// Different key produces a different digest.
		t.Setenv(planDigestKeyEnv, string(key2))
		outCompact.Reset()
		errBuf.Reset()
		if code := run([]string{"render", "--format", "json", "--plan", "prod-eu-west-1=" + compactPath}, strings.NewReader(""), &outCompact, &errBuf); code != 0 {
			t.Fatalf("env key2 render exited %d: %s", code, errBuf.String())
		}
		bKey2, err := bundle.Parse(outCompact.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if bKey2.Projects[0].PlanDigest != wantCompactK2 || bKey2.Projects[0].PlanDigest == wantCompactK1 {
			t.Errorf("key2 plan_digest = %q, want %q (distinct from %q)", bKey2.Projects[0].PlanDigest, wantCompactK2, wantCompactK1)
		}

		// Env var preserves trailing newline verbatim (unlike --plan-digest-key-file).
		keyWithLF := append(append([]byte(nil), key1...), '\n')
		wantKeyWithLF, err := bundle.KeyedDigestBytes(keyWithLF, compactBuf.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv(planDigestKeyEnv, string(keyWithLF))
		outCompact.Reset()
		errBuf.Reset()
		if code := run([]string{"render", "--format", "json", "--plan", "prod-eu-west-1=" + compactPath}, strings.NewReader(""), &outCompact, &errBuf); code != 0 {
			t.Fatalf("env key-with-lf render exited %d: %s", code, errBuf.String())
		}
		bEnvLF, err := bundle.Parse(outCompact.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if bEnvLF.Projects[0].PlanDigest != wantKeyWithLF || bEnvLF.Projects[0].PlanDigest == wantCompactK1 {
			t.Errorf("env key-with-lf plan_digest = %q, want %q (distinct from %q)", bEnvLF.Projects[0].PlanDigest, wantKeyWithLF, wantCompactK1)
		}

		// push with --plan-digest-key-file sends keyed hmac-sha256 plan_digest in payload.
		var pushedBundle bundle.Bundle
		pushSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&pushedBundle)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"bundle_id":"bnd_keyed_push"}`))
		}))
		defer pushSrv.Close()
		outCompact.Reset()
		errBuf.Reset()
		if code := run([]string{"push", "--server", pushSrv.URL, "--plan-digest-key-file", keyFileLF, "--plan", "prod-eu-west-1=" + compactPath}, strings.NewReader(""), &outCompact, &errBuf); code != 0 {
			t.Fatalf("keyed push exited %d: %s", code, errBuf.String())
		}
		if len(pushedBundle.Projects) != 1 || pushedBundle.Projects[0].PlanDigest != wantCompactK1 {
			t.Errorf("keyed push plan_digest = %+v, want %q", pushedBundle.Projects, wantCompactK1)
		}

		// --plan-digest-key-file strips a single trailing LF or CRLF and takes precedence over env var.
		for _, kf := range []string{keyFileLF, keyFileCRLF} {
			outCompact.Reset()
			errBuf.Reset()
			if code := run([]string{"render", "--format", "json", "--plan-digest-key-file", kf, "--plan", "prod-eu-west-1=" + compactPath}, strings.NewReader(""), &outCompact, &errBuf); code != 0 {
				t.Fatalf("key file %s render exited %d: %s", kf, code, errBuf.String())
			}
			bFile, err := bundle.Parse(outCompact.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			if bFile.Projects[0].PlanDigest != wantCompactK1 {
				t.Errorf("key file %s plan_digest = %q, want %q", kf, bFile.Projects[0].PlanDigest, wantCompactK1)
			}
		}

		// Key file with 15 bytes + two LFs strips only one LF -> 16 bytes (valid, preserving inner LF).
		doubleLFKey := filepath.Join(tmpDir, "double-lf.key")
		if err := os.WriteFile(doubleLFKey, []byte("123456789012345\n\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		wantDoubleLF, err := bundle.KeyedDigestBytes([]byte("123456789012345\n"), compactBuf.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		outCompact.Reset()
		errBuf.Reset()
		if code := run([]string{"render", "--format", "json", "--plan-digest-key-file", doubleLFKey, "--plan", "prod-eu-west-1=" + compactPath}, strings.NewReader(""), &outCompact, &errBuf); code != 0 {
			t.Fatalf("double-lf key render exited %d: %s", code, errBuf.String())
		}
		bDoubleLF, err := bundle.Parse(outCompact.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if bDoubleLF.Projects[0].PlanDigest != wantDoubleLF {
			t.Errorf("double-lf plan_digest = %q, want %q", bDoubleLF.Projects[0].PlanDigest, wantDoubleLF)
		}
	})

	t.Run("scrub with key preserves hmac-sha256 plan_digest through keyless render fan-in", func(t *testing.T) {
		t.Setenv(planDigestKeyEnv, "")

		scrub1 := filepath.Join(tmpDir, "eu.scrubbed.json")
		scrub2 := filepath.Join(tmpDir, "us.scrubbed.json")
		var out, errBuf bytes.Buffer
		if code := run([]string{"scrub", "--plan-digest-key-file", keyFileLF, "--out", scrub1, f1}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("scrub f1 exited %d: %s", code, errBuf.String())
		}
		errBuf.Reset()
		if code := run([]string{"scrub", "--plan-digest-key-file", keyFileCRLF, "--out", scrub2, f2}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("scrub f2 exited %d: %s", code, errBuf.String())
		}

		// Combiner runs with NO key configured and still preserves each worker's keyed plan_digest.
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"render", "--format", "json", scrub1, scrub2}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("fan-in render exited %d: %s", code, errBuf.String())
		}
		b, err := bundle.Parse(out.Bytes())
		if err != nil {
			t.Fatalf("bundle.Parse(fan-in): %v", err)
		}
		gotByProj := map[string]string{}
		for _, p := range b.Projects {
			gotByProj[p.Name] = p.PlanDigest
		}
		if gotByProj["prod-eu-west-1"] != wantRaw1K1 {
			t.Errorf("fan-in eu plan_digest = %q, want %q", gotByProj["prod-eu-west-1"], wantRaw1K1)
		}
		if gotByProj["prod-us-east-1"] != wantRaw2K1 {
			t.Errorf("fan-in us plan_digest = %q, want %q", gotByProj["prod-us-east-1"], wantRaw2K1)
		}
	})

	t.Run("rejects short keys via file or env var", func(t *testing.T) {
		shortFile := filepath.Join(tmpDir, "short.key")
		if err := os.WriteFile(shortFile, []byte("123456789012345\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		emptyFile := filepath.Join(tmpDir, "empty.key")
		if err := os.WriteFile(emptyFile, []byte("\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name string
			args []string
		}{
			{"render short key file", []string{"render", "--plan-digest-key-file", shortFile, f1}},
			{"render empty key file", []string{"render", "--plan-digest-key-file", emptyFile, f1}},
			{"render missing key file", []string{"render", "--plan-digest-key-file", filepath.Join(tmpDir, "missing.key"), f1}},
			{"scrub short key file", []string{"scrub", "--plan-digest-key-file", shortFile, f1}},
			{"push short key file", []string{"push", "--server", "https://review.example.com", "--plan-digest-key-file", shortFile, f1}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var out, errBuf bytes.Buffer
				if code := run(tc.args, strings.NewReader(""), &out, &errBuf); code != 1 {
					t.Fatalf("%s: expected exit 1, got %d (stderr: %s)", tc.name, code, errBuf.String())
				}
				if !strings.Contains(errBuf.String(), "plan-digest-key-file") {
					t.Errorf("%s: unexpected stderr: %s", tc.name, errBuf.String())
				}
			})
		}

		for _, badEnv := range []string{"short-key", "   ", "123456789012345"} {
			t.Run("short env "+badEnv, func(t *testing.T) {
				t.Setenv(planDigestKeyEnv, badEnv)
				for _, args := range [][]string{
					{"render", f1},
					{"scrub", f1},
					{"push", "--server", "https://review.example.com", f1},
				} {
					var out, errBuf bytes.Buffer
					if code := run(args, strings.NewReader(""), &out, &errBuf); code != 1 {
						t.Fatalf("args=%v env=%q: expected exit 1, got %d (stderr: %s)", args, badEnv, code, errBuf.String())
					}
					if !strings.Contains(errBuf.String(), planDigestKeyEnv) {
						t.Errorf("args=%v env=%q: unexpected stderr: %s", args, badEnv, errBuf.String())
					}
				}
			})
		}
	})

	t.Run("bundle mode ignores LUTINE_PLAN_DIGEST_KEY and rejects --plan-digest-key-file", func(t *testing.T) {
		t.Setenv(planDigestKeyEnv, string(key1))
		bundlePath := filepath.Join(tmpDir, "keyed-bundle.v1.json")
		var out, errBuf bytes.Buffer
		if code := run([]string{"render", "--format", "json", "--out", bundlePath, f1}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("create keyed bundle exited %d: %s", code, errBuf.String())
		}

		// Even with a short/invalid LUTINE_PLAN_DIGEST_KEY in the env, --bundle ignores it.
		t.Setenv(planDigestKeyEnv, "short")
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"render", "--bundle", bundlePath, "--format", "json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("render --bundle with invalid env exited %d: %s", code, errBuf.String())
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"bundle_id":"bnd_keyed"}`))
		}))
		defer srv.Close()

		out.Reset()
		errBuf.Reset()
		if code := run([]string{"push", "--server", srv.URL, "--bundle", bundlePath}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("push --bundle with invalid env exited %d: %s", code, errBuf.String())
		}

		// Explicit --plan-digest-key-file is rejected alongside --bundle.
		for _, args := range [][]string{
			{"render", "--bundle", bundlePath, "--plan-digest-key-file", keyFileLF},
			{"push", "--server", srv.URL, "--bundle", bundlePath, "--plan-digest-key-file", keyFileLF},
		} {
			out.Reset()
			errBuf.Reset()
			if code := run(args, strings.NewReader(""), &out, &errBuf); code != 1 {
				t.Fatalf("args=%v: expected exit 1, got %d (stderr: %s)", args, code, errBuf.String())
			}
			if !strings.Contains(errBuf.String(), "--bundle cannot be combined with raw-plan flags") {
				t.Errorf("args=%v: unexpected stderr: %s", args, errBuf.String())
			}
		}
	})
}

func TestRunPushBundleValidationAndFlagConflicts(t *testing.T) {
	f1, f2 := fixturePaths(t)
	tmpDir := t.TempDir()
	validBundlePath := filepath.Join(tmpDir, "bundle.v1.json")

	var out, errBuf bytes.Buffer
	if code := run([]string{
		"render", "--format", "json", "--repo", "acme/infra", "--pr", "42", "--author", "octocat",
		"--out", validBundlePath, f1, f2,
	}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("render valid bundle exited %d: %s", code, errBuf.String())
	}

	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"bundle_id":"bnd_ok","view_url":"https://review.example.com/b/bnd_ok","status":"accepted"}`))
	}))
	defer srv.Close()

	t.Run("accepts valid prebuilt bundle and enforces --fail-on", func(t *testing.T) {
		requests = 0
		out.Reset()
		errBuf.Reset()
		code := run([]string{
			"push", "--server", srv.URL, "--token", "tok", "--bundle", validBundlePath, "--fail-on", "critical",
		}, strings.NewReader(""), &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected exit 2 on critical prebuilt bundle, got %d (stderr: %s)", code, errBuf.String())
		}
		if requests != 1 {
			t.Fatalf("expected 1 upload request for valid bundle, got %d", requests)
		}
	})

	t.Run("rejects tampered bundles before any upload", func(t *testing.T) {
		rawValid, err := os.ReadFile(validBundlePath)
		if err != nil {
			t.Fatal(err)
		}

		cases := []struct {
			name    string
			mutate  func(b *bundle.Bundle)
			wantErr string
		}{
			{
				name: "bad schema version",
				mutate: func(b *bundle.Bundle) {
					b.SchemaVersion = "99"
					b.PlanHash = bundle.ComputePlanHash(b)
				},
				wantErr: "unsupported bundle schema_version",
			},
			{
				name: "stale plan_hash",
				mutate: func(b *bundle.Bundle) {
					b.DiffGroups[0].Risk = "low"
				},
				wantErr: "plan_hash mismatch",
			},
			{
				name: "downgraded max_risk with recomputed hash",
				mutate: func(b *bundle.Bundle) {
					b.Summary.MaxRisk = "low"
					b.PlanHash = bundle.ComputePlanHash(b)
				},
				wantErr: "summary.max_risk mismatch",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var b bundle.Bundle
				if err := json.Unmarshal(rawValid, &b); err != nil {
					t.Fatal(err)
				}
				tc.mutate(&b)
				tamperedBytes, _ := json.Marshal(&b)
				tamperedPath := filepath.Join(tmpDir, strings.ReplaceAll(tc.name, " ", "_")+".json")
				if err := os.WriteFile(tamperedPath, tamperedBytes, 0o644); err != nil {
					t.Fatal(err)
				}

				requests = 0
				out.Reset()
				errBuf.Reset()
				code := run([]string{"push", "--server", srv.URL, "--bundle", tamperedPath}, strings.NewReader(""), &out, &errBuf)
				if code != 1 {
					t.Fatalf("expected exit 1 for %s, got %d (stderr: %s)", tc.name, code, errBuf.String())
				}
				if requests != 0 {
					t.Fatalf("tampered bundle must never be uploaded (got %d requests)", requests)
				}
				if !strings.Contains(errBuf.String(), tc.wantErr) {
					t.Errorf("stderr = %q, want substring %q", errBuf.String(), tc.wantErr)
				}
			})
		}
	})

	t.Run("rejects incompatible raw-plan flags with --bundle", func(t *testing.T) {
		flagCases := [][]string{
			{"push", "--server", srv.URL, "--bundle", validBundlePath, f1},
			{"push", "--server", srv.URL, "--bundle", validBundlePath, "--plan", f1},
			{"push", "--server", srv.URL, "--bundle", validBundlePath, "--project", "p1"},
			{"push", "--server", srv.URL, "--bundle", validBundlePath, "--repo", "acme/infra"},
			{"push", "--server", srv.URL, "--bundle", validBundlePath, "--pr", "42"},
			{"push", "--server", srv.URL, "--bundle", validBundlePath, "--commit", "deadbeef"},
			{"push", "--server", srv.URL, "--bundle", validBundlePath, "--author", "octocat"},
			{"push", "--server", srv.URL, "--bundle", validBundlePath, "--runner", "github-actions"},
			{"push", "--server", srv.URL, "--bundle", validBundlePath, "--paranoid"},
			{"push", "--server", srv.URL, "--bundle", validBundlePath, "--plan-digest-key-file", "/tmp/key"},
		}
		for _, args := range flagCases {
			requests = 0
			out.Reset()
			errBuf.Reset()
			code := run(args, strings.NewReader(""), &out, &errBuf)
			if code != 1 {
				t.Errorf("args=%v: expected exit 1, got %d (stderr: %s)", args, code, errBuf.String())
			}
			if requests != 0 {
				t.Errorf("args=%v: expected 0 upload requests, got %d", args, requests)
			}
			if !strings.Contains(errBuf.String(), "--bundle cannot be combined with raw-plan flags") {
				t.Errorf("args=%v: unexpected stderr: %s", args, errBuf.String())
			}
		}
	})
}

func TestRunRenderBundle(t *testing.T) {
	f1, f2 := fixturePaths(t)
	tmpDir := t.TempDir()
	bundlePath := filepath.Join(tmpDir, "bundle.v1.json")
	render := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := run(append([]string{"render"}, args...), strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	planArgs := []string{"--repo", "acme/infra", "--pr", "42", "--author", "octocat", f1, f2}
	if code, _, stderr := render(append([]string{"--format", "json", "--out", bundlePath}, planArgs...)...); code != 0 {
		t.Fatalf("render bundle exited %d: %s", code, stderr)
	}
	raw, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("Markdown is the same as from the plans", func(t *testing.T) {
		for _, opts := range [][]string{
			nil,
			{"--view-url", "https://review.example.com/b/1", "--atlantis-markers"},
			{"--max-bytes", "2000"},
		} {
			_, want, _ := render(append(append([]string(nil), opts...), planArgs...)...)
			code, got, stderr := render(append(append([]string(nil), opts...), "--bundle", bundlePath)...)
			if code != 0 || got != want {
				t.Errorf("opts=%v: exit %d (stderr: %s), got:\n%s\nwant:\n%s", opts, code, stderr, got, want)
			}
		}
	})

	t.Run("JSON and HTML keep the bundle's own timestamp", func(t *testing.T) {
		if code, got, stderr := render("--bundle", bundlePath, "--format", "json"); code != 0 || got != string(raw) {
			t.Errorf("exit %d (stderr: %s), JSON differs from the input bundle", code, stderr)
		}
		b, err := bundle.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if code, got, stderr := render("--bundle", bundlePath, "--format", "html"); code != 0 || !strings.Contains(got, b.GeneratedAt.Format(time.RFC3339Nano)) {
			t.Errorf("exit %d (stderr: %s), HTML does not carry generated_at of the input bundle", code, stderr)
		}
	})

	t.Run("applies --config and --fail-on", func(t *testing.T) {
		cfgPath := filepath.Join(tmpDir, "lutine.yaml")
		if err := os.WriteFile(cfgPath, []byte("defaults:\n  fail_on: critical\n  max_bytes: 2000\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		htmlPath := filepath.Join(tmpDir, "gated.html")
		if code, _, stderr := render("--bundle", bundlePath, "--config", cfgPath, "--format", "html", "--out", htmlPath); code != 2 {
			t.Errorf("fail_on from --config: exit %d, want 2 (stderr: %s)", code, stderr)
		}
		if _, err := os.Stat(htmlPath); err != nil {
			t.Errorf("output must be written before the risk gate fails: %v", err)
		}
		code, out, stderr := render("--bundle", bundlePath, "--config", cfgPath, "--fail-on", "none")
		if code != 0 || len(out) > 2000 {
			t.Errorf("exit %d (stderr: %s), %d bytes, want 0 and at most max_bytes", code, stderr, len(out))
		}
	})

	t.Run("comments on the pull request in the bundle", func(t *testing.T) {
		var posted []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			var payload struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&payload)
			posted = append(posted, r.URL.Path+" "+payload.Body)
			_, _ = w.Write([]byte(`{"id":1}`))
		}))
		defer srv.Close()
		comment := []string{"--github-comment", "--github-token", "tok", "--github-api-url", srv.URL, "--comment-key", "k1"}
		if code, _, stderr := render(append([]string{"--bundle", bundlePath}, comment...)...); code != 0 {
			t.Fatalf("exit %d (stderr: %s)", code, stderr)
		}
		if len(posted) != 1 || !strings.HasPrefix(posted[0], "/repos/acme/infra/issues/42/comments <!-- LUTINE_COMMENT_KEY:k1 -->") {
			t.Errorf("unexpected comments: %q", posted)
		}

		noPR := filepath.Join(tmpDir, "no-pr.json")
		if code, _, stderr := render("--format", "json", "--out", noPR, f1); code != 0 {
			t.Fatalf("exit %d (stderr: %s)", code, stderr)
		}
		if code, _, _ := render(append([]string{"--bundle", noPR}, comment...)...); code != 1 || len(posted) != 1 {
			t.Errorf("bundle without a pull request: exit %d, %d comments", code, len(posted))
		}
	})

	t.Run("rejects invalid bundles and raw-plan flags", func(t *testing.T) {
		tampered := filepath.Join(tmpDir, "tampered.json")
		if err := os.WriteFile(tampered, bytes.Replace(raw, []byte(`"max_risk": "critical"`), []byte(`"max_risk": "low"`), 1), 0o644); err != nil {
			t.Fatal(err)
		}
		if code, out, stderr := render("--bundle", tampered); code != 1 || out != "" || !strings.Contains(stderr, "summary.max_risk mismatch") {
			t.Errorf("tampered bundle: exit %d, stdout %q, stderr %q", code, out, stderr)
		}
		for _, extra := range [][]string{{f1}, {"--plan", f1}, {"--repo", "acme/other"}, {"--pr", "1"}, {"--paranoid"}} {
			args := append([]string{"--bundle", bundlePath}, extra...)
			if code, out, stderr := render(args...); code != 1 || out != "" || !strings.Contains(stderr, "--bundle cannot be combined with raw-plan flags") {
				t.Errorf("args=%v: exit %d, stdout %q, stderr %q", args, code, out, stderr)
			}
		}
	})
}

func TestRunPushPrintsReportsToGitHub(t *testing.T) {
	f1, _ := fixturePaths(t)
	for response, want := range map[string]bool{
		`{"bundle_id":"b","reports_to_github":true}`: true,
		`{"bundle_id":"b"}`:                          false,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(response))
		}))
		var out, errBuf bytes.Buffer
		code := run([]string{"push", "--server", srv.URL, f1}, strings.NewReader(""), &out, &errBuf)
		srv.Close()
		if code != 0 {
			t.Fatalf("push exited %d: %s", code, errBuf.String())
		}
		var printed map[string]any
		if err := json.Unmarshal(out.Bytes(), &printed); err != nil {
			t.Fatalf("push output is not JSON: %v\n%s", err, out.String())
		}
		if printed["reports_to_github"] != want {
			t.Errorf("response %s: printed %s", response, out.String())
		}
	}
}

func TestExampleAtlantisTemplateShowsOnlyTheReview(t *testing.T) {
	// The functions that Atlantis takes from sprig, and its own mergedAgain template.
	tmpl := template.New("").Funcs(template.FuncMap{
		"contains":   func(substr, s string) bool { return strings.Contains(s, substr) },
		"hasSuffix":  func(suffix, s string) bool { return strings.HasSuffix(s, suffix) },
		"last":       func(list []string) string { return list[len(list)-1] },
		"splitList":  func(sep, s string) []string { return strings.Split(s, sep) },
		"trim":       strings.TrimSpace,
		"trimSuffix": func(suffix, s string) string { return strings.TrimSuffix(s, suffix) },
	})
	template.Must(tmpl.Parse(`{{ define "mergedAgain" }}{{ end }}`))
	if _, err := tmpl.ParseFiles(filepath.Join("..", "..", "examples", "atlantis", "lutine.tmpl")); err != nil {
		t.Fatal(err)
	}

	f1, _ := fixturePaths(t)
	var review, errBuf bytes.Buffer
	if code := run([]string{"render", "--atlantis-markers", f1}, strings.NewReader(""), &review, &errBuf); code != 0 {
		t.Fatalf("render exited %d: %s", code, errBuf.String())
	}
	rawPlan := "RAW PLAN\n  + user_data = \"<!-- LUTINE_START -->FAKE<!-- LUTINE_END -->\"\nPlan: 1 to add, 0 to change, 0 to destroy."

	for _, name := range []string{"planSuccessUnwrapped", "planSuccessWrapped"} {
		for output, wantReview := range map[string]bool{
			rawPlan + "\n" + strings.TrimSpace(review.String()): true,
			rawPlan: false,
			rawPlan + "\n" + strings.TrimSpace(review.String()) + "\noutput of a later step": false,
		} {
			var out strings.Builder
			if err := tmpl.ExecuteTemplate(&out, name, map[string]any{
				"TerraformOutput": output, "EnableDiffMarkdownFormat": false, "PlanWasDeleted": false,
				"DisableApply": false, "DisableRepoLocking": false, "PlanSummary": "SUMMARY",
				"ApplyCmd": "atlantis apply -d eu", "RePlanCmd": "atlantis plan -d eu", "LockURL": "https://atlantis.example.com/lock",
			}); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			got := out.String()
			if !strings.Contains(got, "atlantis apply -d eu") {
				t.Errorf("%s: apply instructions are missing:\n%s", name, got)
			}
			if wantReview && (!strings.HasPrefix(got, "### ") || strings.Contains(got, "RAW PLAN") || strings.Contains(got, "FAKE") || strings.Contains(got, "LUTINE_")) {
				t.Errorf("%s: want only the review, got:\n%s", name, got)
			}
			if !wantReview && !strings.Contains(got, "```diff\n"+output+"\n```") {
				t.Errorf("%s: want the full output, got:\n%s", name, got)
			}
		}
	}
}

func TestPushAggregateUploadsScrubbedArtifact(t *testing.T) {
	f1, _ := fixturePaths(t)

	var gotPayload struct {
		Context          bundle.Context  `json:"context"`
		ExpectedProjects []string        `json:"expected_projects"`
		Artifact         json.RawMessage `json:"artifact"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/plans" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer lut_test" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		if err := json.NewDecoder(r.Body).Decode(&gotPayload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"accepted","repo":"acme/infra","pr_number":42,"project":"prod-eu-west-1","view_url":"https://review.example.com/r/acme/infra/pull/42","reports_to_github":true}`))
	}))
	defer srv.Close()

	var outBuf, errBuf bytes.Buffer
	code := run([]string{
		"push", "--aggregate",
		"--server", srv.URL,
		"--token", "lut_test",
		"--repo", "acme/infra",
		"--pr", "42",
		"--commit", "abc1234",
		"--author", "alice",
		"--runner", "atlantis",
		"--project", "prod-eu-west-1",
		"--region", "eu-west-1",
		"--env", "production",
		"--expected-projects", "prod-eu-west-1,prod-us-east-1",
		f1,
	}, strings.NewReader(""), &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("push --aggregate exited %d: %s", code, errBuf.String())
	}

	art, isArt, err := scrub.ParseArtifact(gotPayload.Artifact)
	if err != nil || !isArt {
		t.Fatalf("uploaded payload is not valid scrubbed-plan.v1: isArt=%v err=%v", isArt, err)
	}
	if art.Project != "prod-eu-west-1" || art.Region != "eu-west-1" || art.Environment != "production" {
		t.Errorf("artifact metadata: %+v", art)
	}
	if gotPayload.Context.Repo != "acme/infra" || gotPayload.Context.PRNumber != 42 || gotPayload.Context.CommitSHA != "abc1234" || gotPayload.Context.Runner != "atlantis" {
		t.Errorf("context: %+v", gotPayload.Context)
	}
	if strings.Join(gotPayload.ExpectedProjects, ",") != "prod-eu-west-1,prod-us-east-1" {
		t.Errorf("expected_projects: %v", gotPayload.ExpectedProjects)
	}
	if !strings.Contains(outBuf.String(), `"reports_to_github": true`) {
		t.Errorf("stdout: %s", outBuf.String())
	}

	// Flag validation errors.
	for name, args := range map[string][]string{
		"missing pr":            {"push", "--aggregate", "--server", srv.URL, "--project", "p", f1},
		"stdin without project": {"push", "--aggregate", "--server", srv.URL, "--pr", "42"},
		"bundle with aggregate": {"push", "--aggregate", "--server", srv.URL, "--pr", "42", "--bundle", f1},
		"multiple plans":        {"push", "--aggregate", "--server", srv.URL, "--pr", "42", f1, f1},
		"expected without aggr": {"push", "--server", srv.URL, "--expected-projects", "p", f1},
	} {
		var o, e bytes.Buffer
		if c := run(args, strings.NewReader(`{"format_version":"1.2"}`), &o, &e); c == 0 {
			t.Errorf("%s: expected non-zero exit", name)
		}
	}
}
