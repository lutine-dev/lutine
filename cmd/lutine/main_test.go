package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/bundle"
	"github.com/lutine-dev/lutine/pkg/github"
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
