package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type recordedApplyEvent struct {
	Repo               string `json:"repo"`
	PRNumber           int    `json:"pr_number"`
	Project            string `json:"project"`
	AttemptID          string `json:"attempt_id"`
	Status             string `json:"status"`
	CommitSHA          string `json:"commit_sha"`
	PlanDigest         string `json:"plan_digest"`
	ChangesHash        string `json:"changes_hash"`
	TerraformVersion   string `json:"terraform_version"`
	Actor              string `json:"actor"`
	Runner             string `json:"runner"`
	NoChanges          bool   `json:"no_changes"`
	CompletedResources []struct {
		Address string `json:"address"`
		Action  string `json:"action"`
	} `json:"completed_resources"`
	ErroredResources []struct {
		Address string `json:"address"`
		Action  string `json:"action"`
	} `json:"errored_resources"`
	Diagnostics []struct {
		Severity string `json:"severity"`
		Summary  string `json:"summary"`
		Detail   string `json:"detail"`
		Address  string `json:"address"`
	} `json:"diagnostics"`
	Summary  string `json:"summary"`
	ExitCode *int   `json:"exit_code"`
}

func newFakeApplyServer(t *testing.T, statusCode int) (*httptest.Server, *[]recordedApplyEvent, *[]string, *sync.Mutex) {
	t.Helper()
	var (
		mu     sync.Mutex
		events []recordedApplyEvent
		raws   []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/apply-events" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		if statusCode >= 400 {
			w.WriteHeader(statusCode)
			_, _ = w.Write([]byte(`{"error":"upstream unavailable"}`))
			return
		}
		var ev recordedApplyEvent
		if err := json.Unmarshal(raw, &ev); err != nil {
			t.Errorf("bad apply event JSON: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		events = append(events, ev)
		raws = append(raws, string(raw))
		seq := len(events)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"seq":        seq,
			"repo":       ev.Repo,
			"pr_number":  ev.PRNumber,
			"project":    ev.Project,
			"attempt_id": ev.AttemptID,
			"status":     ev.Status,
		})
	}))
	t.Cleanup(srv.Close)
	return srv, &events, &raws, &mu
}

func TestReportApplyWrapPartialFailureScrubsAndPreservesExitCode(t *testing.T) {
	srv, events, raws, mu := newFakeApplyServer(t, http.StatusCreated)

	script := strings.Join([]string{
		`printf '%s\n' '{"@level":"info","type":"version","terraform":"1.13.11","ui":"1.0"}'`,
		`printf '%s\n' '{"@level":"info","type":"apply_complete","hook":{"resource":{"addr":"github_team.ops","resource_type":"github_team"},"action":"create","elapsed_seconds":2}}'`,
		`printf '%s\n' '{"@level":"info","type":"apply_complete","hook":{"resource":{"addr":"github_repository.app","resource_type":"github_repository"},"action":"update","elapsed_seconds":3}}'`,
		`printf '%s\n' '{"@level":"info","type":"outputs","outputs":{"db_pass":{"value":"OutputSuperSecretValue99!","sensitive":true}}}'`,
		`printf '%s\n' '{"@level":"info","type":"apply_errored","hook":{"resource":{"addr":"github_branch_protection.main","resource_type":"github_branch_protection"},"action":"update","elapsed_seconds":1}}'`,
		`printf '%s\n' '{"@level":"error","type":"diagnostic","diagnostic":{"severity":"error","summary":"GitHub API returned 403","detail":"failed with DATABASE_URL=postgres://admin:TopSecretApply99!@db/prod and ghp_1234567890abcdefghijklmnopqrstuvwxyz","address":"github_branch_protection.main"}}'`,
		`exit 17`,
	}, "; ")

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"report-apply",
		"--server", srv.URL,
		"--token", "lut_test",
		"--repo", "acme/infra",
		"--pr", "10",
		"--project", "github",
		"--commit", "aaa111",
		"--actor", "alice",
		"--runner", "atlantis",
		"--flush-interval", "0s",
		"--", "/bin/sh", "-c", script,
	}, strings.NewReader(""), &stdout, &stderr)

	if code != 17 {
		t.Fatalf("exit code = %d, want 17 (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}

	mu.Lock()
	evCopy := append([]recordedApplyEvent(nil), (*events)...)
	rawJoined := strings.Join(*raws, "\n")
	mu.Unlock()

	if len(evCopy) < 3 {
		t.Fatalf("expected started + streaming progress + terminal events, got %d: %+v", len(evCopy), evCopy)
	}
	if evCopy[0].Status != "started" || len(evCopy[0].CompletedResources) != 0 {
		t.Fatalf("first event must be immediate started with 0 completed: %+v", evCopy[0])
	}
	last := evCopy[len(evCopy)-1]
	if last.Status != "failed_partial" {
		t.Fatalf("final status = %q, want failed_partial", last.Status)
	}
	if last.ExitCode == nil || *last.ExitCode != 17 {
		t.Fatalf("final exit_code = %v, want 17", last.ExitCode)
	}
	if last.TerraformVersion != "1.13.11" {
		t.Fatalf("terraform_version = %q, want 1.13.11", last.TerraformVersion)
	}
	if len(last.CompletedResources) != 2 || len(last.ErroredResources) != 1 {
		t.Fatalf("expected 2 completed and 1 errored resource, got completed=%+v errored=%+v", last.CompletedResources, last.ErroredResources)
	}
	for _, e := range evCopy {
		if e.AttemptID == "" || e.AttemptID != evCopy[0].AttemptID {
			t.Fatalf("attempt_id drifted across events: %q vs %q", e.AttemptID, evCopy[0].AttemptID)
		}
	}

	// Verify secrets NEVER appeared in uploaded JSON OR stdout/stderr!
	allVisible := rawJoined + "\n" + stdout.String() + "\n" + stderr.String()
	for _, secret := range []string{"TopSecretApply99!", "ghp_1234567890", "OutputSuperSecretValue99!"} {
		if strings.Contains(allVisible, secret) {
			t.Fatalf("secret %q leaked in output or payload:\n%s", secret, allVisible)
		}
	}

	// Verify concise human-readable progress on stdout.
	outText := stdout.String()
	for _, want := range []string{"Lutine apply started: github", "✓ create github_team.ops", "✗ update github_branch_protection.main failed", "Lutine apply failed_partial: github (2 completed, 1 errored)"} {
		if !strings.Contains(outText, want) {
			t.Errorf("stdout missing %q:\n%s", want, outText)
		}
	}
}

func TestReportApplyWrapCleanFailureAndPlanBinding(t *testing.T) {
	srv, events, _, mu := newFakeApplyServer(t, http.StatusCreated)
	t.Setenv("LUTINE_PLAN_DIGEST_KEY", "0123456789abcdef0123456789abcdef")

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"report-apply",
		"--server", srv.URL,
		"--token", "lut_test",
		"--repo", "acme/infra",
		"--pr", "42",
		"--project", "prod-eu-west-1",
		"--plan", "../../testdata/prod-eu-west-1.json",
		"--", "/bin/sh", "-c", `printf '%s\n' '{"@level":"error","type":"diagnostic","diagnostic":{"severity":"error","summary":"Saved plan is stale"}}'; exit 3`,
	}, strings.NewReader(""), &stdout, &stderr)

	if code != 3 {
		t.Fatalf("exit code = %d, want 3", code)
	}
	mu.Lock()
	evCopy := append([]recordedApplyEvent(nil), (*events)...)
	mu.Unlock()
	if len(evCopy) < 2 {
		t.Fatalf("expected >= 2 events, got %d", len(evCopy))
	}
	last := evCopy[len(evCopy)-1]
	if last.Status != "failed_clean" {
		t.Fatalf("final status = %q, want failed_clean", last.Status)
	}
	if !strings.HasPrefix(last.PlanDigest, "hmac-sha256:") || !strings.HasPrefix(last.ChangesHash, "sha256:") {
		t.Fatalf("expected keyed plan_digest and changes_hash from --plan, got digest=%q hash=%q", last.PlanDigest, last.ChangesHash)
	}
}

func TestReportApplyPipeModeAndNoChanges(t *testing.T) {
	srv, events, _, mu := newFakeApplyServer(t, http.StatusCreated)

	stream := strings.Join([]string{
		`{"@level":"info","type":"version","terraform":"1.13.11"}`,
		`{"@level":"info","type":"change_summary","changes":{"add":0,"change":0,"remove":0,"import":0,"operation":"apply"}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"report-apply",
		"--server", srv.URL,
		"--token", "lut_test",
		"--repo", "acme/infra",
		"--pr", "15",
		"--project", "staging",
	}, strings.NewReader(stream), &stdout, &stderr)

	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	mu.Lock()
	evCopy := append([]recordedApplyEvent(nil), (*events)...)
	mu.Unlock()
	last := evCopy[len(evCopy)-1]
	if last.Status != "succeeded" || !last.NoChanges {
		t.Fatalf("expected succeeded with no_changes=true, got %+v", last)
	}
}

func TestReportApplyExplicitRefusedAndServerOutageResilience(t *testing.T) {
	// 1. Explicit --status refused.
	srv, events, _, mu := newFakeApplyServer(t, http.StatusCreated)
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"report-apply",
		"--server", srv.URL,
		"--token", "lut_test",
		"--repo", "acme/infra",
		"--pr", "20",
		"--project", "prod-us",
		"--status", "refused",
		"--summary", "Pre-apply verify blocked",
		"--format", "json",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("refused exit code = %d, stderr=%s", code, stderr.String())
	}
	mu.Lock()
	if len(*events) != 1 || (*events)[0].Status != "refused" {
		t.Fatalf("expected 1 refused event, got %+v", *events)
	}
	mu.Unlock()

	// 2. Server outage (HTTP 500) must NOT break wrapped apply or alter exit code.
	badSrv, _, _, _ := newFakeApplyServer(t, http.StatusInternalServerError)
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"report-apply",
		"--server", badSrv.URL,
		"--token", "lut_test",
		"--repo", "acme/infra",
		"--pr", "21",
		"--project", "staging",
		"--", "/bin/sh", "-c", `printf '%s\n' '{"type":"apply_complete","hook":{"resource":{"addr":"null_resource.a"},"action":"create"}}'; exit 42`,
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 42 {
		t.Fatalf("expected wrapped exit code 42 despite server 500, got %d", code)
	}
	if !strings.Contains(stderr.String(), "warning") {
		t.Fatalf("expected server warning on stderr, got %q", stderr.String())
	}
}
