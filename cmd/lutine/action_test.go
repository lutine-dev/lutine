package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/bundle"
	"gopkg.in/yaml.v3"
)

func loadActionStepScript(t *testing.T, stepID string) string {
	t.Helper()
	actionPath := filepath.Join("..", "..", "action.yml")
	raw, err := os.ReadFile(actionPath)
	if err != nil {
		t.Fatalf("read action.yml: %v", err)
	}
	var doc struct {
		Runs struct {
			Steps []struct {
				ID  string `yaml:"id"`
				Run string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"runs"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse action.yml: %v", err)
	}
	for _, step := range doc.Runs.Steps {
		if step.ID == stepID {
			return step.Run
		}
	}
	t.Fatalf("%s step not found in action.yml", stepID)
	return ""
}

func loadActionReviewScript(t *testing.T) string {
	return loadActionStepScript(t, "review")
}

func buildTestBinary(t *testing.T) string {
	t.Helper()
	binPath := filepath.Join(t.TempDir(), "lutine")
	cmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build lutine: %v\n%s", err, string(out))
	}
	return binPath
}

type actionRunResult struct {
	exitCode int
	stdout   string
	stderr   string
	outputs  map[string]string
	summary  string
	jsonPath string
	htmlPath string
}

func runActionReviewStep(t *testing.T, binPath, script string, envOverrides map[string]string) actionRunResult {
	t.Helper()
	workDir := t.TempDir()
	runnerTemp := filepath.Join(workDir, "runner-temp")
	if err := os.MkdirAll(runnerTemp, 0o755); err != nil {
		t.Fatal(err)
	}
	ghOutput := filepath.Join(workDir, "github_output.txt")
	ghSummary := filepath.Join(workDir, "github_summary.md")
	if err := os.WriteFile(ghOutput, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ghSummary, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	jsonOut := filepath.Join(workDir, "artifacts", "bundle.v1.json")
	htmlOut := filepath.Join(workDir, "artifacts", "plan-review.html")

	envMap := map[string]string{
		"BIN":                  binPath,
		"RUNNER_TEMP":          runnerTemp,
		"GITHUB_OUTPUT":        ghOutput,
		"GITHUB_STEP_SUMMARY":  ghSummary,
		"GITHUB_REPOSITORY":    "acme/infra",
		"GITHUB_SHA":           "deadbeef1234",
		"PR_NUMBER":            "",
		"PR_AUTHOR":            "",
		"INPUT_PLANS":          "",
		"INPUT_CONFIG":         "",
		"INPUT_FAIL_ON":        "",
		"INPUT_PARANOID":       "false",
		"INPUT_FORMAT":         "markdown",
		"INPUT_GITHUB_COMMENT": "false",
		"INPUT_GITHUB_TOKEN":   "",
		"INPUT_COMMENT_KEY":    "default",
		"INPUT_HTML_OUT":       htmlOut,
		"INPUT_JSON_OUT":       jsonOut,
		"INPUT_PUSH_URL":       "",
		"INPUT_PUSH_OIDC":      "false",
		"INPUT_PUSH_TOKEN":     "",
		"INPUT_VIEW_URL":       "",
	}
	for k, v := range envOverrides {
		envMap[k] = v
	}

	cmd := exec.Command("bash", "-c", script)
	cmd.Dir = filepath.Join("..", "..")
	cmd.Env = append([]string(nil), os.Environ()...)
	for k, v := range envMap {
		cmd.Env = append(cmd.Env, k+"="+v)
	}

	var stdoutBuf, stderrBuf strings.Builder
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	exitCode := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exitCode = ee.ExitCode()
		} else {
			t.Fatalf("exec bash: %v", err)
		}
	}

	outBytes, _ := os.ReadFile(ghOutput)
	outputs := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(string(outBytes)), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			outputs[k] = v
		}
	}
	sumBytes, _ := os.ReadFile(ghSummary)

	return actionRunResult{
		exitCode: exitCode,
		stdout:   stdoutBuf.String(),
		stderr:   stderrBuf.String(),
		outputs:  outputs,
		summary:  string(sumBytes),
		jsonPath: jsonOut,
		htmlPath: htmlOut,
	}
}

func TestCompositeActionReviewStepCriticalPlanAndOverrides(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}

	script := loadActionReviewScript(t)
	binPath := buildTestBinary(t)

	t.Run("critical plan with examples/.lutine.yaml produces all outputs, HTML, summary, comment, and exits 2", func(t *testing.T) {
		var postedComment string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/infra/issues/42/comments":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`[]`))
			case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/infra/issues/42/comments":
				var payload struct {
					Body string `json:"body"`
				}
				_ = json.NewDecoder(r.Body).Decode(&payload)
				postedComment = payload.Body
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"id":99,"html_url":"https://github.com/acme/infra/pull/42#issuecomment-99"}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		res := runActionReviewStep(t, binPath, script, map[string]string{
			"INPUT_PLANS":          "testdata/*.json",
			"INPUT_CONFIG":         "examples/.lutine.yaml",
			"INPUT_FAIL_ON":        "critical",
			"INPUT_GITHUB_COMMENT": "true",
			"INPUT_GITHUB_TOKEN":   "test-tok",
			"GITHUB_API_URL":       srv.URL,
			"PR_NUMBER":            "42",
		})

		if res.exitCode != 2 {
			t.Fatalf("expected exit 2 on critical plan, got %d (stderr: %s)", res.exitCode, res.stderr)
		}
		if res.outputs["max-risk"] != "critical" {
			t.Errorf("max-risk output = %q, want critical (outputs=%+v)", res.outputs["max-risk"], res.outputs)
		}
		if !strings.HasPrefix(res.outputs["plan-hash"], "sha256:") {
			t.Errorf("plan-hash output = %q, want sha256:...", res.outputs["plan-hash"])
		}
		if _, err := os.Stat(res.jsonPath); err != nil {
			t.Errorf("expected bundle JSON at %s: %v", res.jsonPath, err)
		}
		if info, err := os.Stat(res.htmlPath); err != nil || info.Size() == 0 {
			t.Errorf("expected non-empty HTML file at %s: err=%v", res.htmlPath, err)
		}
		if !strings.Contains(res.summary, "multi-region-prod-change") {
			t.Errorf("expected job summary to include multi-region-prod-change, got:\n%s", res.summary)
		}
		if !strings.Contains(postedComment, "multi-region-prod-change") {
			t.Errorf("expected sticky PR comment to be posted before exiting 2, got:\n%s", postedComment)
		}
	})

	t.Run("config defaults.fail_on inherited without INPUT_FAIL_ON still emits artifacts and exits 2", func(t *testing.T) {
		res := runActionReviewStep(t, binPath, script, map[string]string{
			"INPUT_PLANS":   "testdata/*.json",
			"INPUT_CONFIG":  "examples/.lutine.yaml",
			"INPUT_FAIL_ON": "",
		})

		if res.exitCode != 2 {
			t.Fatalf("expected exit 2 inheriting defaults.fail_on: critical, got %d (stderr: %s)", res.exitCode, res.stderr)
		}
		if res.outputs["max-risk"] != "critical" {
			t.Errorf("max-risk output = %q, want critical", res.outputs["max-risk"])
		}
		if _, err := os.Stat(res.htmlPath); err != nil {
			t.Errorf("HTML review was skipped before gate: %v", err)
		}
		if !strings.Contains(res.summary, "Plan Review") {
			t.Errorf("job summary was not written before exiting 2")
		}
	})

	t.Run("explicit INPUT_FAIL_ON overrides stricter config defaults.fail_on", func(t *testing.T) {
		lowCfg := filepath.Join(t.TempDir(), "low.yaml")
		if err := os.WriteFile(lowCfg, []byte("defaults:\n  fail_on: low\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Single plan prod-eu-west-1.json has max_risk=high; config says fail_on: low,
		// but explicit INPUT_FAIL_ON=critical must override and exit 0.
		res := runActionReviewStep(t, binPath, script, map[string]string{
			"INPUT_PLANS":   "testdata/prod-eu-west-1.json",
			"INPUT_CONFIG":  lowCfg,
			"INPUT_FAIL_ON": "critical",
		})
		if res.exitCode != 0 {
			t.Fatalf("expected exit 0 with explicit fail-on=critical overriding config fail_on=low, got %d (stderr: %s)", res.exitCode, res.stderr)
		}
		if res.outputs["max-risk"] != "high" {
			t.Errorf("max-risk = %q, want high", res.outputs["max-risk"])
		}
		if _, err := os.Stat(res.htmlPath); err != nil {
			t.Errorf("expected HTML output: %v", err)
		}

		// Explicit INPUT_FAIL_ON=none overrides examples/.lutine.yaml defaults.fail_on: critical.
		resOff := runActionReviewStep(t, binPath, script, map[string]string{
			"INPUT_PLANS":   "testdata/*.json",
			"INPUT_CONFIG":  "examples/.lutine.yaml",
			"INPUT_FAIL_ON": "none",
		})
		if resOff.exitCode != 0 {
			t.Fatalf("expected exit 0 with fail-on=none overriding critical config, got %d (stderr: %s)", resOff.exitCode, resOff.stderr)
		}
	})

	t.Run("operational error fails immediately with exit 1", func(t *testing.T) {
		badPlan := filepath.Join(t.TempDir(), "errored.json")
		if err := os.WriteFile(badPlan, []byte(`{"format_version":"1.2","errored":true,"resource_changes":[]}`), 0o644); err != nil {
			t.Fatal(err)
		}

		res := runActionReviewStep(t, binPath, script, map[string]string{
			"INPUT_PLANS": badPlan,
		})
		if res.exitCode != 1 {
			t.Fatalf("expected exit 1 on operational error, got %d (stderr: %s)", res.exitCode, res.stderr)
		}
		if _, err := os.Stat(res.htmlPath); err == nil {
			t.Errorf("expected HTML generation not to run after operational error")
		}
		if res.summary != "" {
			t.Errorf("expected empty step summary on operational error, got %q", res.summary)
		}
	})

	t.Run("records PR author and pushes prebuilt validated bundle", func(t *testing.T) {
		var pushed bundle.Bundle
		pushCount := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/api/v1/bundles" {
				pushCount++
				if got := r.Header.Get("Authorization"); got != "Bearer tok-123" {
					t.Errorf("push Authorization = %q, want the push-token input", got)
				}
				if err := json.NewDecoder(r.Body).Decode(&pushed); err != nil {
					t.Errorf("decode pushed bundle: %v", err)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"bundle_id":"bnd_42","view_url":"https://review.example.com/b/bnd_42","status":"accepted"}`))
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()

		res := runActionReviewStep(t, binPath, script, map[string]string{
			"INPUT_PLANS":      "testdata/prod-eu-west-1.json",
			"PR_AUTHOR":        "octocat",
			"HEAD_SHA":         "cafe5678",
			"INPUT_PUSH_URL":   srv.URL,
			"INPUT_PUSH_TOKEN": "tok-123",
		})
		if res.exitCode != 0 {
			t.Fatalf("expected exit 0, got %d (stderr: %s)", res.exitCode, res.stderr)
		}
		if pushCount != 1 {
			t.Fatalf("expected 1 push request, got %d", pushCount)
		}
		if pushed.Context.Author != "octocat" {
			t.Errorf("pushed Context.Author = %q, want octocat", pushed.Context.Author)
		}
		if pushed.Context.CommitSHA != "cafe5678" {
			t.Errorf("pushed Context.CommitSHA = %q, want the pull request's head commit", pushed.Context.CommitSHA)
		}
		if err := pushed.Validate(); err != nil {
			t.Errorf("pushed bundle failed validation: %v", err)
		}
		if !strings.Contains(res.summary, "https://review.example.com/b/bnd_42") {
			t.Errorf("expected view_url from push response in step summary")
		}
	})
}

func makeTarGzBinary(t *testing.T, binPath string) []byte {
	t.Helper()
	binBytes, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{
		Name: "lutine",
		Mode: 0o755,
		Size: int64(len(binBytes)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(binBytes); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func runActionDetectStep(t *testing.T, script string, envOverrides map[string]string) (int, map[string]string, string, string) {
	t.Helper()
	workDir := t.TempDir()
	runnerTemp := filepath.Join(workDir, "runner-temp")
	if err := os.MkdirAll(runnerTemp, 0o755); err != nil {
		t.Fatal(err)
	}
	ghOutput := filepath.Join(workDir, "github_output.txt")
	ghPath := filepath.Join(workDir, "github_path.txt")
	if err := os.WriteFile(ghOutput, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ghPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	envMap := map[string]string{
		"RUNNER_TEMP":   runnerTemp,
		"GITHUB_OUTPUT": ghOutput,
		"GITHUB_PATH":   ghPath,
		"INPUT_VERSION": "",
		"ACTION_REF":    "",
		"ACTION_REPO":   "lutine-dev/lutine",
	}
	for k, v := range envOverrides {
		envMap[k] = v
	}

	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append([]string(nil), os.Environ()...)
	for k, v := range envMap {
		cmd.Env = append(cmd.Env, k+"="+v)
	}

	var stdoutBuf, stderrBuf strings.Builder
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	exitCode := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exitCode = ee.ExitCode()
		} else {
			t.Fatalf("exec bash: %v", err)
		}
	}

	outBytes, _ := os.ReadFile(ghOutput)
	outputs := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(string(outBytes)), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			outputs[k] = v
		}
	}
	return exitCode, outputs, stdoutBuf.String(), stderrBuf.String()
}

func TestCompositeActionDetectReleaseBinaryDownload(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not available")
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("detect download test targets linux/darwin")
	}

	script := loadActionStepScript(t, "detect")
	binPath := buildTestBinary(t)
	archiveBytes := makeTarGzBinary(t, binPath)
	archiveName := fmt.Sprintf("lutine_0.1.0_%s_%s.tar.gz", runtime.GOOS, runtime.GOARCH)
	sum := sha256.Sum256(archiveBytes)
	validChecksums := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), archiveName)

	serveTampered := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v0.1.0/" + archiveName:
			if serveTampered {
				_, _ = w.Write([]byte("tampered-archive-payload"))
				return
			}
			_, _ = w.Write(archiveBytes)
		case "/v0.1.0/checksums.txt":
			_, _ = w.Write([]byte(validChecksums))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Run("tagged action_ref downloads and verifies release binary without building Go", func(t *testing.T) {
		serveTampered = false
		code, outputs, _, stderr := runActionDetectStep(t, script, map[string]string{
			"ACTION_REF":              "v0.1.0",
			"LUTINE_RELEASE_BASE_URL": srv.URL,
		})
		if code != 0 {
			t.Fatalf("detect exited %d (stderr: %s)", code, stderr)
		}
		if outputs["need_build"] != "false" || outputs["need_go"] != "false" {
			t.Fatalf("expected need_build=false need_go=false, got %+v", outputs)
		}
		gotBin := outputs["bin"]
		if gotBin == "" {
			t.Fatalf("expected bin output to be set")
		}
		out, err := exec.Command(gotBin, "version").CombinedOutput()
		if err != nil || !strings.Contains(string(out), "lutine") {
			t.Fatalf("downloaded binary failed version check: err=%v out=%q", err, string(out))
		}
	})

	t.Run("explicit version input downloads verified release binary even on untagged ref", func(t *testing.T) {
		serveTampered = false
		code, outputs, _, stderr := runActionDetectStep(t, script, map[string]string{
			"ACTION_REF":              "main",
			"INPUT_VERSION":           "0.1.0",
			"LUTINE_RELEASE_BASE_URL": srv.URL,
		})
		if code != 0 {
			t.Fatalf("detect exited %d (stderr: %s)", code, stderr)
		}
		if outputs["need_build"] != "false" || outputs["bin"] == "" {
			t.Fatalf("expected downloaded binary, got %+v", outputs)
		}
	})

	t.Run("tampered archive fails SHA-256 verification immediately", func(t *testing.T) {
		serveTampered = true
		code, outputs, _, _ := runActionDetectStep(t, script, map[string]string{
			"ACTION_REF":              "v0.1.0",
			"LUTINE_RELEASE_BASE_URL": srv.URL,
		})
		if code == 0 {
			t.Fatalf("expected non-zero exit on checksum mismatch")
		}
		if outputs["bin"] != "" || outputs["need_build"] == "true" {
			t.Fatalf("checksum failure must not output bin or fall back to build: %+v", outputs)
		}
	})

	t.Run("untagged ref falls back to building from action repository", func(t *testing.T) {
		serveTampered = false
		code, outputs, _, stderr := runActionDetectStep(t, script, map[string]string{
			"ACTION_REF": "main",
		})
		if code != 0 {
			t.Fatalf("detect exited %d (stderr: %s)", code, stderr)
		}
		if outputs["need_build"] != "true" {
			t.Fatalf("expected need_build=true for untagged ref, got %+v", outputs)
		}
	})
}
