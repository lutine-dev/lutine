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
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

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
	return runActionReviewStepIn(t, filepath.Join("..", ".."), binPath, script, envOverrides)
}

func runActionReviewStepIn(t *testing.T, dir, binPath, script string, envOverrides map[string]string) actionRunResult {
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
	cmd.Dir = dir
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

// pathWithOnly returns a PATH that holds the review step's external commands and nothing else.
func pathWithOnly(t *testing.T, commands ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range append([]string{"cat", "dirname", "mkdir"}, commands...) {
		target, err := exec.LookPath(name)
		if err != nil {
			if os.Getenv("CI") != "" {
				t.Fatalf("%s must be installed in CI: %v", name, err)
			}
			t.Skipf("%s not available", name)
		}
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestCompositeActionReadsJSONWithAndWithoutJQ(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	script := loadActionReviewScript(t)
	binPath := buildTestBinary(t)

	// The checked-out repository is the working directory, and must not be able to run code in the action.
	workspace := t.TempDir()
	plan, err := os.ReadFile(filepath.Join("..", "..", "testdata", "prod-eu-west-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"plan.json": string(plan),
		"json.py":   "raise SystemExit('imported json.py from the workspace')\n",
	} {
		if err := os.WriteFile(filepath.Join(workspace, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/bundles" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"bundle_id":"bnd_42","view_url":"https://review.example.com/b/bnd_42?a=1&b=é","status":"accepted","reports_to_github":true}`))
	}))
	defer srv.Close()

	for _, tool := range []string{"jq", "python3"} {
		t.Run(tool, func(t *testing.T) {
			env := map[string]string{
				"PATH":                 pathWithOnly(t, tool),
				"INPUT_PLANS":          "plan.json",
				"INPUT_PUSH_URL":       srv.URL,
				"INPUT_GITHUB_COMMENT": "auto",
				"INPUT_GITHUB_TOKEN":   "test-tok",
				"GITHUB_API_URL":       srv.URL,
				"PR_NUMBER":            "42",
			}
			res := runActionReviewStepIn(t, workspace, binPath, script, env)
			if res.exitCode != 0 {
				t.Fatalf("exit %d\nstdout: %s\nstderr: %s", res.exitCode, res.stdout, res.stderr)
			}
			if res.outputs["max-risk"] != "high" || !bundle.IsValidSHA256Digest(res.outputs["plan-hash"]) {
				t.Errorf("max-risk=%q plan-hash=%q", res.outputs["max-risk"], res.outputs["plan-hash"])
			}
			if !strings.Contains(res.summary, "(https://review.example.com/b/bnd_42?a=1&b=é)") {
				t.Errorf("view_url from the push response is not in the step summary:\n%s", res.summary)
			}
			if !strings.Contains(res.stdout, "Pull request comment skipped: the review server posts its own") {
				t.Errorf("reports_to_github was not read:\n%s", res.stdout)
			}

			env["INPUT_VIEW_URL"] = "https://example.com/mine"
			res = runActionReviewStepIn(t, workspace, binPath, script, env)
			if !strings.Contains(res.summary, "(https://example.com/mine)") || strings.Contains(res.summary, "bnd_42") {
				t.Errorf("view-url input must win over the push response:\n%s", res.summary)
			}
		})
	}
}

func TestCompositeActionRendersOneBundle(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	res := runActionReviewStep(t, buildTestBinary(t), loadActionReviewScript(t), map[string]string{
		"INPUT_PLANS":  "testdata/*.json",
		"INPUT_FORMAT": "json",
	})
	if res.exitCode != 0 {
		t.Fatalf("exit %d (stderr: %s)", res.exitCode, res.stderr)
	}
	raw, err := os.ReadFile(res.jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	b, err := bundle.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	html, err := os.ReadFile(res.htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	stamp := b.GeneratedAt.Format(time.RFC3339Nano)
	if !strings.Contains(string(html), stamp) {
		t.Errorf("HTML review was not rendered from the bundle generated at %s", stamp)
	}
	if !strings.Contains(res.stdout, string(raw)) {
		t.Errorf("primary output differs from %s", res.jsonPath)
	}
}

func TestCompositeActionGitHubCommentInput(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	script := loadActionReviewScript(t)
	binPath := buildTestBinary(t)

	raw, err := os.ReadFile(filepath.Join("..", "..", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Inputs map[string]struct {
			Default string `yaml:"default"`
		} `yaml:"inputs"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if got := doc.Inputs["github-comment"].Default; got != "auto" {
		t.Errorf("github-comment default = %q, want auto", got)
	}

	const (
		noPush     = ""
		oldServer  = `{"bundle_id":"b","view_url":"https://review.example.com/b/b","status":"accepted"}`
		notPosting = `{"bundle_id":"b","view_url":"https://review.example.com/b/b","status":"accepted","reports_to_github":false}`
		posting    = `{"bundle_id":"b","view_url":"https://review.example.com/b/b","status":"accepted","reports_to_github":true}`
	)
	cases := []struct {
		name, input, server, pr, token string
		wantComments                   int
		wantSkipped                    string
	}{
		{"auto without a server", "auto", noPush, "42", "tok", 1, ""},
		{"auto with an older server", "auto", oldServer, "42", "tok", 1, ""},
		{"auto with a server that does not comment", "auto", notPosting, "42", "tok", 1, ""},
		{"auto with a server that comments", "auto", posting, "42", "tok", 0, "the review server posts its own"},
		{"true with a server that comments", "true", posting, "42", "tok", 1, ""},
		{"false without a server", "false", noPush, "42", "tok", 0, "github-comment is false"},
		{"false with an older server", "false", oldServer, "42", "tok", 0, "github-comment is false"},
		{"no pull request", "auto", noPush, "", "tok", 0, "does not belong to a pull request"},
		{"no token", "true", noPush, "42", "", 0, "github-token is empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			comments := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/api/v1/bundles":
					_, _ = w.Write([]byte(tc.server))
				case r.Method == http.MethodGet:
					_, _ = w.Write([]byte(`[]`))
				default:
					comments++
					_, _ = w.Write([]byte(`{"id":1}`))
				}
			}))
			defer srv.Close()
			env := map[string]string{
				"INPUT_PLANS":          "testdata/prod-eu-west-1.json",
				"INPUT_GITHUB_COMMENT": tc.input,
				"INPUT_GITHUB_TOKEN":   tc.token,
				"GITHUB_API_URL":       srv.URL,
				"PR_NUMBER":            tc.pr,
			}
			if tc.server != noPush {
				env["INPUT_PUSH_URL"] = srv.URL
			}
			res := runActionReviewStep(t, binPath, script, env)
			if res.exitCode != 0 {
				t.Fatalf("exit %d (stderr: %s)", res.exitCode, res.stderr)
			}
			if comments != tc.wantComments {
				t.Errorf("posted %d comments, want %d", comments, tc.wantComments)
			}
			lines := strings.Count(res.stdout, "Pull request comment skipped: ")
			if tc.wantSkipped == "" && lines != 0 {
				t.Errorf("unexpected skip line:\n%s", res.stdout)
			}
			if tc.wantSkipped != "" && (lines != 1 || !strings.Contains(res.stdout, tc.wantSkipped)) {
				t.Errorf("want one skip line with %q, got:\n%s", tc.wantSkipped, res.stdout)
			}
		})
	}

	for _, value := range []string{"", "yes", "True"} {
		res := runActionReviewStep(t, binPath, script, map[string]string{
			"INPUT_PLANS":          "testdata/prod-eu-west-1.json",
			"INPUT_GITHUB_COMMENT": value,
		})
		if res.exitCode != 1 || !strings.Contains(res.stdout, "::error::Invalid github-comment input '"+value+"'") {
			t.Errorf("github-comment %q: exit %d, stdout: %s", value, res.exitCode, res.stdout)
		}
		if _, err := os.Stat(res.jsonPath); err == nil {
			t.Errorf("github-comment %q: must fail before rendering", value)
		}
	}
}

func TestCompositeActionPlansInput(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	script := loadActionReviewScript(t)
	for _, line := range strings.Split(script, "\n") {
		code, _, _ := strings.Cut(line, "#")
		if strings.Contains(code, "globstar") {
			t.Fatalf("action.yml review script must not rely on Bash 4 globstar (macOS ships Bash 3.2): %s", strings.TrimSpace(line))
		}
	}
	binPath := buildTestBinary(t)

	cases := []struct {
		name      string
		files     []string
		plans     string
		want      map[string]string // project name -> file
		wantError string
	}{
		{
			name:  "single line of paths and globs",
			files: []string{"eu.json", "out/a.json", "out/b.json"},
			plans: "eu.json  out/*.json",
			want:  map[string]string{"eu": "eu.json", "a": "out/a.json", "b": "out/b.json"},
		},
		{
			name:  "single line in a block scalar",
			files: []string{"eu.json", "us.json"},
			plans: "eu.json us.json\n",
			want:  map[string]string{"eu": "eu.json", "us": "us.json"},
		},
		{
			name:  "single line that names a file with spaces",
			files: []string{"my plans/prod eu.json"},
			plans: "my plans/prod eu.json",
			want:  map[string]string{"prod eu": "my plans/prod eu.json"},
		},
		{
			name:  "single line of named plans",
			files: []string{"eu/plan.json", "us/plan.json"},
			plans: "eu=eu/plan.json us=us/plan.json",
			want:  map[string]string{"eu": "eu/plan.json", "us": "us/plan.json"},
		},
		{
			name:  "every line of a multi-line value",
			files: []string{"my plans/prod eu.json", "my plans/prod us.json", "eu/plan.json", "us/plan.json", "deep/x/y/z.json"},
			plans: "\nmy plans/*.json\n\n  \nprod eu 2=eu/plan.json\nus=us/*.json\ndeep/**/*.json\n",
			want: map[string]string{
				"prod eu": "my plans/prod eu.json", "prod us": "my plans/prod us.json",
				"prod eu 2": "eu/plan.json", "us": "us/plan.json", "z": "deep/x/y/z.json",
			},
		},
		{
			name:  "recursive ** patterns without bash globstar",
			files: []string{"root.json", "deep/top.json", "deep/x/y/z.json", "my plans/sub dir/prod eu.json", "a/b/c/d.json"},
			plans: "**/*.json\n",
			want: map[string]string{
				"root": "root.json", "top": "deep/top.json", "z": "deep/x/y/z.json",
				"prod eu": "my plans/sub dir/prod eu.json", "d": "a/b/c/d.json",
			},
		},
		{
			name:  "nested and repeated ** with spaces",
			files: []string{"my plans/a/mid/b/leaf.json", "my plans/mid/leaf2.json"},
			plans: "my plans/**/**/mid/**/*.json\n",
			want: map[string]string{
				"leaf": "my plans/a/mid/b/leaf.json", "leaf2": "my plans/mid/leaf2.json",
			},
		},
		{
			name:  "file names with glob characters are not expanded again",
			files: []string{"out/*.json", "out/a b?.json", "out/[ab].json", "other/x.json"},
			plans: "out/*.json\nother/x.json",
			want: map[string]string{
				"*": "out/*.json", "a b?": "out/a b?.json", "[ab]": "out/[ab].json", "x": "other/x.json",
			},
		},
		{
			name:  "a file name that does not match itself as a glob",
			files: []string{"plan[1].json", "plan1.json"},
			plans: "plan[1].json",
			want:  map[string]string{"plan[1]": "plan[1].json", "plan1": "plan1.json"},
		},
		{
			name:  "a directory with an equals sign is a path",
			files: []string{"env=prod/eu.json", "env=dev/us.json"},
			plans: "env=prod/eu.json\nenv=dev/*.json",
			want:  map[string]string{"eu": "env=prod/eu.json", "us": "env=dev/us.json"},
		},
		{
			name:  "a glob over directories with an equals sign is a path",
			files: []string{"env=prod/eu.json", "env=dev/us.json"},
			plans: "env=*/*.json",
			want:  map[string]string{"eu": "env=prod/eu.json", "us": "env=dev/us.json"},
		},
		{
			name:  "a named plan in a directory with an equals sign",
			files: []string{"env=prod/plan.json", "env=dev/plan.json"},
			plans: "prod=env=prod/plan.json\ndev=env=dev/plan.json",
			want:  map[string]string{"prod": "env=prod/plan.json", "dev": "env=dev/plan.json"},
		},
		{
			name:  "./ marks a path",
			files: []string{"eu=out/a.json", "out/a.json"},
			plans: "./eu=out/a.json",
			want:  map[string]string{"a": "./eu=out/a.json"},
		},
		{
			name:  "a file name that looks like a flag",
			files: []string{"-out.json"},
			plans: "*.json",
			want:  map[string]string{"-out": "-out.json"},
		},
		{
			name:      "a later line that matches nothing",
			files:     []string{"eu.json"},
			plans:     "eu.json\nus/*.json",
			wantError: "Plan pattern 'us/*.json' matched no files.",
		},
		{
			name:      "a path that does not exist",
			files:     []string{"eu.json"},
			plans:     "eu.json us.json",
			wantError: "Plan pattern 'us.json' matched no files.",
		},
		{
			name:      "a named plan that matches nothing",
			files:     []string{"eu.json"},
			plans:     "us=us/*.json",
			wantError: "Plan pattern 'us=us/*.json' matched no files.",
		},
		{
			name:      "a named glob that matches two files",
			files:     []string{"out/a.json", "out/b.json"},
			plans:     "prod=out/*.json",
			wantError: "Plan entry 'prod=out/*.json' must match exactly one file, but matched 2.",
		},
		{
			name:      "blank",
			plans:     " \n\n",
			wantError: "The plans input is empty.",
		},
		{
			name:      "a file cannot take over a list of paths",
			files:     []string{"eu/plan.json", "us/plan.json", "eu/plan.json us/plan.json"},
			plans:     "eu/plan.json us/plan.json",
			wantError: "is ambiguous",
		},
		{
			name:      "a directory cannot take over a named plan",
			files:     []string{"out/a.json", "eu=out/a.json"},
			plans:     "eu=out/a.json",
			wantError: "is ambiguous",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			workspace := t.TempDir()
			for _, name := range tc.files {
				// The version records which file a project was loaded from.
				plan, err := json.Marshal(map[string]any{
					"format_version": "1.2", "terraform_version": name, "resource_changes": []any{},
				})
				if err != nil {
					t.Fatal(err)
				}
				pth := filepath.Join(workspace, name)
				if err := os.MkdirAll(filepath.Dir(pth), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(pth, plan, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res := runActionReviewStepIn(t, workspace, binPath, script, map[string]string{"INPUT_PLANS": tc.plans})
			if tc.wantError != "" {
				if res.exitCode != 1 || !strings.Contains(res.stdout, "::error::") || !strings.Contains(res.stdout, tc.wantError) {
					t.Fatalf("exit %d, want 1 with %q\nstdout: %s\nstderr: %s", res.exitCode, tc.wantError, res.stdout, res.stderr)
				}
				if _, err := os.Stat(res.jsonPath); err == nil {
					t.Error("must fail before rendering")
				}
				return
			}
			if res.exitCode != 0 {
				t.Fatalf("exit %d\nstdout: %s\nstderr: %s", res.exitCode, res.stdout, res.stderr)
			}
			raw, err := os.ReadFile(res.jsonPath)
			if err != nil {
				t.Fatal(err)
			}
			b, err := bundle.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			for _, p := range b.Projects {
				got[p.Name] = p.TerraformVersion
			}
			want := map[string]string{}
			for name, file := range tc.want {
				want[name] = strings.TrimPrefix(file, "./")
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("reviewed %v, want %v", got, want)
			}
		})
	}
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

	t.Run("commit SHA ref ignores preinstalled lutine on PATH and builds from source", func(t *testing.T) {
		serveTampered = false
		fakeDir := t.TempDir()
		fakeBin := filepath.Join(fakeDir, "lutine")
		if err := os.WriteFile(fakeBin, []byte("#!/usr/bin/env bash\necho 'lutine 0.0.1'\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		code, outputs, stdout, stderr := runActionDetectStep(t, script, map[string]string{
			"ACTION_REF": "d6366ac0123456789abcdef0123456789abcdef0",
			"PATH":       fakeDir + ":" + os.Getenv("PATH"),
		})
		if code != 0 {
			t.Fatalf("detect exited %d (stderr: %s)", code, stderr)
		}
		if outputs["need_build"] != "true" || outputs["bin"] != "" {
			t.Fatalf("SHA pin must build from source and ignore PATH binary, got %+v (stdout=%s)", outputs, stdout)
		}
	})

	t.Run("version pin ignores older preinstalled lutine on PATH and downloads verified release", func(t *testing.T) {
		serveTampered = false
		fakeDir := t.TempDir()
		fakeBin := filepath.Join(fakeDir, "lutine")
		if err := os.WriteFile(fakeBin, []byte("#!/usr/bin/env bash\necho 'lutine 0.0.9'\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		code, outputs, stdout, stderr := runActionDetectStep(t, script, map[string]string{
			"ACTION_REF":              "d6366ac0123456789abcdef0123456789abcdef0",
			"INPUT_VERSION":           "0.1.0",
			"LUTINE_RELEASE_BASE_URL": srv.URL,
			"PATH":                    fakeDir + ":" + os.Getenv("PATH"),
		})
		if code != 0 {
			t.Fatalf("detect exited %d (stderr: %s)", code, stderr)
		}
		if outputs["need_build"] != "false" || outputs["bin"] == "" || outputs["bin"] == fakeBin {
			t.Fatalf("expected freshly downloaded binary instead of older PATH binary, got %+v (stdout=%s)", outputs, stdout)
		}
		if !strings.Contains(stdout, "Ignoring preinstalled lutine") {
			t.Errorf("expected explicit log about ignoring mismatched PATH binary, got:\n%s", stdout)
		}
	})

	t.Run("version pin reuses matching preinstalled lutine on PATH", func(t *testing.T) {
		serveTampered = false
		fakeDir := t.TempDir()
		fakeBin := filepath.Join(fakeDir, "lutine")
		if err := os.WriteFile(fakeBin, []byte("#!/usr/bin/env bash\necho 'lutine 0.1.0'\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		code, outputs, stdout, stderr := runActionDetectStep(t, script, map[string]string{
			"ACTION_REF":    "v0.1.0",
			"INPUT_VERSION": "0.1.0",
			"PATH":          fakeDir + ":" + os.Getenv("PATH"),
		})
		if code != 0 {
			t.Fatalf("detect exited %d (stderr: %s)", code, stderr)
		}
		if outputs["need_build"] != "false" || outputs["bin"] != fakeBin {
			t.Fatalf("expected matching PATH binary %q to be reused, got %+v (stdout=%s)", fakeBin, outputs, stdout)
		}
	})
}
