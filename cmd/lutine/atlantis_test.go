package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/lutine-dev/lutine/pkg/scrub"
)

// atlantisSteps returns the scripts of examples/atlantis/repos-server.yaml: the optional policy
// step, which is commented out there, and the apply step.
func atlantisSteps(t *testing.T) (policy, apply string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "atlantis", "repos-server.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(raw), "\n")
	inside := false
	for i, line := range lines {
		text, comment := strings.CutPrefix(line, "        # ")
		inside = comment && (text == "- run: |" || inside && strings.HasPrefix(text, "    "))
		if inside {
			lines[i] = "        " + text
		}
	}
	type stage struct{ Steps []any }
	var doc struct {
		Workflows map[string]struct{ Plan, Apply stage }
	}
	if err := yaml.Unmarshal([]byte(strings.Join(lines, "\n")), &doc); err != nil {
		t.Fatal(err)
	}
	find := func(s stage, text string) string {
		for _, step := range s.Steps {
			if m, ok := step.(map[string]any); ok {
				if run, _ := m["run"].(string); strings.Contains(run, text) {
					return run
				}
			}
		}
		t.Fatalf("no step with %q", text)
		return ""
	}
	w := doc.Workflows["lutine-server"]
	return find(w.Plan, "lutine report-policy"), find(w.Apply, "lutine verify")
}

// atlantisServer stands in for Lutine Server. Requests to a path in meet wait until that many
// have arrived, so that jobs overlap for certain.
type atlantisServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests []map[string]any
	verify   int // the status of the answer to verify
	allowed  bool
}

func (s *atlantisServer) snapshot() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]map[string]any, len(s.requests))
	copy(out, s.requests)
	return out
}

func newAtlantisServer(t *testing.T, meet map[string]int) *atlantisServer {
	s := &atlantisServer{verify: 200, allowed: true}
	arrived := map[string]*sync.WaitGroup{}
	for path, n := range meet {
		arrived[path] = &sync.WaitGroup{}
		arrived[path].Add(n)
	}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		path := strings.TrimPrefix(r.URL.Path, "/api/v1/")
		body["path"] = path
		s.mu.Lock()
		s.requests = append(s.requests, body)
		s.mu.Unlock()
		if wg := arrived[path]; wg != nil {
			wg.Done()
			wg.Wait()
		}
		w.Header().Set("Content-Type", "application/json")
		if path == "verify" {
			w.WriteHeader(s.verify)
			_ = json.NewEncoder(w).Encode(map[string]any{"allowed": s.allowed, "reasons": []string{"no approval"}})
			return
		}
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(s.Close)
	return s
}

type atlantisJob struct {
	*exec.Cmd
	project, hash, log string // log lists the plans that tofu applied
	out                strings.Builder
}

// atlantisJobs prepares script for each project, all with the same temporary directory.
func atlantisJobs(t *testing.T, script string, srv *atlantisServer, env []string, projects ...string) (tmp string, jobs []*atlantisJob) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed")
	}
	bin := filepath.Dir(buildTestBinary(t))
	for name, body := range map[string]string{
		"tofu": `case "$1" in
version) echo '{"terraform_version": "1.13.11"}' ;;
show) cat "$3"; exit "${SHOW_EXIT:-0}" ;;
apply) cat "${@: -1}" >> "$APPLY_LOG"; sleep "${APPLY_SLEEP:-0}"; exit "${APPLY_EXIT:-0}" ;;
esac`,
		// Denies every plan, and says which one it saw.
		"conftest": `printf '[{"filename":"plan.json","failures":[{"msg":"saw %s"}]}]' "$(grep -o 'app-[a-z]*' "${@: -1}" | head -1)"; exit 1`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tmp = t.TempDir()
	for _, project := range projects {
		work := t.TempDir()
		plan := filepath.Join(work, "plan.tfplan")
		if err := os.WriteFile(plan, fmt.Appendf(nil, `{"format_version":"1.2","terraform_version":"1.13.11","resource_changes":[{
			"address":"nomad_job.web","type":"nomad_job","name":"web","change":{"actions":["update"],"before":{"image":"old"},"after":{"image":"app-%s"}}}]}`, project), 0o600); err != nil {
			t.Fatal(err)
		}
		art, err := loadSinglePlanArtifact(plan, project, "", "", false, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		job := &atlantisJob{Cmd: exec.Command("bash", "-c", script), project: project, hash: scrub.ProjectChangesHash(art), log: filepath.Join(work, "applied")}
		job.Dir, job.Stdout, job.Stderr = work, &job.out, &job.out
		job.Env = append([]string{"PATH=" + bin + ":" + os.Getenv("PATH"), "HOME=" + work, "TMPDIR=" + tmp, "PLANFILE=" + plan,
			"PROJECT_NAME=" + project, "LUTINE_SERVER_URL=" + srv.URL, "LUTINE_TOKEN=t", "BASE_REPO_OWNER=acme", "BASE_REPO_NAME=infra",
			"PULL_NUM=7", "HEAD_COMMIT=abc", "USER_NAME=robin", "APPLY_LOG=" + job.log}, env...)
		jobs = append(jobs, job)
	}
	return tmp, jobs
}

func (j *atlantisJob) finish(t *testing.T, want int) {
	t.Helper()
	err := j.Wait()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	if got := j.ProcessState.ExitCode(); got != want {
		t.Errorf("%s: exit code %d, want %d\n%s", j.project, got, want, j.out.String())
	}
}

func (j *atlantisJob) applied() string {
	raw, _ := os.ReadFile(j.log)
	return string(raw)
}

func wantEmpty(t *testing.T, tmp string) {
	t.Helper()
	if left, err := os.ReadDir(tmp); err != nil || len(left) != 0 {
		t.Errorf("left behind in the temporary directory: %v, %v", left, err)
	}
}

func TestAtlantisJobsDoNotShareFiles(t *testing.T) {
	policy, apply := atlantisSteps(t)
	t.Run("apply", func(t *testing.T) {
		t.Parallel()
		srv := newAtlantisServer(t, map[string]int{"verify": 2})
		tmp, jobs := atlantisJobs(t, apply, srv, nil, "eu", "us")
		for _, j := range jobs {
			if err := j.Start(); err != nil {
				t.Fatal(err)
			}
		}
		for _, j := range jobs {
			j.finish(t, 0)
			if got := j.applied(); !strings.Contains(got, "app-"+j.project) {
				t.Errorf("%s applied %q", j.project, got)
			}
			seen := map[string]int{}
			for _, r := range srv.snapshot() {
				if r["project"] == j.project {
					seen[fmt.Sprint(r["path"])]++
					if r["changes_hash"] != j.hash {
						t.Errorf("%s: %s is about another plan", j.project, r["path"])
					}
				}
			}
			if seen["verify"] != 1 || seen["apply-events"] < 2 {
				t.Errorf("%s: requests %v", j.project, seen)
			}
		}
		wantEmpty(t, tmp)
	})
	t.Run("policy", func(t *testing.T) {
		t.Parallel()
		srv := newAtlantisServer(t, nil)
		tmp, jobs := atlantisJobs(t, policy, srv, nil, "eu", "us", "ap", "sa")
		for _, j := range jobs {
			if err := j.Start(); err != nil {
				t.Fatal(err)
			}
		}
		for _, j := range jobs {
			_ = j.Wait() // whether a denial fails the step is up to report-policy
		}
		for _, j := range jobs {
			found := false
			for _, r := range srv.snapshot() {
				if r["project"] == j.project {
					found = true
					if raw, _ := json.Marshal(r["findings"]); r["changes_hash"] != j.hash || !strings.Contains(string(raw), "saw app-"+j.project) {
						t.Errorf("%s reported on another plan: %v", j.project, r)
					}
				}
			}
			if !found {
				t.Errorf("%s reported nothing:\n%s", j.project, j.out.String())
			}
		}
		wantEmpty(t, tmp)
	})
}

func TestAtlantisExamplesLockOverridesAndConfig(t *testing.T) {
	for _, name := range []string{"repos.yaml", "repos-server.yaml"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "atlantis", name))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Repos []struct {
				AllowedOverrides []string `yaml:"allowed_overrides"`
			} `yaml:"repos"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(doc.Repos) == 0 {
			t.Fatalf("%s: expected at least one repo rule", name)
		}
		for _, r := range doc.Repos {
			if len(r.AllowedOverrides) != 0 {
				t.Errorf("%s: allowed_overrides must be empty, got %v", name, r.AllowedOverrides)
			}
		}
		if name == "repos.yaml" && !strings.Contains(string(raw), "--config /etc/atlantis/.lutine.yaml") {
			t.Errorf("%s: expected external --config path outside PR checkout", name)
		}
	}
}

func TestAtlantisApplyEndsWithTheRightExitCode(t *testing.T) {
	_, apply := atlantisSteps(t)
	for name, c := range map[string]struct {
		verify      int
		allowed     bool
		env         []string
		exit        int
		applied     bool
		status      string // of the last event
		wantSummary string
	}{
		"blocked":           {200, false, nil, 2, false, "refused", "no approval"},
		"server error":      {500, false, nil, 1, false, "", ""},
		"unreadable plan":   {200, true, []string{"SHOW_EXIT=4"}, 4, false, "", ""},
		"apply fails":       {200, true, []string{"APPLY_EXIT=3"}, 3, true, "failed_clean", ""},
		"apply is canceled": {200, true, []string{"APPLY_SLEEP=2"}, 143, true, "succeeded", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := newAtlantisServer(t, nil)
			srv.verify, srv.allowed = c.verify, c.allowed
			tmp, jobs := atlantisJobs(t, apply, srv, c.env, "eu")
			j := jobs[0]
			if err := j.Start(); err != nil {
				t.Fatal(err)
			}
			if c.exit == 143 {
				for deadline := time.Now().Add(30 * time.Second); j.applied() == "" && time.Now().Before(deadline); {
					time.Sleep(20 * time.Millisecond)
				}
				if err := j.Process.Signal(syscall.SIGTERM); err != nil {
					t.Fatal(err)
				}
			}
			j.finish(t, c.exit)
			if got := j.applied() != ""; got != c.applied {
				t.Errorf("applied: %t", got)
			}
			status := ""
			summary := ""
			for _, r := range srv.snapshot() {
				if r["path"] == "apply-events" {
					status = fmt.Sprint(r["status"])
					summary = fmt.Sprint(r["summary"])
				}
			}
			if status != c.status {
				t.Errorf("last event %q, want %q\n%s", status, c.status, j.out.String())
			}
			if c.wantSummary != "" && !strings.Contains(summary, c.wantSummary) {
				t.Errorf("refusal summary %q does not contain %q", summary, c.wantSummary)
			}
			wantEmpty(t, tmp)
		})
	}
}
