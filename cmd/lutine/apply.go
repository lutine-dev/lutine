package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lutine-dev/lutine/internal/github"
	"github.com/lutine-dev/lutine/pkg/scrub"
)

const (
	maxApplyLineBytes        = 8 << 20
	maxApplyDiagsCaptured    = 200
	applyReportHTTPTimeout   = 10 * time.Second
	applyStartHTTPTimeout    = 3 * time.Second
	applyProgressHTTPTimeout = 5 * time.Second
	applyProgressMaxBackoff  = 30 * time.Second
	applyFinalRetryAttempts  = 3
)

// Overridable in unit tests for fast deterministic retry/backoff tests.
var (
	applyProgressInitialBackoff = 2 * time.Second
	applyFinalRetryBaseDelay    = 500 * time.Millisecond
)

func generateAttemptID() string {
	buf := make([]byte, 12)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func validApplyStatus(s string) bool {
	switch s {
	case "started", "succeeded", "failed_partial", "failed_clean", "refused", "interrupted":
		return true
	default:
		return false
	}
}

type applyStreamState struct {
	mu               sync.Mutex
	terraformVersion string
	completed        []github.AppliedResource
	completedIndex   map[string]int
	errored          []github.AppliedResource
	erroredIndex     map[string]int
	diagnostics      []github.ApplyDiagnostic
	sawErrorDiag     bool
	sawChangeSummary bool
	sawJSONEvent     bool
	summaryAdd       int
	summaryChange    int
	summaryRemove    int
	summaryImport    int
}

func newApplyStreamState() *applyStreamState {
	return &applyStreamState{
		completedIndex: map[string]int{},
		erroredIndex:   map[string]int{},
	}
}

type tfJSONMessage struct {
	Level     string `json:"@level"`
	Message   string `json:"@message"`
	Type      string `json:"type"`
	Terraform string `json:"terraform"`
	Tofu      string `json:"tofu"`
	Hook      *struct {
		Resource *struct {
			Addr         string `json:"addr"`
			ResourceType string `json:"resource_type"`
		} `json:"resource"`
		Action         string  `json:"action"`
		ElapsedSeconds float64 `json:"elapsed_seconds"`
	} `json:"hook"`
	Changes *struct {
		Add       int    `json:"add"`
		Change    int    `json:"change"`
		Remove    int    `json:"remove"`
		Import    int    `json:"import"`
		Operation string `json:"operation"`
	} `json:"changes"`
	Diagnostic *struct {
		Severity string `json:"severity"`
		Summary  string `json:"summary"`
		Detail   string `json:"detail"`
		Address  string `json:"address"`
	} `json:"diagnostic"`
}

type streamLineResult struct {
	progressLine string
	shouldFlush  bool
	urgentFlush  bool
}

func (s *applyStreamState) handleStdoutLine(rawLine []byte) streamLineResult {
	trimmed := bytes.TrimSpace(rawLine)
	if len(trimmed) == 0 {
		return streamLineResult{}
	}

	var msg tfJSONMessage
	if trimmed[0] == '{' && json.Unmarshal(trimmed, &msg) == nil && msg.Type != "" {
		s.mu.Lock()
		s.sawJSONEvent = true
		s.mu.Unlock()
		switch msg.Type {
		case "version":
			v := strings.TrimSpace(msg.Terraform)
			if v == "" {
				v = strings.TrimSpace(msg.Tofu)
			}
			if v != "" {
				s.mu.Lock()
				if s.terraformVersion == "" {
					s.terraformVersion = v
				}
				s.mu.Unlock()
			}
			return streamLineResult{}

		case "outputs":
			// Outputs may contain sensitive or raw values; never upload or print them.
			return streamLineResult{}

		case "apply_complete":
			if msg.Hook == nil || msg.Hook.Resource == nil || strings.TrimSpace(msg.Hook.Resource.Addr) == "" {
				return streamLineResult{}
			}
			res := github.AppliedResource{
				Address:        strings.TrimSpace(msg.Hook.Resource.Addr),
				Action:         strings.ToLower(strings.TrimSpace(msg.Hook.Action)),
				ResourceType:   strings.TrimSpace(msg.Hook.Resource.ResourceType),
				ElapsedSeconds: msg.Hook.ElapsedSeconds,
			}
			s.mu.Lock()
			if idx, ok := s.completedIndex[res.Address]; ok {
				s.completed[idx] = res
			} else {
				s.completedIndex[res.Address] = len(s.completed)
				s.completed = append(s.completed, res)
			}
			s.mu.Unlock()
			act := res.Action
			if act == "" {
				act = "apply"
			}
			return streamLineResult{
				progressLine: fmt.Sprintf("  ✓ %s %s (%.0fs)", act, res.Address, res.ElapsedSeconds),
				shouldFlush:  true,
			}

		case "apply_errored":
			if msg.Hook == nil || msg.Hook.Resource == nil || strings.TrimSpace(msg.Hook.Resource.Addr) == "" {
				return streamLineResult{}
			}
			res := github.AppliedResource{
				Address:        strings.TrimSpace(msg.Hook.Resource.Addr),
				Action:         strings.ToLower(strings.TrimSpace(msg.Hook.Action)),
				ResourceType:   strings.TrimSpace(msg.Hook.Resource.ResourceType),
				ElapsedSeconds: msg.Hook.ElapsedSeconds,
			}
			s.mu.Lock()
			if idx, ok := s.erroredIndex[res.Address]; ok {
				s.errored[idx] = res
			} else {
				s.erroredIndex[res.Address] = len(s.errored)
				s.errored = append(s.errored, res)
			}
			s.mu.Unlock()
			act := res.Action
			if act == "" {
				act = "apply"
			}
			return streamLineResult{
				progressLine: fmt.Sprintf("  ✗ %s %s failed (%.0fs)", act, res.Address, res.ElapsedSeconds),
				shouldFlush:  true,
				urgentFlush:  true,
			}

		case "diagnostic":
			if msg.Diagnostic == nil {
				return streamLineResult{}
			}
			sev := strings.ToLower(strings.TrimSpace(msg.Diagnostic.Severity))
			if sev == "" {
				sev = strings.ToLower(strings.TrimSpace(msg.Level))
			}
			if sev == "" {
				sev = "error"
			}
			sum := scrub.Text(strings.TrimSpace(msg.Diagnostic.Summary))
			det := scrub.Text(strings.TrimSpace(msg.Diagnostic.Detail))
			addr := strings.TrimSpace(msg.Diagnostic.Address)
			diag := github.ApplyDiagnostic{
				Severity: sev,
				Summary:  sum,
				Detail:   det,
				Address:  addr,
			}
			s.mu.Lock()
			if sev == "error" {
				s.sawErrorDiag = true
			}
			if len(s.diagnostics) < maxApplyDiagsCaptured {
				s.diagnostics = append(s.diagnostics, diag)
			}
			s.mu.Unlock()
			line := fmt.Sprintf("  ! [%s] %s", sev, sum)
			if addr != "" {
				line += fmt.Sprintf(" (%s)", addr)
			}
			return streamLineResult{
				progressLine: line,
				shouldFlush:  sev == "error",
				urgentFlush:  sev == "error",
			}

		case "change_summary":
			if msg.Changes != nil {
				s.mu.Lock()
				s.sawChangeSummary = true
				s.summaryAdd = msg.Changes.Add
				s.summaryChange = msg.Changes.Change
				s.summaryRemove = msg.Changes.Remove
				s.summaryImport = msg.Changes.Import
				s.mu.Unlock()
			}
			return streamLineResult{}

		default:
			// Ignore noisy planned_change / apply_start / apply_progress / refresh_start lines
			// so Atlantis comments stay concise and never leak raw values.
			return streamLineResult{}
		}
	}

	// Non-JSON line (for example, provider/wrapper crash message): scrub before echoing.
	cleaned := scrub.Text(string(trimmed))
	if cleaned == "" {
		return streamLineResult{}
	}
	return streamLineResult{progressLine: "  " + cleaned}
}

func (s *applyStreamState) handleStderrLine(rawLine []byte) string {
	trimmed := strings.TrimSpace(string(rawLine))
	if trimmed == "" {
		return ""
	}
	cleaned := scrub.Text(trimmed)
	s.mu.Lock()
	if len(s.diagnostics) < maxApplyDiagsCaptured {
		s.diagnostics = append(s.diagnostics, github.ApplyDiagnostic{
			Severity: "error",
			Summary:  cleaned,
		})
	}
	s.mu.Unlock()
	return cleaned
}

func (s *applyStreamState) snapshot() (
	tfVersion string,
	completed []github.AppliedResource,
	errored []github.AppliedResource,
	diags []github.ApplyDiagnostic,
	sawErrorDiag bool,
	sawChangeSummary bool,
	sawJSONEvent bool,
	noChanges bool,
) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tfVersion = s.terraformVersion
	completed = append([]github.AppliedResource(nil), s.completed...)
	errored = append([]github.AppliedResource(nil), s.errored...)
	diags = append([]github.ApplyDiagnostic(nil), s.diagnostics...)
	sawErrorDiag = s.sawErrorDiag
	sawChangeSummary = s.sawChangeSummary
	sawJSONEvent = s.sawJSONEvent
	// Only report no_changes when positive structured change_summary evidence confirms 0 changes.
	// An apply run without -json (zero parsed JSON events) has unknown live impact, NOT no_changes.
	noChanges = len(completed) == 0 && s.sawChangeSummary &&
		s.summaryAdd == 0 && s.summaryChange == 0 && s.summaryRemove == 0 && s.summaryImport == 0
	return
}

func (s *applyStreamState) buildSummary(status string) string {
	_, completed, errored, diags, _, _, sawJSONEvent, noChanges := s.snapshot()
	switch status {
	case "succeeded":
		if noChanges {
			return "apply succeeded (no resource changes)"
		}
		if !sawJSONEvent && len(completed) == 0 {
			return "apply exited 0 with no structured -json events observed (applied changes unknown)"
		}
		return fmt.Sprintf("apply succeeded (%d resource(s) completed)", len(completed))
	case "failed_partial":
		base := fmt.Sprintf("partial apply failed after %d completed resource(s)", len(completed))
		if len(errored) > 0 {
			base += fmt.Sprintf(" (%d errored)", len(errored))
		}
		if hint := firstErrorDiagnostic(diags); hint != "" {
			return hint + " — " + base
		}
		return base
	case "failed_clean":
		if hint := firstErrorDiagnostic(diags); hint != "" {
			return hint + " (0 resources completed)"
		}
		return "apply failed with 0 resources completed"
	case "interrupted":
		if len(completed) > 0 {
			return fmt.Sprintf("apply interrupted after %d completed resource(s)", len(completed))
		}
		return "apply interrupted before completion"
	default:
		return status
	}
}

func firstErrorDiagnostic(diags []github.ApplyDiagnostic) string {
	for _, d := range diags {
		if d.Severity == "error" && d.Summary != "" {
			return d.Summary
		}
	}
	for _, d := range diags {
		if d.Summary != "" {
			return d.Summary
		}
	}
	return ""
}

func readLines(r io.Reader, handle func([]byte)) error {
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			if len(line) > maxApplyLineBytes {
				line = line[:maxApplyLineBytes]
			}
			handle(line)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func runReportApply(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("report-apply", flag.ContinueOnError)
	fs.SetOutput(stderr)

	serverURL := fs.String("server", "", "Lutine review server base URL (default: LUTINE_SERVER_URL env)")
	allowInsecureHTTP := fs.Bool("allow-insecure-http", false, "Allow plain http:// for non-loopback --server URLs (or set LUTINE_ALLOW_INSECURE_HTTP=1)")
	token := fs.String("token", "", "Static bearer token for server auth (default: LUTINE_TOKEN env)")
	useOIDC := fs.Bool("oidc", false, "Authenticate via GitHub Actions OIDC")
	oidcAudience := fs.String("oidc-audience", "", "OIDC token audience (defaults to --server)")
	repo := fs.String("repo", "", "Repository name (owner/name)")
	prNum := fs.Int("pr", 0, "Pull request number")
	project := fs.String("project", "", "Project name (required)")
	commitSHA := fs.String("commit", "", "Commit SHA")
	actor := fs.String("actor", "", "Operator or actor triggering the apply (e.g. USER_NAME or GITHUB_ACTOR)")
	runner := fs.String("runner", "", "Runner name (atlantis, github-actions, etc.)")
	attemptIDFlag := fs.String("attempt-id", "", "Optional apply attempt ID (generated automatically if empty)")
	planPath := fs.String("plan", "", "Optional raw plan JSON or scrubbed-plan.v1 artifact to bind plan_digest/changes_hash/terraform_version")
	planDigestFlag := fs.String("plan-digest", "", "Optional keyed plan_digest override")
	changesHashFlag := fs.String("changes-hash", "", "Optional project changes_hash override")
	tfVersionFlag := fs.String("terraform-version", "", "Optional OpenTofu/Terraform version override")
	planDigestKeyFile := fs.String("plan-digest-key-file", "", "Path to key file (>=16 bytes) for keyed HMAC-SHA256 plan_digest (or set LUTINE_PLAN_DIGEST_KEY)")
	region := fs.String("region", "", "Optional region override when binding --plan")
	environment := fs.String("env", "", "Optional environment override when binding --plan")
	paranoid := fs.Bool("paranoid", false, "Use paranoid mode when computing --plan changes_hash")
	statusFlag := fs.String("status", "", "Explicit single-event status (started|succeeded|failed_partial|failed_clean|refused|interrupted) without streaming")
	summaryFlag := fs.String("summary", "", "Optional summary message (scrubbed before upload)")
	exitCodeFlag := fs.Int("exit-code", 0, "Optional apply exit code hint (used in pipe mode or explicit --status mode)")
	flushInterval := fs.Duration("flush-interval", 2*time.Second, "Minimum interval between intermediate streaming updates to the server")
	quiet := fs.Bool("quiet", false, "Suppress concise human-readable progress output on stdout")
	format := fs.String("format", "text", "Output format for explicit --status mode: text or json")

	if err := fs.Parse(args); err != nil {
		return err
	}

	exitCodeExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "exit-code" {
			exitCodeExplicit = true
		}
	})

	srv, err := resolveServerURL(*serverURL, *allowInsecureHTTP)
	if err != nil {
		return err
	}
	if *prNum <= 0 && !*useOIDC {
		return fmt.Errorf("--pr > 0 is required (or use --oidc on a pull_request workflow)")
	}
	proj := strings.TrimSpace(*project)
	if proj == "" {
		return fmt.Errorf("--project is required")
	}

	cmdArgs := fs.Args()
	explicitStatus := strings.ToLower(strings.TrimSpace(*statusFlag))
	if explicitStatus != "" && len(cmdArgs) > 0 {
		return fmt.Errorf("--status cannot be combined with a wrapped command")
	}
	if explicitStatus != "" && !validApplyStatus(explicitStatus) {
		return fmt.Errorf("invalid --status %q (expected started, succeeded, failed_partial, failed_clean, refused, or interrupted)", explicitStatus)
	}

	planDigest := strings.TrimSpace(*planDigestFlag)
	changesHash := strings.TrimSpace(*changesHashFlag)
	tfVersion := strings.TrimSpace(*tfVersionFlag)
	if strings.TrimSpace(*planPath) != "" {
		if *planPath == "-" && len(cmdArgs) == 0 && explicitStatus == "" {
			return fmt.Errorf("--plan '-' cannot read stdin when stdin is also used for apply JSON stream")
		}
		planDigestKey, err := loadPlanDigestKey(*planDigestKeyFile)
		if err != nil {
			return err
		}
		art, err := loadSinglePlanArtifact(*planPath, proj, *region, *environment, *paranoid, planDigestKey, stdin)
		if err != nil {
			return err
		}
		if changesHash == "" {
			changesHash = scrub.ProjectChangesHash(art)
		}
		if planDigest == "" {
			planDigest = art.PlanDigest
		}
		if tfVersion == "" {
			tfVersion = strings.TrimSpace(art.Plan.TerraformVersion)
		}
	}

	attemptID := strings.TrimSpace(*attemptIDFlag)
	if attemptID == "" {
		attemptID = generateAttemptID()
	}

	authCtx, cancelAuth := context.WithTimeout(context.Background(), 20*time.Second)
	bearer, authType, err := resolveServerAuth(authCtx, srv, *token, *useOIDC, *oidcAudience)
	cancelAuth()
	if err != nil {
		return err
	}

	baseOpts := github.ReportApplyOptions{
		ServerURL:        srv,
		BearerToken:      bearer,
		AuthType:         authType,
		Repo:             strings.TrimSpace(*repo),
		PRNumber:         *prNum,
		Project:          proj,
		AttemptID:        attemptID,
		CommitSHA:        strings.TrimSpace(*commitSHA),
		PlanDigest:       planDigest,
		ChangesHash:      changesHash,
		TerraformVersion: tfVersion,
		Actor:            strings.TrimSpace(*actor),
		Runner:           strings.TrimSpace(*runner),
	}

	// Mode 1: Explicit single-event reporting (e.g. --status refused).
	if explicitStatus != "" {
		now := time.Now().UTC()
		opts := baseOpts
		opts.Status = explicitStatus
		opts.Summary = scrub.Text(strings.TrimSpace(*summaryFlag))
		opts.StartedAt = &now
		if explicitStatus != "started" {
			opts.FinishedAt = &now
		}
		if exitCodeExplicit {
			ec := *exitCodeFlag
			opts.ExitCode = &ec
		}
		ctx, cancel := context.WithTimeout(context.Background(), applyReportHTTPTimeout)
		res, err := github.ReportApply(ctx, opts)
		cancel()
		if err != nil {
			return err
		}
		if strings.ToLower(strings.TrimSpace(*format)) == "json" {
			raw, _ := json.MarshalIndent(res, "", "  ")
			_, _ = io.WriteString(stdout, string(raw)+"\n")
		} else if !*quiet {
			fmt.Fprintf(stdout, "Lutine apply %s recorded: %s (attempt %s)\n", res.Status, proj, shortAttempt(attemptID))
		}
		if exitCodeExplicit && *exitCodeFlag != 0 {
			return &exitError{code: *exitCodeFlag}
		}
		return nil
	}

	// Streaming wrap or pipe mode.
	startedAt := time.Now().UTC()
	state := newApplyStreamState()

	var outMu sync.Mutex
	printOut := func(line string) {
		if *quiet || line == "" {
			return
		}
		outMu.Lock()
		fmt.Fprintln(stdout, line)
		outMu.Unlock()
	}

	buildOpts := func(status string, finishedAt *time.Time, exitCode *int, customSummary string) github.ReportApplyOptions {
		streamTF, completed, errored, diags, _, _, _, noChanges := state.snapshot()
		opts := baseOpts
		if opts.TerraformVersion == "" {
			opts.TerraformVersion = streamTF
		}
		opts.Status = status
		opts.CompletedResources = completed
		opts.ErroredResources = errored
		opts.Diagnostics = diags
		opts.StartedAt = &startedAt
		opts.FinishedAt = finishedAt
		opts.ExitCode = exitCode
		if status == "succeeded" {
			opts.NoChanges = noChanges
		}
		if customSummary != "" {
			opts.Summary = scrub.Text(customSummary)
		} else if status != "started" {
			opts.Summary = state.buildSummary(status)
		}
		return opts
	}

	sendEvent := func(ctx context.Context, timeout time.Duration, status string, finishedAt *time.Time, exitCode *int, customSummary string) error {
		opts := buildOpts(status, finishedAt, exitCode, customSummary)
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		_, err := github.ReportApply(reqCtx, opts)
		cancel()
		return err
	}

	// 1. Immediately report apply_started BEFORE running/reading apply output so crashes,
	// OOMs, and runner timeouts are never silent. Bound the start timeout so a hanging
	// server does not stall apply startup.
	var (
		initBackoff   time.Duration
		lastFlushInit time.Time
	)
	if err := sendEvent(context.Background(), applyStartHTTPTimeout, "started", nil, nil, strings.TrimSpace(*summaryFlag)); err != nil {
		fmt.Fprintf(stderr, "lutine report-apply warning (started): %v\n", err)
		initBackoff = applyProgressInitialBackoff
	} else {
		lastFlushInit = time.Now()
	}
	printOut(fmt.Sprintf("Lutine apply started: %s (attempt %s)", proj, shortAttempt(attemptID)))

	// 2. Run intermediate progress POSTs on a dedicated goroutine with a bounded single-slot
	// coalescing queue and exponential backoff on failures, so a slow or hanging server never
	// slows down `tofu apply` or blocks the child stdout pipe.
	progressCtx, cancelProgress := context.WithCancel(context.Background())
	progressCh := make(chan bool, 1) // bool = urgent
	progressDone := make(chan struct{})
	go func() {
		defer close(progressDone)
		lastFlush := lastFlushInit
		backoff := initBackoff
		var nextAllowed time.Time
		if backoff > 0 {
			nextAllowed = time.Now().Add(backoff)
		}
		for urgent := range progressCh {
			now := time.Now()
			if !nextAllowed.IsZero() && now.Before(nextAllowed) {
				continue
			}
			if !urgent && *flushInterval > 0 && !lastFlush.IsZero() && now.Sub(lastFlush) < *flushInterval {
				continue
			}
			if err := sendEvent(progressCtx, applyProgressHTTPTimeout, "started", nil, nil, ""); err != nil {
				if progressCtx.Err() != nil {
					return
				}
				fmt.Fprintf(stderr, "lutine report-apply warning (started): %v\n", err)
				if backoff == 0 {
					backoff = applyProgressInitialBackoff
				} else {
					backoff = min(backoff*2, applyProgressMaxBackoff)
				}
				nextAllowed = time.Now().Add(backoff)
				continue
			}
			backoff = 0
			nextAllowed = time.Time{}
			lastFlush = time.Now()
		}
	}()

	enqueueProgress := func(urgent bool) {
		select {
		case progressCh <- urgent:
		default:
			if urgent {
				// Replace a pending non-urgent notification with an urgent one without blocking.
				select {
				case <-progressCh:
				default:
				}
				select {
				case progressCh <- true:
				default:
				}
			}
		}
	}

	stopProgressWorker := func() {
		close(progressCh)
		// Allow a fast in-flight healthy progress POST a brief grace window to finish cleanly,
		// then cancel so a hanging server never delays the final status retry loop.
		select {
		case <-progressDone:
		case <-time.After(250 * time.Millisecond):
			cancelProgress()
			<-progressDone
		}
		cancelProgress()
	}

	postFinalWithRetry := func(status string, finishedAt *time.Time, exitCode *int, customSummary string) {
		var lastErr error
		delay := applyFinalRetryBaseDelay
		for attempt := 1; attempt <= applyFinalRetryAttempts; attempt++ {
			err := sendEvent(context.Background(), applyReportHTTPTimeout, status, finishedAt, exitCode, customSummary)
			if err == nil {
				return
			}
			lastErr = err
			if attempt < applyFinalRetryAttempts && delay > 0 {
				time.Sleep(delay)
				delay *= 2
			}
		}
		_, completed, errored, _, _, _, _, _ := state.snapshot()
		var addrs []string
		for _, c := range completed {
			addrs = append(addrs, c.Address)
		}
		fallback := fmt.Sprintf("LUTINE APPLY REPORT UNDELIVERED (status=%s project=%s attempt=%s completed=%d errored=%d",
			status, proj, attemptID, len(completed), len(errored))
		if len(addrs) > 0 {
			fallback += fmt.Sprintf(" live_resources=%s", strings.Join(addrs, ","))
		}
		fallback += fmt.Sprintf("): %v", lastErr)
		fmt.Fprintln(stderr, fallback)
		printOut(fallback)
	}

	// Listen for SIGINT/SIGTERM so we can report "interrupted" cleanly.
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	var (
		interrupted   bool
		interruptedMu sync.Mutex
		finalExitCode int
		runErr        error
		pipeUncertain bool
	)
	markInterrupted := func() {
		interruptedMu.Lock()
		interrupted = true
		interruptedMu.Unlock()
	}
	wasInterrupted := func() bool {
		interruptedMu.Lock()
		defer interruptedMu.Unlock()
		return interrupted
	}

	if len(cmdArgs) > 0 {
		// Mode 2: Wrap child command (`lutine report-apply ... -- tofu apply -auto-approve -json plan.tfplan`).
		cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
		isolateChildProcessGroup(cmd)
		cmd.Stdin = stdin
		cmdStdout, err := cmd.StdoutPipe()
		if err != nil {
			stopProgressWorker()
			return fmt.Errorf("stdout pipe: %w", err)
		}
		cmdStderr, err := cmd.StderrPipe()
		if err != nil {
			stopProgressWorker()
			return fmt.Errorf("stderr pipe: %w", err)
		}
		if err := cmd.Start(); err != nil {
			stopProgressWorker()
			fin := time.Now().UTC()
			ec := 127
			postFinalWithRetry("failed_clean", &fin, &ec, fmt.Sprintf("failed to start %s: %v", cmdArgs[0], err))
			return fmt.Errorf("start %s: %w", cmdArgs[0], err)
		}

		stopSig := make(chan struct{})
		go func() {
			for {
				select {
				case sig := <-sigCh:
					markInterrupted()
					signalChildProcess(cmd, sig)
				case <-stopSig:
					return
				}
			}
		}()

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = readLines(cmdStdout, func(line []byte) {
				res := state.handleStdoutLine(line)
				if res.progressLine != "" {
					printOut(res.progressLine)
				}
				if res.shouldFlush {
					enqueueProgress(res.urgentFlush)
				}
			})
		}()
		go func() {
			defer wg.Done()
			_ = readLines(cmdStderr, func(line []byte) {
				cleaned := state.handleStderrLine(line)
				if cleaned != "" {
					fmt.Fprintln(stderr, cleaned)
				}
			})
		}()

		wg.Wait()
		runErr = cmd.Wait()
		close(stopSig)

		if runErr != nil {
			var ee *exec.ExitError
			if errors.As(runErr, &ee) {
				finalExitCode = ee.ExitCode()
				if finalExitCode < 0 {
					// Killed by signal.
					markInterrupted()
					finalExitCode = 130
				}
			} else {
				finalExitCode = 1
			}
		}
	} else {
		// Mode 3: Pipe NDJSON from stdin (`tofu apply -json plan.tfplan | lutine report-apply ...`).
		stopSig := make(chan struct{})
		go func() {
			select {
			case <-sigCh:
				markInterrupted()
			case <-stopSig:
			}
		}()
		readErr := readLines(stdin, func(line []byte) {
			res := state.handleStdoutLine(line)
			if res.progressLine != "" {
				printOut(res.progressLine)
			}
			if res.shouldFlush {
				enqueueProgress(res.urgentFlush)
			}
		})
		close(stopSig)
		if readErr != nil {
			state.handleStderrLine([]byte(readErr.Error()))
			finalExitCode = 1
		}
		if exitCodeExplicit {
			finalExitCode = *exitCodeFlag
		} else {
			_, _, errored, _, sawErrDiag, sawChangeSummary, _, _ := state.snapshot()
			if len(errored) > 0 || sawErrDiag {
				finalExitCode = 1
			} else if !sawChangeSummary && !wasInterrupted() && finalExitCode == 0 {
				// Pipe hit EOF without explicit --exit-code and without positive terminal
				// change_summary evidence (e.g. blank stream or producer died mid-apply).
				pipeUncertain = true
				finalExitCode = 1
			}
		}
	}

	stopProgressWorker()

	_, completed, errored, _, _, _, _, _ := state.snapshot()
	finalSummary := strings.TrimSpace(*summaryFlag)
	var finalStatus string
	switch {
	case wasInterrupted():
		finalStatus = "interrupted"
	case pipeUncertain:
		finalStatus = "interrupted"
		if finalSummary == "" {
			if len(completed) > 0 {
				finalSummary = fmt.Sprintf("apply stream ended after %d completed resource(s) without a terminal change_summary or exit code (outcome uncertain)", len(completed))
			} else {
				finalSummary = "apply stream ended without a terminal change_summary or exit code (outcome uncertain)"
			}
		}
	case finalExitCode == 0:
		finalStatus = "succeeded"
	case len(completed) > 0:
		finalStatus = "failed_partial"
	default:
		finalStatus = "failed_clean"
	}

	fin := time.Now().UTC()
	ec := finalExitCode
	postFinalWithRetry(finalStatus, &fin, &ec, finalSummary)
	printOut(fmt.Sprintf("Lutine apply %s: %s (%d completed, %d errored)", finalStatus, proj, len(completed), len(errored)))

	if finalExitCode != 0 {
		return &exitError{code: finalExitCode}
	}
	return nil
}

func shortAttempt(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}
