package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lutine-dev/lutine/internal/github"
	"github.com/lutine-dev/lutine/pkg/bundle"
	"github.com/lutine-dev/lutine/pkg/config"
	"github.com/lutine-dev/lutine/pkg/dedup"
	"github.com/lutine-dev/lutine/pkg/plan"
	"github.com/lutine-dev/lutine/pkg/render"
	"github.com/lutine-dev/lutine/pkg/risk"
	"github.com/lutine-dev/lutine/pkg/scrub"
)

var version = "0.1.0-dev"

const planDigestKeyEnv = "LUTINE_PLAN_DIGEST_KEY"

type stringSlice []string

func (s *stringSlice) String() string { return strings.Join(*s, ",") }
func (s *stringSlice) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		usage(stderr)
		return 1
	}

	var err error
	switch args[0] {
	case "render":
		err = runRender(args[1:], stdin, stdout, stderr)
	case "scrub":
		err = runScrub(args[1:], stdin, stdout, stderr)
	case "push":
		err = runPush(args[1:], stdin, stdout, stderr)
	case "report-policy":
		err = runReportPolicy(args[1:], stdin, stdout, stderr)
	case "report-apply":
		err = runReportApply(args[1:], stdin, stdout, stderr)
	case "verify":
		err = runVerify(args[1:], stdin, stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintln(stdout, "lutine", version)
		return 0
	case "help", "-h", "--help":
		usage(stderr)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		usage(stderr)
		return 1
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		var ee *exitError
		if errors.As(err, &ee) {
			if ee.msg != "" {
				fmt.Fprintln(stderr, ee.msg)
			}
			return ee.code
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprintf(w, `lutine — Runner-agnostic OpenTofu/Terraform Plan Review & Risk CLI

Usage:
  lutine render [flags] [plan.json ...]   Scrub, semantically diff, deduplicate, and render plans (or scrubbed-plan.v1 artifacts)
  lutine render --bundle bundle.v1.json   Validate and render a prebuilt bundle without loading any plan
  lutine scrub         [flags] [plan.json]       Emit a scrubbed-plan.v1 artifact for safe matrix fan-in or local inspection
  lutine push          [flags] [plan.json ...]   Build and upload a scrubbed bundle.v1.json (or --aggregate plan) to a review server
  lutine report-policy [flags]                   Upload a scrubbed, fail-closed policy check receipt (pass|deny|error)
  lutine report-apply  [flags] [-- cmd args...]  Wrap or pipe tofu/terraform apply -json, stream live resources, scrub diagnostics, preserve exit code
  lutine verify        [flags] [plan.json]       Verify a saved plan matches approval, CLI version, and policy gates before apply
  lutine version                                 Print version

Examples:
  tofu show -json plan.tfplan | lutine render --project prod/eu-west-1 --atlantis-markers
  tofu show -json plan.tfplan | lutine scrub --project prod-eu-west-1 --out prod-eu-west-1.scrubbed.json
  lutine render --format html --out preview.html testdata/prod-eu-west-1.json testdata/prod-us-east-1.json
  lutine render --plan prod-eu-west-1=prod-eu-west-1/plan.json --plan prod-us-east-1=prod-us-east-1/plan.json
  lutine render --github-comment --repo org/infra --pr 42 --fail-on high scrubbed-plans/*.scrubbed.json
  lutine render --bundle bundle.v1.json --format html --out preview.html
  lutine push --server https://review.example.com --oidc --repo org/infra --pr 42 testdata/*.json
  tofu show -json plan.tfplan | lutine push --aggregate --server https://review.example.com --project prod-eu --repo org/infra --pr 42 --commit "$HEAD_COMMIT"
`)
}

type buildPlanFlags struct {
	planFlags         stringSlice
	projectName       string
	repo              string
	prNum             int
	commitSHA         string
	author            string
	runner            string
	configPath        string
	paranoid          bool
	failOn            string
	planDigestKeyFile string
}

func registerBuildFlags(fs *flag.FlagSet, bf *buildPlanFlags) {
	fs.Var(&bf.planFlags, "plan", "Path or name=path to Terraform/OpenTofu JSON plan (repeatable; use '-' for stdin)")
	fs.StringVar(&bf.projectName, "project", "", "Project name for a single plan or stdin (use --plan name=path for multiple plans)")
	fs.StringVar(&bf.repo, "repo", "", "Repository name (e.g. org/infra)")
	fs.IntVar(&bf.prNum, "pr", 0, "Pull request number")
	fs.StringVar(&bf.commitSHA, "commit", "", "Commit SHA")
	fs.StringVar(&bf.author, "author", "", "PR or commit author username (e.g. GitHub login)")
	fs.StringVar(&bf.runner, "runner", "", "Runner name (atlantis, github-actions, spacelift, etc.)")
	fs.StringVar(&bf.configPath, "config", "", "Path to .lutine.yaml config file (auto-discovered if present)")
	fs.BoolVar(&bf.paranoid, "paranoid", false, "Replace all scalar leaf values with type/length placeholders")
	fs.StringVar(&bf.failOn, "fail-on", "", "Exit with code 2 if max risk >= threshold (low|medium|high|critical|none|off)")
	fs.StringVar(&bf.planDigestKeyFile, "plan-digest-key-file", "", "Path to key file (>=16 bytes) for opt-in keyed HMAC-SHA256 plan_digest (or set LUTINE_PLAN_DIGEST_KEY)")
}

// loadPlanDigestKey loads an optional secret key for keyed HMAC-SHA256 plan_digest
// computation. When keyFile is set, it reads the file and strips at most one trailing
// \r\n or \n while preserving all other bytes. Otherwise it checks LUTINE_PLAN_DIGEST_KEY,
// treating an unset or empty variable as disabled and rejecting shorter non-empty keys.
func loadPlanDigestKey(keyFile string) ([]byte, error) {
	if keyFile != "" {
		key, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("read --plan-digest-key-file %s: %w", keyFile, err)
		}
		if bytes.HasSuffix(key, []byte("\r\n")) {
			key = key[:len(key)-2]
		} else if bytes.HasSuffix(key, []byte("\n")) {
			key = key[:len(key)-1]
		}
		if len(key) < bundle.MinPlanDigestKeyBytes {
			return nil, fmt.Errorf("invalid --plan-digest-key-file %s: key must be at least %d bytes (got %d)", keyFile, bundle.MinPlanDigestKeyBytes, len(key))
		}
		return key, nil
	}
	if envKey, ok := os.LookupEnv(planDigestKeyEnv); ok && envKey != "" {
		if len(envKey) < bundle.MinPlanDigestKeyBytes {
			return nil, fmt.Errorf("invalid %s: key must be at least %d bytes (got %d)", planDigestKeyEnv, bundle.MinPlanDigestKeyBytes, len(envKey))
		}
		return []byte(envKey), nil
	}
	return nil, nil
}

type planSpec struct {
	explicitName string
	path         string
}

func parsePlanFlag(rawSpec string) (planSpec, error) {
	if name, pth, hasEq := strings.Cut(rawSpec, "="); hasEq {
		name = strings.TrimSpace(name)
		pth = strings.TrimSpace(pth)
		if name == "" {
			return planSpec{}, fmt.Errorf("invalid --plan %q: project name before '=' cannot be empty", rawSpec)
		}
		if pth == "" {
			return planSpec{}, fmt.Errorf("invalid --plan %q: plan path after '=' cannot be empty", rawSpec)
		}
		return planSpec{explicitName: name, path: pth}, nil
	}
	pth := strings.TrimSpace(rawSpec)
	if pth == "" {
		return planSpec{}, fmt.Errorf("invalid --plan: path cannot be empty")
	}
	return planSpec{path: pth}, nil
}

func loadAndBuildBundle(bf *buildPlanFlags, positional []string, stdin io.Reader) (*bundle.Bundle, *config.Config, error) {
	cfg, err := config.LoadOptional(bf.configPath)
	if err != nil {
		return nil, nil, err
	}
	planDigestKey, err := loadPlanDigestKey(bf.planDigestKeyFile)
	if err != nil {
		return nil, nil, err
	}

	specs := make([]planSpec, 0, len(bf.planFlags)+len(positional))
	for _, rawSpec := range bf.planFlags {
		sp, err := parsePlanFlag(rawSpec)
		if err != nil {
			return nil, nil, err
		}
		specs = append(specs, sp)
	}
	for _, pth := range positional {
		specs = append(specs, planSpec{path: pth})
	}
	if len(specs) == 0 {
		specs = []planSpec{{path: "-"}}
	}

	projectFlag := strings.TrimSpace(bf.projectName)
	if projectFlag != "" {
		if len(specs) > 1 {
			return nil, nil, fmt.Errorf("--project cannot be used with multiple plan inputs (%d given); use --plan name=path for each input", len(specs))
		}
		if specs[0].explicitName != "" {
			return nil, nil, fmt.Errorf("--project cannot be combined with explicit --plan name=path (%q)", specs[0].explicitName+"="+specs[0].path)
		}
	}

	seenProjects := make(map[string]string, len(specs))
	var inputs []dedup.ProjectInput
	for _, sp := range specs {
		pth := sp.path
		var (
			raw []byte
			err error
		)
		if pth == "-" {
			raw, err = io.ReadAll(stdin)
			if err != nil {
				return nil, nil, fmt.Errorf("read stdin: %w", err)
			}
		} else {
			raw, err = os.ReadFile(pth)
			if err != nil {
				return nil, nil, fmt.Errorf("open plan %s: %w", pth, err)
			}
		}

		art, isArtifact, err := scrub.ParseArtifact(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("load %s: %w", pth, err)
		}
		if isArtifact {
			scrubbed := &scrub.ScrubbedPlan{
				Plan:   art.Plan,
				Report: art.Report,
			}
			if bf.paranoid && !art.Paranoid {
				scrubbed = scrub.ApplyParanoid(scrubbed)
			}
			name := sp.explicitName
			if name == "" && projectFlag != "" {
				name = projectFlag
			}
			if name == "" {
				name = strings.TrimSpace(art.Project)
			}
			if name == "" {
				if pth == "-" {
					name = "stdin"
				} else {
					name = projectNameFromPath(pth)
				}
			}
			if prev, dup := seenProjects[name]; dup {
				return nil, nil, fmt.Errorf("duplicate project name %q (from %s and %s); assign distinct names with --plan name=path", name, prev, pth)
			}
			seenProjects[name] = pth

			rawBytes := art.RawBytes
			if rawBytes == 0 {
				rawBytes = len(raw)
			}
			inputs = append(inputs, dedup.ProjectInput{
				Name:        name,
				Region:      art.Region,
				Environment: art.Environment,
				Scrubbed:    scrubbed,
				RawBytes:    rawBytes,
				PlanDigest:  art.PlanDigest,
				Paranoid:    art.Paranoid || bf.paranoid,
			})
			continue
		}

		p, rawBytes, err := plan.LoadReader(bytes.NewReader(raw))
		if err != nil {
			return nil, nil, err
		}
		name := sp.explicitName
		if name == "" && projectFlag != "" {
			name = projectFlag
		}
		if name == "" {
			if pth == "-" {
				name = "stdin"
			} else {
				name = projectNameFromPath(pth)
			}
		}
		if prev, dup := seenProjects[name]; dup {
			return nil, nil, fmt.Errorf("duplicate project name %q (from %s and %s); assign distinct names with --plan name=path", name, prev, pth)
		}
		seenProjects[name] = pth

		scrubbed := scrub.Plan(p, scrub.Options{Paranoid: bf.paranoid})
		var planDigest string
		if len(planDigestKey) > 0 {
			planDigest, err = bundle.KeyedDigestBytes(planDigestKey, raw)
			if err != nil {
				return nil, nil, err
			}
		}
		inputs = append(inputs, dedup.ProjectInput{
			Name:       name,
			Scrubbed:   scrubbed,
			RawBytes:   rawBytes,
			PlanDigest: planDigest,
			Paranoid:   bf.paranoid,
		})
	}

	b := dedup.BuildWithConfig(inputs, bundle.Context{
		Repo:      bf.repo,
		PRNumber:  bf.prNum,
		CommitSHA: bf.commitSHA,
		Author:    strings.TrimSpace(bf.author),
		Runner:    bf.runner,
	}, cfg)

	return b, cfg, nil
}

// loadBundle validates the prebuilt bundle at bundlePath, or builds one from plans when
// bundlePath is empty.
func loadBundle(fs *flag.FlagSet, bf *buildPlanFlags, bundlePath string, stdin io.Reader) (*bundle.Bundle, *config.Config, error) {
	if bundlePath == "" {
		return loadAndBuildBundle(bf, fs.Args(), stdin)
	}
	if err := checkBundleFlagConflicts(fs); err != nil {
		return nil, nil, err
	}
	raw, err := os.ReadFile(bundlePath)
	if err != nil {
		return nil, nil, fmt.Errorf("read bundle %s: %w", bundlePath, err)
	}
	b, err := bundle.Parse(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid bundle %s: %w", bundlePath, err)
	}
	cfg, err := config.LoadOptional(bf.configPath)
	if err != nil {
		return nil, nil, err
	}
	return b, cfg, nil
}

func resolveFailOn(flagVal string, cfg *config.Config) (string, error) {
	if rawFlag := strings.TrimSpace(flagVal); rawFlag != "" {
		lower := strings.ToLower(rawFlag)
		if lower == "none" || lower == "off" {
			return "", nil
		}
		if !risk.IsValid(lower) {
			return "", fmt.Errorf("invalid --fail-on value %q (expected low, medium, high, critical, none, or off)", rawFlag)
		}
		return lower, nil
	}
	if cfg != nil {
		if rawCfg := strings.TrimSpace(cfg.Defaults.FailOn); rawCfg != "" {
			lower := strings.ToLower(rawCfg)
			if lower == "none" || lower == "off" {
				return "", nil
			}
			if !risk.IsValid(lower) {
				return "", fmt.Errorf("invalid defaults.fail_on value %q (expected low, medium, high, critical, none, or off)", rawCfg)
			}
			return lower, nil
		}
	}
	return "", nil
}

func runRender(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var bf buildPlanFlags
	registerBuildFlags(fs, &bf)

	format := fs.String("format", "markdown", "Output format: markdown, json, html")
	outPath := fs.String("out", "", "Write output to file instead of stdout")
	viewURL := fs.String("view-url", "", "Link to full interactive review UI")
	atlantisMarkers := fs.Bool("atlantis-markers", false, "Wrap Markdown output in Atlantis template markers")
	maxBytes := fs.Int("max-bytes", 0, fmt.Sprintf("Max Markdown byte budget (default %d or config)", render.DefaultMaxBytes))
	githubComment := fs.Bool("github-comment", false, "Post or update a sticky PR comment on GitHub")
	githubToken := fs.String("github-token", "", "GitHub token for sticky PR comments (default: GITHUB_TOKEN env)")
	githubAPIURL := fs.String("github-api-url", "", "GitHub REST API base URL (default: GITHUB_API_URL env or https://api.github.com)")
	commentKey := fs.String("comment-key", "default", "Sticky PR comment marker key")
	bundlePath := fs.String("bundle", "", "Render a prebuilt, trusted scrubbed bundle.v1.json (validated first; incompatible with raw-plan flags; --github-comment uses its repository and PR number)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	if *maxBytes < 0 {
		return fmt.Errorf("--max-bytes must be >= 0")
	}

	b, cfg, err := loadBundle(fs, &bf, *bundlePath, stdin)
	if err != nil {
		return err
	}

	failThreshold, err := resolveFailOn(bf.failOn, cfg)
	if err != nil {
		return err
	}

	effectiveMaxBytes := *maxBytes
	if effectiveMaxBytes == 0 && cfg != nil && cfg.Defaults.MaxBytes > 0 {
		effectiveMaxBytes = cfg.Defaults.MaxBytes
	}
	if effectiveMaxBytes == 0 {
		effectiveMaxBytes = render.DefaultMaxBytes
	}

	mdOpts := render.MarkdownOptions{
		MaxBytes:        effectiveMaxBytes,
		ViewURL:         *viewURL,
		AtlantisMarkers: *atlantisMarkers,
	}

	var (
		output      string
		markdownOut string
	)
	switch strings.ToLower(*format) {
	case "markdown", "md":
		markdownOut = render.RenderMarkdown(b, mdOpts)
		output = markdownOut
	case "json":
		raw, err := json.MarshalIndent(b, "", "  ")
		if err != nil {
			return err
		}
		output = string(raw) + "\n"
	case "html":
		output, err = render.RenderHTML(b)
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported format %q (use markdown, json, or html)", *format)
	}

	if *outPath != "" {
		if err := os.WriteFile(*outPath, []byte(output), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", *outPath, err)
		}
	} else {
		_, _ = io.WriteString(stdout, output)
	}

	if *githubComment {
		token := strings.TrimSpace(*githubToken)
		if token == "" {
			token = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
		}
		apiURL := strings.TrimSpace(*githubAPIURL)
		if apiURL == "" {
			apiURL = strings.TrimSpace(os.Getenv("GITHUB_API_URL"))
		}
		body := markdownOut
		if body == "" {
			body = render.RenderMarkdown(b, mdOpts)
		}
		res, err := github.UpsertPRComment(context.Background(), github.CommentOptions{
			BaseURL:   apiURL,
			Token:     token,
			Repo:      b.Context.Repo,
			PRNumber:  b.Context.PRNumber,
			Body:      body,
			MarkerKey: *commentKey,
		})
		if err != nil {
			return fmt.Errorf("github sticky comment: %w", err)
		}
		action := "created"
		if res.Updated {
			action = "updated"
		}
		fmt.Fprintf(stderr, "github comment %s: id=%d url=%s\n", action, res.CommentID, res.HTMLURL)
	}

	if failThreshold != "" && risk.Rank(b.Summary.MaxRisk) >= risk.Rank(failThreshold) {
		return &exitError{
			code: 2,
			msg:  fmt.Sprintf("risk gate triggered: max_risk=%s >= fail_on=%s", b.Summary.MaxRisk, failThreshold),
		}
	}
	return nil
}

func runPush(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("push", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var bf buildPlanFlags
	registerBuildFlags(fs, &bf)

	serverURL := fs.String("server", "", "Lutine review server base URL (default: LUTINE_SERVER_URL env)")
	allowInsecureHTTP := fs.Bool("allow-insecure-http", false, "Allow plain http:// for non-loopback --server URLs (or set LUTINE_ALLOW_INSECURE_HTTP=1)")
	token := fs.String("token", "", "Static bearer token for server auth (default: LUTINE_TOKEN env)")
	useOIDC := fs.Bool("oidc", false, "Authenticate via GitHub Actions OIDC (ACTIONS_ID_TOKEN_REQUEST_URL/TOKEN)")
	oidcAudience := fs.String("oidc-audience", "", "OIDC token audience (defaults to --server)")
	bundlePath := fs.String("bundle", "", "Push a prebuilt, trusted scrubbed bundle.v1.json (validated before upload; incompatible with raw-plan flags)")
	aggregate := fs.Bool("aggregate", false, "Upload a single scrubbed-plan.v1 project artifact to POST /api/v1/plans for server-side multi-project PR aggregation")
	region := fs.String("region", "", "Optional region override (requires --aggregate)")
	environment := fs.String("env", "", "Optional environment override (requires --aggregate)")
	var expectedProjects stringSlice
	fs.Var(&expectedProjects, "expected-projects", "Optional comma-separated or repeatable full PR project list for server-side pruning (requires --aggregate)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	srv, err := resolveServerURL(*serverURL, *allowInsecureHTTP)
	if err != nil {
		return err
	}

	if !*aggregate {
		if strings.TrimSpace(*region) != "" || strings.TrimSpace(*environment) != "" || len(expectedProjects) > 0 {
			return fmt.Errorf("--region, --env, and --expected-projects require --aggregate")
		}
	}

	ctx := context.Background()
	resolveAuth := func() (string, string, error) {
		bearer := strings.TrimSpace(*token)
		if *useOIDC {
			reqURL := strings.TrimSpace(os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"))
			reqToken := strings.TrimSpace(os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
			aud := strings.TrimSpace(*oidcAudience)
			if aud == "" {
				aud = srv
			}
			jwt, err := github.FetchGitHubOIDCToken(ctx, reqURL, reqToken, aud, nil)
			if err != nil {
				return "", "", fmt.Errorf("fetch OIDC token: %w", err)
			}
			return jwt, "oidc", nil
		}
		if bearer == "" {
			bearer = strings.TrimSpace(os.Getenv("LUTINE_TOKEN"))
		}
		if bearer != "" {
			return bearer, "token", nil
		}
		return "", "", nil
	}

	if *aggregate {
		return runPushAggregate(ctx, fs, &bf, srv, *bundlePath, *region, *environment, expectedProjects, *useOIDC, resolveAuth, stdin, stdout)
	}

	b, cfg, err := loadBundle(fs, &bf, *bundlePath, stdin)
	if err != nil {
		return err
	}

	failThreshold, err := resolveFailOn(bf.failOn, cfg)
	if err != nil {
		return err
	}

	bearer, authType, err := resolveAuth()
	if err != nil {
		return err
	}

	res, err := github.PushBundle(ctx, github.PushOptions{
		ServerURL:   srv,
		BearerToken: bearer,
		AuthType:    authType,
		Bundle:      b,
	})
	if err != nil {
		return err
	}

	raw, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	_, _ = io.WriteString(stdout, string(raw)+"\n")

	if failThreshold != "" && risk.Rank(b.Summary.MaxRisk) >= risk.Rank(failThreshold) {
		return &exitError{
			code: 2,
			msg:  fmt.Sprintf("risk gate triggered: max_risk=%s >= fail_on=%s", b.Summary.MaxRisk, failThreshold),
		}
	}
	return nil
}

func runPushAggregate(
	ctx context.Context,
	fs *flag.FlagSet,
	bf *buildPlanFlags,
	srv, bundlePath, region, environment string,
	expectedRaw stringSlice,
	useOIDC bool,
	resolveAuth func() (string, string, error),
	stdin io.Reader,
	stdout io.Writer,
) error {
	if bundlePath != "" {
		return fmt.Errorf("--aggregate cannot be combined with --bundle")
	}
	if bf.prNum < 0 {
		return fmt.Errorf("--pr must not be negative")
	}
	if bf.prNum == 0 && !useOIDC {
		return fmt.Errorf("--aggregate requires --pr > 0 (or --oidc on a pull_request workflow)")
	}

	cfg, err := config.LoadOptional(bf.configPath)
	if err != nil {
		return err
	}
	failThreshold, err := resolveFailOn(bf.failOn, cfg)
	if err != nil {
		return err
	}
	planDigestKey, err := loadPlanDigestKey(bf.planDigestKeyFile)
	if err != nil {
		return err
	}

	specs := make([]planSpec, 0, len(bf.planFlags)+fs.NArg())
	for _, rawSpec := range bf.planFlags {
		sp, err := parsePlanFlag(rawSpec)
		if err != nil {
			return err
		}
		specs = append(specs, sp)
	}
	for _, pth := range fs.Args() {
		specs = append(specs, planSpec{path: pth})
	}
	if len(specs) == 0 {
		specs = []planSpec{{path: "-"}}
	}
	if len(specs) > 1 {
		return fmt.Errorf("--aggregate accepts a single plan input (%d given)", len(specs))
	}

	sp := specs[0]
	projectFlag := strings.TrimSpace(bf.projectName)
	if projectFlag != "" && sp.explicitName != "" {
		return fmt.Errorf("--project cannot be combined with explicit --plan name=path (%q)", sp.explicitName+"="+sp.path)
	}

	var raw []byte
	if sp.path == "-" {
		raw, err = io.ReadAll(stdin)
		if err != nil {
			return fmt.Errorf("read stdin: %w", err)
		}
	} else {
		raw, err = os.ReadFile(sp.path)
		if err != nil {
			return fmt.Errorf("open plan %s: %w", sp.path, err)
		}
	}

	var art *scrub.Artifact
	parsedArt, isArtifact, err := scrub.ParseArtifact(raw)
	if err != nil {
		return fmt.Errorf("load %s: %w", sp.path, err)
	}
	if isArtifact {
		art = parsedArt
		if bf.paranoid && !art.Paranoid {
			upgraded := scrub.ApplyParanoid(&scrub.ScrubbedPlan{Plan: art.Plan, Report: art.Report})
			art.Plan = upgraded.Plan
			art.Report = upgraded.Report
			art.Paranoid = true
		}
		if art.RawBytes == 0 {
			art.RawBytes = len(raw)
		}
	} else {
		p, rawBytes, err := plan.LoadReader(bytes.NewReader(raw))
		if err != nil {
			return err
		}
		opts := scrub.Options{Paranoid: bf.paranoid}
		scrubbed := scrub.Plan(p, opts)
		art = scrub.NewArtifact("", "", "", rawBytes, opts, scrubbed)
		if len(planDigestKey) > 0 {
			art.PlanDigest, err = bundle.KeyedDigestBytes(planDigestKey, raw)
			if err != nil {
				return err
			}
		}
	}

	name := sp.explicitName
	if name == "" && projectFlag != "" {
		name = projectFlag
	}
	if name == "" {
		name = strings.TrimSpace(art.Project)
	}
	if name == "" && sp.path != "-" {
		name = projectNameFromPath(sp.path)
	}
	if name == "" {
		return fmt.Errorf("--project is required when reading a raw plan from stdin with --aggregate")
	}
	art.Project = name
	if r := strings.TrimSpace(region); r != "" {
		art.Region = r
	}
	if e := strings.TrimSpace(environment); e != "" {
		art.Environment = e
	}

	var expected []string
	for _, item := range expectedRaw {
		for _, part := range strings.Split(item, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				expected = append(expected, trimmed)
			}
		}
	}

	bearer, authType, err := resolveAuth()
	if err != nil {
		return err
	}

	prCtx := bundle.Context{
		Repo:      strings.TrimSpace(bf.repo),
		PRNumber:  bf.prNum,
		CommitSHA: strings.TrimSpace(bf.commitSHA),
		Author:    strings.TrimSpace(bf.author),
		Runner:    strings.TrimSpace(bf.runner),
	}
	res, err := github.PushPlan(ctx, github.PushPlanOptions{
		ServerURL:        srv,
		BearerToken:      bearer,
		AuthType:         authType,
		Context:          prCtx,
		ExpectedProjects: expected,
		Artifact:         art,
	})
	if err != nil {
		return err
	}

	outBytes, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	_, _ = io.WriteString(stdout, string(outBytes)+"\n")

	if failThreshold != "" {
		b := dedup.BuildWithConfig([]dedup.ProjectInput{{
			Name:        art.Project,
			Region:      art.Region,
			Environment: art.Environment,
			Scrubbed:    &scrub.ScrubbedPlan{Plan: art.Plan, Report: art.Report},
			RawBytes:    art.RawBytes,
			PlanDigest:  art.PlanDigest,
			Paranoid:    art.Paranoid,
		}}, prCtx, cfg)
		if risk.Rank(b.Summary.MaxRisk) >= risk.Rank(failThreshold) {
			return &exitError{
				code: 2,
				msg:  fmt.Sprintf("risk gate triggered: max_risk=%s >= fail_on=%s", b.Summary.MaxRisk, failThreshold),
			}
		}
	}
	return nil
}

func checkBundleFlagConflicts(fs *flag.FlagSet) error {
	incompatible := map[string]bool{
		"plan":                 true,
		"project":              true,
		"repo":                 true,
		"pr":                   true,
		"commit":               true,
		"author":               true,
		"runner":               true,
		"paranoid":             true,
		"plan-digest-key-file": true,
	}
	var conflicts []string
	fs.Visit(func(f *flag.Flag) {
		if incompatible[f.Name] {
			conflicts = append(conflicts, "--"+f.Name)
		}
	})
	sort.Strings(conflicts)
	if fs.NArg() > 0 {
		conflicts = append(conflicts, "positional plan arguments")
	}
	if len(conflicts) > 0 {
		return fmt.Errorf("--bundle cannot be combined with raw-plan flags (%s); omit --bundle to build from plans or pass only --bundle for a trusted prebuilt bundle", strings.Join(conflicts, ", "))
	}
	return nil
}

func projectNameFromPath(pth string) string {
	base := filepath.Base(pth)
	for _, suffix := range []string{".scrubbed.json", ".tfplan.json"} {
		if strings.HasSuffix(base, suffix) {
			return strings.TrimSuffix(base, suffix)
		}
	}
	return strings.TrimSuffix(base, filepath.Ext(base))
}

func runScrub(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("scrub", flag.ContinueOnError)
	fs.SetOutput(stderr)

	projectName := fs.String("project", "", "Project name to embed in the scrubbed-plan.v1 artifact")
	region := fs.String("region", "", "Optional region override to embed in the scrubbed-plan.v1 artifact")
	environment := fs.String("env", "", "Optional environment override to embed in the scrubbed-plan.v1 artifact")
	paranoid := fs.Bool("paranoid", false, "Replace all scalar leaf values with type/length placeholders")
	outPath := fs.String("out", "", "Write scrubbed artifact to file instead of stdout")
	planDigestKeyFile := fs.String("plan-digest-key-file", "", "Path to key file (>=16 bytes) for opt-in keyed HMAC-SHA256 plan_digest (or set LUTINE_PLAN_DIGEST_KEY)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return fmt.Errorf("scrub accepts at most one plan input path (got %d)", fs.NArg())
	}
	planDigestKey, err := loadPlanDigestKey(*planDigestKeyFile)
	if err != nil {
		return err
	}

	var (
		raw    []byte
		inPath string
	)
	if fs.NArg() == 0 || fs.Arg(0) == "-" {
		raw, err = io.ReadAll(stdin)
		if err != nil {
			return fmt.Errorf("read stdin: %w", err)
		}
	} else {
		inPath = fs.Arg(0)
		raw, err = os.ReadFile(inPath)
		if err != nil {
			return fmt.Errorf("open plan %s: %w", inPath, err)
		}
	}
	p, rawBytes, err := plan.LoadReader(bytes.NewReader(raw))
	if err != nil {
		return err
	}

	proj := strings.TrimSpace(*projectName)
	if proj == "" && inPath != "" {
		proj = projectNameFromPath(inPath)
	}

	opts := scrub.Options{Paranoid: *paranoid}
	res := scrub.Plan(p, opts)
	art := scrub.NewArtifact(proj, *region, *environment, rawBytes, opts, res)
	if len(planDigestKey) > 0 {
		art.PlanDigest, err = bundle.KeyedDigestBytes(planDigestKey, raw)
		if err != nil {
			return err
		}
	}

	outBytes, err := json.MarshalIndent(art, "", "  ")
	if err != nil {
		return err
	}
	outBytes = append(outBytes, '\n')

	if *outPath != "" {
		if err := os.WriteFile(*outPath, outBytes, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", *outPath, err)
		}
	} else {
		_, _ = stdout.Write(outBytes)
	}

	fmt.Fprintf(stderr, "scrubbed: project=%s sensitive_masked=%d sensitive_changes=%d secondary_redactions=%d fail_closed=%d\n",
		art.Project, res.Report.SensitiveFieldsMasked, res.Report.SensitiveChanges, res.Report.SecondaryRedactions, res.Report.FailClosedRedactions)
	return nil
}
