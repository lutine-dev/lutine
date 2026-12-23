package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/lutine-dev/lutine/pkg/bundle"
	"github.com/lutine-dev/lutine/pkg/config"
	"github.com/lutine-dev/lutine/pkg/dedup"
	"github.com/lutine-dev/lutine/pkg/github"
	"github.com/lutine-dev/lutine/pkg/plan"
	"github.com/lutine-dev/lutine/pkg/render"
	"github.com/lutine-dev/lutine/pkg/risk"
	"github.com/lutine-dev/lutine/pkg/scrub"
)

var version = "0.1.0-dev"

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
  lutine render [flags] [plan.json ...]   Scrub, semantically diff, deduplicate, and render plans
  lutine scrub  [flags] [plan.json]       Output a scrubbed plan JSON (local trust boundary check)
  lutine push   [flags] [plan.json ...]   Build and upload a scrubbed bundle.v1.json to a review server
  lutine version                          Print version

Examples:
  tofu show -json plan.tfplan | lutine render --project prod/eu-west-1 --atlantis-markers
  lutine render --format html --out preview.html testdata/prod-eu-west-1.json testdata/prod-us-east-1.json
  lutine render --github-comment --repo org/infra --pr 42 --fail-on high testdata/*.json
  lutine push --server https://review.example.com --oidc --repo org/infra --pr 42 testdata/*.json
`)
}

type buildPlanFlags struct {
	planFlags   stringSlice
	projectName string
	repo        string
	prNum       int
	commitSHA   string
	runner      string
	configPath  string
	paranoid    bool
	failOn      string
}

func registerBuildFlags(fs *flag.FlagSet, bf *buildPlanFlags) {
	fs.Var(&bf.planFlags, "plan", "Path to Terraform/OpenTofu JSON plan (repeatable; use '-' for stdin)")
	fs.StringVar(&bf.projectName, "project", "", "Project name when reading a single plan or stdin")
	fs.StringVar(&bf.repo, "repo", "", "Repository name (e.g. org/infra)")
	fs.IntVar(&bf.prNum, "pr", 0, "Pull request number")
	fs.StringVar(&bf.commitSHA, "commit", "", "Commit SHA")
	fs.StringVar(&bf.runner, "runner", "", "Runner name (atlantis, github-actions, spacelift, etc.)")
	fs.StringVar(&bf.configPath, "config", "", "Path to .lutine.yaml config file (auto-discovered if present)")
	fs.BoolVar(&bf.paranoid, "paranoid", false, "Replace all scalar leaf values with type/length placeholders")
	fs.StringVar(&bf.failOn, "fail-on", "", "Exit with code 2 if max risk >= threshold (low|medium|high|critical)")
}

func loadAndBuildBundle(bf *buildPlanFlags, positional []string, stdin io.Reader) (*bundle.Bundle, *config.Config, error) {
	cfg, err := config.LoadOptional(bf.configPath)
	if err != nil {
		return nil, nil, err
	}

	paths := append([]string(nil), bf.planFlags...)
	paths = append(paths, positional...)
	if len(paths) == 0 {
		paths = []string{"-"}
	}

	var inputs []dedup.ProjectInput
	for _, pth := range paths {
		var (
			p        *plan.Plan
			rawBytes int
			err      error
			name     string
		)
		if pth == "-" {
			p, rawBytes, err = plan.LoadReader(stdin)
			name = bf.projectName
			if name == "" {
				name = "stdin"
			}
		} else {
			p, rawBytes, err = plan.LoadFile(pth)
			name = bf.projectName
			if name == "" || len(paths) > 1 {
				name = strings.TrimSuffix(filepath.Base(pth), filepath.Ext(pth))
			}
		}
		if err != nil {
			return nil, nil, err
		}
		scrubbed := scrub.Plan(p, scrub.Options{Paranoid: bf.paranoid})
		inputs = append(inputs, dedup.ProjectInput{
			Name:     name,
			Scrubbed: scrubbed,
			RawBytes: rawBytes,
		})
	}

	b := dedup.BuildWithConfig(inputs, bundle.Context{
		Repo:      bf.repo,
		PRNumber:  bf.prNum,
		CommitSHA: bf.commitSHA,
		Runner:    bf.runner,
	}, cfg)

	return b, cfg, nil
}

func resolveFailOn(flagVal string, cfg *config.Config) (string, error) {
	threshold := strings.TrimSpace(flagVal)
	if threshold == "" && cfg != nil {
		threshold = strings.TrimSpace(cfg.Defaults.FailOn)
	}
	if threshold == "" {
		return "", nil
	}
	lower := strings.ToLower(threshold)
	if !risk.IsValid(lower) {
		return "", fmt.Errorf("invalid --fail-on value %q (expected low, medium, high, or critical)", threshold)
	}
	return lower, nil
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

	if err := fs.Parse(args); err != nil {
		return err
	}

	if *maxBytes < 0 {
		return fmt.Errorf("--max-bytes must be >= 0")
	}

	b, cfg, err := loadAndBuildBundle(&bf, fs.Args(), stdin)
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
			Repo:      bf.repo,
			PRNumber:  bf.prNum,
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
	token := fs.String("token", "", "Static bearer token for server auth (default: LUTINE_TOKEN env)")
	useOIDC := fs.Bool("oidc", false, "Authenticate via GitHub Actions OIDC (ACTIONS_ID_TOKEN_REQUEST_URL/TOKEN)")
	oidcAudience := fs.String("oidc-audience", "", "OIDC token audience (defaults to --server)")
	bundlePath := fs.String("bundle", "", "Push an existing scrubbed bundle.v1.json file instead of reading raw plans")

	if err := fs.Parse(args); err != nil {
		return err
	}

	srv := strings.TrimSpace(*serverURL)
	if srv == "" {
		srv = strings.TrimSpace(os.Getenv("LUTINE_SERVER_URL"))
	}
	if srv == "" {
		return fmt.Errorf("--server (or LUTINE_SERVER_URL) is required")
	}

	var (
		b   *bundle.Bundle
		cfg *config.Config
		err error
	)
	if *bundlePath != "" {
		raw, err := os.ReadFile(*bundlePath)
		if err != nil {
			return fmt.Errorf("read bundle %s: %w", *bundlePath, err)
		}
		var loaded bundle.Bundle
		if err := json.Unmarshal(raw, &loaded); err != nil {
			return fmt.Errorf("parse bundle %s: %w", *bundlePath, err)
		}
		b = &loaded
		cfg, err = config.LoadOptional(bf.configPath)
		if err != nil {
			return err
		}
	} else {
		b, cfg, err = loadAndBuildBundle(&bf, fs.Args(), stdin)
		if err != nil {
			return err
		}
	}

	failThreshold, err := resolveFailOn(bf.failOn, cfg)
	if err != nil {
		return err
	}

	ctx := context.Background()
	bearer := strings.TrimSpace(*token)
	authType := ""
	if *useOIDC {
		reqURL := strings.TrimSpace(os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"))
		reqToken := strings.TrimSpace(os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
		aud := strings.TrimSpace(*oidcAudience)
		if aud == "" {
			aud = srv
		}
		jwt, err := github.FetchGitHubOIDCToken(ctx, reqURL, reqToken, aud, nil)
		if err != nil {
			return fmt.Errorf("fetch OIDC token: %w", err)
		}
		bearer = jwt
		authType = "oidc"
	} else {
		if bearer == "" {
			bearer = strings.TrimSpace(os.Getenv("LUTINE_TOKEN"))
		}
		if bearer != "" {
			authType = "token"
		}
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

func runScrub(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("scrub", flag.ContinueOnError)
	fs.SetOutput(stderr)

	paranoid := fs.Bool("paranoid", false, "Replace all scalar leaf values with type/length placeholders")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var (
		p   *plan.Plan
		err error
	)
	if fs.NArg() == 0 || fs.Arg(0) == "-" {
		p, _, err = plan.LoadReader(stdin)
	} else {
		p, _, err = plan.LoadFile(fs.Arg(0))
	}
	if err != nil {
		return err
	}

	res := scrub.Plan(p, scrub.Options{Paranoid: *paranoid})
	raw, err := json.MarshalIndent(res.Plan, "", "  ")
	if err != nil {
		return err
	}
	fmt.Fprintf(stderr, "scrubbed: sensitive_masked=%d sensitive_changes=%d secondary_redactions=%d fail_closed=%d\n",
		res.Report.SensitiveFieldsMasked, res.Report.SensitiveChanges, res.Report.SecondaryRedactions, res.Report.FailClosedRedactions)
	_, _ = stdout.Write(append(raw, '\n'))
	return nil
}
