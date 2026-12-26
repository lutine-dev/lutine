package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/lutine-dev/lutine/internal/github"
	"github.com/lutine-dev/lutine/pkg/bundle"
	"github.com/lutine-dev/lutine/pkg/config"
	"github.com/lutine-dev/lutine/pkg/dedup"
	"github.com/lutine-dev/lutine/pkg/plan"
	"github.com/lutine-dev/lutine/pkg/scrub"
)

func resolveServerAuth(ctx context.Context, srv, tokenFlag string, useOIDC bool, oidcAudience string) (string, string, error) {
	if useOIDC {
		reqURL := strings.TrimSpace(os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"))
		reqToken := strings.TrimSpace(os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
		aud := strings.TrimSpace(oidcAudience)
		if aud == "" {
			aud = srv
		}
		jwt, err := github.FetchGitHubOIDCToken(ctx, reqURL, reqToken, aud, nil)
		if err != nil {
			return "", "", fmt.Errorf("fetch OIDC token: %w", err)
		}
		return jwt, "oidc", nil
	}
	bearer := strings.TrimSpace(tokenFlag)
	if bearer == "" {
		bearer = strings.TrimSpace(os.Getenv("LUTINE_TOKEN"))
	}
	if bearer != "" {
		return bearer, "token", nil
	}
	return "", "", nil
}

// loadSinglePlanArtifact reads a single raw plan JSON or scrubbed-plan.v1 artifact from
// path (or stdin when path == "-"), scrubs raw plans locally, applies optional keyed
// HMAC-SHA256 plan_digest, and normalizes project/region/environment metadata.
func loadSinglePlanArtifact(
	pth, projectFlag, region, environment string,
	paranoid bool,
	planDigestKey []byte,
	stdin io.Reader,
) (*scrub.Artifact, error) {
	var (
		raw []byte
		err error
	)
	if pth == "-" {
		raw, err = io.ReadAll(stdin)
		if err != nil {
			return nil, fmt.Errorf("read stdin: %w", err)
		}
	} else {
		raw, err = os.ReadFile(pth)
		if err != nil {
			return nil, fmt.Errorf("open plan %s: %w", pth, err)
		}
	}

	var art *scrub.Artifact
	parsedArt, isArtifact, err := scrub.ParseArtifact(raw)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", pth, err)
	}
	if isArtifact {
		art = parsedArt
		if paranoid && !art.Paranoid {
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
			return nil, err
		}
		opts := scrub.Options{Paranoid: paranoid}
		scrubbed := scrub.Plan(p, opts)
		art = scrub.NewArtifact("", "", "", rawBytes, opts, scrubbed)
		if len(planDigestKey) > 0 {
			art.PlanDigest, err = bundle.KeyedDigestBytes(planDigestKey, raw)
			if err != nil {
				return nil, err
			}
		}
	}

	name := strings.TrimSpace(projectFlag)
	if name == "" {
		name = strings.TrimSpace(art.Project)
	}
	if name == "" && pth != "-" {
		name = projectNameFromPath(pth)
	}
	if name == "" {
		return nil, fmt.Errorf("--project is required when reading a raw plan from stdin")
	}
	art.Project = name
	if r := strings.TrimSpace(region); r != "" {
		art.Region = r
	}
	if e := strings.TrimSpace(environment); e != "" {
		art.Environment = e
	}
	return art, nil
}

// singleProjectBundleChangesHash computes the same per-project bundle snapshot hash used
// by Lutine Server when a review was pushed via POST /api/v1/bundles instead of /api/v1/plans.
func singleProjectBundleChangesHash(art *scrub.Artifact, cfg *config.Config) string {
	b := dedup.BuildWithConfig([]dedup.ProjectInput{{
		Name:        art.Project,
		Region:      art.Region,
		Environment: art.Environment,
		Scrubbed:    &scrub.ScrubbedPlan{Plan: art.Plan, Report: art.Report},
		RawBytes:    art.RawBytes,
		PlanDigest:  art.PlanDigest,
		Paranoid:    art.Paranoid,
	}}, bundle.Context{}, cfg)
	if len(b.Projects) == 0 {
		return ""
	}
	type projGroup struct {
		ResourceType string   `json:"resource_type"`
		Action       string   `json:"action"`
		Actions      []string `json:"actions,omitempty"`
		ReplacePaths []string `json:"replace_paths,omitempty"`
		AttrDiffs    any      `json:"attr_diffs,omitempty"`
		Addresses    []string `json:"addresses"`
	}
	type projPayload struct {
		Name             string                `json:"name"`
		Region           string                `json:"region,omitempty"`
		Environment      string                `json:"environment,omitempty"`
		TerraformVersion string                `json:"terraform_version,omitempty"`
		Paranoid         bool                  `json:"paranoid,omitempty"`
		Add              int                   `json:"add"`
		Change           int                   `json:"change"`
		Destroy          int                   `json:"destroy"`
		Replace          int                   `json:"replace"`
		OutputsChanged   int                   `json:"outputs_changed,omitempty"`
		Incomplete       bool                  `json:"incomplete,omitempty"`
		DeferredChanges  int                   `json:"deferred_changes,omitempty"`
		Groups           []projGroup           `json:"groups,omitempty"`
		Outputs          []bundle.OutputChange `json:"outputs,omitempty"`
	}
	p := b.Projects[0]
	var gs []projGroup
	for _, g := range b.DiffGroups {
		var addrs []string
		for _, m := range g.Members {
			if m.Project == p.Name {
				addrs = append(addrs, m.Address)
			}
		}
		if len(addrs) == 0 {
			continue
		}
		sort.Strings(addrs)
		gs = append(gs, projGroup{
			ResourceType: g.ResourceType,
			Action:       g.Action,
			Actions:      g.Actions,
			ReplacePaths: g.ReplacePaths,
			AttrDiffs:    g.AttrDiffs,
			Addresses:    addrs,
		})
	}
	sort.SliceStable(gs, func(i, j int) bool {
		if gs[i].ResourceType != gs[j].ResourceType {
			return gs[i].ResourceType < gs[j].ResourceType
		}
		if gs[i].Action != gs[j].Action {
			return gs[i].Action < gs[j].Action
		}
		return slices.Compare(gs[i].Addresses, gs[j].Addresses) < 0
	})
	outs := slices.Clone(b.OutputChanges)
	sort.SliceStable(outs, func(i, j int) bool { return outs[i].Name < outs[j].Name })
	raw, _ := json.Marshal(projPayload{
		Name:             p.Name,
		Region:           p.Region,
		Environment:      p.Environment,
		TerraformVersion: p.TerraformVersion,
		Paranoid:         b.Paranoid,
		Add:              p.Add,
		Change:           p.Change,
		Destroy:          p.Destroy,
		Replace:          p.Replace,
		OutputsChanged:   p.OutputsChanged,
		Incomplete:       p.Incomplete,
		DeferredChanges:  p.DeferredChanges,
		Groups:           gs,
		Outputs:          outs,
	})
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func planHasMutatingChanges(p *plan.Plan) bool {
	if p == nil {
		return false
	}
	for _, rc := range p.ResourceChanges {
		act := plan.ActionKind(rc.Change.Actions)
		if plan.IsMutating(act) || act == plan.ActionUnsupported {
			return true
		}
	}
	for _, ch := range p.OutputChanges {
		act := plan.ActionKind(ch.Actions)
		if plan.IsMutating(act) || act == plan.ActionUnsupported {
			return true
		}
	}
	return false
}

// parseConftestOutput decodes standard `conftest test -o json` output fail-closed.
// Malformed JSON, empty output, or a non-zero exit code without recorded denials
// maps to status "error" so a broken policy checker never looks like a pass.
func parseConftestOutput(raw []byte, exitCode int, defaultOwner string) (status, summary string, findings []github.PolicyFinding) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if exitCode != 0 {
			return "error", fmt.Sprintf("conftest exited %d and produced no JSON output", exitCode), nil
		}
		return "error", "conftest produced empty JSON output (fail-closed)", nil
	}

	type conftestEntry struct {
		Msg      string         `json:"msg"`
		Metadata map[string]any `json:"metadata"`
	}
	type conftestFile struct {
		Filename string          `json:"filename"`
		Failures []conftestEntry `json:"failures"`
		Warnings []conftestEntry `json:"warnings"`
	}

	var files []conftestFile
	if err := json.Unmarshal(trimmed, &files); err != nil {
		return "error", scrub.Text(fmt.Sprintf("malformed conftest JSON output (exit %d): %v", exitCode, err)), nil
	}
	if len(files) == 0 {
		if exitCode != 0 {
			return "error", fmt.Sprintf("conftest exited %d with zero evaluated files", exitCode), nil
		}
		return "error", "conftest JSON contained zero evaluated files (fail-closed)", nil
	}

	metaString := func(m map[string]any, keys ...string) string {
		for _, k := range keys {
			if v, ok := m[k]; ok {
				if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
		return ""
	}

	denyCount := 0
	for _, f := range files {
		for _, fail := range f.Failures {
			denyCount++
			owner := metaString(fail.Metadata, "owner", "team", "responsible_team")
			if owner == "" {
				owner = defaultOwner
			}
			findings = append(findings, github.PolicyFinding{
				Rule:     metaString(fail.Metadata, "rule", "id", "policy"),
				File:     strings.TrimSpace(f.Filename),
				Severity: "deny",
				Message:  scrub.Text(strings.TrimSpace(fail.Msg)),
				Owner:    owner,
			})
		}
		for _, warn := range f.Warnings {
			owner := metaString(warn.Metadata, "owner", "team", "responsible_team")
			if owner == "" {
				owner = defaultOwner
			}
			findings = append(findings, github.PolicyFinding{
				Rule:     metaString(warn.Metadata, "rule", "id", "policy"),
				File:     strings.TrimSpace(f.Filename),
				Severity: "warn",
				Message:  scrub.Text(strings.TrimSpace(warn.Msg)),
				Owner:    owner,
			})
		}
	}

	if denyCount > 0 {
		return "deny", fmt.Sprintf("conftest reported %d policy violation(s)", denyCount), findings
	}
	if exitCode != 0 {
		return "error", fmt.Sprintf("conftest exited %d without reporting policy violations", exitCode), findings
	}
	return "pass", fmt.Sprintf("conftest passed (%d file(s) checked)", len(files)), findings
}

func runReportPolicy(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("report-policy", flag.ContinueOnError)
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
	policySet := fs.String("policy-set", "", "Policy set name, e.g. conftest-plan (required)")
	status := fs.String("status", "", "Explicit result status: pass, deny, or error (auto-detected with --conftest-json)")
	conftestJSON := fs.String("conftest-json", "", "Path to `conftest test -o json` output (or '-' for stdin) for fail-closed parsing")
	exitCode := fs.Int("exit-code", 0, "Policy checker exit code (used with --conftest-json so non-zero crashes report error)")
	owner := fs.String("owner", "", "Responsible team or owner for denials/errors (e.g. @secops)")
	tool := fs.String("tool", "", "Policy checker tool name (e.g. conftest, opa)")
	summary := fs.String("summary", "", "Concise human-readable summary (scrubbed before upload)")
	var findingFlags stringSlice
	fs.Var(&findingFlags, "finding", "Policy finding as 'rule|file|message' or plain message (repeatable; scrubbed before upload)")
	planPath := fs.String("plan", "", "Optional raw plan JSON or scrubbed-plan.v1 artifact to bind receipt to changes_hash/plan_digest")
	region := fs.String("region", "", "Optional region override when binding --plan")
	environment := fs.String("env", "", "Optional environment override when binding --plan")
	paranoid := fs.Bool("paranoid", false, "Use paranoid mode when computing --plan changes_hash")
	planDigestKeyFile := fs.String("plan-digest-key-file", "", "Path to key file (>=16 bytes) for keyed plan_digest binding (or set LUTINE_PLAN_DIGEST_KEY)")
	failOnDeny := fs.Bool("fail-on-deny", false, "Exit with code 2 when reported status is deny or error")

	if err := fs.Parse(args); err != nil {
		return err
	}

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
	pset := strings.TrimSpace(*policySet)
	if pset == "" {
		return fmt.Errorf("--policy-set is required")
	}

	var (
		effectiveStatus  = strings.ToLower(strings.TrimSpace(*status))
		effectiveSummary = scrub.Text(strings.TrimSpace(*summary))
		effectiveTool    = strings.TrimSpace(*tool)
		findings         []github.PolicyFinding
	)

	if *conftestJSON != "" {
		var (
			raw []byte
			err error
		)
		if *conftestJSON == "-" {
			raw, err = io.ReadAll(stdin)
		} else {
			raw, err = os.ReadFile(*conftestJSON)
		}
		if err != nil {
			effectiveStatus = "error"
			effectiveSummary = scrub.Text(fmt.Sprintf("could not read conftest output %s: %v", *conftestJSON, err))
		} else {
			st, sum, fnds := parseConftestOutput(raw, *exitCode, strings.TrimSpace(*owner))
			if effectiveStatus == "" {
				effectiveStatus = st
			}
			if effectiveSummary == "" {
				effectiveSummary = sum
			}
			findings = append(findings, fnds...)
		}
		if effectiveTool == "" {
			effectiveTool = "conftest"
		}
	}

	for _, rawFinding := range findingFlags {
		parts := strings.SplitN(rawFinding, "|", 3)
		var f github.PolicyFinding
		switch len(parts) {
		case 3:
			f = github.PolicyFinding{
				Rule:     strings.TrimSpace(parts[0]),
				File:     strings.TrimSpace(parts[1]),
				Severity: effectiveStatus,
				Message:  scrub.Text(strings.TrimSpace(parts[2])),
				Owner:    strings.TrimSpace(*owner),
			}
		case 2:
			f = github.PolicyFinding{
				Rule:     strings.TrimSpace(parts[0]),
				Severity: effectiveStatus,
				Message:  scrub.Text(strings.TrimSpace(parts[1])),
				Owner:    strings.TrimSpace(*owner),
			}
		default:
			f = github.PolicyFinding{
				Severity: effectiveStatus,
				Message:  scrub.Text(strings.TrimSpace(rawFinding)),
				Owner:    strings.TrimSpace(*owner),
			}
		}
		if f.Message != "" {
			findings = append(findings, f)
		}
	}

	if effectiveStatus != "pass" && effectiveStatus != "deny" && effectiveStatus != "error" {
		return fmt.Errorf("--status must be pass, deny, or error (or provide --conftest-json)")
	}

	var changesHash, planDigest string
	if strings.TrimSpace(*planPath) != "" {
		planDigestKey, err := loadPlanDigestKey(*planDigestKeyFile)
		if err != nil {
			return err
		}
		art, err := loadSinglePlanArtifact(*planPath, proj, *region, *environment, *paranoid, planDigestKey, stdin)
		if err != nil {
			return err
		}
		changesHash = scrub.ProjectChangesHash(art)
		planDigest = art.PlanDigest
	}

	ctx := context.Background()
	bearer, authType, err := resolveServerAuth(ctx, srv, *token, *useOIDC, *oidcAudience)
	if err != nil {
		return err
	}

	res, err := github.ReportPolicy(ctx, github.ReportPolicyOptions{
		ServerURL:   srv,
		BearerToken: bearer,
		AuthType:    authType,
		Repo:        strings.TrimSpace(*repo),
		PRNumber:    *prNum,
		Project:     proj,
		PolicySet:   pset,
		Status:      effectiveStatus,
		CommitSHA:   strings.TrimSpace(*commitSHA),
		PlanDigest:  planDigest,
		ChangesHash: changesHash,
		Owner:       strings.TrimSpace(*owner),
		Tool:        effectiveTool,
		Summary:     effectiveSummary,
		Findings:    findings,
	})
	if err != nil {
		return err
	}

	outBytes, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	_, _ = io.WriteString(stdout, string(outBytes)+"\n")

	if *failOnDeny && effectiveStatus != "pass" {
		return &exitError{
			code: 2,
			msg:  fmt.Sprintf("policy set %q reported %s: %s", pset, effectiveStatus, effectiveSummary),
		}
	}
	return nil
}

func runVerify(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)

	serverURL := fs.String("server", "", "Lutine review server base URL (default: LUTINE_SERVER_URL env)")
	allowInsecureHTTP := fs.Bool("allow-insecure-http", false, "Allow plain http:// for non-loopback --server URLs (or set LUTINE_ALLOW_INSECURE_HTTP=1)")
	token := fs.String("token", "", "Static bearer token for server auth (default: LUTINE_TOKEN env)")
	useOIDC := fs.Bool("oidc", false, "Authenticate via GitHub Actions OIDC")
	oidcAudience := fs.String("oidc-audience", "", "OIDC token audience (defaults to --server)")
	repo := fs.String("repo", "", "Repository name (owner/name)")
	prNum := fs.Int("pr", 0, "Pull request number")
	project := fs.String("project", "", "Project name")
	commitSHA := fs.String("commit", "", "Commit SHA")
	region := fs.String("region", "", "Optional region override (must match pushed plan)")
	environment := fs.String("env", "", "Optional environment override (must match pushed plan)")
	configPath := fs.String("config", "", "Path to .lutine.yaml config file (auto-discovered if present)")
	paranoid := fs.Bool("paranoid", false, "Use paranoid mode matching the pushed plan")
	planPath := fs.String("plan", "", "Path to saved Terraform/OpenTofu JSON plan or scrubbed-plan.v1 artifact (default: positional arg or stdin)")
	planDigestKeyFile := fs.String("plan-digest-key-file", "", "Path to key file (>=16 bytes) for keyed HMAC-SHA256 plan_digest (or set LUTINE_PLAN_DIGEST_KEY)")
	cliVersion := fs.String("cli-version", "", "Running OpenTofu/Terraform CLI version to check against the saved plan's terraform_version")
	requireDigest := fs.Bool("require-digest", false, "Require matching keyed plan_digest on both the approved review and the saved plan")
	strictConflicts := fs.Bool("strict-conflicts", false, "Block apply when any other open or closed-unmerged PR touches the same project")
	allowConflicts := fs.Bool("allow-conflicts", false, "Allow apply even if another unmerged PR touches the same project")
	format := fs.String("format", "text", "Output format: text or json")

	if err := fs.Parse(args); err != nil {
		return err
	}

	srv, err := resolveServerURL(*serverURL, *allowInsecureHTTP)
	if err != nil {
		return err
	}
	if *prNum <= 0 && !*useOIDC {
		return fmt.Errorf("--pr > 0 is required (or use --oidc on a pull_request workflow)")
	}

	pth := strings.TrimSpace(*planPath)
	if pth == "" {
		if fs.NArg() > 1 {
			return fmt.Errorf("verify accepts a single plan input (%d given)", fs.NArg())
		}
		if fs.NArg() == 1 {
			pth = fs.Arg(0)
		} else {
			pth = "-"
		}
	} else if fs.NArg() > 0 {
		return fmt.Errorf("cannot combine --plan with positional plan arguments")
	}

	cfg, err := config.LoadOptional(*configPath)
	if err != nil {
		return err
	}
	planDigestKey, err := loadPlanDigestKey(*planDigestKeyFile)
	if err != nil {
		return err
	}

	art, err := loadSinglePlanArtifact(pth, *project, *region, *environment, *paranoid, planDigestKey, stdin)
	if err != nil {
		return err
	}

	ctx := context.Background()
	bearer, authType, err := resolveServerAuth(ctx, srv, *token, *useOIDC, *oidcAudience)
	if err != nil {
		return err
	}

	res, err := github.VerifyPlan(ctx, github.VerifyPlanOptions{
		ServerURL:         srv,
		BearerToken:       bearer,
		AuthType:          authType,
		Repo:              strings.TrimSpace(*repo),
		PRNumber:          *prNum,
		Project:           art.Project,
		CommitSHA:         strings.TrimSpace(*commitSHA),
		ChangesHash:       scrub.ProjectChangesHash(art),
		BundleChangesHash: singleProjectBundleChangesHash(art, cfg),
		PlanDigest:        art.PlanDigest,
		TerraformVersion:  strings.TrimSpace(art.Plan.TerraformVersion),
		CLIVersion:        strings.TrimSpace(*cliVersion),
		HasChanges:        planHasMutatingChanges(art.Plan),
		Incomplete:        art.Plan.IsIncomplete(),
		RequireDigest:     *requireDigest,
		StrictConflicts:   *strictConflicts,
		AllowConflicts:    *allowConflicts,
	})
	if err != nil {
		return err
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "json":
		outBytes, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return err
		}
		_, _ = io.WriteString(stdout, string(outBytes)+"\n")
	case "text", "":
		verdict := "ALLOWED"
		if !res.Allowed {
			verdict = "BLOCKED"
		}
		fmt.Fprintf(stdout, "Lutine verify: %s (%s #%d, project %s)\n", verdict, res.Repo, res.PRNumber, res.Project)
		for _, ch := range res.Checks {
			icon := "✓"
			switch ch.Status {
			case "fail":
				icon = "✗"
			case "warn":
				icon = "!"
			}
			fmt.Fprintf(stdout, "  %s [%s] %s\n", icon, ch.Name, ch.Message)
		}
	default:
		return fmt.Errorf("unsupported --format %q (use text or json)", *format)
	}

	if !res.Allowed {
		return &exitError{
			code: 2,
			msg:  fmt.Sprintf("apply verification blocked for %s: %s", res.Project, strings.Join(res.Reasons, "; ")),
		}
	}
	return nil
}
