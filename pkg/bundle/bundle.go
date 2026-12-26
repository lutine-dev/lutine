package bundle

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/lutine-dev/lutine/pkg/scrub"
	"github.com/lutine-dev/lutine/pkg/semantic"
)

const SchemaVersion = "1"

// Bundle is the versioned, scrubbed artifact exchanged between the Apache-2.0 CLI
// and the Lutine review server / UI.
type Bundle struct {
	SchemaVersion string           `json:"schema_version"`
	PlanHash      string           `json:"plan_hash"`
	GeneratedAt   time.Time        `json:"generated_at"`
	Paranoid      bool             `json:"paranoid,omitempty"`
	Context       Context          `json:"context"`
	Summary       Summary          `json:"summary"`
	ScrubReport   scrub.Report     `json:"scrub_report"`
	RiskFindings  []RiskFinding    `json:"risk_findings,omitempty"`
	DiffGroups    []DiffGroup      `json:"diff_groups"`
	DriftGroups   []DiffGroup      `json:"drift_groups,omitempty"`
	OutputChanges []OutputChange   `json:"output_changes,omitempty"`
	Projects      []ProjectSummary `json:"projects"`
}

// Context identifies the VCS and runner provenance of a bundle.
type Context struct {
	Repo      string `json:"repo,omitempty"`
	PRNumber  int    `json:"pr_number,omitempty"`
	CommitSHA string `json:"commit_sha,omitempty"`
	Author    string `json:"author,omitempty"`
	Runner    string `json:"runner,omitempty"`
}

// Summary holds high-level PR/plan counts and compression metrics.
type Summary struct {
	ProjectsTotal       int    `json:"projects_total"`
	ProjectsChanged     int    `json:"projects_changed"`
	Add                 int    `json:"add"`
	Change              int    `json:"change"`
	Destroy             int    `json:"destroy"`
	Replace             int    `json:"replace"`
	Forget              int    `json:"forget,omitempty"`
	Import              int    `json:"import,omitempty"`
	Move                int    `json:"move,omitempty"`
	Drift               int    `json:"drift,omitempty"`
	OutputsChanged      int    `json:"outputs_changed,omitempty"`
	Incomplete          bool   `json:"incomplete,omitempty"`
	DeferredChanges     int    `json:"deferred_changes,omitempty"`
	ActionInvocations   int    `json:"action_invocations,omitempty"`
	MaxRisk             string `json:"max_risk"`
	SensitiveChanges    int    `json:"sensitive_changes"`
	SecondaryRedactions int    `json:"secondary_redactions"`
	RawBytes            int    `json:"raw_bytes"`
	CompactBytes        int    `json:"compact_bytes"`
}

// RiskFinding describes a deterministic PR-level risk rule match.
type RiskFinding struct {
	RuleID   string   `json:"rule_id"`
	Severity string   `json:"severity"` // low, medium, high, critical
	Message  string   `json:"message"`
	Targets  []string `json:"targets,omitempty"`
}

// DiffGroup collapses identical (or region-parameterized) resource diffs across projects.
type DiffGroup struct {
	Fingerprint    string              `json:"fingerprint"`
	ResourceType   string              `json:"resource_type"`
	Action         string              `json:"action"`            // create, update, delete, replace, forget, unsupported
	Actions        []string            `json:"actions,omitempty"` // original Terraform/OpenTofu action sequence
	Risk           string              `json:"risk"`
	RiskReasons    []string            `json:"risk_reasons,omitempty"`
	FormattingOnly bool                `json:"formatting_only,omitempty"`
	Parameterized  bool                `json:"parameterized,omitempty"`
	ReplacePaths   []string            `json:"replace_paths,omitempty"`
	AttrDiffs      []semantic.AttrDiff `json:"attr_diffs"`
	Members        []Member            `json:"members"`
}

// OutputChange captures a scrubbed, diffed change to a root module output.
type OutputChange struct {
	Project   string            `json:"project"`
	Region    string            `json:"region,omitempty"`
	Name      string            `json:"name"`
	Action    string            `json:"action"`
	Actions   []string          `json:"actions,omitempty"`
	Sensitive bool              `json:"sensitive,omitempty"`
	Diff      semantic.AttrDiff `json:"diff"`
}

// Member identifies one concrete resource instance belonging to a DiffGroup.
type Member struct {
	Project      string   `json:"project"`
	Region       string   `json:"region,omitempty"`
	Environment  string   `json:"environment,omitempty"`
	Address      string   `json:"address"`
	Actions      []string `json:"actions,omitempty"`
	ActionReason string   `json:"action_reason,omitempty"`
}

// ProjectSummary summarizes counts for each input plan file / project.
type ProjectSummary struct {
	Name              string `json:"name"`
	Region            string `json:"region,omitempty"`
	Environment       string `json:"environment,omitempty"`
	TerraformVersion  string `json:"terraform_version,omitempty"`
	PlanDigest        string `json:"plan_digest,omitempty"`
	Add               int    `json:"add"`
	Change            int    `json:"change"`
	Destroy           int    `json:"destroy"`
	Replace           int    `json:"replace"`
	Forget            int    `json:"forget,omitempty"`
	Import            int    `json:"import,omitempty"`
	Move              int    `json:"move,omitempty"`
	Drift             int    `json:"drift,omitempty"`
	OutputsChanged    int    `json:"outputs_changed,omitempty"`
	Incomplete        bool   `json:"incomplete,omitempty"`
	DeferredChanges   int    `json:"deferred_changes,omitempty"`
	ActionInvocations int    `json:"action_invocations,omitempty"`
	RawBytes          int    `json:"raw_bytes"`
}

// MinPlanDigestKeyBytes is the minimum key length (128 bits) required for
// keyed HMAC-SHA256 plan_digest computation.
const MinPlanDigestKeyBytes = 16

// KeyedDigestBytes returns a keyed HMAC-SHA256 digest ("hmac-sha256:<hex>") of raw bytes,
// suitable for opt-in per-project raw plan_digest artifact binding without enabling
// offline secret guess confirmation by anyone who does not hold key.
func KeyedDigestBytes(key, raw []byte) (string, error) {
	if len(key) < MinPlanDigestKeyBytes {
		return "", fmt.Errorf("plan digest key must be at least %d bytes (got %d)", MinPlanDigestKeyBytes, len(key))
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(raw)
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil)), nil
}

// DigestBytes returns an unsalted SHA-256 digest ("sha256:<hex>") of raw bytes.
//
// Warning: DigestBytes produces an unsalted SHA-256 and MUST NOT be exposed for
// raw plans that may contain secrets; someone who knows the rest of a plan could
// use it to confirm a guess at a short secret offline. Use KeyedDigestBytes with
// a runner-held key for per-project plan_digest values instead.
func DigestBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// IsValidSHA256Digest reports whether s has the canonical "sha256:<64-lowercase-hex>" form.
func IsValidSHA256Digest(s string) bool {
	return scrub.IsValidSHA256Digest(s)
}

// IsValidPlanDigest reports whether s has a valid per-project plan_digest form:
// keyed "hmac-sha256:<64-lowercase-hex>" or legacy "sha256:<64-lowercase-hex>".
func IsValidPlanDigest(s string) bool {
	return scrub.IsValidPlanDigest(s)
}

// ComputePlanHash returns a deterministic SHA-256 digest of the canonical scrubbed review
// (diffs, drift, output changes, risk findings, and canonical project summaries),
// excluding transport metrics such as raw_bytes, plan_digest, compact_bytes, and timestamps.
// Treat plan_hash as an identifier for the scrubbed review; use an opt-in keyed per-project
// plan_digest (or an independent trusted artifact digest) to bind approval to a specific saved raw plan.
func ComputePlanHash(b *Bundle) string {
	type hashProject struct {
		Name             string `json:"name"`
		Region           string `json:"region,omitempty"`
		Environment      string `json:"environment,omitempty"`
		TerraformVersion string `json:"terraform_version,omitempty"`
		Add              int    `json:"add"`
		Change           int    `json:"change"`
		Destroy          int    `json:"destroy"`
		Replace          int    `json:"replace"`
		Drift            int    `json:"drift,omitempty"`
		OutputsChanged   int    `json:"outputs_changed,omitempty"`
		Incomplete       bool   `json:"incomplete,omitempty"`
		DeferredChanges  int    `json:"deferred_changes,omitempty"`
	}
	type hashPayload struct {
		SchemaVersion string         `json:"schema_version"`
		Paranoid      bool           `json:"paranoid,omitempty"`
		DiffGroups    []DiffGroup    `json:"diff_groups"`
		DriftGroups   []DiffGroup    `json:"drift_groups,omitempty"`
		OutputChanges []OutputChange `json:"output_changes,omitempty"`
		RiskFindings  []RiskFinding  `json:"risk_findings,omitempty"`
		Projects      []hashProject  `json:"projects"`
	}

	diffGroups := b.DiffGroups
	if diffGroups == nil {
		diffGroups = []DiffGroup{}
	}
	projects := make([]hashProject, 0, len(b.Projects))
	for _, p := range b.Projects {
		projects = append(projects, hashProject{
			Name:             p.Name,
			Region:           p.Region,
			Environment:      p.Environment,
			TerraformVersion: p.TerraformVersion,
			Add:              p.Add,
			Change:           p.Change,
			Destroy:          p.Destroy,
			Replace:          p.Replace,
			Drift:            p.Drift,
			OutputsChanged:   p.OutputsChanged,
			Incomplete:       p.Incomplete,
			DeferredChanges:  p.DeferredChanges,
		})
	}

	raw, _ := json.Marshal(hashPayload{
		SchemaVersion: b.SchemaVersion,
		Paranoid:      b.Paranoid,
		DiffGroups:    diffGroups,
		DriftGroups:   b.DriftGroups,
		OutputChanges: b.OutputChanges,
		RiskFindings:  b.RiskFindings,
		Projects:      projects,
	})
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Parse decodes a JSON-encoded bundle.v1.json payload and validates its schema,
// review digest (plan_hash), counts, and reported risk severity.
func Parse(raw []byte) (*Bundle, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("invalid bundle JSON: expected JSON object")
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var b Bundle
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("parse bundle JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse bundle JSON: unexpected trailing data")
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return &b, nil
}

// Validate verifies the bundle schema version, recomputes and checks plan_hash,
// verifies summary counts (against projects and group members) and project metadata, and
// confirms summary.max_risk matches the highest severity across diff_groups and risk_findings.
func (b *Bundle) Validate() error {
	if b == nil {
		return errors.New("nil bundle")
	}
	if b.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported bundle schema_version %q (expected %q)", b.SchemaVersion, SchemaVersion)
	}
	if !IsValidSHA256Digest(b.PlanHash) {
		return fmt.Errorf("invalid or missing bundle plan_hash %q (expected sha256:<64 lowercase hex>)", b.PlanHash)
	}
	if computed := ComputePlanHash(b); b.PlanHash != computed {
		return fmt.Errorf("bundle plan_hash mismatch: reported %s, computed %s", b.PlanHash, computed)
	}

	if b.Summary.ProjectsTotal < 0 || b.Summary.ProjectsChanged < 0 ||
		b.Summary.Add < 0 || b.Summary.Change < 0 || b.Summary.Destroy < 0 || b.Summary.Replace < 0 ||
		b.Summary.Drift < 0 || b.Summary.OutputsChanged < 0 || b.Summary.DeferredChanges < 0 ||
		b.Summary.SensitiveChanges < 0 || b.Summary.SecondaryRedactions < 0 ||
		b.Summary.RawBytes < 0 || b.Summary.CompactBytes < 0 {
		return errors.New("invalid bundle summary: negative counts are not allowed")
	}
	if b.ScrubReport.SensitiveFieldsMasked < 0 || b.ScrubReport.SensitiveChanges < 0 ||
		b.ScrubReport.SecondaryRedactions < 0 || b.ScrubReport.FailClosedRedactions < 0 {
		return errors.New("invalid bundle scrub_report: negative counts are not allowed")
	}
	if riskRank(b.Summary.MaxRisk) == 0 {
		return fmt.Errorf("invalid bundle summary.max_risk %q (expected low, medium, high, or critical)", b.Summary.MaxRisk)
	}
	if b.Summary.ProjectsTotal != len(b.Projects) {
		return fmt.Errorf("bundle summary.projects_total (%d) does not match projects length (%d)", b.Summary.ProjectsTotal, len(b.Projects))
	}
	if b.Summary.ProjectsChanged > b.Summary.ProjectsTotal {
		return fmt.Errorf("bundle summary.projects_changed (%d) exceeds projects_total (%d)", b.Summary.ProjectsChanged, b.Summary.ProjectsTotal)
	}

	seenProjects := make(map[string]struct{}, len(b.Projects))
	var (
		sumAdd, sumChange, sumDestroy, sumReplace  int
		sumForget, sumImport, sumMove              int
		sumDrift, sumOutputs, sumDeferred, sumActs int
		anyIncomplete                              bool
	)
	for i, p := range b.Projects {
		if strings.TrimSpace(p.Name) == "" {
			return fmt.Errorf("bundle projects[%d]: name is required", i)
		}
		if _, dup := seenProjects[p.Name]; dup {
			return fmt.Errorf("bundle projects[%d]: duplicate project name %q", i, p.Name)
		}
		seenProjects[p.Name] = struct{}{}
		if p.Add < 0 || p.Change < 0 || p.Destroy < 0 || p.Replace < 0 ||
			p.Forget < 0 || p.Import < 0 || p.Move < 0 ||
			p.Drift < 0 || p.OutputsChanged < 0 || p.DeferredChanges < 0 ||
			p.ActionInvocations < 0 || p.RawBytes < 0 {
			return fmt.Errorf("bundle projects[%d] (%s): negative counts are not allowed", i, p.Name)
		}
		if p.PlanDigest != "" && !IsValidPlanDigest(p.PlanDigest) {
			return fmt.Errorf("bundle projects[%d] (%s): invalid plan_digest %q", i, p.Name, p.PlanDigest)
		}
		if (p.DeferredChanges > 0 || p.ActionInvocations > 0) && !p.Incomplete {
			return fmt.Errorf("bundle projects[%d] (%s): deferred_changes=%d action_invocations=%d requires incomplete=true", i, p.Name, p.DeferredChanges, p.ActionInvocations)
		}
		sumAdd += p.Add
		sumChange += p.Change
		sumDestroy += p.Destroy
		sumReplace += p.Replace
		sumForget += p.Forget
		sumImport += p.Import
		sumMove += p.Move
		sumDrift += p.Drift
		sumOutputs += p.OutputsChanged
		sumDeferred += p.DeferredChanges
		sumActs += p.ActionInvocations
		if p.Incomplete {
			anyIncomplete = true
		}
	}

	if b.Summary.Forget < 0 || b.Summary.Import < 0 || b.Summary.Move < 0 || b.Summary.ActionInvocations < 0 {
		return errors.New("bundle summary counts must be >= 0")
	}
	if b.Summary.Add != sumAdd || b.Summary.Change != sumChange ||
		b.Summary.Destroy != sumDestroy || b.Summary.Replace != sumReplace ||
		b.Summary.Forget != sumForget || b.Summary.Import != sumImport || b.Summary.Move != sumMove ||
		b.Summary.Drift != sumDrift || b.Summary.OutputsChanged != sumOutputs ||
		b.Summary.DeferredChanges != sumDeferred || b.Summary.ActionInvocations != sumActs {
		return errors.New("bundle summary counts do not match project totals")
	}
	if (b.Summary.DeferredChanges > 0 || b.Summary.ActionInvocations > 0) && !b.Summary.Incomplete {
		return fmt.Errorf("bundle summary: deferred_changes=%d action_invocations=%d requires incomplete=true", b.Summary.DeferredChanges, b.Summary.ActionInvocations)
	}
	if b.Summary.Incomplete != anyIncomplete {
		return fmt.Errorf("bundle summary.incomplete (%v) does not match project incomplete flags (%v)", b.Summary.Incomplete, anyIncomplete)
	}

	expectedMaxRisk := "low"
	members := make(map[string]int)
	for i, g := range b.DiffGroups {
		if err := validateGroup("diff_groups", i, g); err != nil {
			return err
		}
		expectedMaxRisk = maxRisk(expectedMaxRisk, g.Risk)
		members[g.Action] += len(g.Members)
	}
	// Accept separated Forget counter (current) as well as legacy bundles that folded forget into Destroy.
	destroyAndForgetOK := (b.Summary.Destroy == members["delete"] && b.Summary.Forget == members["forget"]) ||
		(b.Summary.Forget == 0 && b.Summary.Destroy == members["delete"]+members["forget"])
	if b.Summary.Add != members["create"] ||
		b.Summary.Change != members["update"] ||
		b.Summary.Replace != members["replace"] ||
		!destroyAndForgetOK ||
		b.Summary.Import != members["import"] ||
		b.Summary.Move != members["move"] {
		return fmt.Errorf("bundle summary counts (add %d, change %d, replace %d, destroy %d, forget %d, import %d, move %d) do not match diff_groups members (%d, %d, %d, %d, %d, %d, %d)",
			b.Summary.Add, b.Summary.Change, b.Summary.Replace, b.Summary.Destroy, b.Summary.Forget, b.Summary.Import, b.Summary.Move,
			members["create"], members["update"], members["replace"], members["delete"], members["forget"], members["import"], members["move"])
	}
	driftMembers := 0
	for i, g := range b.DriftGroups {
		if err := validateGroup("drift_groups", i, g); err != nil {
			return err
		}
		driftMembers += len(g.Members)
	}
	if b.Summary.Drift != driftMembers {
		return fmt.Errorf("bundle summary.drift (%d) does not match drift_groups members (%d)", b.Summary.Drift, driftMembers)
	}
	if len(b.OutputChanges) != b.Summary.OutputsChanged {
		return fmt.Errorf("bundle summary.outputs_changed (%d) does not match output_changes length (%d)", b.Summary.OutputsChanged, len(b.OutputChanges))
	}
	for i, oc := range b.OutputChanges {
		if strings.TrimSpace(oc.Name) == "" {
			return fmt.Errorf("bundle output_changes[%d]: name is required", i)
		}
		if !isValidAction(oc.Action) {
			return fmt.Errorf("bundle output_changes[%d] (%s): invalid action %q", i, oc.Name, oc.Action)
		}
	}
	for i, rf := range b.RiskFindings {
		if strings.TrimSpace(rf.RuleID) == "" {
			return fmt.Errorf("bundle risk_findings[%d]: rule_id is required", i)
		}
		if riskRank(rf.Severity) == 0 {
			return fmt.Errorf("bundle risk_findings[%d] (%s): invalid severity %q", i, rf.RuleID, rf.Severity)
		}
		expectedMaxRisk = maxRisk(expectedMaxRisk, rf.Severity)
	}

	if b.Summary.MaxRisk != expectedMaxRisk {
		return fmt.Errorf("bundle summary.max_risk mismatch: reported %q, evaluated %q from diff_groups and risk_findings", b.Summary.MaxRisk, expectedMaxRisk)
	}
	return nil
}

func validateGroup(field string, idx int, g DiffGroup) error {
	if strings.TrimSpace(g.ResourceType) == "" {
		return fmt.Errorf("bundle %s[%d]: resource_type is required", field, idx)
	}
	if !isValidAction(g.Action) {
		return fmt.Errorf("bundle %s[%d]: invalid action %q", field, idx, g.Action)
	}
	if riskRank(g.Risk) == 0 {
		return fmt.Errorf("bundle %s[%d]: invalid risk %q", field, idx, g.Risk)
	}
	if len(g.Members) == 0 {
		return fmt.Errorf("bundle %s[%d]: at least one member is required", field, idx)
	}
	for j, m := range g.Members {
		if strings.TrimSpace(m.Project) == "" {
			return fmt.Errorf("bundle %s[%d].members[%d]: project is required", field, idx, j)
		}
		if strings.TrimSpace(m.Address) == "" {
			return fmt.Errorf("bundle %s[%d].members[%d]: address is required", field, idx, j)
		}
	}
	return nil
}

func isValidAction(action string) bool {
	switch action {
	case "create", "update", "delete", "replace", "forget", "import", "move", "unsupported":
		return true
	default:
		return false
	}
}

func riskRank(level string) int {
	switch level {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func maxRisk(a, b string) string {
	if riskRank(a) >= riskRank(b) {
		return a
	}
	return b
}
