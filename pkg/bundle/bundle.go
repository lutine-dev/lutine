package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/lutine-dev/lutine/pkg/scrub"
	"github.com/lutine-dev/lutine/pkg/semantic"
)

const SchemaVersion = "1"

// Bundle is the versioned, scrubbed artifact exchanged between the Apache-2.0 CLI
// and the ELv2 review server / UI.
type Bundle struct {
	SchemaVersion string           `json:"schema_version"`
	PlanHash      string           `json:"plan_hash"`
	GeneratedAt   time.Time        `json:"generated_at"`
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
	Drift               int    `json:"drift,omitempty"`
	OutputsChanged      int    `json:"outputs_changed,omitempty"`
	Incomplete          bool   `json:"incomplete,omitempty"`
	DeferredChanges     int    `json:"deferred_changes,omitempty"`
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
	RawBytes         int    `json:"raw_bytes"`
}

// ComputePlanHash returns a deterministic SHA-256 digest of the canonical diffs and risk findings,
// suitable for binding PR approvals and audit trails to an exact reviewed plan.
func ComputePlanHash(b *Bundle) string {
	type hashPayload struct {
		SchemaVersion string           `json:"schema_version"`
		DiffGroups    []DiffGroup      `json:"diff_groups"`
		DriftGroups   []DiffGroup      `json:"drift_groups,omitempty"`
		OutputChanges []OutputChange   `json:"output_changes,omitempty"`
		RiskFindings  []RiskFinding    `json:"risk_findings,omitempty"`
		Projects      []ProjectSummary `json:"projects"`
	}
	raw, _ := json.Marshal(hashPayload{
		SchemaVersion: b.SchemaVersion,
		DiffGroups:    b.DiffGroups,
		DriftGroups:   b.DriftGroups,
		OutputChanges: b.OutputChanges,
		RiskFindings:  b.RiskFindings,
		Projects:      b.Projects,
	})
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}
