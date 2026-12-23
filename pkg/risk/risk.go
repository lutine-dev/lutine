package risk

import (
	"fmt"
	"sort"
	"strings"

	"github.com/lutine-dev/lutine/pkg/bundle"
	"github.com/lutine-dev/lutine/pkg/config"
	"github.com/lutine-dev/lutine/pkg/plan"
	"github.com/lutine-dev/lutine/pkg/semantic"
)

const (
	Low      = "low"
	Medium   = "medium"
	High     = "high"
	Critical = "critical"
)

// IsValid reports whether level is a recognized risk level (case-insensitive).
func IsValid(level string) bool {
	return Rank(strings.ToLower(level)) > 0
}

// Rank maps a severity string to a sortable integer.
func Rank(level string) int {
	switch level {
	case Critical:
		return 4
	case High:
		return 3
	case Medium:
		return 2
	case Low:
		return 1
	default:
		return 0
	}
}

// Max returns the higher of two risk levels.
func Max(a, b string) string {
	if Rank(a) >= Rank(b) {
		return a
	}
	return b
}

var statefulFragments = []string{
	"db_instance",
	"rds_cluster",
	"sql_database",
	"s3_bucket",
	"storage_bucket",
	"vault_mount",
	"vault_auth_backend",
	"kms_key",
	"nomad_volume",
	"nomad_dynamic_host_volume",
	"persistent_volume",
	"stateful_set",
	"bigquery_dataset",
	"spanner_instance",
}

var securityBoundaryFragments = []string{
	"_iam_",
	"iam_policy",
	"iam_role",
	"vault_policy",
	"vault_pki_",
	"vault_jwt_",
	"tailscale_acl",
	"security_group",
	"firewall",
	"network_acl",
	"branch_protection",
	"repository_ruleset",
	"nomad_acl_policy",
}

var workloadFragments = []string{
	"nomad_job",
	"ecs_service",
	"kubernetes_deployment",
	"kubernetes_daemonset",
	"helm_release",
	"cloud_run_service",
	"cloud_run_v2_service",
	"lambda_function",
}

// EvaluateResource classifies a single resource change deterministically.
func EvaluateResource(resourceType, action string, diffs []semantic.AttrDiff) (string, []string) {
	return EvaluateResourceWithConfig(resourceType, action, diffs, nil)
}

// EvaluateResourceWithConfig classifies a single resource change deterministically,
// extending built-in classifications and applying overrides from cfg when provided.
func EvaluateResourceWithConfig(resourceType, action string, diffs []semantic.AttrDiff, cfg *config.Config) (string, []string) {
	return EvaluateResourceActionsWithConfig(resourceType, action, nil, diffs, cfg)
}

// EvaluateResourceActionsWithConfig classifies a single resource change deterministically,
// using the original Terraform/OpenTofu action sequence to distinguish forget-based
// replacements from destroy-based replacements and to flag unsupported sequences.
func EvaluateResourceActionsWithConfig(resourceType, action string, actions []string, diffs []semantic.AttrDiff, cfg *config.Config) (string, []string) {
	stateful := statefulFragments
	security := securityBoundaryFragments
	workload := workloadFragments
	if cfg != nil {
		stateful = mergeFragments(statefulFragments, cfg.Risk.StatefulResources)
		security = mergeFragments(securityBoundaryFragments, cfg.Risk.SecurityResources)
		workload = mergeFragments(workloadFragments, cfg.Risk.WorkloadResources)
	}

	rt := strings.ToLower(resourceType)
	level := Low
	var reasons []string

	// Formatting-only updates stay low risk unless action is destructive or unsupported.
	allFormattingOnly := len(diffs) > 0
	hasSensitiveChange := false
	for _, d := range diffs {
		if !d.FormattingOnly {
			allFormattingOnly = false
		}
		if d.Sensitive {
			hasSensitiveChange = true
		}
	}

	switch action {
	case "delete":
		if containsAny(rt, stateful) {
			level = Max(level, Critical)
			reasons = append(reasons, fmt.Sprintf("delete of stateful resource %s", resourceType))
		} else {
			level = Max(level, High)
			reasons = append(reasons, fmt.Sprintf("delete of %s", resourceType))
		}
	case "replace":
		if plan.IsForgetReplaceActions(actions) {
			seq := strings.Join(actions, " -> ")
			if containsAny(rt, stateful) {
				level = Max(level, Critical)
				reasons = append(reasons, fmt.Sprintf("replace (forget from state + create, %s) of stateful resource %s", seq, resourceType))
			} else {
				level = Max(level, High)
				reasons = append(reasons, fmt.Sprintf("replace (forget from state + create, %s) of %s", seq, resourceType))
			}
		} else {
			if containsAny(rt, stateful) {
				level = Max(level, Critical)
				reasons = append(reasons, fmt.Sprintf("replace of stateful resource %s", resourceType))
			} else {
				level = Max(level, High)
				reasons = append(reasons, fmt.Sprintf("replace of %s", resourceType))
			}
		}
	case "forget":
		if containsAny(rt, stateful) {
			level = Max(level, Critical)
			reasons = append(reasons, fmt.Sprintf("forget (remove from state) of stateful resource %s", resourceType))
		} else {
			level = Max(level, High)
			reasons = append(reasons, fmt.Sprintf("forget (remove from state) of %s", resourceType))
		}
	case plan.ActionUnsupported:
		seq := strings.Join(actions, ", ")
		if containsAny(rt, stateful) {
			level = Max(level, Critical)
			reasons = append(reasons, fmt.Sprintf("unsupported action sequence [%s] on stateful resource %s", seq, resourceType))
		} else {
			level = Max(level, High)
			reasons = append(reasons, fmt.Sprintf("unsupported action sequence [%s] on %s", seq, resourceType))
		}
	}

	if containsAny(rt, security) && !allFormattingOnly {
		level = Max(level, High)
		reasons = append(reasons, fmt.Sprintf("security/access boundary change on %s", resourceType))
	}

	if action == "update" && containsAny(rt, workload) && !allFormattingOnly {
		level = Max(level, Medium)
		reasons = append(reasons, fmt.Sprintf("in-place update may restart workload (%s)", resourceType))
	}

	if hasSensitiveChange {
		level = Max(level, Medium)
		reasons = append(reasons, "sensitive attribute changed")
	}

	if cfg != nil {
		for _, ov := range cfg.Risk.Overrides {
			if !matchResourceType(resourceType, ov.ResourceType) {
				continue
			}
			if !matchAction(action, ov.Actions) {
				continue
			}
			newLevel := strings.ToLower(strings.TrimSpace(ov.Risk))
			if !IsValid(newLevel) {
				continue
			}
			lowered := Rank(newLevel) < Rank(level)
			level = newLevel
			if lowered {
				if ov.Reason != "" {
					reasons = []string{ov.Reason}
				} else {
					reasons = nil
				}
			} else if ov.Reason != "" {
				reasons = append(reasons, ov.Reason)
			}
		}
	}

	return level, reasons
}

// EvaluatePR computes cross-project / PR-wide risk findings (e.g. simultaneous multi-region prod rollout).
func EvaluatePR(groups []bundle.DiffGroup) []bundle.RiskFinding {
	return EvaluatePRWithConfig(groups, nil)
}

// EvaluatePRWithConfig computes cross-project / PR-wide risk findings,
// incorporating custom resource classifications from cfg when provided.
func EvaluatePRWithConfig(groups []bundle.DiffGroup, cfg *config.Config) []bundle.RiskFinding {
	stateful := statefulFragments
	security := securityBoundaryFragments
	workload := workloadFragments
	if cfg != nil {
		stateful = mergeFragments(statefulFragments, cfg.Risk.StatefulResources)
		security = mergeFragments(securityBoundaryFragments, cfg.Risk.SecurityResources)
		workload = mergeFragments(workloadFragments, cfg.Risk.WorkloadResources)
	}

	var findings []bundle.RiskFinding

	// 1. Stateful destroys / replacements / state removals
	var statefulTargets []string
	for _, g := range groups {
		if g.Risk == Critical && (g.Action == "delete" || g.Action == "replace" || g.Action == "forget") &&
			containsAny(strings.ToLower(g.ResourceType), stateful) {
			for _, m := range g.Members {
				statefulTargets = append(statefulTargets, fmt.Sprintf("%s:%s", m.Project, m.Address))
			}
		}
	}
	if len(statefulTargets) > 0 {
		sort.Strings(statefulTargets)
		findings = append(findings, bundle.RiskFinding{
			RuleID:   "stateful-destructive-change",
			Severity: Critical,
			Message:  fmt.Sprintf("%d stateful resource(s) scheduled for destroy, replacement, or state removal", len(statefulTargets)),
			Targets:  statefulTargets,
		})
	}

	// 2. Simultaneous multi-region production changes for the same resource type
	prodRegionsByType := make(map[string]map[string]struct{})
	prodTargetsByType := make(map[string][]string)
	for _, g := range groups {
		if g.FormattingOnly {
			continue
		}
		for _, m := range g.Members {
			if cfg.IsProductionEnvironment(m.Environment) && m.Region != "" {
				if prodRegionsByType[g.ResourceType] == nil {
					prodRegionsByType[g.ResourceType] = make(map[string]struct{})
				}
				prodRegionsByType[g.ResourceType][m.Region] = struct{}{}
				prodTargetsByType[g.ResourceType] = append(prodTargetsByType[g.ResourceType], fmt.Sprintf("%s (%s)", m.Project, m.Region))
			}
		}
	}
	types := make([]string, 0, len(prodRegionsByType))
	for rt := range prodRegionsByType {
		types = append(types, rt)
	}
	sort.Strings(types)
	for _, rt := range types {
		regs := prodRegionsByType[rt]
		if len(regs) > 1 {
			regList := make([]string, 0, len(regs))
			for r := range regs {
				regList = append(regList, r)
			}
			sort.Strings(regList)
			targets := uniqueSorted(prodTargetsByType[rt])
			sev := High
			if containsAny(strings.ToLower(rt), workload) {
				sev = Critical
			}
			findings = append(findings, bundle.RiskFinding{
				RuleID:   "multi-region-prod-change",
				Severity: sev,
				Message:  fmt.Sprintf("Modifies %s across %d production regions simultaneously (%s)", rt, len(regList), strings.Join(regList, ", ")),
				Targets:  targets,
			})
		}
	}

	// 3. Security boundary changes
	var secTargets []string
	for _, g := range groups {
		if g.FormattingOnly {
			continue
		}
		if containsAny(strings.ToLower(g.ResourceType), security) {
			for _, m := range g.Members {
				secTargets = append(secTargets, fmt.Sprintf("%s:%s", m.Project, m.Address))
			}
		}
	}
	if len(secTargets) > 0 {
		findings = append(findings, bundle.RiskFinding{
			RuleID:   "security-boundary-change",
			Severity: High,
			Message:  fmt.Sprintf("%d IAM/policy/network boundary resource(s) modified", len(secTargets)),
			Targets:  uniqueSorted(secTargets),
		})
	}

	// 4. Unsupported Terraform/OpenTofu action sequences
	var unsupportedTargets []string
	unsupportedSev := High
	for _, g := range groups {
		if g.Action != plan.ActionUnsupported {
			continue
		}
		if Rank(g.Risk) > Rank(unsupportedSev) {
			unsupportedSev = g.Risk
		}
		seq := strings.Join(g.Actions, ",")
		for _, m := range g.Members {
			target := fmt.Sprintf("%s:%s", m.Project, m.Address)
			if seq != "" {
				target = fmt.Sprintf("%s [%s]", target, seq)
			}
			unsupportedTargets = append(unsupportedTargets, target)
		}
	}
	if len(unsupportedTargets) > 0 {
		findings = append(findings, bundle.RiskFinding{
			RuleID:   "unsupported-action-sequence",
			Severity: unsupportedSev,
			Message:  fmt.Sprintf("%d resource(s) use an unsupported Terraform/OpenTofu action sequence", len(unsupportedTargets)),
			Targets:  uniqueSorted(unsupportedTargets),
		})
	}

	sort.Slice(findings, func(i, j int) bool {
		ri, rj := Rank(findings[i].Severity), Rank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return findings[i].RuleID < findings[j].RuleID
	})
	return findings
}

func mergeFragments(base, extra []string) []string {
	if len(extra) == 0 {
		return base
	}
	out := make([]string, len(base), len(base)+len(extra))
	copy(out, base)
	for _, e := range extra {
		if s := strings.ToLower(strings.TrimSpace(e)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func matchResourceType(resourceType, pattern string) bool {
	rt := strings.ToLower(strings.TrimSpace(resourceType))
	pat := strings.ToLower(strings.TrimSpace(pattern))
	if pat == "" {
		return false
	}
	if strings.HasSuffix(pat, "*") {
		return strings.HasPrefix(rt, strings.TrimSuffix(pat, "*"))
	}
	return rt == pat
}

func matchAction(action string, actions []string) bool {
	if len(actions) == 0 {
		return true
	}
	a := strings.ToLower(strings.TrimSpace(action))
	for _, cand := range actions {
		if strings.ToLower(strings.TrimSpace(cand)) == a {
			return true
		}
	}
	return false
}

func containsAny(s string, frags []string) bool {
	for _, f := range frags {
		if strings.Contains(s, f) {
			return true
		}
	}
	return false
}

func uniqueSorted(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}
