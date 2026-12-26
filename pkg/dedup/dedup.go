package dedup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lutine-dev/lutine/pkg/bundle"
	"github.com/lutine-dev/lutine/pkg/config"
	"github.com/lutine-dev/lutine/pkg/plan"
	"github.com/lutine-dev/lutine/pkg/risk"
	"github.com/lutine-dev/lutine/pkg/scrub"
	"github.com/lutine-dev/lutine/pkg/semantic"
)

// ProjectInput represents one scrubbed Terraform/OpenTofu plan for a project/workspace.
type ProjectInput struct {
	Name        string
	Region      string
	Environment string
	Scrubbed    *scrub.ScrubbedPlan
	RawBytes    int
	PlanDigest  string
	Paranoid    bool
}

var (
	regionRe      = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(us-(?:gov-)?(?:east|west|central|south)-?\d+|eu-(?:west|central|north|south)-?\d+|ap-(?:south|southeast|northeast|east)-?\d+|(?:ca|sa|me|af|il|mx)-(?:east|west|central|north|south)-?\d+|europe-(?:west|central|north|south|southwest)\d+|asia-(?:east|northeast|south|southeast)\d+|(?:northamerica|southamerica)-(?:northeast|north|south|east|west)\d+|australia-southeast\d+|africa-south\d+|ams\d+|fra\d+|ewr\d+|iad\d+|sjc\d+|sin\d+|tyo\d+)(?:$|[^a-z0-9])`)
	shortRegionRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(eu|us|ap)(?:$|[^a-z0-9])`)
	envNonProdRe  = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:nonprod|non-prod)(?:$|[^a-z0-9])`)
	envStagingRe  = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:preprod|pre-prod|staging|stage|stag|testnet)(?:$|[^a-z0-9])`)
	envProdRe     = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:prod|production|mainnet)(?:$|[^a-z0-9])`)
	envDevRe      = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:dev|development)(?:$|[^a-z0-9])`)
)

type compiledEnvRule struct {
	name     string
	matchers []*regexp.Regexp
}

type groupEntry struct {
	group      *bundle.DiffGroup
	repProject string
	repRegion  string
	literal    string // fingerprint of the first member without token normalization
	mixed      bool   // members differ by region or project tokens
	replaced   []replacedValue
}

// differsByTarget is shown for an old value that is not the same in every member of a group.
const differsByTarget = "(differs by target)"

// replacedValue is what the members of a group had in one attribute whose old value may differ
// across targets without keeping changes apart. On updates/replacements this is any attribute that
// is only known after apply; on deletes/forgets it is a known provider-generated identifier,
// metadata or regional ID attribute.
type replacedValue struct {
	index             int // in AttrDiffs
	literal           string
	normalized        string
	literalDiffers    bool
	normalizedDiffers bool
}

var awsRegionalIDRe = regexp.MustCompile(`^(?:vpc|subnet|sg|ami|eni|vol|rtb|igw|nat|acl|i|lt|tgw|vpce|eipalloc)-[0-9a-f]{8,17}$`)

var deleteVariableAttrs = map[string]bool{
	// Self-identifiers
	"id":                           true,
	"uid":                          true,
	"uuid":                         true,
	"unique_id":                    true,
	"numeric_id":                   true,
	"resource_id":                  true,
	"self_link":                    true,
	"arn":                          true,
	"arn_without_revision":         true,
	"qualified_arn":                true,
	"invoke_arn":                   true,
	"qualified_invoke_arn":         true,
	"policy_id":                    true,
	"instance_id":                  true,
	"volume_id":                    true,
	"allocation_id":                true,
	"allocation_ids":               true,
	"attachment_id":                true,
	"association_id":               true,
	"lease_id":                     true,
	"network_interface_id":         true,
	"primary_network_interface_id": true,
	"main_route_table_id":          true,
	"default_route_table_id":       true,
	"default_security_group_id":    true,
	"default_network_acl_id":       true,
	"owner_id":                     true,
	"hosted_zone_id":               true,
	// Computed revisions, versions, indices and fingerprints
	"etag":                    true,
	"fingerprint":             true,
	"revision":                true,
	"version_id":              true,
	"generation":              true,
	"metageneration":          true,
	"resource_version":        true,
	"modify_index":            true,
	"create_index":            true,
	"job_modify_index":        true,
	"latest_ready_revision":   true,
	"latest_created_revision": true,
	// Computed timestamps
	"create_date":        true,
	"create_time":        true,
	"created_at":         true,
	"creation_date":      true,
	"creation_timestamp": true,
	"date_created":       true,
	"time_created":       true,
	"last_modified":      true,
	"update_time":        true,
	"updated_at":         true,
	"last_updated":       true,
	"last_updated_at":    true,
	"modified_at":        true,
	// Dynamic instance network outputs
	"private_ip":  true,
	"public_ip":   true,
	"private_dns": true,
	"public_dns":  true,
	"network_ip":  true,
	"nat_ip":      true,
}

var deleteRegionalIDAttrs = map[string]bool{
	"vpc_id":                 true,
	"subnet_id":              true,
	"subnet_ids":             true,
	"vpc_security_group_ids": true,
	"security_group_ids":     true,
	"ami":                    true,
}

// isDeleteVariableAttr reports whether path names a provider-generated attribute whose old value
// routinely differs per target on delete/forget. It matches top-level attributes and attributes
// inside list-indexed schema blocks (such as metadata[0].uid or vpc_config[0].vpc_id), not keys
// of user maps (such as tags.id or labels.uid).
func isDeleteVariableAttr(path, value string) bool {
	leaf := path
	if dot := strings.LastIndexByte(path, '.'); dot >= 0 {
		if dot == 0 || path[dot-1] != ']' {
			return false
		}
		leaf = path[dot+1:]
	}
	if bracket := strings.IndexByte(leaf, '['); bracket >= 0 {
		leaf = leaf[:bracket]
	}
	if deleteVariableAttrs[leaf] {
		return true
	}
	return deleteRegionalIDAttrs[leaf] && awsRegionalIDRe.MatchString(value)
}

func isVariableOldValue(action string, d semantic.AttrDiff) bool {
	if d.After == semantic.KnownAfterApply {
		return true
	}
	if (action != "delete" && action != "forget") || d.Action != "remove" || d.Format != "scalar" || d.Sensitive {
		return false
	}
	return isDeleteVariableAttr(d.Path, d.Before)
}

func replacedValues(action string, diffs []semantic.AttrDiff, project, region string) []replacedValue {
	var out []replacedValue
	for i, d := range diffs {
		if isVariableOldValue(action, d) {
			out = append(out, replacedValue{index: i, literal: d.Before, normalized: normalizeTokens(d.Before, project, region)})
		}
	}
	return out
}

// mergeReplaced adds the values of other members. Both lists belong to the same attributes, because
// only changes with equal fingerprints are grouped.
func (e *groupEntry) mergeReplaced(other []replacedValue) {
	for i, o := range other {
		v := &e.replaced[i]
		v.literalDiffers = v.literalDiffers || o.literalDiffers || o.literal != v.literal
		v.normalizedDiffers = v.normalizedDiffers || o.normalizedDiffers || o.normalized != v.normalized
	}
}

// Build merges 1..N scrubbed project plans into a single deduplicated, risk-scored Bundle.
func Build(inputs []ProjectInput, ctx bundle.Context) *bundle.Bundle {
	return BuildWithConfig(inputs, ctx, nil)
}

// BuildWithConfig merges 1..N scrubbed project plans into a single deduplicated, risk-scored Bundle,
// applying optional custom region/environment matching and risk rules from cfg.
func BuildWithConfig(inputs []ProjectInput, ctx bundle.Context, cfg *config.Config) *bundle.Bundle {
	b := &bundle.Bundle{
		SchemaVersion: bundle.SchemaVersion,
		GeneratedAt:   time.Now().UTC(),
		Context:       ctx,
		Summary: bundle.Summary{
			ProjectsTotal: len(inputs),
			MaxRisk:       risk.Low,
		},
		Projects: make([]bundle.ProjectSummary, 0, len(inputs)),
	}

	var customRegionRes []*regexp.Regexp
	var customEnvRules []compiledEnvRule
	if cfg != nil {
		for _, pat := range cfg.Regions.Patterns {
			if re, err := regexp.Compile(pat); err == nil {
				customRegionRes = append(customRegionRes, re)
			}
		}
		for _, rule := range cfg.Environments {
			var matchers []*regexp.Regexp
			for _, pat := range rule.Match {
				if re, err := config.CompileEnvironmentMatcher(pat); err == nil {
					matchers = append(matchers, re)
				}
			}
			if len(matchers) > 0 {
				customEnvRules = append(customEnvRules, compiledEnvRule{
					name:     rule.Name,
					matchers: matchers,
				})
			}
		}
	}

	groupMap := make(map[string]*groupEntry)
	driftGroupMap := make(map[string]*groupEntry)
	var extraUnsupportedTargets []string
	var incompleteTargets []string
	incompleteProjects := 0

	sortedInputs := make([]ProjectInput, len(inputs))
	copy(sortedInputs, inputs)
	for i := range sortedInputs {
		// A name may come from a file name in any encoding. Replace invalid bytes the way JSON does, or
		// plan_hash would no longer match once the bundle is written and read back.
		sortedInputs[i].Name = string([]rune(sortedInputs[i].Name))
	}
	sort.SliceStable(sortedInputs, func(i, j int) bool {
		return sortedInputs[i].Name < sortedInputs[j].Name
	})

	allParanoid := len(sortedInputs) > 0
	for _, in := range sortedInputs {
		if !in.Paranoid {
			allParanoid = false
		}
		reg := in.Region
		env := in.Environment
		if cfg != nil {
			if ov, ok := cfg.Regions.Overrides[in.Name]; ok {
				if reg == "" && ov.Region != "" {
					reg = ov.Region
				}
				if env == "" && ov.Environment != "" {
					env = ov.Environment
				}
			}
		}
		if reg == "" {
			reg = inferRegionWithConfig(in.Name, customRegionRes)
		}
		if env == "" {
			env = inferEnvironmentWithRules(in.Name, customEnvRules)
		}

		ps := bundle.ProjectSummary{
			Name:             in.Name,
			Region:           reg,
			Environment:      env,
			TerraformVersion: in.Scrubbed.Plan.TerraformVersion,
			PlanDigest:       in.PlanDigest,
			RawBytes:         in.RawBytes,
		}
		if in.Scrubbed.Plan.IsIncomplete() {
			ps.Incomplete = true
			ps.DeferredChanges = len(in.Scrubbed.Plan.DeferredChanges)
			ps.ActionInvocations = len(in.Scrubbed.Plan.ActionInvocations)
			b.Summary.Incomplete = true
			b.Summary.DeferredChanges += ps.DeferredChanges
			b.Summary.ActionInvocations += ps.ActionInvocations
			incompleteProjects++
			for _, dc := range in.Scrubbed.Plan.DeferredChanges {
				t := in.Name
				if dc.ResourceChange.Address != "" {
					t += ":" + dc.ResourceChange.Address
				}
				if dc.Reason != "" {
					t += " (" + dc.Reason + ")"
				}
				incompleteTargets = append(incompleteTargets, t)
			}
			for _, ai := range in.Scrubbed.Plan.ActionInvocations {
				t := in.Name
				ref := ai.Address
				if ref == "" {
					ref = strings.Trim(ai.Type+"."+ai.Name, ".")
				}
				if ref != "" {
					t += ":action:" + ref
				} else {
					t += ":action_invocation"
				}
				incompleteTargets = append(incompleteTargets, t)
			}
			if len(in.Scrubbed.Plan.DeferredChanges) == 0 && len(in.Scrubbed.Plan.ActionInvocations) == 0 {
				incompleteTargets = append(incompleteTargets, in.Name+" (complete: false)")
			}
		}
		b.Summary.RawBytes += in.RawBytes
		b.Summary.SensitiveChanges += in.Scrubbed.Report.SensitiveChanges
		b.Summary.SecondaryRedactions += in.Scrubbed.Report.SecondaryRedactions

		b.ScrubReport.SensitiveFieldsMasked += in.Scrubbed.Report.SensitiveFieldsMasked
		b.ScrubReport.SensitiveChanges += in.Scrubbed.Report.SensitiveChanges
		b.ScrubReport.SecondaryRedactions += in.Scrubbed.Report.SecondaryRedactions
		b.ScrubReport.FailClosedRedactions += in.Scrubbed.Report.FailClosedRedactions
		b.ScrubReport.Findings = append(b.ScrubReport.Findings, in.Scrubbed.Report.Findings...)

		projectMutated := len(in.Scrubbed.Plan.ActionInvocations) > 0
		for _, rc := range in.Scrubbed.Plan.ResourceChanges {
			if !rc.IsEffectiveChange() {
				continue
			}
			act := plan.ActionKind(rc.Change.Actions)
			if !plan.IsMutating(act) && act != plan.ActionUnsupported {
				if rc.Change.Importing != nil {
					act = "import"
				} else if strings.TrimSpace(rc.PreviousAddress) != "" {
					act = "move"
				}
			}
			projectMutated = true

			switch act {
			case "create":
				ps.Add++
				b.Summary.Add++
			case "update":
				ps.Change++
				b.Summary.Change++
			case "delete":
				ps.Destroy++
				b.Summary.Destroy++
			case "forget":
				ps.Forget++
				b.Summary.Forget++
			case "replace":
				ps.Replace++
				b.Summary.Replace++
			case "import":
				ps.Import++
				b.Summary.Import++
			case "move":
				ps.Move++
				b.Summary.Move++
			}

			diffs := semantic.DiffChange(rc.Change)
			if rc.Change.Importing != nil {
				afterID := rc.Change.Importing.ID
				if afterID == "" && rc.Change.Importing.Unknown {
					afterID = semantic.KnownAfterApply
				}
				if afterID == "" {
					afterID = "(imported)"
				}
				diffs = append([]semantic.AttrDiff{{
					Path:   "@import",
					Action: "add",
					Format: "scalar",
					After:  afterID,
				}}, diffs...)
			}
			if prev := strings.TrimSpace(rc.PreviousAddress); prev != "" {
				diffs = append([]semantic.AttrDiff{{
					Path:   "@moved_from",
					Action: "update",
					Format: "scalar",
					Before: prev,
					After:  rc.Address,
				}}, diffs...)
			}

			rLevel := addResourceToGroupMap(groupMap, rc, diffs, act, in.Name, reg, env, cfg)
			b.Summary.MaxRisk = risk.Max(b.Summary.MaxRisk, rLevel)
		}

		// Process root module output changes in deterministic key order.
		if len(in.Scrubbed.Plan.OutputChanges) > 0 {
			outKeys := make([]string, 0, len(in.Scrubbed.Plan.OutputChanges))
			for k := range in.Scrubbed.Plan.OutputChanges {
				outKeys = append(outKeys, k)
			}
			sort.Strings(outKeys)
			for _, k := range outKeys {
				ch := in.Scrubbed.Plan.OutputChanges[k]
				act := plan.ActionKind(ch.Actions)
				if !plan.IsMutating(act) && act != plan.ActionUnsupported {
					continue
				}
				d := buildOutputDiff(k, act, ch)
				sens := d.Sensitive || hasSensitiveFlag(ch.BeforeSensitive) || hasSensitiveFlag(ch.AfterSensitive)
				if sens {
					d.Sensitive = true
				}
				b.OutputChanges = append(b.OutputChanges, bundle.OutputChange{
					Project:   in.Name,
					Region:    reg,
					Name:      k,
					Action:    act,
					Actions:   copyStrings(ch.Actions),
					Sensitive: sens,
					Diff:      d,
				})
				if act == plan.ActionUnsupported {
					extraUnsupportedTargets = append(extraUnsupportedTargets,
						fmtUnsupportedTarget(in.Name+":output."+k, ch.Actions))
				}
				ps.OutputsChanged++
				b.Summary.OutputsChanged++
				projectMutated = true
			}
		}

		// Process detected resource drift separately from planned mutations.
		for _, rc := range in.Scrubbed.Plan.ResourceDrift {
			act := plan.ActionKind(rc.Change.Actions)
			if !plan.IsMutating(act) && act != plan.ActionUnsupported {
				continue
			}
			attrDiffs := semantic.DiffChange(rc.Change)
			if act == "update" && len(attrDiffs) == 0 && !reflect.DeepEqual(rc.Change.Before, rc.Change.After) {
				// The provider only wrote an empty map or list where there was none. If both sides look
				// equal instead, the scrubber masked what changed, and the drift is still reported.
				continue
			}
			ps.Drift++
			b.Summary.Drift++
			if act == plan.ActionUnsupported {
				extraUnsupportedTargets = append(extraUnsupportedTargets,
					fmtUnsupportedTarget(in.Name+":drift:"+rc.Address, rc.Change.Actions))
			}
			addResourceToGroupMap(driftGroupMap, rc, attrDiffs, act, in.Name, reg, env, cfg)
		}

		if projectMutated {
			b.Summary.ProjectsChanged++
		}
		b.Projects = append(b.Projects, ps)
	}

	b.Paranoid = allParanoid
	if len(b.ScrubReport.Findings) > 1 {
		sort.Slice(b.ScrubReport.Findings, func(i, j int) bool {
			if b.ScrubReport.Findings[i].Resource != b.ScrubReport.Findings[j].Resource {
				return b.ScrubReport.Findings[i].Resource < b.ScrubReport.Findings[j].Resource
			}
			if b.ScrubReport.Findings[i].Path != b.ScrubReport.Findings[j].Path {
				return b.ScrubReport.Findings[i].Path < b.ScrubReport.Findings[j].Path
			}
			return b.ScrubReport.Findings[i].RuleID < b.ScrubReport.Findings[j].RuleID
		})
	}

	b.DiffGroups = finalizeGroups(groupMap)
	if len(driftGroupMap) > 0 {
		b.DriftGroups = finalizeGroups(driftGroupMap)
	}

	if len(b.OutputChanges) > 1 {
		sort.Slice(b.OutputChanges, func(i, j int) bool {
			if b.OutputChanges[i].Project != b.OutputChanges[j].Project {
				return b.OutputChanges[i].Project < b.OutputChanges[j].Project
			}
			return b.OutputChanges[i].Name < b.OutputChanges[j].Name
		})
	}

	sort.Slice(b.Projects, func(i, j int) bool {
		return b.Projects[i].Name < b.Projects[j].Name
	})

	b.RiskFindings = risk.EvaluatePRWithConfig(b.DiffGroups, cfg)
	if len(extraUnsupportedTargets) > 0 {
		merged := false
		for i := range b.RiskFindings {
			if b.RiskFindings[i].RuleID == "unsupported-action-sequence" {
				b.RiskFindings[i].Targets = mergeUniqueSorted(b.RiskFindings[i].Targets, extraUnsupportedTargets)
				b.RiskFindings[i].Message = fmtUnsupportedFindingMessage(len(b.RiskFindings[i].Targets))
				merged = true
				break
			}
		}
		if !merged {
			targets := mergeUniqueSorted(nil, extraUnsupportedTargets)
			b.RiskFindings = append(b.RiskFindings, bundle.RiskFinding{
				RuleID:   "unsupported-action-sequence",
				Severity: risk.High,
				Message:  fmtUnsupportedFindingMessage(len(targets)),
				Targets:  targets,
			})
		}
	}
	if incompleteProjects > 0 {
		sev := risk.Medium
		msg := "Incomplete plan (complete: false) across " + strconv.Itoa(incompleteProjects) + " project(s); full impact cannot be verified"
		switch {
		case b.Summary.ActionInvocations > 0 && b.Summary.DeferredChanges > 0:
			sev = risk.High
			msg = "Review incomplete: " + strconv.Itoa(b.Summary.ActionInvocations) + " provider action invocation(s) and " + strconv.Itoa(b.Summary.DeferredChanges) + " deferred change(s) across " + strconv.Itoa(incompleteProjects) + " project(s) require manual review"
		case b.Summary.ActionInvocations > 0:
			sev = risk.High
			msg = "Review incomplete: " + strconv.Itoa(b.Summary.ActionInvocations) + " provider action invocation(s) across " + strconv.Itoa(incompleteProjects) + " project(s) cannot be semantically verified and require manual review"
		case b.Summary.DeferredChanges > 0:
			msg = "Incomplete plan: " + strconv.Itoa(b.Summary.DeferredChanges) + " deferred change(s) across " + strconv.Itoa(incompleteProjects) + " project(s); full impact cannot be verified until a follow-up plan/apply"
		}
		b.RiskFindings = append(b.RiskFindings, bundle.RiskFinding{
			RuleID:   "incomplete-plan",
			Severity: sev,
			Message:  msg,
			Targets:  mergeUniqueSorted(nil, incompleteTargets),
		})
	}
	if len(b.RiskFindings) > 1 {
		sort.Slice(b.RiskFindings, func(i, j int) bool {
			ri, rj := risk.Rank(b.RiskFindings[i].Severity), risk.Rank(b.RiskFindings[j].Severity)
			if ri != rj {
				return ri > rj
			}
			return b.RiskFindings[i].RuleID < b.RiskFindings[j].RuleID
		})
	}
	for _, rf := range b.RiskFindings {
		b.Summary.MaxRisk = risk.Max(b.Summary.MaxRisk, rf.Severity)
	}

	b.PlanHash = bundle.ComputePlanHash(b)
	if compactRaw, err := json.Marshal(b); err == nil {
		b.Summary.CompactBytes = len(compactRaw)
	}
	return b
}

func addResourceToGroupMap(
	groupMap map[string]*groupEntry,
	rc plan.ResourceChange,
	attrDiffs []semantic.AttrDiff,
	act, project, reg, env string,
	cfg *config.Config,
) string {
	actionsCopy := copyStrings(rc.Change.Actions)
	rLevel, rReasons := risk.EvaluateResourceActionsWithConfig(rc.Type, act, actionsCopy, attrDiffs, cfg)
	replacePaths := plan.FormatReplacePaths(rc.Change.ReplacePaths)

	fp := fingerprintChange(rc.Type, act, actionsCopy, replacePaths, attrDiffs, project, reg)
	literal := fingerprintChange(rc.Type, act, actionsCopy, replacePaths, attrDiffs, "", "")
	member := bundle.Member{
		Project:      project,
		Region:       reg,
		Environment:  env,
		Address:      rc.Address,
		Actions:      actionsCopy,
		ActionReason: rc.ActionReason,
	}

	replaced := replacedValues(act, attrDiffs, project, reg)

	if entry, ok := groupMap[fp]; ok {
		entry.mergeReplaced(replaced)
		entry.mixed = entry.mixed || entry.literal != literal
		entry.group.Members = append(entry.group.Members, member)
		if risk.Rank(rLevel) > risk.Rank(entry.group.Risk) {
			entry.group.Risk = rLevel
			entry.group.RiskReasons = rReasons
		}
		if len(replacePaths) > 0 {
			entry.group.ReplacePaths = mergeUniqueSorted(entry.group.ReplacePaths, replacePaths)
		}
	} else {
		allFmt := len(attrDiffs) > 0
		for _, d := range attrDiffs {
			if !d.FormattingOnly {
				allFmt = false
				break
			}
		}
		groupMap[fp] = &groupEntry{
			group: &bundle.DiffGroup{
				Fingerprint:    fp,
				ResourceType:   rc.Type,
				Action:         act,
				Actions:        actionsCopy,
				Risk:           rLevel,
				RiskReasons:    rReasons,
				FormattingOnly: allFmt,
				ReplacePaths:   replacePaths,
				AttrDiffs:      attrDiffs,
				Members:        []bundle.Member{member},
			},
			repProject: project,
			repRegion:  reg,
			literal:    literal,
			replaced:   replaced,
		}
	}
	return rLevel
}

// mergeIdentical joins groups whose changes are identical as written. Normalization can split
// them: "en-us" holds a region token for prod-us but not for prod-eu.
func mergeIdentical(groupMap map[string]*groupEntry) []*groupEntry {
	fps := make([]string, 0, len(groupMap))
	for fp := range groupMap {
		fps = append(fps, fp)
	}
	sort.Strings(fps)
	byLiteral := make(map[string]*groupEntry)
	entries := make([]*groupEntry, 0, len(fps))
	for _, fp := range fps {
		entry := groupMap[fp]
		if !entry.mixed {
			if first, ok := byLiteral[entry.literal]; ok {
				first.group.Members = append(first.group.Members, entry.group.Members...)
				first.mergeReplaced(entry.replaced)
				continue
			}
			byLiteral[entry.literal] = entry
		}
		entries = append(entries, entry)
	}
	return entries
}

func finalizeGroups(groupMap map[string]*groupEntry) []bundle.DiffGroup {
	groups := make([]bundle.DiffGroup, 0, len(groupMap))
	for _, entry := range mergeIdentical(groupMap) {
		g := entry.group
		sort.Slice(g.Members, func(i, j int) bool {
			if g.Members[i].Project != g.Members[j].Project {
				return g.Members[i].Project < g.Members[j].Project
			}
			return g.Members[i].Address < g.Members[j].Address
		})

		distinctRegions := make(map[string]struct{})
		distinctProjects := make(map[string]struct{})
		for _, m := range g.Members {
			if m.Region != "" {
				distinctRegions[m.Region] = struct{}{}
			}
			if m.Project != "" {
				distinctProjects[m.Project] = struct{}{}
			}
		}

		normRegion := ""
		if len(distinctRegions) > 1 {
			normRegion = entry.repRegion
		}
		normProject := ""
		if len(distinctProjects) > 1 {
			normProject = entry.repProject
		}
		if entry.mixed && (normRegion != "" || normProject != "") {
			if len(g.ReplacePaths) > 0 {
				var normReplace []string
				for _, rp := range g.ReplacePaths {
					nr := normalizeTokens(rp, normProject, normRegion)
					if nr != rp {
						g.Parameterized = true
					}
					normReplace = mergeUniqueSorted(normReplace, []string{nr})
				}
				g.ReplacePaths = normReplace
			}
			for i := range g.AttrDiffs {
				d := &g.AttrDiffs[i]
				if isVariableOldValue(g.Action, *d) {
					continue
				}
				nb := normalizeTokens(d.Before, normProject, normRegion)
				na := normalizeTokens(d.After, normProject, normRegion)
				nu := normalizeTokens(d.UnifiedDiff, normProject, normRegion)
				if nb != d.Before || na != d.After || nu != d.UnifiedDiff {
					d.Before = nb
					d.After = na
					d.UnifiedDiff = nu
					g.Parameterized = true
				}
			}
		}

		for _, v := range entry.replaced {
			d := &g.AttrDiffs[v.index]
			switch {
			case v.normalizedDiffers && v.literalDiffers:
				d.Before = differsByTarget
			case v.literalDiffers:
				d.Before = normalizeTokens(v.literal, normProject, normRegion)
				g.Parameterized = true
			}
		}

		groups = append(groups, *g)
	}

	sort.Slice(groups, func(i, j int) bool {
		gi, gj := groups[i], groups[j]
		if ri, rj := risk.Rank(gi.Risk), risk.Rank(gj.Risk); ri != rj {
			return ri > rj
		}
		if ai, aj := actionPriority(gi.Action), actionPriority(gj.Action); ai != aj {
			return ai > aj
		}
		if len(gi.Members) != len(gj.Members) {
			return len(gi.Members) > len(gj.Members)
		}
		return gi.Fingerprint < gj.Fingerprint
	})
	return groups
}

func buildOutputDiff(name, act string, ch plan.Change) semantic.AttrDiff {
	diffs := semantic.DiffChange(ch)
	if len(diffs) == 1 {
		d := diffs[0]
		if d.Path != "" && d.Path[0] != '[' {
			d.Path = "." + d.Path
		}
		d.Path = name + d.Path
		return d
	}
	if len(diffs) > 1 {
		d := semantic.DiffBlob(formatOutputBlob(ch.Before, nil), formatOutputBlob(ch.After, ch.AfterUnknown))
		d.Path = name
		d.Action = mapOutputAction(act)
		for _, sub := range diffs {
			if sub.Sensitive {
				d.Sensitive = true
				break
			}
		}
		return d
	}
	d := semantic.AttrDiff{
		Path:   name,
		Action: mapOutputAction(act),
		Format: "scalar",
	}
	if ch.Before != nil {
		d.Before = formatOutputScalar(ch.Before)
	}
	if isTrueBool(ch.AfterUnknown) {
		d.After = semantic.KnownAfterApply
	} else if ch.After != nil {
		d.After = formatOutputScalar(ch.After)
	}
	return d
}

func mapOutputAction(act string) string {
	switch act {
	case "create":
		return "add"
	case "delete", "forget":
		return "remove"
	case "update", "replace":
		return "update"
	default:
		return act
	}
}

func formatOutputBlob(v, unknown any) string {
	merged := applyAfterUnknown(v, unknown)
	if merged == nil {
		return ""
	}
	if s, ok := merged.(string); ok {
		return s
	}
	return marshalForDisplay(merged, "  ")
}

// applyAfterUnknown merges nested after_unknown markers into v so unknown keys
// render as "(known after apply)" rather than appearing deleted in JSON diffs.
func applyAfterUnknown(v, unknown any) any {
	if isTrueBool(unknown) {
		return semantic.KnownAfterApply
	}
	switch u := unknown.(type) {
	case map[string]any:
		if len(u) == 0 {
			return v
		}
		base, _ := v.(map[string]any)
		out := make(map[string]any, len(base)+len(u))
		for k, val := range base {
			out[k] = val
		}
		for k, uk := range u {
			if !hasAnyUnknown(uk) {
				continue
			}
			out[k] = applyAfterUnknown(out[k], uk)
		}
		return out
	case []any:
		if len(u) == 0 {
			return v
		}
		base, _ := v.([]any)
		n := max(len(base), len(u))
		out := make([]any, n)
		copy(out, base)
		for i, uk := range u {
			if !hasAnyUnknown(uk) {
				continue
			}
			out[i] = applyAfterUnknown(out[i], uk)
		}
		return out
	default:
		return v
	}
}

func hasAnyUnknown(u any) bool {
	if isTrueBool(u) {
		return true
	}
	switch x := u.(type) {
	case map[string]any:
		for _, v := range x {
			if hasAnyUnknown(v) {
				return true
			}
		}
	case []any:
		for _, v := range x {
			if hasAnyUnknown(v) {
				return true
			}
		}
	}
	return false
}

func formatOutputScalar(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return marshalForDisplay(v, "")
}

// marshalForDisplay encodes v without turning <, > and & into \u003c escapes.
func marshalForDisplay(v any, indent string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", indent)
	if err := enc.Encode(v); err != nil {
		return ""
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

func isTrueBool(v any) bool {
	b, ok := v.(bool)
	return ok && b
}

func hasSensitiveFlag(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case map[string]any:
		for _, cv := range x {
			if hasSensitiveFlag(cv) {
				return true
			}
		}
	case []any:
		for _, cv := range x {
			if hasSensitiveFlag(cv) {
				return true
			}
		}
	}
	return false
}

func mergeUniqueSorted(existing, add []string) []string {
	if len(add) == 0 {
		return existing
	}
	seen := make(map[string]struct{}, len(existing)+len(add))
	out := make([]string, 0, len(existing)+len(add))
	for _, v := range existing {
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	for _, v := range add {
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

func fingerprintChange(resourceType, action string, actions, replacePaths []string, diffs []semantic.AttrDiff, project, region string) string {
	type normAttr struct {
		Path              string
		Action            string
		Format            string
		Before            string
		After             string
		Diff              string
		Sensitive         bool `json:",omitempty"`
		ForcesReplacement bool `json:",omitempty"`
		Variable          bool `json:",omitempty"`
	}
	norm := make([]normAttr, 0, len(diffs))
	for _, d := range diffs {
		before, after := normalizeTokens(d.Before, project, region), normalizeTokens(d.After, project, region)
		variable := isVariableOldValue(action, d)
		if variable {
			before = "" // see replacedValue
			if d.After == semantic.KnownAfterApply {
				after = d.After
			}
		}
		norm = append(norm, normAttr{
			Path:              d.Path,
			Action:            d.Action,
			Format:            d.Format,
			Before:            before,
			After:             after,
			Diff:              normalizeTokens(d.UnifiedDiff, project, region),
			Sensitive:         d.Sensitive,
			ForcesReplacement: d.ForcesReplacement,
			Variable:          variable,
		})
	}
	var normReplace []string
	if len(replacePaths) > 0 {
		for _, rp := range replacePaths {
			normReplace = mergeUniqueSorted(normReplace, []string{normalizeTokens(rp, project, region)})
		}
	}
	var seq []string
	if action == "replace" || action == plan.ActionUnsupported {
		seq = actions
	}
	raw, _ := json.Marshal(struct {
		T string
		A string
		S []string `json:"S,omitempty"`
		R []string `json:"R,omitempty"`
		D []normAttr
	}{T: resourceType, A: action, S: seq, R: normReplace, D: norm})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:12])
}

func copyStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func fmtUnsupportedTarget(target string, actions []string) string {
	if len(actions) == 0 {
		return target
	}
	return target + " [" + strings.Join(actions, ",") + "]"
}

func fmtUnsupportedFindingMessage(count int) string {
	return strconv.Itoa(count) + " resource(s) use an unsupported Terraform/OpenTofu action sequence"
}

func normalizeTokens(s, project, region string) string {
	if s == "" {
		return ""
	}
	return replaceToken(replaceToken(s, region, "<REGION>", true), project, "<PROJECT>", false)
}

// replaceToken replaces whole occurrences of token, so "us" does not match inside "status".
// With zones, a region may be followed by an availability zone letter, as in us-east-1a.
func replaceToken(s, token, replacement string, zones bool) string {
	if token == "" || !strings.Contains(s, token) {
		return s
	}
	zones = zones && token[len(token)-1] >= '0' && token[len(token)-1] <= '9'
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		j := strings.Index(s[i:], token)
		if j < 0 {
			break
		}
		start, end := i+j, i+j+len(token)
		zone := zones && end < len(s) && s[end] >= 'a' && s[end] <= 'z' && !isAlphanumeric(s, end+1)
		if (isAlphanumeric(s, start-1) && !isEscape(s, start-1)) || (isAlphanumeric(s, end) && !zone) {
			i = start + 1
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(replacement)
		i, last = end, end
	}
	b.WriteString(s[last:])
	return b.String()
}

// isAlphanumeric reports whether s has an ASCII letter or digit at index i.
func isAlphanumeric(s string, i int) bool {
	if i < 0 || i >= len(s) {
		return false
	}
	c := s[i]
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// isEscape reports whether the letter at index i belongs to an escape such as the \n in a JSON string.
func isEscape(s string, i int) bool {
	return i > 0 && s[i-1] == '\\' && strings.IndexByte("bfnrt", s[i]) >= 0
}

func actionPriority(act string) int {
	switch act {
	case "delete", "forget":
		return 4
	case "replace", plan.ActionUnsupported:
		return 3
	case "update":
		return 2
	case "create":
		return 1
	default:
		return 0
	}
}

func inferRegionWithConfig(name string, customPatterns []*regexp.Regexp) string {
	for _, re := range customPatterns {
		if m := re.FindString(name); m != "" {
			return strings.ToLower(m)
		}
	}
	return inferRegion(name)
}

func inferRegion(name string) string {
	if m := regionRe.FindStringSubmatch(name); len(m) >= 2 {
		return strings.ToLower(m[1])
	}
	if m := shortRegionRe.FindStringSubmatch(name); len(m) >= 2 {
		return strings.ToLower(m[1])
	}
	return ""
}

func inferEnvironmentWithRules(name string, rules []compiledEnvRule) string {
	for _, rule := range rules {
		for _, re := range rule.matchers {
			if re.MatchString(name) {
				return rule.name
			}
		}
	}
	return inferEnvironment(name)
}

func inferEnvironment(name string) string {
	switch {
	case envNonProdRe.MatchString(name):
		return ""
	case envStagingRe.MatchString(name):
		return "staging"
	case envProdRe.MatchString(name):
		return "production"
	case envDevRe.MatchString(name):
		return "development"
	default:
		return ""
	}
}
