package scrub

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/lutine-dev/lutine/pkg/plan"
)

// ArtifactSchemaVersion identifies a pre-scrubbed single-project plan artifact
// produced locally by `lutine scrub` and safely combinable by `lutine render` / `push`.
const ArtifactSchemaVersion = "scrubbed-plan.v1"

// PlanHashVersion identifies the canonical hashing algorithm used by ProjectChangesHash
// and bundle.ComputeProjectSnapshots. Bump this whenever the set of hashed plan fields changes
// so CLI and server can report an explicit version mismatch instead of a misleading diff error.
const (
	LegacyPlanHashVersion = 1 // pre-versioned v0.1.8 / server v0.1.2
	PlanHashVersion       = 2 // includes importing, previous_address, action_invocations, and version domain separation
)

// Artifact is a self-contained, pre-scrubbed single-project plan artifact.
// It carries the scrubbed plan diff surface, scrub counts/findings, raw byte metric,
// and project identity so matrix CI workers never upload raw plan JSON.
type Artifact struct {
	SchemaVersion string     `json:"schema_version"`
	HashVersion   int        `json:"hash_version,omitempty"`
	Project       string     `json:"project,omitempty"`
	Region        string     `json:"region,omitempty"`
	Environment   string     `json:"environment,omitempty"`
	Paranoid      bool       `json:"paranoid,omitempty"`
	RawBytes      int        `json:"raw_bytes,omitempty"`
	PlanDigest    string     `json:"plan_digest,omitempty"`
	Plan          *plan.Plan `json:"plan"`
	Report        Report     `json:"scrub_report"`
}

// EffectiveHashVersion returns the artifact's hash version, treating omitted/0
// (emitted by legacy pre-v2 CLIs) as LegacyPlanHashVersion (1).
func (a *Artifact) EffectiveHashVersion() int {
	if a == nil || a.HashVersion <= 0 {
		return LegacyPlanHashVersion
	}
	return a.HashVersion
}

// NewArtifact wraps a ScrubbedPlan and its project metadata into a versioned Artifact.
func NewArtifact(project, region, environment string, rawBytes int, opts Options, scrubbed *ScrubbedPlan) *Artifact {
	return &Artifact{
		SchemaVersion: ArtifactSchemaVersion,
		HashVersion:   PlanHashVersion,
		Project:       strings.TrimSpace(project),
		Region:        strings.TrimSpace(region),
		Environment:   strings.TrimSpace(environment),
		Paranoid:      opts.Paranoid,
		RawBytes:      rawBytes,
		Plan:          scrubbed.Plan,
		Report:        scrubbed.Report,
	}
}

// ParseArtifact inspects raw JSON bytes and decodes a scrubbed-plan.v1 Artifact if present.
// When raw does not carry a schema_version field (e.g. a raw Terraform/OpenTofu plan),
// it returns (nil, false, nil). Unsupported or malformed artifacts return an error.
func ParseArtifact(raw []byte) (*Artifact, bool, error) {
	var probe struct {
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, false, nil
	}
	if probe.SchemaVersion == "" {
		return nil, false, nil
	}
	if probe.SchemaVersion != ArtifactSchemaVersion {
		return nil, true, fmt.Errorf("unsupported scrubbed plan artifact schema_version %q (expected %q)", probe.SchemaVersion, ArtifactSchemaVersion)
	}

	var art Artifact
	if err := json.Unmarshal(raw, &art); err != nil {
		return nil, true, fmt.Errorf("parse scrubbed plan artifact: %w", err)
	}
	if art.Plan == nil {
		return nil, true, fmt.Errorf("invalid scrubbed plan artifact: missing plan payload")
	}
	if art.Plan.FormatVersion == "" && len(art.Plan.ResourceChanges) == 0 && len(art.Plan.OutputChanges) == 0 {
		return nil, true, fmt.Errorf("invalid scrubbed plan artifact: empty plan payload (missing format_version)")
	}
	if err := plan.Validate(art.Plan); err != nil {
		return nil, true, fmt.Errorf("invalid scrubbed plan artifact: %w", err)
	}
	if art.RawBytes < 0 {
		return nil, true, fmt.Errorf("invalid scrubbed plan artifact: raw_bytes must be >= 0")
	}
	if art.PlanDigest != "" && !IsValidPlanDigest(art.PlanDigest) {
		return nil, true, fmt.Errorf("invalid scrubbed plan artifact: invalid plan_digest %q", art.PlanDigest)
	}
	return &art, true, nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// IsValidSHA256Digest reports whether s has the canonical "sha256:<64-lowercase-hex>" form.
func IsValidSHA256Digest(s string) bool {
	hexPart, ok := strings.CutPrefix(s, "sha256:")
	return ok && isLowerHex64(hexPart)
}

// IsValidPlanDigest reports whether s has a valid per-project plan_digest form:
// keyed "hmac-sha256:<64-lowercase-hex>" or legacy "sha256:<64-lowercase-hex>".
func IsValidPlanDigest(s string) bool {
	if hexPart, ok := strings.CutPrefix(s, "hmac-sha256:"); ok {
		return isLowerHex64(hexPart)
	}
	return IsValidSHA256Digest(s)
}

func copyBoolPtr(b *bool) *bool {
	if b == nil {
		return nil
	}
	v := *b
	return &v
}

func copyDeferredChanges(in []plan.DeferredChange) []plan.DeferredChange {
	if len(in) == 0 {
		return nil
	}
	out := make([]plan.DeferredChange, len(in))
	copy(out, in)
	return out
}

func copyActionInvocations(in []plan.ActionInvocation) []plan.ActionInvocation {
	if len(in) == 0 {
		return nil
	}
	out := make([]plan.ActionInvocation, len(in))
	copy(out, in)
	return out
}

// ApplyParanoid upgrades a previously scrubbed (non-paranoid) ScrubbedPlan into paranoid
// mode by replacing remaining non-sentinel scalar leaves with type/length placeholders
// without clobbering existing [SENSITIVE*] / [REDACTED:*] markers or double-counting
// sensitive fields in the scrub report.
func ApplyParanoid(sp *ScrubbedPlan) *ScrubbedPlan {
	if sp == nil || sp.Plan == nil {
		return sp
	}
	p := sp.Plan
	out := &plan.Plan{
		FormatVersion:     p.FormatVersion,
		TerraformVersion:  p.TerraformVersion,
		Errored:           p.Errored,
		Complete:          copyBoolPtr(p.Complete),
		DeferredChanges:   copyDeferredChanges(p.DeferredChanges),
		ActionInvocations: copyActionInvocations(p.ActionInvocations),
		ResourceChanges:   make([]plan.ResourceChange, 0, len(p.ResourceChanges)),
		OutputChanges:     make(map[string]plan.Change, len(p.OutputChanges)),
		ResourceDrift:     make([]plan.ResourceChange, 0, len(p.ResourceDrift)),
	}
	for _, rc := range p.ResourceChanges {
		sc := rc
		sc.Change = paranoidChange(rc.Change)
		out.ResourceChanges = append(out.ResourceChanges, sc)
	}
	outKeys := make([]string, 0, len(p.OutputChanges))
	for k := range p.OutputChanges {
		outKeys = append(outKeys, k)
	}
	sort.Strings(outKeys)
	for _, k := range outKeys {
		out.OutputChanges[k] = paranoidChange(p.OutputChanges[k])
	}
	for _, rd := range p.ResourceDrift {
		sc := rd
		sc.Change = paranoidChange(rd.Change)
		out.ResourceDrift = append(out.ResourceDrift, sc)
	}

	rep := sp.Report
	if len(sp.Report.Findings) > 0 {
		rep.Findings = append([]Finding(nil), sp.Report.Findings...)
	}
	return &ScrubbedPlan{Plan: out, Report: rep}
}

func paranoidChange(ch plan.Change) plan.Change {
	bOut, aOut := paranoidPair(ch.Before, ch.After)
	actions := make([]string, len(ch.Actions))
	copy(actions, ch.Actions)

	var replacePaths [][]any
	if ch.ReplacePaths != nil {
		replacePaths = make([][]any, len(ch.ReplacePaths))
		for i, rp := range ch.ReplacePaths {
			if rp != nil {
				cp := make([]any, len(rp))
				copy(cp, rp)
				replacePaths[i] = cp
			}
		}
	}

	var importing *plan.Importing
	if ch.Importing != nil {
		imp := *ch.Importing
		if imp.ID != "" {
			_, pID := paranoidPair(nil, imp.ID)
			if s, ok := pID.(string); ok {
				imp.ID = s
			}
		}
		importing = &imp
	}

	return plan.Change{
		Actions:         actions,
		Before:          bOut,
		After:           aOut,
		AfterUnknown:    deepCopyAny(ch.AfterUnknown),
		BeforeSensitive: deepCopyAny(ch.BeforeSensitive),
		AfterSensitive:  deepCopyAny(ch.AfterSensitive),
		ReplacePaths:    replacePaths,
		Importing:       importing,
	}
}

func paranoidPair(before, after any) (any, any) {
	bm, bIsMap := before.(map[string]any)
	am, aIsMap := after.(map[string]any)
	if (bIsMap || before == nil) && (aIsMap || after == nil) && (bIsMap || aIsMap) {
		keys := unionKeys(bm, am)
		var outB, outA map[string]any
		if bIsMap {
			outB = make(map[string]any, len(bm))
		}
		if aIsMap {
			outA = make(map[string]any, len(am))
		}
		for _, k := range keys {
			var bv, av any
			var hasB, hasA bool
			if bIsMap {
				bv, hasB = bm[k]
			}
			if aIsMap {
				av, hasA = am[k]
			}
			sb, sa := paranoidPair(bv, av)
			if hasB {
				outB[k] = sb
			}
			if hasA {
				outA[k] = sa
			}
		}
		var retB, retA any
		if bIsMap {
			retB = outB
		}
		if aIsMap {
			retA = outA
		}
		return retB, retA
	}

	bs, bIsSlice := before.([]any)
	as, aIsSlice := after.([]any)
	if (bIsSlice || before == nil) && (aIsSlice || after == nil) && (bIsSlice || aIsSlice) {
		n := max(len(bs), len(as))
		var outB, outA []any
		if bIsSlice {
			outB = make([]any, len(bs))
		}
		if aIsSlice {
			outA = make([]any, len(as))
		}
		for i := 0; i < n; i++ {
			var bv, av any
			if i < len(bs) {
				bv = bs[i]
			}
			if i < len(as) {
				av = as[i]
			}
			sb, sa := paranoidPair(bv, av)
			if i < len(bs) {
				outB[i] = sb
			}
			if i < len(as) {
				outA[i] = sa
			}
		}
		var retB, retA any
		if bIsSlice {
			retB = outB
		}
		if aIsSlice {
			retA = outA
		}
		return retB, retA
	}

	sb := paranoidLeaf(before)
	sa := paranoidLeaf(after)
	if isScalar(before) && isScalar(after) && !reflect.DeepEqual(before, after) {
		if sbStr, okB := sb.(string); okB {
			if saStr, okA := sa.(string); okA && sbStr == saStr && strings.HasSuffix(saStr, "]") && !strings.HasSuffix(saStr, ":changed]") {
				sa = strings.TrimSuffix(saStr, "]") + ":changed]"
			}
		}
	}
	return sb, sa
}

func paranoidLeaf(val any) any {
	if val == nil {
		return nil
	}
	switch v := val.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out[k] = paranoidLeaf(v[k])
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, cv := range v {
			out[i] = paranoidLeaf(cv)
		}
		return out
	case string:
		if isPreservedSentinel(v) {
			return v
		}
		return fmt.Sprintf("[string:%d]", len(v))
	case float64, json.Number:
		return "[number]"
	case bool:
		return "[bool]"
	default:
		return "[value]"
	}
}

func isPreservedSentinel(s string) bool {
	loc := markerRe.FindStringIndex(s)
	return loc != nil && loc[0] == 0 && loc[1] == len(s)
}

// Text runs Lutine's secondary secret scanner over an arbitrary text string
// (such as a policy check finding or diagnostic summary) so unmarked secrets
// are redacted locally before upload.
func Text(s string) string {
	if s == "" {
		return ""
	}
	sp := Plan(&plan.Plan{
		FormatVersion: "1.2",
		OutputChanges: map[string]plan.Change{
			"text": {Actions: []string{"create"}, After: s},
		},
	}, Options{})
	if sp == nil || sp.Plan == nil {
		return s
	}
	if out, ok := sp.Plan.OutputChanges["text"].After.(string); ok {
		return out
	}
	return s
}

// ProjectChangesHash returns a deterministic SHA-256 digest ("sha256:<hex>") of
// a single project's planned mutations, state operations, and action invocations
// (excluding resource_drift, raw_bytes, and plan_digest). This is the single shared
// implementation used by both the CLI and Lutine Server.
func ProjectChangesHash(art *Artifact) string {
	type payload struct {
		HashVersion       int                     `json:"hash_version"`
		SchemaVersion     string                  `json:"schema_version"`
		Project           string                  `json:"project"`
		Region            string                  `json:"region,omitempty"`
		Environment       string                  `json:"environment,omitempty"`
		Paranoid          bool                    `json:"paranoid,omitempty"`
		FormatVersion     string                  `json:"format_version,omitempty"`
		TerraformVersion  string                  `json:"terraform_version,omitempty"`
		Complete          *bool                   `json:"complete,omitempty"`
		DeferredChanges   []plan.DeferredChange   `json:"deferred_changes,omitempty"`
		ActionInvocations []plan.ActionInvocation `json:"action_invocations,omitempty"`
		ResourceChanges   []plan.ResourceChange   `json:"resource_changes,omitempty"`
		OutputChanges     map[string]plan.Change  `json:"output_changes,omitempty"`
	}

	p := payload{HashVersion: PlanHashVersion}
	if art != nil {
		p.SchemaVersion = art.SchemaVersion
		p.Project = strings.TrimSpace(art.Project)
		p.Region = strings.TrimSpace(art.Region)
		p.Environment = strings.TrimSpace(art.Environment)
		p.Paranoid = art.Paranoid
		if art.Plan != nil {
			p.FormatVersion = art.Plan.FormatVersion
			p.TerraformVersion = art.Plan.TerraformVersion
			p.Complete = art.Plan.Complete
			p.DeferredChanges = art.Plan.DeferredChanges
			if len(art.Plan.ActionInvocations) > 0 {
				p.ActionInvocations = copyActionInvocations(art.Plan.ActionInvocations)
				sort.SliceStable(p.ActionInvocations, func(i, j int) bool {
					if p.ActionInvocations[i].Address != p.ActionInvocations[j].Address {
						return p.ActionInvocations[i].Address < p.ActionInvocations[j].Address
					}
					if p.ActionInvocations[i].Type != p.ActionInvocations[j].Type {
						return p.ActionInvocations[i].Type < p.ActionInvocations[j].Type
					}
					return p.ActionInvocations[i].Name < p.ActionInvocations[j].Name
				})
			}
			for _, rc := range art.Plan.ResourceChanges {
				if rc.IsEffectiveChange() {
					p.ResourceChanges = append(p.ResourceChanges, rc)
				}
			}
			sort.SliceStable(p.ResourceChanges, func(i, j int) bool {
				return p.ResourceChanges[i].Address < p.ResourceChanges[j].Address
			})
			if len(art.Plan.OutputChanges) > 0 {
				outs := make(map[string]plan.Change)
				for k, ch := range art.Plan.OutputChanges {
					act := plan.ActionKind(ch.Actions)
					if plan.IsMutating(act) || act == plan.ActionUnsupported {
						outs[k] = ch
					}
				}
				if len(outs) > 0 {
					p.OutputChanges = outs
				}
			}
		}
	}
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}
