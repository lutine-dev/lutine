package scrub

import (
	"fmt"
	"math"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/lutine-dev/lutine/pkg/plan"
)

const (
	SensitiveSentinel        = "[SENSITIVE]"
	SensitiveChangedSentinel = "[SENSITIVE:changed]"
)

// Options controls local secret scrubbing behavior.
type Options struct {
	// Paranoid replaces every remaining non-sensitive scalar leaf with type/length placeholders
	// so zero raw configuration values leave the runner.
	Paranoid bool
	// DisableSecondaryScanner skips regex/entropy secret detection on non-sensitive fields.
	DisableSecondaryScanner bool
}

// Finding records where scrubbing occurred (never the secret value itself).
type Finding struct {
	Resource string `json:"resource"`
	Path     string `json:"path"`
	RuleID   string `json:"rule_id"`
}

// Report summarizes all local scrubbing performed on a plan.
type Report struct {
	SensitiveFieldsMasked int       `json:"sensitive_fields_masked"`
	SensitiveChanges      int       `json:"sensitive_changes"`
	SecondaryRedactions   int       `json:"secondary_redactions"`
	FailClosedRedactions  int       `json:"fail_closed_redactions"`
	Findings              []Finding `json:"findings,omitempty"`
}

// ScrubbedPlan is a deep-scrubbed copy of a Plan safe for rendering or egress.
type ScrubbedPlan struct {
	Plan   *plan.Plan
	Report Report
}

type secretRule struct {
	id         string
	re         *regexp.Regexp
	valueGroup int // 0 means replace full match; >0 means replace only that capture group
}

var defaultSecretRules = []secretRule{
	{
		id: "pem-private-key",
		re: regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
	},
	{
		id: "aws-access-key",
		re: regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`),
	},
	{
		id: "github-token",
		re: regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`),
	},
	{
		id: "vault-token",
		re: regexp.MustCompile(`\b(hvs\.[A-Za-z0-9_-]{24,}|s\.[A-Za-z0-9]{24,})\b`),
	},
	{
		id: "gcp-api-key",
		re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
	},
	{
		id: "slack-token",
		re: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
	},
	{
		id: "jwt-token",
		re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
	},
	{
		id:         "inline-secret-assignment",
		re:         regexp.MustCompile(`(?i)[A-Za-z0-9_-]*(?:password|passwd|secret|api_key|apikey|access_token|auth_token|private_key|client_secret)\b\s*[:=]\s*["']?([^\s"',;}{]{8,})["']?`),
		valueGroup: 1,
	},
}

// Plan returns a deep-scrubbed copy of p along with a scrub report.
// The original Plan is never mutated.
func Plan(p *plan.Plan, opts Options) *ScrubbedPlan {
	out := &plan.Plan{
		FormatVersion:    p.FormatVersion,
		TerraformVersion: p.TerraformVersion,
		ResourceChanges:  make([]plan.ResourceChange, 0, len(p.ResourceChanges)),
		OutputChanges:    make(map[string]plan.Change, len(p.OutputChanges)),
		ResourceDrift:    make([]plan.ResourceChange, 0, len(p.ResourceDrift)),
	}
	rep := Report{}

	for _, rc := range p.ResourceChanges {
		sc := rc
		sc.Change = scrubChange(rc.Address, rc.Change, opts, &rep)
		out.ResourceChanges = append(out.ResourceChanges, sc)
	}

	outKeys := make([]string, 0, len(p.OutputChanges))
	for k := range p.OutputChanges {
		outKeys = append(outKeys, k)
	}
	sort.Strings(outKeys)
	for _, k := range outKeys {
		out.OutputChanges[k] = scrubChange("output."+k, p.OutputChanges[k], opts, &rep)
	}

	for _, rd := range p.ResourceDrift {
		sc := rd
		sc.Change = scrubChange(rd.Address, rd.Change, opts, &rep)
		out.ResourceDrift = append(out.ResourceDrift, sc)
	}

	return &ScrubbedPlan{Plan: out, Report: rep}
}

func scrubChange(resource string, ch plan.Change, opts Options, rep *Report) plan.Change {
	bScrub, aScrub := scrubPair(resource, "", ch.Before, ch.After, ch.BeforeSensitive, ch.AfterSensitive, opts, rep)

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

	return plan.Change{
		Actions:         actions,
		Before:          bScrub,
		After:           aScrub,
		AfterUnknown:    deepCopyAny(ch.AfterUnknown),
		BeforeSensitive: deepCopyAny(ch.BeforeSensitive),
		AfterSensitive:  deepCopyAny(ch.AfterSensitive),
		ReplacePaths:    replacePaths,
	}
}

func scrubPair(resource, path string, before, after, beforeSens, afterSens any, opts Options, rep *Report) (any, any) {
	// Union masking invariant: if sensitive on EITHER before or after, mask BOTH sides.
	if isTrueBool(beforeSens) || isTrueBool(afterSens) {
		rep.SensitiveFieldsMasked++
		changed := !reflect.DeepEqual(before, after)
		if changed {
			rep.SensitiveChanges++
			rep.Findings = append(rep.Findings, Finding{Resource: resource, Path: path, RuleID: "terraform-sensitive"})
			if before == nil {
				return nil, SensitiveChangedSentinel
			}
			if after == nil {
				return SensitiveChangedSentinel, nil
			}
			return SensitiveSentinel, SensitiveChangedSentinel
		}
		if before == nil && after == nil {
			return nil, nil
		}
		return SensitiveSentinel, SensitiveSentinel
	}

	// Map recursion
	bm, bIsMap := before.(map[string]any)
	am, aIsMap := after.(map[string]any)
	if (bIsMap || before == nil) && (aIsMap || after == nil) && (bIsMap || aIsMap) {
		bsMap, bSensIsMap := beforeSens.(map[string]any)
		asMap, aSensIsMap := afterSens.(map[string]any)
		if (!isNoSens(beforeSens) && !bSensIsMap) || (!isNoSens(afterSens) && !aSensIsMap) {
			// Unexpected sensitivity type for a map: fail closed.
			rep.FailClosedRedactions++
			rep.Findings = append(rep.Findings, Finding{Resource: resource, Path: path, RuleID: "fail-closed-shape-mismatch"})
			return redactPair(before, after)
		}
		keys := unionKeys(bm, am)
		var outB, outA map[string]any
		if bIsMap {
			outB = make(map[string]any, len(bm))
		}
		if aIsMap {
			outA = make(map[string]any, len(am))
		}
		for _, k := range keys {
			var bv, av, bsv, asv any
			var hasB, hasA bool
			if bIsMap {
				bv, hasB = bm[k]
			}
			if aIsMap {
				av, hasA = am[k]
			}
			if bSensIsMap {
				bsv = bsMap[k]
			}
			if aSensIsMap {
				asv = asMap[k]
			}
			childPath := joinPath(path, k)
			sb, sa := scrubPair(resource, childPath, bv, av, bsv, asv, opts, rep)
			if hasB {
				outB[k] = sb
			}
			if hasA {
				outA[k] = sa
			}
		}
		return outB, outA
	}

	// Slice recursion
	bs, bIsSlice := before.([]any)
	as, aIsSlice := after.([]any)
	if (bIsSlice || before == nil) && (aIsSlice || after == nil) && (bIsSlice || aIsSlice) {
		bsSens, bSensIsSlice := beforeSens.([]any)
		asSens, aSensIsSlice := afterSens.([]any)
		if (!isNoSens(beforeSens) && !bSensIsSlice) || (!isNoSens(afterSens) && !aSensIsSlice) {
			rep.FailClosedRedactions++
			rep.Findings = append(rep.Findings, Finding{Resource: resource, Path: path, RuleID: "fail-closed-shape-mismatch"})
			return redactPair(before, after)
		}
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
			var bsv, asv any
			failClosed := false
			// An empty sensitivity slice [] means "no sensitive elements on that side".
			// A non-empty sensitivity slice shorter than that side's data slice fails closed.
			if bSensIsSlice && len(bsSens) > 0 {
				if i < len(bsSens) {
					bsv = bsSens[i]
				} else if i < len(bs) {
					failClosed = true
				}
			}
			if aSensIsSlice && len(asSens) > 0 {
				if i < len(asSens) {
					asv = asSens[i]
				} else if i < len(as) {
					failClosed = true
				}
			}
			childPath := fmt.Sprintf("%s[%d]", path, i)
			var sb, sa any
			if failClosed {
				rep.FailClosedRedactions++
				rep.Findings = append(rep.Findings, Finding{Resource: resource, Path: childPath, RuleID: "fail-closed-shape-mismatch"})
				sb, sa = redactPair(bv, av)
			} else {
				sb, sa = scrubPair(resource, childPath, bv, av, bsv, asv, opts, rep)
			}
			if i < len(bs) {
				outB[i] = sb
			}
			if i < len(as) {
				outA[i] = sa
			}
		}
		return outB, outA
	}

	// Scalar or mismatched container types: if either sensitivity mask is non-nil/non-false, fail closed.
	if !isNoSens(beforeSens) || !isNoSens(afterSens) {
		rep.FailClosedRedactions++
		rep.Findings = append(rep.Findings, Finding{Resource: resource, Path: path, RuleID: "fail-closed-shape-mismatch"})
		return redactPair(before, after)
	}

	// Paranoid mode: preserve diff visibility when two distinct scalars collapse to identical placeholders.
	if opts.Paranoid {
		sb := scrubLeaf(resource, path, before, opts, rep)
		sa := scrubLeaf(resource, path, after, opts, rep)
		if isScalar(before) && isScalar(after) && !reflect.DeepEqual(before, after) {
			if sbStr, okB := sb.(string); okB {
				if saStr, okA := sa.(string); okA && sbStr == saStr && strings.HasSuffix(saStr, "]") {
					sa = strings.TrimSuffix(saStr, "]") + ":changed]"
				}
			}
		}
		return sb, sa
	}

	// Non-paranoid string pair: preserve inline secret rotation signal without exporting raw values or hashes.
	if !opts.DisableSecondaryScanner {
		if bStr, okB := before.(string); okB {
			if aStr, okA := after.(string); okA {
				return scrubStringPair(resource, path, bStr, aStr, rep)
			}
		}
	}

	return scrubLeaf(resource, path, before, opts, rep), scrubLeaf(resource, path, after, opts, rep)
}

func scrubLeaf(resource, path string, val any, opts Options, rep *Report) any {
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
			out[k] = scrubLeaf(resource, joinPath(path, k), v[k], opts, rep)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, cv := range v {
			out[i] = scrubLeaf(resource, fmt.Sprintf("%s[%d]", path, i), cv, opts, rep)
		}
		return out
	}

	if opts.Paranoid {
		switch v := val.(type) {
		case string:
			return fmt.Sprintf("[string:%d]", len(v))
		case float64:
			return "[number]"
		case bool:
			return "[bool]"
		default:
			return "[value]"
		}
	}

	s, ok := val.(string)
	if !ok || opts.DisableSecondaryScanner || s == "" {
		return val
	}
	redacted, _ := scanAndRedactStringSlots(resource, path, s, rep)
	return redacted
}

type redactedSlot struct {
	start    int
	end      int
	ruleID   string
	rawValue string // kept strictly in ephemeral local memory during pair comparison
}

type rawReplacement struct {
	start    int
	end      int
	rawValue string
}

func scrubStringPair(resource, path, before, after string, rep *Report) (string, string) {
	bRedacted, bSpans := scanAndRedactStringSlots(resource, path, before, rep)
	aRedacted, aSpans := scanAndRedactStringSlots(resource, path, after, rep)

	if len(aSpans) == 0 || before == after {
		return bRedacted, aRedacted
	}

	// Group before raw secret values by rule ID in left-to-right order.
	bByRule := make(map[string][]string)
	for _, sp := range bSpans {
		bByRule[sp.ruleID] = append(bByRule[sp.ruleID], sp.rawValue)
	}

	changed := make([]bool, len(aSpans))
	matched := make([]bool, len(aSpans))
	seenRule := make(map[string]int)
	anyChanged := false
	for i, sp := range aSpans {
		idx := seenRule[sp.ruleID]
		seenRule[sp.ruleID]++
		if idx < len(bByRule[sp.ruleID]) {
			matched[i] = true
			if bByRule[sp.ruleID][idx] != sp.rawValue {
				changed[i] = true
				anyChanged = true
			}
		}
	}

	aOut := aRedacted
	if anyChanged {
		aOut = applyChangedMarkers(aRedacted, aSpans, changed)
	}

	// If raw strings differed ONLY inside redacted tokens (e.g. a literal placeholder on before
	// matched a redacted token on after), mark unmatched slots (or all slots) as changed.
	if aOut == bRedacted && before != after {
		markedUnmatched := false
		for i := range aSpans {
			if !matched[i] {
				changed[i] = true
				markedUnmatched = true
			}
		}
		if !markedUnmatched {
			for i := range changed {
				changed[i] = true
			}
		}
		aOut = applyChangedMarkers(aRedacted, aSpans, changed)
	}

	return bRedacted, aOut
}

func applyChangedMarkers(redacted string, spans []redactedSlot, changed []bool) string {
	var b strings.Builder
	last := 0
	for i, sp := range spans {
		if !changed[i] {
			continue
		}
		b.WriteString(redacted[last:sp.start])
		b.WriteString(fmt.Sprintf("[REDACTED:%s:changed]", sp.ruleID))
		last = sp.end
	}
	b.WriteString(redacted[last:])
	return b.String()
}

func scanAndRedactStringSlots(resource, path, input string, rep *Report) (string, []redactedSlot) {
	if input == "" {
		return "", nil
	}
	out := input
	var spans []redactedSlot

	for _, rule := range defaultSecretRules {
		var repls []rawReplacement
		if rule.valueGroup == 0 {
			matches := rule.re.FindAllStringIndex(out, -1)
			for _, loc := range matches {
				repls = append(repls, rawReplacement{
					start:    loc[0],
					end:      loc[1],
					rawValue: out[loc[0]:loc[1]],
				})
			}
		} else {
			indices := rule.re.FindAllStringSubmatchIndex(out, -1)
			for _, loc := range indices {
				gStart, gEnd := loc[rule.valueGroup*2], loc[rule.valueGroup*2+1]
				if gStart < 0 || gEnd < 0 {
					continue
				}
				candidate := out[gStart:gEnd]
				if isPlaceholder(candidate) {
					continue
				}
				// Require either high entropy or a non-trivial length to cut false positives on docs/labels.
				if len(candidate) < 12 && shannonEntropy(candidate) < 3.0 {
					continue
				}
				repls = append(repls, rawReplacement{
					start:    gStart,
					end:      gEnd,
					rawValue: candidate,
				})
			}
		}

		if len(repls) == 0 {
			continue
		}

		placeholder := fmt.Sprintf("[REDACTED:%s]", rule.id)
		var b strings.Builder
		newSpans := make([]redactedSlot, 0, len(spans)+len(repls))
		delta := 0
		si := 0
		last := 0

		for _, r := range repls {
			for si < len(spans) && spans[si].end <= r.start {
				sp := spans[si]
				sp.start += delta
				sp.end += delta
				newSpans = append(newSpans, sp)
				si++
			}
			for si < len(spans) && spans[si].start < r.end {
				si++
			}
			b.WriteString(out[last:r.start])
			newStart := b.Len()
			b.WriteString(placeholder)
			newEnd := b.Len()
			newSpans = append(newSpans, redactedSlot{
				start:    newStart,
				end:      newEnd,
				ruleID:   rule.id,
				rawValue: r.rawValue,
			})
			delta += len(placeholder) - (r.end - r.start)
			last = r.end
		}
		b.WriteString(out[last:])
		for si < len(spans) {
			sp := spans[si]
			sp.start += delta
			sp.end += delta
			newSpans = append(newSpans, sp)
			si++
		}

		out = b.String()
		spans = newSpans
		rep.SecondaryRedactions += len(repls)
		rep.Findings = append(rep.Findings, Finding{Resource: resource, Path: path, RuleID: rule.id})
	}

	return out, spans
}

func isPlaceholder(s string) bool {
	return strings.HasPrefix(s, "[REDACTED:") ||
		strings.HasPrefix(s, "[SENSITIVE") ||
		strings.HasPrefix(s, "${") ||
		strings.HasPrefix(s, "{{") ||
		strings.HasPrefix(s, "var.") ||
		strings.HasPrefix(s, "local.") ||
		strings.HasPrefix(s, "env.") ||
		strings.HasPrefix(s, "<")
}

func shannonEntropy(s string) float64 {
	nRunes := utf8.RuneCountInString(s)
	if nRunes == 0 {
		return 0
	}
	freq := make(map[rune]int)
	for _, r := range s {
		freq[r]++
	}
	var ent float64
	n := float64(nRunes)
	for _, c := range freq {
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func redactPair(before, after any) (any, any) {
	if !reflect.DeepEqual(before, after) {
		if before == nil {
			return nil, SensitiveChangedSentinel
		}
		if after == nil {
			return SensitiveChangedSentinel, nil
		}
		return SensitiveSentinel, SensitiveChangedSentinel
	}
	if before == nil && after == nil {
		return nil, nil
	}
	return SensitiveSentinel, SensitiveSentinel
}

func isTrueBool(v any) bool {
	b, ok := v.(bool)
	return ok && b
}

func isFalseBool(v any) bool {
	b, ok := v.(bool)
	return ok && !b
}

func isNoSens(v any) bool {
	return v == nil || isFalseBool(v)
}

func isScalar(v any) bool {
	if v == nil {
		return false
	}
	switch v.(type) {
	case map[string]any, []any:
		return false
	default:
		return true
	}
}

func deepCopyAny(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[k] = deepCopyAny(val)
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, val := range tv {
			out[i] = deepCopyAny(val)
		}
		return out
	default:
		return v
	}
}

func unionKeys(a, b map[string]any) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	for k := range a {
		seen[k] = struct{}{}
	}
	for k := range b {
		seen[k] = struct{}{}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func joinPath(parent, child string) string {
	if parent == "" {
		return child
	}
	return parent + "." + child
}
