package scrub

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lutine-dev/lutine/pkg/plan"
	"gopkg.in/yaml.v3"
)

const (
	SensitiveSentinel        = "[SENSITIVE]"
	SensitiveChangedSentinel = "[SENSITIVE:changed]"

	maxBlobDepth = 4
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
	find       func(string) []rawReplacement
	fullToken  bool // true for self-identifying secret token formats (AWS, GitHub, Vault, PEM, etc.)
}

var (
	envVarPlaceholderRe = regexp.MustCompile(`^\$[A-Z][A-Z0-9_]{1,}$`)
	connStringCredRe    = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]{1,20}://)([^:@/\s"'<>\\]*):([^@/\s"'<>\\]+)@`)
	httpAuthHeaderRe    = regexp.MustCompile(`(?i)\b(?:authorization|proxy-authorization)(?:\\["']|["'])?\s*[:=]\s*(?:\\["']|["'])?(?:bearer|basic|token)\s+([^\s"',;}{\\<>]{4,})`)
	inlineSecretKeyRe   = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_:])(?:\\["']|["'])?([A-Za-z0-9_.-]*?(?:password|passwd|passphrase|pwd|pass|secret|token|key|credentials?|creds)(?:[_-]?(?:value|val|string|str|data|text|plain|plaintext|raw|body|content|payload|hash|digest|b64|base64|hex|bytes|binary|pem|pkcs8|openssh))?)(?:\\["']|["'])?\s*[:=]\s*`)
)

var defaultSecretRules = []secretRule{
	{
		id:        "pem-private-key",
		re:        regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		fullToken: true,
	},
	{
		id:        "aws-access-key",
		re:        regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`),
		fullToken: true,
	},
	{
		id:        "github-token",
		re:        regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`),
		fullToken: true,
	},
	{
		id:        "vault-token",
		re:        regexp.MustCompile(`\b(hvs\.[A-Za-z0-9_-]{24,}|s\.[A-Za-z0-9]{24,})\b`),
		fullToken: true,
	},
	{
		id:        "gcp-api-key",
		re:        regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
		fullToken: true,
	},
	{
		id:        "slack-token",
		re:        regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
		fullToken: true,
	},
	{
		id:        "jwt-token",
		re:        regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
		fullToken: true,
	},
	{
		id:   "connection-string-credential",
		find: findConnectionStringCredentials,
	},
	{
		id:   "http-auth-header",
		find: findHTTPAuthHeaders,
	},
	{
		id:   "inline-secret-assignment",
		find: findInlineSecretAssignments,
	},
}

// Plan returns a deep-scrubbed copy of p along with a scrub report.
// The original Plan is never mutated.
func Plan(p *plan.Plan, opts Options) *ScrubbedPlan {
	out := &plan.Plan{
		FormatVersion:    p.FormatVersion,
		TerraformVersion: p.TerraformVersion,
		Errored:          p.Errored,
		Complete:         copyBoolPtr(p.Complete),
		DeferredChanges:  copyDeferredChanges(p.DeferredChanges),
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
	return scrubPairDepth(resource, path, before, after, beforeSens, afterSens, opts, rep, 0)
}

func scrubPairDepth(resource, path string, before, after, beforeSens, afterSens any, opts Options, rep *Report, depth int) (any, any) {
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
			sb, sa := scrubPairDepth(resource, childPath, bv, av, bsv, asv, opts, rep, depth)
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
				sb, sa = scrubPairDepth(resource, childPath, bv, av, bsv, asv, opts, rep, depth)
			}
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

	// Scalar or mismatched container types: if either sensitivity mask is non-nil/non-false, fail closed.
	if !isNoSens(beforeSens) || !isNoSens(afterSens) {
		rep.FailClosedRedactions++
		rep.Findings = append(rep.Findings, Finding{Resource: resource, Path: path, RuleID: "fail-closed-shape-mismatch"})
		return redactPair(before, after)
	}

	// Paranoid mode: preserve diff visibility when two distinct scalars collapse to identical placeholders.
	if opts.Paranoid {
		sb := scrubLeafDepth(resource, path, before, opts, rep, depth)
		sa := scrubLeafDepth(resource, path, after, opts, rep, depth)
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
				return scrubStringPairDepth(resource, path, bStr, aStr, opts, rep, depth)
			}
		}
	}

	return scrubLeafDepth(resource, path, before, opts, rep, depth), scrubLeafDepth(resource, path, after, opts, rep, depth)
}

func scrubLeafDepth(resource, path string, val any, opts Options, rep *Report, depth int) any {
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
			out[k] = scrubLeafDepth(resource, joinPath(path, k), v[k], opts, rep, depth)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, cv := range v {
			out[i] = scrubLeafDepth(resource, fmt.Sprintf("%s[%d]", path, i), cv, opts, rep, depth)
		}
		return out
	}

	if opts.Paranoid {
		switch v := val.(type) {
		case string:
			return fmt.Sprintf("[string:%d]", len(v))
		case float64, json.Number:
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
	return scrubSingleStringDepth(resource, path, s, opts, rep, depth)
}

func scrubSingleStringDepth(resource, path, s string, opts Options, rep *Report, depth int) string {
	if s == "" {
		return ""
	}
	key := keyFromContext(resource, path)
	if key != "" && isSecretKey(key) {
		if redacted, ok := redactSecretKeyValue(resource, path, key, s, rep); ok {
			return redacted
		}
		return s
	}

	if depth < maxBlobDepth {
		if obj, ok := tryParseJSONBlob(s); ok {
			beforeCount := rep.SecondaryRedactions
			beforeFailClosed := rep.FailClosedRedactions
			scrubbed := scrubLeafDepth(resource, path, obj, opts, rep, depth+1)
			if rep.SecondaryRedactions > beforeCount || rep.FailClosedRedactions > beforeFailClosed {
				if encoded, err := marshalJSONNoEscape(scrubbed); err == nil {
					return encoded
				}
			}
			return s
		}
		if docs, ok := tryParseYAMLBlob(s); ok {
			beforeCount := rep.SecondaryRedactions
			beforeFailClosed := rep.FailClosedRedactions
			var scrubbedDocs []any
			if len(docs) == 1 {
				scrubbedDocs = []any{scrubLeafDepth(resource, path, docs[0], opts, rep, depth+1)}
			} else {
				scrubbedDocs = make([]any, len(docs))
				for i, doc := range docs {
					scrubbedDocs[i] = scrubLeafDepth(resource, fmt.Sprintf("%s[%d]", path, i), doc, opts, rep, depth+1)
				}
			}
			if rep.SecondaryRedactions > beforeCount || rep.FailClosedRedactions > beforeFailClosed {
				if encoded, err := marshalYAMLDocs(scrubbedDocs); err == nil {
					return encoded
				}
			}
		}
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

func scrubStringPairDepth(resource, path, before, after string, opts Options, rep *Report, depth int) (string, string) {
	key := keyFromContext(resource, path)
	if key != "" && isSecretKey(key) {
		return scrubSecretKeyPair(resource, path, key, before, after, rep)
	}

	if depth < maxBlobDepth {
		bJSON, okBJ := tryParseJSONBlob(before)
		aJSON, okAJ := tryParseJSONBlob(after)
		if okBJ && okAJ {
			beforeCount := rep.SecondaryRedactions
			beforeFailClosed := rep.FailClosedRedactions
			sbObj, saObj := scrubPairDepth(resource, path, bJSON, aJSON, nil, nil, opts, rep, depth+1)
			if rep.SecondaryRedactions > beforeCount || rep.FailClosedRedactions > beforeFailClosed {
				sbStr, errB := marshalJSONNoEscape(sbObj)
				saStr, errA := marshalJSONNoEscape(saObj)
				if errB == nil && errA == nil {
					return sbStr, saStr
				}
			}
			return before, after
		}
		if okBJ != okAJ {
			return scrubSingleStringDepth(resource, path, before, opts, rep, depth),
				scrubSingleStringDepth(resource, path, after, opts, rep, depth)
		}

		bYAML, okBY := tryParseYAMLBlob(before)
		aYAML, okAY := tryParseYAMLBlob(after)
		if okBY && okAY {
			beforeCount := rep.SecondaryRedactions
			beforeFailClosed := rep.FailClosedRedactions
			var sbDocs, saDocs []any
			if len(bYAML) == 1 && len(aYAML) == 1 {
				sb, sa := scrubPairDepth(resource, path, bYAML[0], aYAML[0], nil, nil, opts, rep, depth+1)
				sbDocs = []any{sb}
				saDocs = []any{sa}
			} else {
				sbRaw, saRaw := scrubPairDepth(resource, path, bYAML, aYAML, nil, nil, opts, rep, depth+1)
				sbDocs, _ = sbRaw.([]any)
				saDocs, _ = saRaw.([]any)
			}
			if rep.SecondaryRedactions > beforeCount || rep.FailClosedRedactions > beforeFailClosed {
				sbStr, errB := marshalYAMLDocs(sbDocs)
				saStr, errA := marshalYAMLDocs(saDocs)
				if errB == nil && errA == nil {
					return sbStr, saStr
				}
			}
		} else if okBY != okAY {
			return scrubSingleStringDepth(resource, path, before, opts, rep, depth),
				scrubSingleStringDepth(resource, path, after, opts, rep, depth)
		}
	}

	return scrubTextStringPair(resource, path, before, after, rep)
}

func scrubSecretKeyPair(resource, path, key, before, after string, rep *Report) (string, string) {
	bOut, bRedacted, bRule := redactSecretKeyValueWithRule(resource, path, key, before, rep)
	aOut, aRedacted, aRule := redactSecretKeyValueWithRule(resource, path, key, after, rep)

	if !aRedacted || before == after {
		return bOut, aOut
	}
	if bRedacted || aOut == bOut {
		_ = bRule
		aOut = fmt.Sprintf("[REDACTED:%s:changed]", aRule)
	}
	return bOut, aOut
}

func redactSecretKeyValue(resource, path, key, val string, rep *Report) (string, bool) {
	out, ok, _ := redactSecretKeyValueWithRule(resource, path, key, val, rep)
	return out, ok
}

func redactSecretKeyValueWithRule(resource, path, key, val string, rep *Report) (string, bool, string) {
	if !isSecretKeyValueCandidate(key, val) {
		return val, false, ""
	}
	ruleID := matchFullTokenRuleID(val)
	if ruleID == "" {
		ruleID = "secret-key"
	}
	rep.SecondaryRedactions++
	rep.Findings = append(rep.Findings, Finding{Resource: resource, Path: path, RuleID: ruleID})
	return fmt.Sprintf("[REDACTED:%s]", ruleID), true, ruleID
}

func matchFullTokenRuleID(val string) string {
	trimmed := strings.TrimSpace(val)
	for _, rule := range defaultSecretRules {
		if !rule.fullToken || rule.re == nil {
			continue
		}
		loc := rule.re.FindStringIndex(trimmed)
		if loc != nil && loc[0] == 0 && loc[1] == len(trimmed) {
			return rule.id
		}
	}
	return ""
}

func scrubTextStringPair(resource, path, before, after string, rep *Report) (string, string) {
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
		switch {
		case rule.find != nil:
			repls = rule.find(out)
		case rule.valueGroup == 0:
			matches := rule.re.FindAllStringIndex(out, -1)
			for _, loc := range matches {
				repls = append(repls, rawReplacement{
					start:    loc[0],
					end:      loc[1],
					rawValue: out[loc[0]:loc[1]],
				})
			}
		default:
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

func findConnectionStringCredentials(input string) []rawReplacement {
	indices := connStringCredRe.FindAllStringSubmatchIndex(input, -1)
	var repls []rawReplacement
	for _, loc := range indices {
		pStart, pEnd := loc[6], loc[7]
		if pStart < 0 || pEnd <= pStart {
			continue
		}
		candidate := input[pStart:pEnd]
		if isPlaceholder(candidate) {
			continue
		}
		repls = append(repls, rawReplacement{
			start:    pStart,
			end:      pEnd,
			rawValue: candidate,
		})
	}
	return repls
}

func findHTTPAuthHeaders(input string) []rawReplacement {
	indices := httpAuthHeaderRe.FindAllStringSubmatchIndex(input, -1)
	var repls []rawReplacement
	for _, loc := range indices {
		vStart, vEnd := loc[2], loc[3]
		if vStart < 0 || vEnd <= vStart {
			continue
		}
		candidate := input[vStart:vEnd]
		if isPlaceholder(candidate) {
			continue
		}
		repls = append(repls, rawReplacement{
			start:    vStart,
			end:      vEnd,
			rawValue: candidate,
		})
	}
	return repls
}

func findInlineSecretAssignments(input string) []rawReplacement {
	indices := inlineSecretKeyRe.FindAllStringSubmatchIndex(input, -1)
	var repls []rawReplacement
	minStart := 0

	for _, loc := range indices {
		matchStart, sepEnd := loc[0], loc[1]
		keyStart, keyEnd := loc[2], loc[3]
		if matchStart < minStart || keyStart < 0 || keyEnd <= keyStart || sepEnd >= len(input) {
			continue
		}
		keyName := input[keyStart:keyEnd]
		if !isSecretKey(keyName) {
			continue
		}
		valStart, valEnd, ok := parseAssignedValueSpan(input, sepEnd)
		if !ok || valEnd <= valStart {
			continue
		}
		candidate := input[valStart:valEnd]
		if !isSecretKeyValueCandidate(keyName, candidate) {
			continue
		}
		repls = append(repls, rawReplacement{
			start:    valStart,
			end:      valEnd,
			rawValue: candidate,
		})
		minStart = valEnd
	}
	return repls
}

func parseAssignedValueSpan(input string, pos int) (int, int, bool) {
	if pos >= len(input) {
		return 0, 0, false
	}

	// Escaped quote value: \"...\" or \'...\'
	if pos+1 < len(input) && input[pos] == '\\' && (input[pos+1] == '"' || input[pos+1] == '\'') {
		q := input[pos+1]
		valStart := pos + 2
		for i := valStart; i < len(input); {
			if input[i] == '\n' || input[i] == '\r' {
				return 0, 0, false
			}
			if input[i] == '\\' {
				nBS := 0
				for i+nBS < len(input) && input[i+nBS] == '\\' {
					nBS++
				}
				if i+nBS < len(input) && input[i+nBS] == q {
					if nBS == 1 {
						return valStart, i, i > valStart
					}
					i += nBS
					if nBS%2 == 1 {
						i++ // skip escaped quote inside escaped string (e.g. \\\")
					}
					continue
				}
				i += nBS
				continue
			}
			i++
		}
		return 0, 0, false
	}

	// Quoted value: "..." or '...'
	if input[pos] == '"' || input[pos] == '\'' {
		q := input[pos]
		valStart := pos + 1
		for i := valStart; i < len(input); {
			if input[i] == '\n' || input[i] == '\r' {
				return 0, 0, false
			}
			if q == '"' && input[i] == '\\' && i+1 < len(input) {
				i += 2
				continue
			}
			if input[i] == q {
				return valStart, i, i > valStart
			}
			i++
		}
		return 0, 0, false
	}

	// Do not treat nested objects/arrays as scalar values.
	if input[pos] == '{' || input[pos] == '[' {
		return 0, 0, false
	}

	// Unquoted value: stop at whitespace or common delimiters.
	valStart := pos
	i := valStart
	for i < len(input) {
		c := input[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
			c == ',' || c == ';' || c == '}' || c == ']' || c == ')' ||
			c == '&' || c == '#' || c == '"' || c == '\'' || c == '<' || c == '>' {
			break
		}
		i++
	}
	return valStart, i, i > valStart
}

func keyFromContext(resource, path string) string {
	if path == "" {
		if strings.HasPrefix(resource, "output.") {
			return strings.TrimPrefix(resource, "output.")
		}
		return ""
	}
	if strings.HasSuffix(path, "]") {
		return ""
	}
	if idx := strings.LastIndexByte(path, '.'); idx >= 0 {
		return path[idx+1:]
	}
	return path
}

func splitKeyTokens(key string) []string {
	var tokens []string
	var cur []rune
	runes := []rune(key)
	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if len(cur) > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			nextIsLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextIsLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return tokens
}

var (
	nonSecretKeyPrefixes = map[string]struct{}{
		"is": {}, "has": {}, "use": {}, "enable": {}, "enabled": {},
		"disable": {}, "disabled": {}, "allow": {}, "require": {}, "required": {},
		"show": {}, "skip": {}, "check": {}, "validate": {}, "verify": {},
		"force": {}, "rotate": {}, "manage": {}, "min": {}, "max": {},
	}
	secretValueSuffixes = map[string]struct{}{
		"value": {}, "val": {}, "string": {}, "str": {}, "data": {},
		"text": {}, "plain": {}, "plaintext": {}, "raw": {}, "body": {},
		"content": {}, "payload": {}, "hash": {}, "digest": {},
		"b64": {}, "base64": {}, "hex": {}, "bytes": {}, "binary": {},
		"pem": {}, "pkcs8": {}, "openssh": {},
	}
	directSecretTailTokens = map[string]struct{}{
		"password": {}, "passwd": {}, "passphrase": {}, "pwd": {},
		"dbpass": {}, "userpass": {}, "adminpass": {}, "pgpass": {},
		"secret": {}, "token": {},
		"apikey": {}, "privatekey": {}, "secretkey": {}, "accesskey": {}, "authkey": {},
		"apitoken": {}, "authtoken": {}, "accesstoken": {}, "clientsecret": {},
		"sharedsecret": {}, "signingkey": {}, "encryptionkey": {}, "masterkey": {},
		"passkey": {}, "credential": {}, "credentials": {}, "creds": {},
		"authorization": {},
	}
	secretKeyCompoundPrefixes = map[string]struct{}{
		"api": {}, "private": {}, "secret": {}, "access": {}, "signing": {},
		"encryption": {}, "decryption": {}, "master": {}, "auth": {}, "client": {},
		"hmac": {}, "aes": {}, "license": {}, "webhook": {}, "session": {},
		"account": {}, "pass": {},
	}
	secretPassCompoundPrefixes = map[string]struct{}{
		"db": {}, "database": {}, "user": {}, "admin": {}, "root": {},
		"master": {}, "redis": {}, "smtp": {}, "proxy": {}, "auth": {},
		"ldap": {}, "bind": {}, "mysql": {}, "postgres": {}, "pg": {},
		"sql": {}, "mongo": {}, "ftp": {}, "ssh": {}, "http": {},
		"basic": {}, "app": {}, "service": {}, "client": {}, "vault": {},
	}
)

func isSecretKey(key string) bool {
	tokens := splitKeyTokens(key)
	if len(tokens) == 0 {
		return false
	}
	if _, skip := nonSecretKeyPrefixes[tokens[0]]; skip {
		return false
	}
	if len(tokens) >= 2 {
		if _, isValSuffix := secretValueSuffixes[tokens[len(tokens)-1]]; isValSuffix {
			tokens = tokens[:len(tokens)-1]
		}
	}
	n := len(tokens)
	last := tokens[n-1]
	if _, ok := directSecretTailTokens[last]; ok {
		return true
	}
	if n >= 2 {
		prev := tokens[n-2]
		if last == "key" {
			_, ok := secretKeyCompoundPrefixes[prev]
			return ok
		}
		if last == "pass" {
			_, ok := secretPassCompoundPrefixes[prev]
			return ok
		}
		if last == "auth" && prev == "basic" {
			return true
		}
	}
	return false
}

func isSecretKeyValueCandidate(key, val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || isPlaceholder(trimmed) {
		return false
	}
	if strings.Contains(trimmed, "[REDACTED:") {
		return false
	}
	switch strings.ToLower(trimmed) {
	case "true", "false", "null", "nil", "none":
		return false
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "arn:aws:") ||
		strings.HasPrefix(lower, "vault:") ||
		strings.HasPrefix(lower, "sm://") {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(key), "pwd") && strings.HasPrefix(trimmed, "/") {
		return false
	}
	return true
}

func tryParseJSONBlob(s string) (any, bool) {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 2 {
		return nil, false
	}
	if (trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}') &&
		(trimmed[0] != '[' || trimmed[len(trimmed)-1] != ']') {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	switch v.(type) {
	case map[string]any, []any:
		return v, true
	default:
		return nil, false
	}
}

func marshalJSONNoEscape(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

func tryParseYAMLBlob(s string) ([]any, bool) {
	if !strings.Contains(s, "\n") || !strings.Contains(s, ":") {
		return nil, false
	}
	dec := yaml.NewDecoder(strings.NewReader(s))
	var docs []any
	hasStructured := false
	for {
		var doc any
		err := dec.Decode(&doc)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false
		}
		if doc == nil {
			continue
		}
		switch doc.(type) {
		case map[string]any, []any:
			hasStructured = true
		default:
			return nil, false
		}
		docs = append(docs, doc)
	}
	if !hasStructured || len(docs) == 0 {
		return nil, false
	}
	return docs, true
}

func marshalYAMLDocs(docs []any) (string, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	for _, doc := range docs {
		if err := enc.Encode(doc); err != nil {
			_ = enc.Close()
			return "", err
		}
	}
	if err := enc.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func isPlaceholder(s string) bool {
	return strings.HasPrefix(s, "[REDACTED:") ||
		strings.HasPrefix(s, "[SENSITIVE") ||
		strings.HasPrefix(s, "${") ||
		strings.HasPrefix(s, "$(") ||
		strings.HasPrefix(s, "{{") ||
		strings.HasPrefix(s, "var.") ||
		strings.HasPrefix(s, "local.") ||
		strings.HasPrefix(s, "env.") ||
		strings.HasPrefix(s, "data.") ||
		strings.HasPrefix(s, "module.") ||
		strings.HasPrefix(s, "<") ||
		envVarPlaceholderRe.MatchString(s)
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
