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

// htmlTag matches any closing tag, but only the opening tags that are common in text: "<x>" may be
// part of a password.
const htmlTag = `(?:</[A-Za-z][\w:.-]*\s*>|<(?i:a|b|blockquote|br|code|dd|div|dl|dt|em|font|h[1-6]|hr|i|img|kbd|label|li|ol|p|pre|small|span|strong|table|tbody|td|th|thead|tr|tt|u|ul)(?:\s[^<>]*)?/?>)`

// bracketPair matches the first name in a nested object, as in { type = string } or {type: string}.
const (
	bracketPair = `[A-Za-z_][\w.-]*(?:\s+[:=]|[:=]>?(?:$|[\s"'{\[]))`

	// secretName and secretSep are the name and the separator in inlineSecretKeyRe.
	secretName = `[A-Za-z0-9_.-]*?(?:password|passwd|passphrase|pwd|pass|secret|token|secret[_-]?key[_-]?base|key|credentials?|creds)(?:[_-]?(?:value|val|string|str|data|text|plain|plaintext|raw|body|content|payload|hash|digest|b64|base64|hex|bytes|binary|pem|pkcs8|openssh))?`
	secretSep  = `\s*[?+!]?[:=]\s*`
)

var (
	envVarPlaceholderRe = regexp.MustCompile(`^\$[A-Z][A-Z0-9_]{1,}$`)
	// refPlaceholderRe allows an unclosed index because an unquoted value ends at a quote or "]".
	refPlaceholderRe   = regexp.MustCompile(`^(?:var|local|env|data|module)\.[A-Za-z0-9_.\[\]*"'-]+$`)
	anglePlaceholderRe = regexp.MustCompile(`^<[A-Za-z0-9_.-]+>$`)
	// bracePlaceholderRe matches a placeholder such as {token} or {####} at the start of a text.
	bracePlaceholderRe = regexp.MustCompile(`^\{(?:[\w.-]+|[^A-Za-z0-9{}\r\n]*)\}`)
	// secretRefRe matches the address of a secret that is stored elsewhere (an AWS ARN, a Vault path or
	// a Google Secret Manager name), and Vault transit ciphertext, which is at least 28 bytes long.
	secretRefRe = regexp.MustCompile(`(?i)^(?:` +
		`arn:aws:[a-z0-9-]+:[a-z0-9*-]*:(?:\d{12}|aws|\*)?:[a-z0-9_+=,.@:/*!-]+|` +
		`vault:(?://)?[\w.-]+(?:/[\w.-]+)+/?(?:[?#:][\w.=&-]+)*|` +
		`vault:v\d+:[a-z0-9+/]{38,}={0,2}|` +
		`sm://[\w.:-]+(?:/[\w.-]+)*(?:#[\w.-]+)?)$`)
	// blockIndexRe matches the index of a nested block at the end of a path.
	blockIndexRe   = regexp.MustCompile(`\[\d+\]$`)
	markerRe       = regexp.MustCompile(`\[(?:SENSITIVE|REDACTED:[a-z0-9-]+)(?::changed)?\]`)
	paranoidLeafRe = regexp.MustCompile(`^\[(?:string:\d+|number|bool|value)(?::changed)?\]$`)
	// redactedConnStringRe matches a connection string that is safe apart from its redacted password.
	redactedConnStringRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]{1,20}://[^:@/\s]*:\[REDACTED:connection-string-credential\]@[A-Za-z0-9.:_-]+(?:/[A-Za-z0-9_.-]*)?$`)
	// heredocRe matches the first line of a heredoc and captures its delimiter.
	heredocRe = regexp.MustCompile(`^<<[-~]?["']?([A-Za-z_][\w-]*)["']?[ \t]*\r?\n`)
	// shellHeredocRe is heredocRe for the first line of a command such as "$(cat <<EOF. It captures the
	// command as well.
	shellHeredocRe = regexp.MustCompile(`^\\?["']?(\$\([^\n]*?|` + "`[^\\n`]*?" + `)<<[-~]?[ \t]*\\?["']?([A-Za-z_][\w-]*)["']?[^\n]*\r?\n`)
	// containerRe matches the opening of a nested object, list or loop, whose names and values are
	// scanned on their own.
	containerRe = regexp.MustCompile(`^(?:\{(?:$|[\s"'\\{%]|for\s|` + bracketPair + `)|\[\s*(?:$|["'\\{\[]|for\s|` + bracketPair + `))`)
	// nextLinePairRe matches a list element, or a name and its separator, on the line below an empty value.
	nextLinePairRe = regexp.MustCompile(`^(?:-\s|["']?[A-Za-z_][\w.-]{0,127}["']?(?::\s|\s+=\s))`)
	// openingPairRe matches a bracket before a name=value or name: value pair.
	openingPairRe = regexp.MustCompile(`^\{\s*\\?["']?[A-Za-z_][\w.-]*\\?["']?\s*[:=]`)
	// labelEndRe matches the markup between a label and its value, as in "<b>Password:</b> hunter2" or
	// "<td>Password:</td><td>hunter2</td>".
	labelEndRe = regexp.MustCompile(`^</[A-Za-z][\w:.-]*\s*>(?:\s|&nbsp;|` + htmlTag + `)*`)
	htmlTagRe  = regexp.MustCompile(`^` + htmlTag)
	// operatorEndRe matches the rest of an operator such as =>, := or == after its first character.
	operatorEndRe = regexp.MustCompile(`^[=>]{1,2}(?:\s+|(\\?["']))`)
	// blockScalarRe matches the first line of YAML block text (| or >), with an optional tag or anchor.
	blockScalarRe = regexp.MustCompile(`^(?:[!&]\S*[ \t]+){0,2}[|>][+-]?[1-9]?[+-]?[ \t]*(?:#[^\n]*)?\r?\n`)
	yamlTagRe     = regexp.MustCompile(`^!!(?:str|binary|int|float)[ \t]+`)
	// emphasisEndRe matches the end of bold text or code between a label and its value, as in
	// "**Password:** hunter2".
	emphasisEndRe = regexp.MustCompile("^(\\*{1,3}|_{2}|`)[ \\t]+")
	// nextPairRe matches the separator before another name=value pair, as in a URL query, a list of
	// options or a database connection string. Only the names listed here may contain a space. An empty
	// value does not count, because a password can end in "=".
	nextPairRe = regexp.MustCompile(`(?i)^["')\]}]{0,8}(?:(?:&amp;|[&;,])(?:[a-z_][\w.\[\]-]{0,63}|initial catalog|data source|user id|` +
		`integrated security|persist security info|(?:connect|connection|command) timeout|application (?:name|intent)|` +
		`(?:max|min) pool size|multiple active result sets|trust server certificate|ssl mode)=[^=\s"',)}\]]|` +
		`,(?:[a-z_][\w.-]{0,63}=["'][^\s"']|\\?["'][\w.-]{1,64}\\?["']\s*(?::|=>)|[a-z_][\w.-]{0,63}:[\s"']))`)
	// nextElementRe matches the end of a list element or argument before the next one, as in
	// ["PASSWORD=abc","USER=app"], and the end of an HTML attribute.
	nextElementRe    = regexp.MustCompile(`^(?:["'][)\]}]{0,8},\\*["'{\[(]|[)\]}]{1,8},\\*["'{\[(]|["'][ \t]*/?>)`)
	connStringCredRe = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]{1,20}://)([^:@/\s"'<>\\]*):([^@/\s"'\\]+)@`)
	httpAuthHeaderRe = regexp.MustCompile(`(?i)\b(?:authorization|proxy-authorization)(?:\\["']\]?|["'` + "`" + `]\]?|\]|\*{1,3}|_{2}|(?:</[a-z][\w:.-]*\s*>\s*)+)?\s*(?:=>|[:=])\s*(?:\\["']|["'])?(?:bearer|basic|token)\s+`)
	// inlineSecretKeyRe matches a secret name and the separator after it. The name may be quoted, bold or
	// inside an HTML tag, as in **Password**: or <b>Password</b>:, and be an index, as in env["PASSWORD"] =.
	// It needs a character before the name.
	inlineSecretKeyRe = regexp.MustCompile(`(?i)[^A-Za-z0-9_:](?:\\["']|["']|:)?(` + secretName + `)(?:\\["']\]?|["'` + "`" + `]\]?|\*{1,3}|_{2}|(?:</[a-z][\w:.-]*\s*>\s*)+)?` + secretSep +
		`|\[:?(` + secretName + `)\]` + secretSep)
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
	{
		id:   "inline-secret-assignment",
		find: findNamedSecretValues,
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
	beforeSens, afterSens := markMovedListValues(ch)
	bScrub, aScrub := scrubPair(resource, "", ch.Before, ch.After, beforeSens, afterSens, opts, rep)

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

// markMovedListValues returns the sensitivity masks of ch, extended to the list elements that hold the
// same value as a sensitive one. A mask counts for one index only, so a value that Terraform marks on
// just one side would be printed on the other side once it has moved to another index.
func markMovedListValues(ch plan.Change) (beforeSens, afterSens any) {
	found := make(listValues)
	found.collect("", ch.Before, ch.BeforeSensitive, false)
	found.collect("", ch.After, ch.AfterSensitive, false)
	if len(found) == 0 {
		return ch.BeforeSensitive, ch.AfterSensitive
	}
	beforeSens, _ = found.mark("", ch.Before, ch.BeforeSensitive)
	afterSens, _ = found.mark("", ch.After, ch.AfterSensitive)
	return beforeSens, afterSens
}

// listValues is the set of sensitive scalars inside lists. It is only kept in memory while a change is
// scrubbed.
type listValues map[listValue]struct{}

// listValue is a scalar and its path without the list indexes, such as env[].value.
type listValue struct{ path, text string }

const anyIndex = "[]"

// newListValue returns false for values that say nothing about where they come from: null, booleans
// and empty strings.
func newListValue(path string, val any) (listValue, bool) {
	if !isSecretScalar(val) || !strings.Contains(path, anyIndex) {
		return listValue{}, false
	}
	text := fmt.Sprint(val)
	return listValue{path, text}, text != ""
}

func (l listValues) collect(path string, val, sens any, sensitive bool) {
	sensitive = sensitive || isTrueBool(sens)
	if !sensitive && isNoSens(sens) {
		return
	}
	switch v := val.(type) {
	case map[string]any:
		sensMap, _ := sens.(map[string]any)
		for k, cv := range v {
			l.collect(joinPath(path, k), cv, sensMap[k], sensitive)
		}
	case []any:
		sensSlice, _ := sens.([]any)
		for i, cv := range v {
			var csv any
			if i < len(sensSlice) {
				csv = sensSlice[i]
			}
			l.collect(path+anyIndex, cv, csv, sensitive)
		}
	default:
		if lv, ok := newListValue(path, val); ok && sensitive {
			l[lv] = struct{}{}
		}
	}
}

// mark returns sens with every collected value in val marked as sensitive, and whether that changed
// anything. A mask that does not fit its value stays as it is, because scrubPairDepth fails closed on
// it.
func (l listValues) mark(path string, val, sens any) (any, bool) {
	if isTrueBool(sens) {
		return sens, false
	}
	changed := false
	switch v := val.(type) {
	case map[string]any:
		sensMap, ok := sens.(map[string]any)
		if !ok && !isNoSens(sens) {
			return sens, false
		}
		out := make(map[string]any, len(sensMap))
		for k, csv := range sensMap {
			out[k] = csv
		}
		for k, cv := range v {
			if csv, marked := l.mark(joinPath(path, k), cv, sensMap[k]); marked {
				out[k], changed = csv, true
			}
		}
		if changed {
			return out, true
		}
	case []any:
		sensSlice, ok := sens.([]any)
		if (!ok && !isNoSens(sens)) || (len(sensSlice) > 0 && len(sensSlice) < len(v)) {
			return sens, false
		}
		out := make([]any, max(len(v), len(sensSlice)))
		copy(out, sensSlice)
		for i, cv := range v {
			if csv, marked := l.mark(path+anyIndex, cv, out[i]); marked {
				out[i], changed = csv, true
			}
		}
		if changed {
			return out, true
		}
	default:
		if lv, ok := newListValue(path, val); ok && isNoSens(sens) {
			if _, found := l[lv]; found {
				return true, true
			}
		}
	}
	return sens, false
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
			sb, sa := scrubFieldPair(resource, path, k, bm, am, bsMap[k], asMap[k], opts, rep, depth)
			if _, hasB := bm[k]; hasB {
				outB[k] = sb
			}
			if _, hasA := am[k]; hasA {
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

	// YAML maps with a key that is not a string. They come from a decoded string, which has no
	// sensitivity mask of its own.
	if bm, am, ok := anyKeyMaps(before, after); ok && isNoSens(beforeSens) && isNoSens(afterSens) {
		outB, outA := make(map[any]any, len(bm)), make(map[any]any, len(am))
		for _, k := range sortedAnyKeys(bm, am) {
			sb, sa := scrubFieldPair(resource, path, k, bm, am, nil, nil, opts, rep, depth)
			if _, hasB := bm[k]; hasB {
				outB[k] = sb
			}
			if _, hasA := am[k]; hasA {
				outA[k] = sa
			}
		}
		var retB, retA any
		if before != nil {
			retB = outB
		}
		if after != nil {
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

	// Non-paranoid pair: preserve the secret rotation signal without exporting raw values or hashes.
	if !opts.DisableSecondaryScanner {
		if key := keyFromContext(resource, path); isSecretKey(key) && isSecretScalar(before) && isSecretScalar(after) {
			return scrubSecretKeyPair(resource, path, key, before, after, rep)
		}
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
			out[k] = scrubField(resource, path, k, v, opts, rep, depth)
		}
		return out
	case map[any]any:
		out := make(map[any]any, len(v))
		for _, k := range sortedAnyKeys(v, nil) {
			out[k] = scrubField(resource, path, k, v, opts, rep, depth)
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

	if opts.DisableSecondaryScanner {
		return val
	}
	if key := keyFromContext(resource, path); isSecretKey(key) && isSecretScalar(val) {
		out, _, _ := redactSecretKeyValue(resource, path, key, val, rep)
		return out
	}
	if s, ok := val.(string); ok {
		return scrubSingleStringDepth(resource, path, s, opts, rep, depth)
	}
	return val
}

// isSecretScalar reports whether val can hold a secret when its key says so: a string, a number or a
// YAML timestamp, but not a boolean.
func isSecretScalar(val any) bool {
	switch val.(type) {
	case nil, bool, map[string]any, map[any]any, []any:
		return false
	}
	return true
}

func scrubSingleStringDepth(resource, path, s string, opts Options, rep *Report, depth int) string {
	if s == "" {
		return ""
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
	start int
	end   int
}

func scrubStringPairDepth(resource, path, before, after string, opts Options, rep *Report, depth int) (string, string) {
	if depth < maxBlobDepth {
		bJSON, okBJ := tryParseJSONBlob(before)
		aJSON, okAJ := tryParseJSONBlob(after)
		if okBJ && okAJ {
			beforeCount := rep.SecondaryRedactions
			beforeFailClosed := rep.FailClosedRedactions
			sbObj, saObj := scrubPairDepth(resource, path, bJSON, aJSON, nil, nil, opts, rep, depth+1)
			if rep.SecondaryRedactions > beforeCount || rep.FailClosedRedactions > beforeFailClosed {
				markMovedSecrets(bJSON, sbObj, aJSON, saObj)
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
				markMovedSecrets(bYAML, sbDocs, aYAML, saDocs)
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

// scrubSecretKeyPair redacts both values of a secret key. They are compared before that, with their
// type, so that a password that turns from a number into a string still shows as changed.
func scrubSecretKeyPair(resource, path, key string, before, after any, rep *Report) (any, any) {
	bOut, bRedacted, _ := redactSecretKeyValue(resource, path, key, before, rep)
	aOut, aRedacted, aRule := redactSecretKeyValue(resource, path, key, after, rep)

	if !aRedacted || reflect.DeepEqual(before, after) {
		return bOut, aOut
	}
	if bRedacted || aOut == bOut {
		aOut = fmt.Sprintf("[REDACTED:%s:changed]", aRule)
	}
	return bOut, aOut
}

func redactSecretKeyValue(resource, path, key string, val any, rep *Report) (out any, redacted bool, ruleID string) {
	text := fmt.Sprint(val)
	if !isSecretKeyValueCandidate(key, text) {
		return val, false, ""
	}
	ruleID = matchFullTokenRuleID(text)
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
				repls = append(repls, rawReplacement{start: loc[0], end: loc[1]})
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
				repls = append(repls, rawReplacement{start: gStart, end: gEnd})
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
			// A match may cover values an earlier rule already redacted. Restore them in the raw
			// value, or a secret that changed only in that part would compare as unchanged.
			var raw strings.Builder
			rawFrom := r.start
			for si < len(spans) && spans[si].start < r.end {
				raw.WriteString(out[rawFrom:spans[si].start])
				raw.WriteString(spans[si].rawValue)
				rawFrom = spans[si].end
				si++
			}
			raw.WriteString(out[rawFrom:r.end])
			b.WriteString(out[last:r.start])
			newStart := b.Len()
			b.WriteString(placeholder)
			newEnd := b.Len()
			newSpans = append(newSpans, redactedSlot{
				start:    newStart,
				end:      newEnd,
				ruleID:   rule.id,
				rawValue: raw.String(),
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
	var markers [][]int
	if len(indices) > 0 {
		markers = markerRe.FindAllStringIndex(input, -1)
	}
	var repls []rawReplacement
	for _, loc := range indices {
		pStart, pEnd := loc[6], loc[7]
		// A user name that is already redacted contains a colon of its own
		// (https://[REDACTED:github-token]@host): the password starts after the marker, if at all.
		for len(markers) > 0 && markers[0][1] <= pStart {
			markers = markers[1:]
		}
		if len(markers) > 0 && markers[0][0] < pStart {
			pStart = markers[0][1]
			if input[pStart] == ':' {
				pStart++
			}
		}
		if pStart < 0 || pEnd <= pStart {
			continue
		}
		candidate := input[pStart:pEnd]
		if isPlaceholder(candidate) {
			continue
		}
		repls = append(repls, rawReplacement{start: pStart, end: pEnd})
	}
	return repls
}

func findHTTPAuthHeaders(input string) []rawReplacement {
	var repls []rawReplacement
	minStart := 0
	for _, loc := range httpAuthHeaderRe.FindAllStringIndex(input, -1) {
		vStart := loc[1]
		if vStart < minStart {
			continue
		}
		vEnd := headerValueEnd(input, vStart)
		if vEnd-vStart < 4 || isPlaceholder(input[vStart:vEnd]) {
			continue
		}
		// Closing punctuation after a placeholder belongs to the text around it, as in (... Bearer ${TOKEN}).
		if end := headerPlaceholderEnd(input, vStart); end > 0 &&
			(strings.Trim(input[end:vEnd], ")]`.:*") == "" || htmlTagRe.MatchString(input[end:vEnd])) {
			continue
		}
		repls = append(repls, rawReplacement{start: vStart, end: vEnd})
		minStart = vEnd
	}
	return repls
}

// headerPlaceholderEnd returns the end of the template, {token} or <token> that starts at pos, or -1 if
// there is none. An HTML tag is not a placeholder: the credentials may follow it.
func headerPlaceholderEnd(input string, pos int) int {
	if loc := bracePlaceholderRe.FindStringIndex(input[pos:min(len(input), pos+maxReferenceLen)]); loc != nil {
		return pos + loc[1]
	}
	i := strings.IndexByte(input[pos:min(len(input), pos+maxReferenceLen)], '>')
	if i < 0 || !anglePlaceholderRe.MatchString(input[pos:pos+i+1]) || htmlTagRe.MatchString(input[pos:pos+i+1]) {
		return referenceEnd(input, pos)
	}
	return pos + i + 1
}

// headerValueEnd returns the end of the credentials that begin at start. Templates belong to them, even
// with spaces inside, as in $(cat /run/token), and so does the opening of an unclosed one.
func headerValueEnd(input string, start int) int {
	pos := max(start, headerPlaceholderEnd(input, start))
	nameFrom := -1
loop:
	for pos < len(input) {
		c := input[pos]
		switch end := referenceEnd(input, pos); {
		case end > 0:
			pos = end
		case strings.HasPrefix(input[pos:], "${"), strings.HasPrefix(input[pos:], "{{"):
			pos += 2
		case strings.IndexByte("\"'\\", c) >= 0, strings.IndexByte("&)]", c) < 0 && endsValue(input, start, pos),
			c == '{' && openingPairRe.MatchString(input[pos:min(len(input), pos+maxPairLen)]):
			break loop
		default:
			if nameFrom < 0 && strings.IndexByte(",;{}", c) >= 0 {
				nameFrom = pos
			}
			pos++
		}
	}
	if nameFrom < 0 {
		return pos
	}
	return nextSecretName(input, nameFrom, pos)
}

// nextSecretName returns the start of the first name of a secret between start and end, or end if there
// is none. "+" and "/" don't count as the character before it, because they are common in credentials.
func nextSecretName(input string, start, end int) int {
	text := input[start:min(len(input), end+maxPairLen)]
	for _, loc := range inlineSecretKeyRe.FindAllStringSubmatchIndex(text, -1) {
		if loc[2] <= 0 || start+loc[2] >= end || strings.IndexByte("+/", text[loc[2]-1]) >= 0 || !isSecretKey(text[loc[2]:loc[3]]) {
			continue
		}
		return start + loc[2]
	}
	return end
}

func findInlineSecretAssignments(input string) []rawReplacement {
	var repls []rawReplacement
	minStart := 0
	text := "\n" + input

	for from := 0; from < len(text); {
		loc := inlineSecretKeyRe.FindStringSubmatchIndex(text[from:])
		if loc == nil {
			break
		}
		if loc[2] < 0 {
			loc[2], loc[3] = loc[4], loc[5]
		}
		// Positions in input, which begins one character later than text.
		keyStart, keyEnd, sepEnd := from+loc[2]-1, from+loc[3]-1, from+loc[1]-1
		// The end of a separator can be the character before the next name.
		if from = sepEnd + 1; strings.IndexByte("= \t\r\n", text[from-1]) >= 0 {
			from--
		}
		if keyEnd <= keyStart || sepEnd >= len(input) {
			continue
		}
		// A key inside the previous value still counts if its own value ends beyond it.
		if minStart-sepEnd > maxReferenceLen {
			continue
		}
		keyName := input[keyStart:keyEnd]
		if !isSecretKey(keyName) {
			continue
		}
		// "DB_PASSWORD:" without a value, and "PORT: 80" on the next line.
		if strings.Contains(input[keyEnd:sepEnd], "\n") && nextLinePairRe.MatchString(input[sepEnd:min(len(input), sepEnd+maxPairLen)]) {
			continue
		}
		valStart, valEnd, ok := assignedValueSpan(input, keyStart, keyEnd, sepEnd)
		if !ok || valEnd <= valStart || valEnd <= minStart {
			continue
		}
		candidate := input[valStart:valEnd]
		if !isSecretKeyValueCandidate(keyName, candidate) {
			continue
		}
		if valStart < minStart {
			repls[len(repls)-1].end = valEnd
		} else {
			repls = append(repls, rawReplacement{start: valStart, end: valEnd})
		}
		minStart = valEnd
	}
	return repls
}

// assignedValueSpan returns the span of the value behind the separator that ends at pos. The name of the
// secret stands between keyStart and keyEnd.
func assignedValueSpan(input string, keyStart, keyEnd, pos int) (start, end int, ok bool) {
	if start, end, ok = blockScalarBody(input, keyStart, pos); ok {
		return start, end, ok
	}
	if start, end, ok = bracedConnStringValue(input, keyStart, pos); ok {
		return start, end, ok
	}
	return parseAssignedValueSpan(input, skipOperator(input, keyEnd, pos))
}

// blockScalarBody returns the span of the YAML block text whose first line begins at pos. It is empty
// if there is no text. The name of the secret begins at keyStart: the lines that belong to the text are
// indented further. Template lines such as {{ if }} may stand anywhere between them.
func blockScalarBody(input string, keyStart, pos int) (start, end int, ok bool) {
	loc := blockScalarRe.FindStringIndex(input[pos:min(len(input), pos+maxReferenceLen)])
	if loc == nil || !strings.HasSuffix(strings.TrimRight(input[:pos], " \t\r\n"), ":") {
		return 0, 0, false
	}
	lineStart := strings.LastIndexByte(input[:keyStart], '\n') + 1
	prefix := input[lineStart:keyStart]
	column := len(strings.TrimRight(prefix, `\"'`))
	if strings.Trim(prefix, " \t-?\\\"'") != "" {
		column = len(prefix) - len(strings.TrimLeft(prefix, " \t"))
	}
	for line := pos + loc[1]; line < len(input); {
		next := len(input)
		if i := strings.IndexByte(input[line:], '\n'); i >= 0 {
			next = line + i + 1
		}
		text := strings.TrimLeft(input[line:next], " \t")
		switch indent := next - line - len(text); {
		case strings.TrimSpace(text) == "":
		case indent > column:
			if end == 0 {
				start = line + indent
			}
			end = line + len(strings.TrimRight(input[line:next], " \t\r\n"))
		case !strings.HasPrefix(text, "{{") && !strings.HasPrefix(text, "{%"):
			return start, end, true
		}
		line = next
	}
	return start, end, true
}

// skipOperator returns the position of the value behind the separator that ends at pos. The name of the
// secret ends at keyEnd.
func skipOperator(input string, keyEnd, pos int) int {
	rest := input[pos:min(len(input), pos+maxReferenceLen)]
	if loc := yamlTagRe.FindStringIndex(rest); loc != nil {
		return pos + loc[1]
	}
	if loc := operatorEndRe.FindStringSubmatchIndex(rest); loc != nil {
		if loc[2] >= 0 {
			return pos + loc[2]
		}
		return pos + loc[1]
	}
	if loc := emphasisEndRe.FindStringSubmatchIndex(rest); loc != nil {
		label := input[max(0, keyEnd-maxReferenceLen):keyEnd]
		if strings.Contains(label[strings.LastIndexByte(label, '\n')+1:], rest[:loc[3]]) {
			return pos + loc[1]
		}
	}
	return pos
}

func parseAssignedValueSpan(input string, pos int) (int, int, bool) {
	if pos >= len(input) {
		return 0, 0, false
	}

	if start, end, ok := heredocBody(input, pos); ok {
		return start, end, end > start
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
		// A template may contain the same quote: "{{ with secret "kv/db" }}{{ .Data.pass }}{{ end }}".
		tmplEnd := valStart
		for end := referenceEnd(input, tmplEnd); end > 0; end = referenceEnd(input, tmplEnd) {
			tmplEnd = end
		}
		if tmplEnd < len(input) && input[tmplEnd] == q && tmplEnd > valStart {
			return valStart, tmplEnd, true
		}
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

	rest := input[pos:]
	if (rest[0] == '{' || rest[0] == '[') &&
		!strings.HasPrefix(rest, "{{") && !strings.HasPrefix(rest, "[REDACTED:") && !strings.HasPrefix(rest, "[SENSITIVE") {
		if start, end, ok := bracketContent(input, pos); ok {
			return start, end, end > start
		}
	}
	if loc := labelEndRe.FindStringIndex(rest); loc != nil {
		return parseAssignedValueSpan(input, pos+loc[1])
	}

	// An empty value followed by a comment, as in an .env or INI file.
	if (rest[0] == '#' || rest[0] == ';') &&
		(closesText(input, pos+1) || strings.HasSuffix(strings.TrimRight(input[:pos], " \t"), "\n")) {
		return 0, 0, false
	}

	// Unquoted value: stop at the text around it, but not inside markers and templates.
	valStart := pos
	i := valStart
	for i < len(input) {
		if end := referenceEnd(input, i); end > 0 {
			i = end
			continue
		}
		if endsValue(input, valStart, i) {
			break
		}
		i++
	}
	return valStart, i, i > valStart
}

// bracketContent returns the span of what the bracket at pos holds, as in password=[hunter2]. It is
// empty for a placeholder and for a nested object or list, whose own names and values are scanned
// separately. It returns false if the bracket is part of the value, as in password=[hunter2.
func bracketContent(input string, pos int) (start, end int, ok bool) {
	line := input[pos:min(len(input), pos+maxReferenceLen)]
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = line[:i]
	}
	if containerRe.MatchString(line) {
		return 0, 0, true
	}
	closing := matchingBracket(line)
	if closing < 0 || !endsValue(input, pos, pos+closing+1) {
		return 0, 0, false
	}
	if loc := bracePlaceholderRe.FindStringIndex(line); loc != nil && loc[1] == closing+1 {
		return 0, 0, true
	}
	placeholders := true
	for _, element := range strings.Split(line[1:closing], ",") {
		placeholders = placeholders && isPlaceholder(strings.TrimSpace(element))
	}
	if placeholders {
		return 0, 0, true
	}
	return pos + 1, pos + closing, true
}

// matchingBracket returns the index of the bracket that closes the one s begins with, or -1.
func matchingBracket(s string) int {
	closing := byte('}')
	if s[0] == '[' {
		closing = ']'
	}
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case s[0]:
			depth++
		case closing:
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// bracedConnStringValue returns the span of a value in braces inside an ODBC connection string, as in
// Pwd={hunter2;x};Server=db. "}}" stands for a brace in the value. The name of the secret begins at
// keyStart.
func bracedConnStringValue(input string, keyStart, pos int) (start, end int, ok bool) {
	if input[pos] != '{' || strings.HasPrefix(input[pos:], "{{") {
		return 0, 0, false
	}
	for end = pos + 1; end < min(len(input), pos+maxReferenceLen) && input[end] != '\n'; end++ {
		if input[end] != '}' {
			continue
		}
		if strings.HasPrefix(input[end:], "}}") {
			end++
			continue
		}
		next := input[end+1 : min(len(input), end+1+maxPairLen)]
		return pos + 1, end, strings.HasSuffix(strings.TrimRight(input[:keyStart], " "), ";") ||
			strings.HasPrefix(next, ";") && nextPairRe.MatchString(next)
	}
	return 0, 0, false
}

// heredocBody returns the span of the lines between the heredoc opener at pos and its delimiter. The
// delimiter may be indented, as in HCL. Without one, the body goes on to the end of the input. The
// opener may stand inside a shell command, as in $(cat <<EOF.
func heredocBody(input string, pos int) (start, end int, ok bool) {
	head, closing := input[pos:min(len(input), pos+maxReferenceLen)], ""
	loc := heredocRe.FindStringSubmatchIndex(head)
	if loc == nil {
		if loc = shellHeredocRe.FindStringSubmatchIndex(head); loc == nil {
			return 0, 0, false
		}
		// "<<<" begins no heredoc, and neither does "<<" after the end of the command.
		if command := head[loc[2]:loc[3]]; strings.HasSuffix(command, "<") || referenceEnd(command, 0) > 0 {
			return 0, 0, false
		}
		// Text right after the command belongs to the value as well.
		if end := referenceEnd(input, pos); end > 0 && !endsValue(input, pos, end) {
			return 0, 0, false
		}
		loc, closing = []int{loc[0], loc[1], loc[4], loc[5]}, ")`\\\"'; "
	}
	delimiter := input[pos+loc[2] : pos+loc[3]]
	start = pos + loc[1]
	for line := start; line < len(input); {
		next := len(input)
		if i := strings.IndexByte(input[line:], '\n'); i >= 0 {
			next = line + i + 1
		}
		if strings.TrimRight(strings.TrimSpace(input[line:next]), closing) == delimiter {
			return start, start + len(strings.TrimRight(input[start:line], "\r\n")), true
		}
		line = next
	}
	return start, len(input), true
}

// endsValue reports whether an unquoted value that begins at start ends before pos. A password may
// contain punctuation, so a character such as "," or ")" only ends it when what follows shows that it
// belongs to the text around the value.
func endsValue(input string, start, pos int) bool {
	if pos >= len(input) {
		return true
	}
	switch input[pos] {
	case ' ', '\t', '\r', '\n', '\f':
		return true
	case ',', ')', ']', '}', '"', '\'', '&', ';':
		if (input[pos] != '&' && input[pos] != ';' || closesText(input, pos+1)) && endsText(input, pos) {
			return true
		}
		next := input[pos:min(len(input), pos+maxPairLen)]
		return nextPairRe.MatchString(next) || nextElementRe.MatchString(next)
	case '<', '>':
		return separatesMarkup(input, start, pos)
	}
	return false
}

// maxPairLen is enough for nextPairRe and nextElementRe.
const maxPairLen = 160

// endsText reports whether only closing punctuation stands between pos and the next space.
func endsText(input string, pos int) bool {
	for end := min(len(input), pos+16); pos < end; pos++ {
		switch c := input[pos]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f':
			return true
		case c == '\\' && pos+1 < len(input) && strings.IndexByte("nrt", input[pos+1]) >= 0:
			return true
		case strings.IndexByte(",;:.&)]}\"'`>\\", c) < 0:
			return false
		}
	}
	return pos >= len(input)
}

// closesText reports whether pos is at the end of the input, a space, a quote or closing punctuation. "&",
// ";" and ">" need this right after them, because they are more common in passwords.
func closesText(input string, pos int) bool {
	return pos >= len(input) || strings.IndexByte(" \t\r\n,}])\"'", input[pos]) >= 0
}

// separatesMarkup is endsValue for "<" and ">". A value that itself begins with "<" goes on past both,
// because the tag may only wrap the secret: password=<b>hunter2</b>.
func separatesMarkup(input string, start, pos int) bool {
	if input[start] == '<' {
		return false
	}
	next := input[pos:min(len(input), pos+maxReferenceLen)]
	if input[pos] == '>' {
		return closesText(input, pos+1) && endsText(input, pos+1) || htmlTagRe.MatchString(next[1:])
	}
	return htmlTagRe.MatchString(next)
}

// keyFromContext returns the name of the value at path. For a field such as value it is the name of the
// object or block around it, if that is a secret, as in DB_PASSWORD = { value = "hunter2" }.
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
	parent, key := "", path
	if idx := strings.LastIndexByte(path, '.'); idx >= 0 {
		parent, key = path[:idx], path[idx+1:]
	}
	if isValueField(key) {
		parent = blockIndexRe.ReplaceAllString(parent, "")
		if name := keyFromContext(resource, parent); isSecretKey(name) {
			return name
		}
	}
	return key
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
		"dbpassword": {}, "userpassword": {}, "adminpassword": {}, "rootpassword": {}, "pgpassword": {},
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
		"account": {}, "pass": {}, "jwt": {}, "fernet": {},
	}
	secretPassCompoundPrefixes = map[string]struct{}{
		"db": {}, "database": {}, "user": {}, "admin": {}, "root": {},
		"master": {}, "redis": {}, "smtp": {}, "proxy": {}, "auth": {},
		"ldap": {}, "bind": {}, "mysql": {}, "postgres": {}, "pg": {},
		"sql": {}, "mongo": {}, "ftp": {}, "ssh": {}, "http": {},
		"basic": {}, "app": {}, "service": {}, "client": {}, "vault": {},
		"default": {}, "mail": {}, "email": {},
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
		// SECRET_KEY_BASE is the master secret of a Rails application.
		if last == "base" && prev == "key" && n >= 3 && tokens[n-3] == "secret" {
			return true
		}
	}
	return false
}

func isSecretKeyValueCandidate(key, val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || isPlaceholder(trimmed) || secretRefRe.MatchString(trimmed) || redactedConnStringRe.MatchString(trimmed) {
		return false
	}
	switch strings.ToLower(trimmed) {
	case "true", "false", "null", "nil", "none":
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
	return ParseYAMLDocs(s)
}

// ParseYAMLDocs decodes the non-empty documents of a YAML stream. It returns false unless there is
// at least one and all of them are maps or lists.
func ParseYAMLDocs(s string) ([]any, bool) {
	dec := yaml.NewDecoder(strings.NewReader(s))
	var docs []any
	for {
		var node yaml.Node
		err := dec.Decode(&node)
		if err == io.EOF {
			return docs, len(docs) > 0
		}
		if err != nil {
			return nil, false
		}
		keepInexactNumbers(&node)
		var doc any
		if err := node.Decode(&doc); err != nil {
			return nil, false
		}
		switch doc.(type) {
		case nil:
		case map[string]any, []any:
			docs = append(docs, doc)
		default:
			return nil, false
		}
	}
}

// keepInexactNumbers turns numbers that float64 would round (integers beyond 64 bits, long
// decimals) into strings, so that two different ones never look equal.
func keepInexactNumbers(n *yaml.Node) {
	if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!float" && !plan.SurvivesFloat64(n.Value) {
		n.Tag = "!!str"
	}
	for _, c := range n.Content {
		keepInexactNumbers(c)
	}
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

// isPlaceholder reports whether s holds no secret text of its own: it is a reference such as
// var.password, $PASSWORD or <password>, or a sequence of scrub markers and templates. Text next to
// a marker or template may be a secret, so anything but separators disqualifies it.
func isPlaceholder(s string) bool {
	if envVarPlaceholderRe.MatchString(s) || refPlaceholderRe.MatchString(s) || anglePlaceholderRe.MatchString(s) {
		return true
	}
	if referenceEnd(s, 0) < 0 {
		return false
	}
	for i := 0; i < len(s); {
		if end := referenceEnd(s, i); end > 0 {
			i = end
			continue
		}
		if !strings.ContainsRune(" \t\r\n:/.,_@|=-", rune(s[i])) {
			return false
		}
		i++
	}
	return true
}

// maxReferenceLen bounds the search for the end of a template, so that input full of unclosed
// ones is not scanned quadratically.
const maxReferenceLen = 1024

// referenceEnd returns the end of the scrub marker or template reference (${...}, $(...), {{...}})
// that starts at pos, or -1 if there is none.
func referenceEnd(s string, pos int) int {
	if pos >= len(s) || (s[pos] != '[' && s[pos] != '$' && s[pos] != '{') {
		return -1
	}
	rest := s[pos:min(len(s), pos+maxReferenceLen)]
	switch {
	case rest[0] == '[':
		if loc := markerRe.FindStringIndex(rest[:min(len(rest), 128)]); loc != nil && loc[0] == 0 {
			return pos + loc[1]
		}
	case strings.HasPrefix(rest, "{{"):
		if i := strings.Index(rest, "}}"); i >= 0 {
			if strings.HasPrefix(rest, "{{{") && strings.HasPrefix(rest[i:], "}}}") {
				i++
			}
			return pos + i + 2
		}
	case strings.HasPrefix(rest, "${"), strings.HasPrefix(rest, "$("):
		opening, closing := rest[1], byte('}')
		if opening == '(' {
			closing = ')'
		}
		depth := 0
		for i := 1; i < len(rest); i++ {
			switch rest[i] {
			case opening:
				depth++
			case closing:
				if depth--; depth == 0 {
					return pos + i + 1
				}
			}
		}
	}
	return -1
}

// HasMarker reports whether s is, or contains, a value the scrubber replaced. A marker describes the
// change between one position in before and the same position in after, so equal markers taken from
// different positions say nothing about whether the values behind them are equal. Only inside a JSON or
// YAML string markMovedSecrets makes them comparable.
func HasMarker(s string) bool {
	return HasRedaction(s) || paranoidLeafRe.MatchString(s)
}

// HasRedaction is HasMarker for secrets only, leaving out the paranoid placeholders that replace
// every value.
func HasRedaction(s string) bool {
	return strings.Contains(s, "[REDACTED:") || strings.Contains(s, "[SENSITIVE")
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

// anyKeyMaps returns before and after as maps with keys of any type. It returns false unless at least
// one of them is such a map and the other is a map or nil.
func anyKeyMaps(before, after any) (bm, am map[any]any, ok bool) {
	bm, bIsAny := before.(map[any]any)
	am, aIsAny := after.(map[any]any)
	if !bIsAny && !aIsAny {
		return nil, nil, false
	}
	if !bIsAny && before != nil {
		if bm, ok = withAnyKeys(before); !ok {
			return nil, nil, false
		}
	}
	if !aIsAny && after != nil {
		if am, ok = withAnyKeys(after); !ok {
			return nil, nil, false
		}
	}
	return bm, am, true
}

func withAnyKeys(v any) (map[any]any, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	out := make(map[any]any, len(m))
	for k, cv := range m {
		out[k] = cv
	}
	return out, true
}

// sortedAnyKeys returns the keys of both maps in a fixed order. 1 and "1" are different keys.
func sortedAnyKeys(a, b map[any]any) []any {
	keys := make([]any, 0, len(a)+len(b))
	for k := range a {
		keys = append(keys, k)
	}
	for k := range b {
		if _, dup := a[k]; !dup {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if ki, kj := fmt.Sprint(keys[i]), fmt.Sprint(keys[j]); ki != kj {
			return ki < kj
		}
		return fmt.Sprintf("%T", keys[i]) < fmt.Sprintf("%T", keys[j])
	})
	return keys
}

func joinPath(parent, child string) string {
	if parent == "" {
		return child
	}
	return parent + "." + child
}
