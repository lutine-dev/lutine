package scrub

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/lutine-dev/lutine/pkg/plan"
	"gopkg.in/yaml.v3"
)

const (
	SensitiveSentinel        = "[SENSITIVE]"
	SensitiveChangedSentinel = "[SENSITIVE:changed]"

	maxBlobDepth = 12

	// maxYAMLNesting is how deep the maps and lists of a YAML text may be nested. Written one per line, the
	// indentation of a deeper one takes hundreds of megabytes.
	maxYAMLNesting = 500
)

// Options controls local secret scrubbing behavior.
type Options struct {
	// Paranoid replaces every remaining non-sensitive scalar leaf with type/length placeholders
	// so zero raw configuration values leave the runner.
	Paranoid bool
	// DisableSecondaryScanner skips the detection of secrets that Terraform does not mark.
	DisableSecondaryScanner bool

	// around belongs to the value that is scrubbed, not to the ones inside it.
	around surroundings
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

	known   *knownSecrets // the secrets found so far, while a plan is scrubbed
	encoded int           // how often the text that is scanned was decoded
}

// ScrubbedPlan is a deep-scrubbed copy of a Plan safe for rendering or egress.
type ScrubbedPlan struct {
	Plan   *plan.Plan
	Report Report
}

type secretRule struct {
	id        string
	re        *regexp.Regexp
	find      func(string) []rawReplacement
	hints     []string // a text without any of these has no match for re
	fullToken bool     // the secret needs no name or context (AWS, GitHub, Vault, PEM, addresses with a password)
}

// htmlTag matches any closing tag, but only the opening tags that are common in text: "<x>" may be
// part of a password.
const htmlTag = `(?:</[A-Za-z][\w:.-]*\s*>|<(?i:a|b|blockquote|br|code|dd|div|dl|dt|em|font|h[1-6]|hr|i|img|kbd|label|li|ol|p|pre|small|span|strong|table|tbody|td|th|thead|tr|tt|u|ul)(?:\s[^<>]*)?/?>)`

// bracketPair matches the first name in a nested object, as in { type = string } or {type: string}.
const (
	// qualifierPattern matches the words of nameQualifiers in a text.
	qualifierPattern = `production|prod|development|dev|staging|stage|stg|testing|test|qa|uat|live|sandbox|old|new|previous|prev|current|next|primary|secondary|backup|default|readonly|ro|rw|blue|green`

	bracketPair = `[A-Za-z_][\w.-]*(?:\s+[:=]|[:=]>?(?:$|[\s"'{\[]))`

	// secretName and secretSep are the name and the separator in inlineSecretKeyRe.
	secretName = `[A-Za-z0-9_.-]*?(?:passwords?|passwds?|pass[_-]?phrases?|passcodes?|pwds?|pass|pw|psk|secrets?|tokens?|secret[_-]?key[_-]?base|keys?|credentials?|creds|pat|auth|authtok|salt|cookie|mnemonic|encrypt|(?:secret|root[_-]?token)[_-]?id)` +
		`(?:[_-]?(?:value|val|string|str|data|text|plain|plaintext|raw|body|content|payload|hash|digest|b64|base64|hex|bytes|binary|pem|pkcs8|openssh))?(?:[_.-]?(?:v?\d{1,2}|` + qualifierPattern + `))*`
	secretSep = `\s*[?+!]?[:=]\s*`
)

var (
	envVarPlaceholderRe = regexp.MustCompile(`^\$(?:[A-Z][A-Z0-9_]+|[0-9@*#])$|^\[[A-Z][A-Z0-9_ ]+\]$`)
	// refPlaceholderRe allows an unclosed index because an unquoted value ends at a quote or "]".
	refPlaceholderRe   = regexp.MustCompile(`^(?:var|local|env|data|module)\.[A-Za-z0-9_.\[\]*"'-]+$`)
	anglePlaceholderRe = regexp.MustCompile(`^<[A-Za-z0-9_.-]+>$`)
	// bracePlaceholderRe matches a placeholder such as {token} or {####} at the start of a text.
	bracePlaceholderRe = regexp.MustCompile(`^\{(?:[\w.-]+|[^A-Za-z0-9{}\r\n]*)\}`)
	// secretRefRe matches the address of a secret that is stored elsewhere (an AWS ARN, a Vault path or
	// a Google Secret Manager name), and Vault transit ciphertext, which is at least 28 bytes long.
	secretRefRe = regexp.MustCompile(`(?i)^(?:` +
		`arn:aws(?:-[a-z-]+)?:[a-z0-9-]+:[a-z0-9*-]*:(?:\d{12}|aws|\*)?:[a-z0-9_+=,.@:/*!-]+|` +
		`vault:(?://)?[\w.-]+(?:/[\w.-]+)+/?(?:[?#:][\w.=&-]+)*|` +
		`vault:v\d+:[a-z0-9+/]{38,}={0,2}|` +
		`(?:sm|op|awssm|awsssm|azurekeyvault|gcpsecretmanager)://[\w.: -]+(?:/[\w. -]+)*(?:#[\w.-]+)?|` +
		`ref\+[a-z0-9]+://[\w./:#?=&-]+|(?:aws)?ssm:/[\w./-]+|` +
		`(?:/run/secrets|/var/run/secrets|/etc/secrets|/mnt/secrets-store)/[\w./-]+|` +
		`projects/[\w-]+/(?:locations/[\w-]+/)?(?:secrets|keyRings)/[\w./-]+|` +
		`@Microsoft\.KeyVault\([^()\s]+\)|https://[\w-]+\.vault\.azure\.net/(?:secrets|keys)/[\w-]+(?:/[0-9a-f]{32})?/?)$|` +
		// The path of a parameter, which is no password if it has several parts in lower case.
		`^/(?-i:[a-z][a-z0-9_.-]*/)+(?-i:[a-z][a-z_.-]*)$`)
	// codeRefRe matches an expression in code that reads a secret from somewhere else.
	yamlRefRe      = regexp.MustCompile(`^!(?:Ref|GetAtt|ImportValue|secret|env|env_var)(?:\s|$)`)
	fileNameRe     = regexp.MustCompile(`^[\w-]+\.(?:key|crt|pem|cer|p12|pfx|jks|json|ya?ml|txt|env|conf|ini|creds?|secret|token|password)$`)
	kebabRe        = regexp.MustCompile(`^[a-z]+(?:-[a-z]+)+$`)
	constantRe     = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)
	fieldRefRe     = regexp.MustCompile(`^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$`)
	annotationRe   = regexp.MustCompile(`^(?:[a-z0-9-]+\.)*[a-z]{2,}/[\w.-]+$`)
	objectPathRe   = regexp.MustCompile(`^[a-z][a-z.-]*(?:/[a-z][a-z.-]*)+$`)
	codeRefRe      = regexp.MustCompile(`^(?:await(?:\s|$)|process\.env(?:\.\w+|\[)|(?:random|aws|azurerm|azuread|google|kubernetes|vault|tls|null|terraform|helm|github|cloudflare)_\w+\.\w+(?:\[[^\]]*\]?)?\.\w|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+[(\[])`)
	markerRe       = regexp.MustCompile(`\[(?:SENSITIVE|REDACTED:[a-z0-9-]+)(?::changed)?\]`)
	paranoidLeafRe = regexp.MustCompile(`^\[(?:string:\d+|number|bool|value)(?::changed)?\]$`)
	// redactedConnStringRe matches a connection string that is safe apart from its redacted password.
	redactedConnStringRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]{1,20}://[^:@/\s]*:\[REDACTED:connection-string-credential\]@[A-Za-z0-9.:_-]+(?:/[A-Za-z0-9_.-]*)?$`)
	// heredocRe matches the first line of a heredoc and captures its delimiter.
	heredocRe = regexp.MustCompile(`^<<[-~]?["']?([A-Za-z_][\w-]*)["']?[ \t]*\r?\n`)
	// shellHeredocRe is heredocRe for the first line of a command such as "$(cat <<EOF. It captures the
	// command as well.
	shellHeredocRe = regexp.MustCompile(`^\\?["']?(\$\([^\n]*?|` + "`[^\\n`]*?" + `)<<[-~]?[ \t]*\\?["']?([A-Za-z_][\w-]*)["']?[^\n]*\r?\n`)
	// containerRe matches the opening of a nested object, a loop or a list with quotes, brackets or line
	// breaks.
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
	yamlTagRe     = regexp.MustCompile(`^!(?:!(?:str|binary|int|float)|unsafe)[ \t]+`)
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
	connStringCredRe = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]{1,20}://)([^:@/\s"'<>\\]*):([^@\s"'\\]+(?:@[^@/\s"'\\?#]+)*)@`)
	httpAuthHeaderRe = regexp.MustCompile(`(?i)\b(?:authorization|proxy-authorization)(?:\\["']\]?|["'` + "`" + `]\]?|\]|\*{1,3}|_{2}|(?:</[a-z][\w:.-]*\s*>\s*)+)?\s*(?:=>|[:=])\s*(?:\\["']|["'])?(?:bearer|basic|token|splunk|apikey|api-key|geniekey|key|ssws|bot|sso-key|klaviyo-api-key|digest|negotiate)\s+`)
	// inlineSecretKeyRe matches a secret name and the separator after it. The name may be quoted, bold or
	// inside an HTML tag, as in **Password**: or <b>Password</b>:, and be an index, as in env["PASSWORD"] =.
	// It needs a character before the name.
	inlineSecretKeyRe = regexp.MustCompile(`(?i)[^A-Za-z0-9_:](?:\\["']|["']|:)?(` + secretName + `)(?:\\["']\]?|["'` + "`" + `]\]?|\*{1,3}|_{2}|(?:</[a-z][\w:.-]*\s*>\s*)+)?` + secretSep +
		`|\[:?(` + secretName + `)\]` + secretSep)
)

var defaultSecretRules = []secretRule{
	{
		id:        "pem-private-key",
		find:      findPEMPrivateKeys,
		fullToken: true,
	},
	{
		id:        "aws-access-key",
		find:      findAWSAccessKeys,
		fullToken: true,
	},
	{
		id:        "github-token",
		find:      findGitHubTokens,
		fullToken: true,
	},
	{
		id:        "vault-token",
		find:      findVaultTokens,
		fullToken: true,
	},
	{
		id:        "gcp-api-key",
		find:      findGCPAPIKeys,
		fullToken: true,
	},
	{
		id:        "slack-token",
		find:      findSlackTokens,
		fullToken: true,
	},
	{
		id:        "jwt-token",
		find:      findJWTTokens,
		fullToken: true,
	},
	{
		id:        "vendor-token",
		find:      findVendorTokens,
		fullToken: true,
	},
	{
		id:        "password-hash",
		find:      findPasswordHashes,
		fullToken: true,
	},
	{
		id:        "secret-url",
		find:      findSecretURLParts,
		fullToken: true,
	},
	{
		id:        "connection-string-credential",
		find:      findConnectionStringCredentials,
		fullToken: true,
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
	{
		id:   "inline-secret-assignment",
		find: findSecretMapValues,
	},
	{
		id:   "inline-secret-assignment",
		find: findSecretArguments,
	},
	{
		id:   "inline-secret-assignment",
		find: findFormattedSecrets,
	},
	{
		id:   "likely-secret",
		find: findNearbyPasswords,
	},
}

// Plan returns a deep-scrubbed copy of p along with a scrub report.
// The original Plan is never mutated.
func Plan(p *plan.Plan, opts Options) *ScrubbedPlan {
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
	rep := Report{known: &knownSecrets{values: make(map[string]struct{})}}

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

	if !opts.DisableSecondaryScanner {
		hideKnownSecrets(out, &rep)
	}
	rep.known = nil
	return &ScrubbedPlan{Plan: out, Report: rep}
}

func scrubChange(resource string, ch plan.Change, opts Options, rep *Report) plan.Change {
	beforeSens, afterSens := markMovedValues(ch)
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

	var importing *plan.Importing
	if ch.Importing != nil {
		imp := *ch.Importing
		if imp.ID != "" {
			_, scrubbedID := scrubPair(resource, "importing.id", nil, imp.ID, false, false, opts, rep)
			if s, ok := scrubbedID.(string); ok {
				imp.ID = s
			}
		}
		importing = &imp
	}

	return plan.Change{
		Actions:         actions,
		Before:          bScrub,
		After:           aScrub,
		AfterUnknown:    deepCopyAny(ch.AfterUnknown),
		BeforeSensitive: deepCopyAny(ch.BeforeSensitive),
		AfterSensitive:  deepCopyAny(ch.AfterSensitive),
		ReplacePaths:    replacePaths,
		Importing:       importing,
	}
}

func scrubPair(resource, path string, before, after, beforeSens, afterSens any, opts Options, rep *Report) (any, any) {
	return scrubPairDepth(resource, path, before, after, beforeSens, afterSens, opts, rep, 0)
}

func scrubPairDepth(resource, path string, before, after, beforeSens, afterSens any, opts Options, rep *Report, depth int) (any, any) {
	// Union masking invariant: if sensitive on EITHER before or after, mask BOTH sides.
	if isTrueBool(beforeSens) || isTrueBool(afterSens) {
		rep.SensitiveFieldsMasked++
		rep.known.addMarked(resource, path, before, opts)
		rep.known.addMarked(resource, path, after, opts)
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
		bArgs, aArgs := secretArguments(resource, path, bs, opts.around.before, opts), secretArguments(resource, path, as, opts.around.after, opts)
		bNamed, aNamed := namedInList(bs), namedInList(as)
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
			opts.around = surroundings{namedSecret: bNamed[i] || aNamed[i]}
			var sb, sa any
			if failClosed {
				rep.FailClosedRedactions++
				rep.Findings = append(rep.Findings, Finding{Resource: resource, Path: childPath, RuleID: "fail-closed-shape-mismatch"})
				sb, sa = redactPair(bv, av)
			} else if (bArgs[i].end > 0 || aArgs[i].end > 0) && isNoSens(bsv) && isNoSens(asv) {
				sb, sa = scrubArgumentPair(resource, childPath, bv, av, bArgs[i], aArgs[i], opts, rep, depth)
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
		if key := keyFromContext(resource, path); isSecretScalar(before) && isSecretScalar(after) && !isReferenceField(resource, path) &&
			(isSecretKeyValueCandidate(key, fmt.Sprint(before)) || isSecretKeyValueCandidate(key, fmt.Sprint(after))) &&
			(isSecretKey(key) || isWeakSecret(key, fmt.Sprint(before)) && isWeakSecret(key, fmt.Sprint(after))) {
			return scrubSecretKeyPair(resource, path, key, before, after, rep)
		}
		if bStr, okB := before.(string); okB {
			if aStr, okA := after.(string); okA {
				return scrubStringPairDepth(resource, path, bStr, aStr, opts, rep, depth)
			}
		}
	}

	return scrubLeafDepth(resource, path, before, opts, rep, depth), scrubLeafDepth(resource, path, after, opts.afterSide(), rep, depth)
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
		args := secretArguments(resource, path, v, opts.around.before, opts)
		named := namedInList(v)
		for i, cv := range v {
			opts.around = surroundings{namedSecret: named[i]}
			out[i] = scrubArgument(resource, fmt.Sprintf("%s[%d]", path, i), cv, args[i], opts, rep, depth)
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
	if key := keyFromContext(resource, path); isSecretScalar(val) && !isReferenceField(resource, path) && (isSecretKey(key) || isWeakSecret(key, fmt.Sprint(val))) {
		// A reference to a secret can still have one in it, such as a default.
		if out, redacted, _ := redactSecretKeyValue(resource, path, key, val, rep); redacted {
			return out
		}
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
				if encoded, err := encodeScrubbedYAML(resource, path, s, scrubbedDocs, rep); err == nil {
					return encoded
				}
			}
		}
	}

	redacted, _ := scanArguments(resource, path, s, opts.around.before, rep)
	return redacted
}

type redactedSlot struct {
	start    int
	end      int
	ruleID   string
	rawValue string // kept strictly in ephemeral local memory during pair comparison
	isKey    bool   // the marker has a number of its own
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
				scrubSingleStringDepth(resource, path, after, opts.afterSide(), rep, depth)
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
				sbStr, errB := encodeScrubbedYAML(resource, path, before, sbDocs, rep)
				saStr, errA := encodeScrubbedYAML(resource, path, after, saDocs, rep)
				if errB == nil && errA == nil {
					return sbStr, saStr
				}
			}
		} else if okBY != okAY {
			return scrubSingleStringDepth(resource, path, before, opts, rep, depth),
				scrubSingleStringDepth(resource, path, after, opts.afterSide(), rep, depth)
		}
	}

	return scrubTextStringPair(resource, path, before, after, opts.around, rep)
}

// scrubSecretKeyPair redacts both values of a secret key. They are compared before that, with their
// type, so that a password that turns from a number into a string still shows as changed.
func scrubSecretKeyPair(resource, path, key string, before, after any, rep *Report) (any, any) {
	bOut, bRedacted, bRule := redactSecretKeyValue(resource, path, key, before, rep)
	aOut, aRedacted, aRule := redactSecretKeyValue(resource, path, key, after, rep)

	if reflect.DeepEqual(before, after) {
		return bOut, aOut
	}
	if !aRedacted {
		if bRedacted && aOut == bOut { // someone copied the marker into the configuration
			aOut = fmt.Sprintf("[REDACTED:%s:changed]", bRule)
		}
		return bOut, aOut
	}
	if bRedacted || aOut == bOut {
		aOut = fmt.Sprintf("[REDACTED:%s:changed]", aRule)
	}
	return bOut, aOut
}

func redactSecretKeyValue(resource, path, key string, val any, rep *Report) (out any, redacted bool, ruleID string) {
	text := fmt.Sprint(val)
	_, field := splitPath(resource, path)
	if !isSecretKeyValueCandidate(key, text) || namesOther(field, text) {
		return val, false, ""
	}
	ruleID = matchFullTokenRuleID(text)
	if ruleID == "" {
		ruleID = "secret-key"
	}
	rep.known.add(text)
	rep.SecondaryRedactions++
	rep.Findings = append(rep.Findings, Finding{Resource: resource, Path: path, RuleID: ruleID})
	return fmt.Sprintf("[REDACTED:%s]", ruleID), true, ruleID
}

func matchFullTokenRuleID(val string) string {
	trimmed := strings.TrimSpace(val)
	for _, rule := range defaultSecretRules {
		if !rule.fullToken {
			continue
		}
		if found := rule.matches(trimmed); len(found) == 1 && found[0].start == 0 && found[0].end == len(trimmed) {
			return rule.id
		}
	}
	return ""
}

func scrubTextStringPair(resource, path, before, after string, around surroundings, rep *Report) (string, string) {
	bRedacted, bSpans := scanArguments(resource, path, before, around.before, rep)
	aRedacted, aSpans := scanArguments(resource, path, after, around.after, rep)
	return bRedacted, markChangedSlots(before, after, bRedacted, aRedacted, bSpans, aSpans)
}

// slotNameRe matches the name in front of a slot, as in "b_token=".
var slotNameRe = regexp.MustCompile(`[\w.-]+[^\w\r\n]{0,8}$`)

// markChangedSlots returns the redacted text after a change with markers that say which secrets changed.
// A secret is compared with the one that has the same name before it, or else with the one at the same
// position among those of its rule.
func markChangedSlots(before, after, bRedacted, aRedacted string, bSpans, aSpans []redactedSlot) string {
	if before == after {
		return aRedacted
	}
	if len(aSpans) == 0 {
		if aRedacted == bRedacted { // someone copied the markers into the configuration
			return markerRe.ReplaceAllStringFunc(aRedacted, func(marker string) string {
				return strings.TrimSuffix(strings.TrimSuffix(marker, "]"), ":changed") + ":changed]"
			})
		}
		return aRedacted
	}
	type slotName struct {
		ruleID, name string
		n            int
	}
	named := func(text string, spans []redactedSlot) []slotName {
		names, seen := make([]slotName, len(spans)), make(map[slotName]int)
		for i, sp := range spans {
			name := slotName{ruleID: sp.ruleID, name: slotNameRe.FindString(text[max(0, sp.start-64):sp.start])}
			if name.name != "" {
				seen[name]++
				name.n = seen[name]
				names[i] = name
			}
		}
		return names
	}
	bNames, aNames := named(bRedacted, bSpans), named(aRedacted, aSpans)
	byName, byRule := make(map[slotName]string), make(map[string][]string)
	for i, sp := range bSpans {
		if bNames[i].name != "" {
			byName[bNames[i]] = sp.rawValue
		}
		byRule[sp.ruleID] = append(byRule[sp.ruleID], sp.rawValue)
	}

	changed := make([]bool, len(aSpans))
	matched := make([]bool, len(aSpans))
	seenRule := make(map[string]int)
	anyChanged := false
	for i, sp := range aSpans {
		idx := seenRule[sp.ruleID]
		seenRule[sp.ruleID]++
		old, ok := byName[aNames[i]]
		if !ok && idx < len(byRule[sp.ruleID]) {
			old, ok = byRule[sp.ruleID][idx], true
		}
		if ok {
			matched[i] = true
			changed[i] = old != sp.rawValue && !sp.isKey
			anyChanged = anyChanged || changed[i]
		}
	}

	aOut := aRedacted
	if anyChanged {
		aOut = applyChangedMarkers(aRedacted, aSpans, changed)
	}

	// If raw strings differed ONLY inside redacted tokens (e.g. a literal placeholder on before
	// matched a redacted token on after), mark unmatched slots (or all slots) as changed.
	if aOut == bRedacted {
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
	return aOut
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
	apply := func(ruleID string, repls []rawReplacement) {
		if len(repls) == 0 {
			return
		}
		out, spans = replaceSlots(out, spans, repls, ruleID, nil)
		rep.SecondaryRedactions += len(repls)
		rep.Findings = append(rep.Findings, Finding{Resource: resource, Path: path, RuleID: ruleID})
	}

	key := keyFromContext(resource, path)
	apply("encoded-secret", findEncodedSecrets(out, key, rep))
	for _, rule := range defaultSecretRules {
		apply(rule.id, rule.matches(out))
	}
	apply("random-token", findRandomTokens(out, key))

	for _, sp := range spans {
		rep.known.addText(sp.rawValue)
	}
	return out, spans
}

// matches returns the spans of the secrets that a rule finds.
func (rule *secretRule) matches(input string) []rawReplacement {
	if rule.find != nil {
		return rule.find(input)
	}
	var repls []rawReplacement
	if !containsAny(input, rule.hints) {
		return nil
	}
	for _, loc := range rule.re.FindAllStringIndex(input, -1) {
		repls = append(repls, rawReplacement{start: loc[0], end: loc[1]})
	}
	return repls
}

// replaceSlots replaces repls in a text whose spans were replaced before, and returns the new text and
// all of its spans. label returns what the marker says for a secret whose span ends at end, if that is
// not the ID of the rule.
func replaceSlots(out string, spans []redactedSlot, repls []rawReplacement, ruleID string, label func(raw string, end int) string) (string, []redactedSlot) {
	if len(repls) == 0 {
		return out, spans
	}
	var b strings.Builder
	b.Grow(len(out) + len(repls)*32)
	newSpans := make([]redactedSlot, 0, len(spans)+len(repls))
	si, last := 0, 0
	keep := func(to int) { // copies the text up to to, and the spans in it
		for ; si < len(spans) && spans[si].end <= to; si++ {
			sp := spans[si]
			delta := b.Len() - last
			sp.start += delta
			sp.end += delta
			newSpans = append(newSpans, sp)
		}
		b.WriteString(out[last:to])
		last = to
	}
	for _, r := range repls {
		keep(r.start)
		// A match may cover values an earlier rule already redacted. Restore them in the raw
		// value, or a secret that changed only in that part would compare as unchanged.
		var raw strings.Builder
		rawFrom := r.start
		for si < len(spans) && spans[si].start < r.end {
			raw.WriteString(out[rawFrom:max(rawFrom, spans[si].start)])
			raw.WriteString(spans[si].rawValue)
			rawFrom = spans[si].end
			si++
		}
		raw.WriteString(out[rawFrom:r.end])
		slot := redactedSlot{start: b.Len(), ruleID: ruleID, rawValue: raw.String()}
		name := ruleID
		if label != nil {
			name = label(slot.rawValue, r.end)
			slot.isKey = name != ruleID
		}
		b.WriteString("[REDACTED:" + name + "]")
		slot.end = b.Len()
		newSpans = append(newSpans, slot)
		last = r.end
	}
	keep(len(out))
	return b.String(), newSpans
}

var portAndPathRe = regexp.MustCompile(`^\d{1,5}[/?#,]`)

func findConnectionStringCredentials(input string) []rawReplacement {
	if !strings.Contains(input, "@") || !strings.Contains(input, "://") {
		return nil
	}
	var indices [][]int
	for pos := 0; pos < len(input); {
		rel := strings.Index(input[pos:], "://")
		if rel < 0 {
			break
		}
		sep := pos + rel
		// Walk back across valid scheme characters [A-Za-z0-9+.-] (max 21 chars).
		schemeStart := sep
		for schemeStart > pos && sep-schemeStart < 21 {
			c := input[schemeStart-1]
			if !isASCIILetter(c) && (c < '0' || c > '9') && c != '+' && c != '.' && c != '-' {
				break
			}
			schemeStart--
		}
		for schemeStart < sep && !isASCIILetter(input[schemeStart]) {
			schemeStart++
		}
		after := sep + 3
		if sep-schemeStart < 2 {
			pos = after
			continue
		}
		// Quick scan: need ':' before any '@', '/', '<', '>', whitespace, quote, or '\',
		// and then '@' before whitespace, quote, or '\'.
		colon := -1
		atPos := -1
		tokEnd := after
		for tokEnd < len(input) {
			c := input[tokEnd]
			if spaceByteTable[c] || c == '"' || c == '\'' || c == '\\' {
				break
			}
			if colon < 0 {
				if c == ':' {
					colon = tokEnd
				} else if c == '@' || c == '/' || c == '<' || c == '>' {
					break
				}
			} else if c == '@' {
				atPos = tokEnd
			}
			tokEnd++
		}
		if colon < 0 || atPos < 0 {
			pos = after
			continue
		}
		for _, loc := range connStringCredRe.FindAllStringSubmatchIndex(input[schemeStart:tokEnd], -1) {
			for i := range loc {
				if loc[i] >= 0 {
					loc[i] += schemeStart
				}
			}
			indices = append(indices, loc)
		}
		pos = max(after, tokEnd)
	}
	if len(indices) == 0 {
		return nil
	}
	var markers [][]int
	if HasRedaction(input) {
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
		// http://host:8080/path@v1 has a port, and http://host:8080 a@b no user either.
		if isPlaceholder(candidate) || portAndPathRe.MatchString(candidate) {
			continue
		}
		repls = append(repls, rawReplacement{start: pStart, end: pEnd})
	}
	return repls
}

func findHTTPAuthHeaders(input string) []rawReplacement {
	if !containsFoldASCII(input, "authorization") {
		return nil
	}
	var repls []rawReplacement
	minStart := 0
	for pos := 0; pos < len(input); {
		rel := indexFoldASCII(input[pos:], "authorization")
		if rel < 0 {
			break
		}
		idx := pos + rel
		winStart := max(0, idx-6) // room for "proxy-"
		if winStart > 0 && wordIdentTable[input[winStart-1]] {
			winStart--
		}
		winEnd := min(len(input), idx+256)
		loc := httpAuthHeaderRe.FindStringIndex(input[winStart:winEnd])
		if loc == nil {
			pos = idx + len("authorization")
			continue
		}
		vStart := winStart + loc[1]
		pos = max(vStart, idx+len("authorization"))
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
	if !strings.ContainsAny(input, ":=") {
		return nil
	}
	var repls []rawReplacement
	minStart := 0
	// minTextPos is the minimum start position in virtual text = "\n" + input (0 = virtual '\n', i+1 = input[i]).
	minTextPos := 0
	scanPos := 0

	for scanPos < len(input) {
		sepPos := scanPos
		for sepPos < len(input) && input[sepPos] != ':' && input[sepPos] != '=' {
			sepPos++
		}
		if sepPos >= len(input) {
			break
		}
		sepEnd := sepPos + 1
		for sepEnd < len(input) && spaceByteTable[input[sepEnd]] {
			sepEnd++
		}
		scanPos = sepPos + 1

		// Walk back over optional [?+!] and \s* before separator.
		p := sepPos
		if p > 0 && (input[p-1] == '?' || input[p-1] == '+' || input[p-1] == '!') {
			p--
		}
		for p > 0 && spaceByteTable[input[p-1]] {
			p--
		}
		beforeWrapper := p
		// Walk back over optional closing HTML tags, brackets, quotes, emphasis.
		strippedTag := false
		for p > 0 {
			saved := p
			for p > 0 && spaceByteTable[input[p-1]] {
				p--
			}
			if p > 2 && input[p-1] == '>' {
				lt := p - 2
				limit := max(0, p-128)
				for lt > limit && input[lt] != '<' && input[lt] != '>' {
					lt--
				}
				if lt >= limit && input[lt] == '<' && lt+1 < p && input[lt+1] == '/' {
					p = lt
					strippedTag = true
					continue
				}
			}
			p = saved
			break
		}
		if !strippedTag && p > 0 {
			switch input[p-1] {
			case ']':
				p--
				if p > 0 && (input[p-1] == '"' || input[p-1] == '\'' || input[p-1] == '`') {
					q := input[p-1]
					p--
					if (q == '"' || q == '\'') && p > 0 && input[p-1] == '\\' {
						p--
					}
				}
			case '"', '\'':
				p--
				if p > 0 && input[p-1] == '\\' {
					p--
				}
			case '`':
				p--
			case '*':
				for n := 0; n < 3 && p > 0 && input[p-1] == '*'; n++ {
					p--
				}
			case '_':
				if p >= 2 && input[p-2] == '_' {
					p -= 2
				}
			}
		}

		identEnd := p
		identStart := identEnd
		for identStart > 0 && identByteTable[input[identStart-1]] {
			identStart--
		}
		if identEnd-identStart < 2 || !hasAnyInlineSecretStem(input[identStart:identEnd]) {
			continue
		}

		// Fast path for plain identifiers without '.', '-', closing wrappers, or leading ':'
		// whose suffix is directly matched by secretName (e.g. DB_PASSWORD=, API_TOKEN=, SECRET_KEY:).
		var keyStart, keyEnd, matchSepEnd int
		fastMatched := false
		if !strippedTag && p == beforeWrapper && (identStart == 0 || input[identStart-1] != ':') &&
			identStart >= minTextPos &&
			strings.IndexByte(input[identStart:identEnd], '.') < 0 &&
			strings.IndexByte(input[identStart:identEnd], '-') < 0 {
			cand := input[identStart:identEnd]
			if hasSuffixFoldASCII(cand, "password") || hasSuffixFoldASCII(cand, "passwd") ||
				hasSuffixFoldASCII(cand, "secret") || hasSuffixFoldASCII(cand, "token") ||
				hasSuffixFoldASCII(cand, "key") || hasSuffixFoldASCII(cand, "pass") {
				keyStart, keyEnd, matchSepEnd = identStart, identEnd, sepEnd
				fastMatched = true
			}
		}

		if !fastMatched {
			// Run inlineSecretKeyRe on the minimal bounded window in virtual text = "\n" + input.
			winStart := max(minTextPos, identStart+1-3)
			winEnd := sepEnd + 1
			if winStart >= winEnd {
				continue
			}
			var loc []int
			if winStart == 0 {
				loc = inlineSecretKeyRe.FindStringSubmatchIndex("\n" + input[:sepEnd])
			} else {
				loc = inlineSecretKeyRe.FindStringSubmatchIndex(input[winStart-1 : sepEnd])
			}
			if loc == nil {
				continue
			}
			if loc[2] < 0 {
				loc[2], loc[3] = loc[4], loc[5]
			}
			// Positions in input, which begins one character later than virtual text.
			keyStart, keyEnd, matchSepEnd = winStart+loc[2]-1, winStart+loc[3]-1, winStart+loc[1]-1
		}
		// The end of a separator can be the character before the next name.
		minTextPos = matchSepEnd + 1
		if minTextPos > 0 {
			var prev byte
			if minTextPos == 1 {
				prev = '\n'
			} else {
				prev = input[minTextPos-2]
			}
			if prev == '=' || prev == ' ' || prev == '\t' || prev == '\r' || prev == '\n' {
				minTextPos--
			}
		}
		if matchSepEnd > scanPos {
			scanPos = matchSepEnd
		}
		sepEnd = matchSepEnd
		if keyEnd <= keyStart || sepEnd >= len(input) {
			continue
		}
		// A key inside the previous value still counts if its own value ends beyond it.
		if minStart-sepEnd > maxReferenceLen {
			continue
		}
		// "$DB_PW: x" refers to a secret, but "$pw = x" sets it.
		if keyStart > 0 && input[keyStart-1] == '$' && strings.HasPrefix(strings.TrimLeft(input[keyEnd:sepEnd], " "), ":") {
			continue
		}
		// ${API_KEY:?message} and gcloud ... --secret=name hold no secret.
		if strings.HasSuffix(input[:keyStart], "${") && strings.HasPrefix(input[keyEnd:], ":?") || isGcloudSecretName(input, keyStart, keyEnd) {
			continue
		}
		keyName := input[keyStart:keyEnd]
		weak := false
		if !isSecretKey(keyName) {
			if element := elementKey(keyName); isSecretKey(element) && beginsList(input, keyEnd, sepEnd) {
				keyName = element
			} else if weak = isWeakName(keyName); !weak {
				continue
			}
		}
		// "DB_PASSWORD:" without a value, and "PORT: 80" on the next line.
		if strings.Contains(input[keyEnd:sepEnd], "\n") && nextLinePairRe.MatchString(input[sepEnd:min(len(input), sepEnd+maxPairLen)]) &&
			!isListDash(input, sepEnd) {
			continue
		}
		valStart, valEnd, ok := assignedValueSpan(input, keyStart, keyEnd, sepEnd)
		if !ok || valEnd <= valStart || valEnd <= minStart {
			continue
		}
		candidate := input[valStart:valEnd]
		if !isSecretKeyValueCandidate(keyName, candidate) || weak && !isWeakSecret(keyName, candidate) {
			continue
		}
		// connect(password=password) passes a variable, and docker build --secret id=x the name of a file.
		if candidate == keyName && valEnd < len(input) && strings.IndexByte("),", input[valEnd]) >= 0 ||
			strings.HasPrefix(candidate, "id=") && strings.HasSuffix(input[:keyEnd], "--secret") {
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

func isGcloudSecretName(input string, start, end int) bool {
	name := strings.TrimLeft(input[start:end], "-")
	return name == "secret" && strings.HasSuffix(input[:end], "--secret") && strings.Contains(input[strings.LastIndexByte(input[:start], '\n')+1:start], "gcloud ")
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
	if isListDash(input, pos) && strings.HasSuffix(strings.TrimRight(input[:pos], " \t"), "\n") {
		start, end, _ = blockList(input, pos)
		return start, end, true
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
// empty for a placeholder and for a nested object, whose own names and values are scanned separately. It returns false if the bracket is part of the value, as in password=[hunter2.
func bracketContent(input string, pos int) (start, end int, ok bool) {
	line := input[pos:min(len(input), pos+maxReferenceLen)]
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = line[:i]
	}
	if containerRe.MatchString(line) {
		if line[0] == '[' {
			items := bracketItems(input, pos)
			start, end = items.span()
		}
		return start, end, true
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

// keyFromContext returns the name of the value at path. For an element of a list it is the name of the
// list. For a field such as value it is the name of the object or block around it, if that is a secret, as
// in DB_PASSWORD = { value = "hunter2" }. In a map such as passwords all names are names of secrets.
func keyFromContext(resource, path string) string {
	parent, key := splitPath(resource, path)
	if path == "" {
		return key
	}
	if list := listIndexRe.ReplaceAllString(path, ""); list != path {
		return elementKey(keyFromContext(resource, list))
	}
	if isValueField(key) || isContentField(key) {
		if name := keyFromContext(resource, parent); isSecretKey(name) {
			return name
		}
	}
	if parent == "" && isResourceValue(key) {
		if name := resourceName(resource); name != "" {
			return name
		}
	}
	// { encryption = { key = "hunter2" } }. In { secret = { key = "password" } } it is a reference.
	if strings.EqualFold(key, "key") && parent != "" {
		_, owner := splitPath(resource, listIndexRe.ReplaceAllString(parent, ""))
		if tokens := splitKeyTokens(owner); len(tokens) > 0 && !isSecretKey(owner) && tokens[len(tokens)-1] != "ref" {
			return owner + "_key"
		}
	}
	if inNamedMap(resource, parent, key) {
		return "secret"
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
		"passcode":      {}, "psk": {}, "pw": {}, "mnemonic": {}, "bindpw": {},
		// A personal access token, as in GH_PAT.
		"pat": {},
	}
	secretKeyCompoundPrefixes = map[string]struct{}{
		"api": {}, "private": {}, "secret": {}, "access": {}, "signing": {},
		"encryption": {}, "decryption": {}, "master": {}, "auth": {}, "client": {},
		"hmac": {}, "aes": {}, "license": {}, "webhook": {}, "session": {},
		"account": {}, "pass": {}, "jwt": {}, "fernet": {}, "app": {}, "application": {},
		"preshared": {}, "shared": {}, "psk": {}, "sdk": {}, "subscription": {}, "function": {}, "functions": {}, "gossip": {},
		"write": {}, "ingest": {}, "ingestion": {}, "consumer": {}, "security": {}, "unseal": {}, "recovery": {}, "cookie": {},
	}
)

func isSecretKey(key string) bool {
	var kt keyTokens
	kt.parse(key)
	return isSecretKeyTokens(&kt)
}

func isSecretKeyTokens(kt *keyTokens) bool {
	if kt.n == 0 {
		return false
	}
	if kt.in(nonSecretKeyPrefixes, 0) || kt.isExistingSecret() {
		return false
	}
	n := kt.n
	if n >= 2 && kt.in(secretValueSuffixes, n-1) {
		n--
	}
	// Trim trailing qualifiers and numbers, matching withoutQualifiers.
	for n > 0 {
		lastIdx := n - 1
		qualifies := kt.in(nameQualifiers, lastIdx)
		stem := kt.trimRightDigits(lastIdx)
		lastLen := kt.tokenLen(lastIdx)
		if n > 1 && (qualifies || (len(stem) == 0 || (len(stem) == 1 && stem[0] == 'v')) && lastLen <= len(stem)+2) {
			n--
			continue
		}
		if len(stem) != lastLen {
			if _, ok := directSecretTailTokens[string(stem)]; ok {
				return true
			}
		}
		break
	}
	lastIdx := n - 1
	if kt.in(directSecretTailTokens, lastIdx) {
		return true
	}
	for _, word := range gluedSecretTails {
		if kt.hasSuffix(lastIdx, word) && !kt.hasPrefix(lastIdx, "no") {
			return true
		}
	}
	if kt.equal(lastIdx, "pass") {
		// proxy_pass and fastcgi_pass are the upstreams of nginx, and the others count something.
		if n == 1 {
			return true
		}
		if kt.equal(n-2, "fastcgi") || kt.equal(n-2, "uwsgi") || kt.equal(n-2, "scgi") ||
			kt.equal(n-2, "grpc") || kt.equal(n-2, "memcached") || kt.equal(n-2, "by") ||
			kt.equal(n-2, "first") || kt.equal(n-2, "second") || kt.equal(n-2, "single") ||
			kt.equal(n-2, "multi") || kt.equal(n-2, "boarding") || kt.equal(n-2, "band") {
			return false
		}
		return true
	}
	if n >= 2 {
		prevIdx := n - 2
		if kt.equal(prevIdx, "pass") && kt.equal(lastIdx, "phrase") || kt.equal(prevIdx, "erlang") && kt.equal(lastIdx, "cookie") {
			return true
		}
		// The ID of the root token is the token.
		if kt.equal(lastIdx, "id") && kt.equal(prevIdx, "token") && n >= 3 && kt.equal(n-3, "root") {
			return true
		}
		if kt.equal(lastIdx, "key") {
			// A storage_key is often the path of an object, but AZURE_STORAGE_KEY opens the account.
			if kt.equal(prevIdx, "storage") && n >= 3 && kt.equal(n-3, "azure") {
				return true
			}
			return kt.in(secretKeyCompoundPrefixes, prevIdx)
		}
		if kt.equal(lastIdx, "auth") && (kt.equal(prevIdx, "basic") || kt.equal(prevIdx, "rediscli")) {
			return true
		}
		// SECRET_KEY_BASE is the master secret of a Rails application.
		if kt.equal(lastIdx, "base") && kt.equal(prevIdx, "key") && n >= 3 && kt.equal(n-3, "secret") {
			return true
		}
	}
	return false
}

// gluedSecretTails are the ends of names that are written as one word, such as masteruserpassword.
var gluedSecretTails = []string{
	"password", "passwd", "passphrase", "passcode", "pwd", "apikey", "secretkey", "privatekey", "accesskey", "authtoken", "accesstoken", "apitoken",
	"clientsecret", "storepass", "keypass", "requirepass", "sshpass", "bindpw", "authtok", "presharedkey",
}

// nameQualifiers are words behind the name of a secret that say which one it is, as in DB_PASSWORD_PROD.
var nameQualifiers = func() map[string]struct{} {
	words := make(map[string]struct{})
	for _, word := range strings.Split(qualifierPattern, "|") {
		words[word] = struct{}{}
	}
	return words
}()

// isWeakName reports whether a name may belong to a secret, if its value looks like one.
func isWeakName(key string) bool {
	if isDescribingField(key) && !isSecretID(key) {
		return false
	}
	return hintOf(key) == saysMaybe || isSecretID(key) || strings.HasSuffix(strings.ToLower(key), "auth_users")
}

// isSecretID reports whether key is the secret_id of a Vault AppRole, which is a password.
func isSecretID(key string) bool {
	var kt keyTokens
	kt.parse(key)
	return kt.n >= 2 && kt.equal(kt.n-1, "id") && kt.equal(kt.n-2, "secret")
}

// isWeakSecret reports whether val is a secret although its name only says that it may be one, such as
// service_key, auth or cookie.
func isWeakSecret(key, val string) bool {
	if len(val) < 6 || len(val) > maxKnownLen || !isWeakName(key) || !isSecretKeyValueCandidate(key, val) || secretWordRe.MatchString(val) {
		return false
	}
	isRandom := uuidRe.MatchString(val) || looksRandom(strings.TrimRight(val, "="), true)
	if isSecretID(key) {
		return isRandom
	}
	tokens := splitKeyTokens(key)
	last := tokens[len(tokens)-1]
	if last == "users" || last == "auth" || last == "login" || last == "credential" {
		if m := userAndPasswordRe.FindStringSubmatch(val); m != nil {
			return true
		}
	}
	if strings.ContainsAny(val, " \t\r\n") || strings.Contains(val, "://") || strings.HasPrefix(val, "/") || hostNameRe.MatchString(val) {
		return false
	}
	switch last {
	case "auth", "cookie", "salt", "encrypt", "pepper", "seed":
		return isRandom || looksLikePassword(val) || isDistinctive(val)
	case "key", "keys":
		return isRandom || len(tokens) >= 2 && !strings.ContainsAny(val, "/.:") && looksLikePassword(val)
	}
	return isRandom
}

var (
	// userAndPasswordRe matches neo4j/password and user:password, but not a port or a path.
	userAndPasswordRe = regexp.MustCompile(`^[A-Za-z][\w.@-]*[:/]([^\s/:]*[^\s/:a-z][^\s/:]{4,})$`)
	// secretWordRe matches values that only name something: a file or an environment variable.
	secretWordRe = regexp.MustCompile(`^(?:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|[\w./-]+\.(?:pem|key|crt|cer|json|ya?ml|txt|conf|env|p12|pfx|jks|cookie))$`)
)

func isSecretKeyValueCandidate(key, val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || isPlaceholder(trimmed) {
		return false
	}
	if (strings.IndexByte(trimmed, ':') >= 0 || strings.IndexByte(trimmed, '/') >= 0 || strings.IndexByte(trimmed, '(') >= 0) && secretRefRe.MatchString(trimmed) {
		return false
	}
	if strings.Contains(trimmed, "[REDACTED:connection-string-credential]@") && redactedConnStringRe.MatchString(trimmed) {
		return false
	}
	if len(trimmed) <= 22 {
		var buf [22]byte
		for i := 0; i < len(trimmed); i++ {
			buf[i] = asciiLowerTable[trimmed[i]]
		}
		switch string(buf[:len(trimmed)]) {
		case "true", "false", "null", "nil", "none", "convertto-securestring",
			// The permission of a workflow (id-token: write) and the unit of a lifetime.
			"read", "write", "seconds", "minutes", "hours", "days", "required", "optional", "enabled", "disabled":
			return false
		}
	}
	if (strings.IndexByte(trimmed, '.') >= 0 || strings.IndexByte(trimmed, '(') >= 0 || strings.IndexByte(trimmed, '[') >= 0 || strings.HasPrefix(trimmed, "await")) && codeRefRe.MatchString(trimmed) {
		return false
	}
	if trimmed[0] == '!' && yamlRefRe.MatchString(trimmed) {
		return false
	}
	// Another name of the secret: DB_PASSWORD, or users.session_token.
	if trimmed[0] >= 'A' && trimmed[0] <= 'Z' && strings.IndexByte(trimmed, '_') >= 0 && constantRe.MatchString(trimmed) && isSecretKey(trimmed) {
		return false
	}
	if dot := strings.LastIndexByte(trimmed, '.'); dot > 0 && fieldRefRe.MatchString(trimmed) && isSecretKey(trimmed[dot+1:]) {
		return false
	}
	key = strings.TrimSpace(key)
	if namesOther(key, trimmed) {
		return false
	}
	// An annotation such as nginx.ingress.kubernetes.io/auth-secret: namespace/name.
	if strings.IndexByte(key, '/') >= 0 && strings.IndexByte(trimmed, '/') >= 0 && annotationRe.MatchString(key) && objectPathRe.MatchString(trimmed) {
		return false
	}
	// The working directory of a shell, and the upstream of nginx (proxy_pass http://app).
	if len(key) == 3 && equalFoldASCII(key, "pwd") && trimmed[0] == '/' && workingDirRe.MatchString(trimmed) || isUpstream(key, trimmed) {
		return false
	}
	if len(key) == 13 && equalFoldASCII(key, "authorization") && isAuthorizationType(trimmed) {
		return false
	}
	return true
}

// namesOther reports whether the value of a key is the name of a file, of an entry in a secret or of a
// variable: { secretKey = "tls.key" }, { userPasswordKey = "app-password" }, { "x-api-key": apiKey }.
func namesOther(key, val string) bool {
	if strings.IndexByte(val, '.') >= 0 && fileNameRe.MatchString(val) {
		return true
	}
	if key == "" {
		return false
	}
	var kt keyTokens
	kt.parse(key)
	if kt.n < 2 {
		return false
	}
	if kt.equal(kt.n-1, "key") && !kt.equal(kt.n-2, "api") && strings.IndexByte(val, '-') >= 0 && kebabRe.MatchString(val) && isSecretKey(val) {
		return true
	}
	var wt keyTokens
	if !wt.parseMax(val, kt.n) {
		return false
	}
	n := kt.n - wt.n
	return wt.n >= 2 && n >= 0 && kt.equalSlice(n, &wt)
}

// isUpstream reports whether a value is the address behind proxy_pass or proxyPass.
func isUpstream(key, val string) bool {
	if !strings.Contains(val, "://") {
		return false
	}
	var kt keyTokens
	kt.parse(key)
	return kt.n >= 2 && kt.equal(kt.n-1, "pass") && kt.equal(kt.n-2, "proxy")
}

// workingDirRe matches a path such as /srv/app, but not a password that begins with "/".
var workingDirRe = regexp.MustCompile(`^/(?:[a-z0-9_.-]+(?:/|$))*$`)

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
	docs, ok := parseYAMLDocs(s, true)
	if ok && slices.ContainsFunc(docs, hasCommandKeys) {
		return nil, false
	}
	return docs, ok
}

// hasCommandKeys reports whether a document is a shell script that YAML can read as well, because of a
// line such as curl -H "Accept: text/plain". The keys of real documents are no commands.
func hasCommandKeys(doc any) bool {
	switch doc := doc.(type) {
	case map[string]any:
		for k, v := range doc {
			if commandKeyRe.MatchString(k) || hasCommandKeys(v) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(doc, hasCommandKeys)
	}
	return false
}

var commandKeyRe = regexp.MustCompile(`^[^\s]+\s.*(?:["'|;&$` + "`" + `]|\s--?[A-Za-z])`)

// ParseYAMLDocs decodes the non-empty documents of a YAML stream. It returns false unless there is
// at least one and all of them are maps or lists.
func ParseYAMLDocs(s string) ([]any, bool) {
	return parseYAMLDocs(s, false)
}

// parseYAMLDocs is ParseYAMLDocs. With markRefs, !Ref x becomes ${x}, so that it is taken for the
// reference it is.
func parseYAMLDocs(s string, markRefs bool) ([]any, bool) {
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
		// yaml.v3 describes every pair of equal keys in its error, which takes gigabytes if there are many.
		if hasDuplicateKeys(&node) || nestsTooDeep(&node, 0) {
			return nil, false
		}
		keepInexactNumbers(&node)
		if markRefs {
			markReferences(&node)
		}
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

// nestsTooDeep reports whether a node has more than maxYAMLNesting levels.
func nestsTooDeep(n *yaml.Node, depth int) bool {
	return depth > maxYAMLNesting || slices.ContainsFunc(n.Content, func(c *yaml.Node) bool { return nestsTooDeep(c, depth+1) })
}

// hasDuplicateKeys reports whether a map in a node has a key twice.
func hasDuplicateKeys(n *yaml.Node) bool {
	if n.Kind == yaml.MappingNode {
		type key struct{ tag, value string }
		seen := make(map[key]struct{}, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.ShortTag() == "!!merge" {
				continue
			}
			id := key{k.ShortTag(), k.Value}
			if _, dup := seen[id]; dup {
				return true
			}
			seen[id] = struct{}{}
		}
	}
	for _, c := range n.Content {
		if hasDuplicateKeys(c) {
			return true
		}
	}
	return false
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
	if len(s) == 0 {
		return false
	}
	switch s[0] {
	case '$', '[':
		if envVarPlaceholderRe.MatchString(s) {
			return true
		}
	case '<':
		if s[len(s)-1] == '>' && anglePlaceholderRe.MatchString(s) {
			return true
		}
	case 'v', 'l', 'e', 'd', 'm':
		if strings.IndexByte(s, '.') > 0 && refPlaceholderRe.MatchString(s) {
			return true
		}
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
