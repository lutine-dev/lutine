package scrub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/lutine-dev/lutine/pkg/plan"
)

// This file hides a secret everywhere once it was found somewhere. A password that one resource names as
// such may stand in the start script of another one, where nothing around it says what it is.

const (
	// minKnownLen is the length from which a secret is looked for in other places. The number of places
	// where a shorter one stands by chance is too high.
	minKnownLen = 8
	maxKnownLen = 1 << 13
)

// knownSecrets collects the secrets that were found in a plan. It never leaves this package.
type knownSecrets struct {
	values map[string]struct{}
}

func (k *knownSecrets) add(raw string) {
	if k == nil {
		return
	}
	// $password and Get-Password() are code.
	if raw = strings.TrimSpace(raw); isDistinctive(raw) && !variableRe.MatchString(raw) && !strings.Contains(raw, "()") {
		k.values[raw] = struct{}{}
	}
}

var variableRe = regexp.MustCompile(`^\$[A-Za-z_]+$`)

// addText adds the secrets in a span of a text, which can be a whole list.
func (k *knownSecrets) addText(raw string) {
	if k == nil {
		return
	}
	k.add(raw)
	if !strings.HasPrefix(raw, "-----BEGIN ") && strings.ContainsAny(raw, ",\r\n") {
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return strings.ContainsRune("\"'\\, \t\r\n", r) }) {
			k.add(part)
		}
	}
}

// addMarked adds the secrets in a value that Terraform marks as sensitive. The mark may cover a whole
// object, with its region and its host name, so only what the scanner would redact counts.
func (k *knownSecrets) addMarked(resource, path string, val any, opts Options) {
	if k == nil || opts.Paranoid || opts.DisableSecondaryScanner {
		return
	}
	scrubLeafDepth(resource, path, val, Options{}, &Report{known: k}, 0)
}

// isDistinctive reports whether a secret can be told from ordinary text wherever it stands. "postgres"
// and "my-app-2" can be passwords, but they are names in most places.
func isDistinctive(s string) bool {
	if len(s) < minKnownLen || len(s) > maxKnownLen || isPlaceholder(s) || HasRedaction(s) {
		return false
	}
	if looksRandom(strings.TrimRight(s, "="), true) || uuidRe.MatchString(s) {
		return true
	}
	var lower, upper, digit, other int
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			lower = 1
		case r >= 'A' && r <= 'Z':
			upper = 1
		case r >= '0' && r <= '9':
			digit = 1
		case !strings.ContainsRune("-_./: \t\r\n", r):
			other = 1
		}
	}
	return lower+upper+digit+other >= 3
}

// A needle is one spelling of a known secret.
type needle struct {
	text    string
	encoded bool // it is base64, and the characters around it belong to it
}

// needles finds known secrets in a text.
type needles struct {
	byPrefix map[string][]needle // by their first minKnownLen bytes
	pairBits [1024]uint64        // exact 2-byte prefix filter for fast scanning
}

func (k *knownSecrets) needles() needles {
	n := needles{byPrefix: make(map[string][]needle)}
	seen := make(map[string]struct{})
	add := func(text string, encoded bool) {
		if _, dup := seen[text]; dup || len(text) < minKnownLen {
			return
		}
		seen[text] = struct{}{}
		prefix := text[:minKnownLen]
		n.byPrefix[prefix] = append(n.byPrefix[prefix], needle{text, encoded})
		pair := uint16(prefix[0])<<8 | uint16(prefix[1])
		n.pairBits[pair>>6] |= 1 << (pair & 63)
	}
	for v := range k.values {
		add(v, false)
		if quoted, err := marshalJSONNoEscape(v); err == nil {
			quoted = quoted[1 : len(quoted)-1]
			add(quoted, false)
			if again, err := marshalJSONNoEscape(quoted); err == nil {
				add(again[1:len(again)-1], false)
			}
		}
		if quoted, err := json.Marshal(v); err == nil { // with "&" as \u0026
			add(string(quoted[1:len(quoted)-1]), false)
		}
		add(url.QueryEscape(v), false)
		add(url.PathEscape(v), false)
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			// The encoding of a text depends on where it stands in groups of three bytes. The first and
			// the last characters also hold bits of the text around it.
			for shift, skip := range []int{0, 2, 3} {
				text := enc.EncodeToString([]byte("\x00\x00"[:shift] + v))
				add(text[skip:(shift+len(v))*8/6], true)
			}
		}
	}
	for _, list := range n.byPrefix {
		sort.Slice(list, func(i, j int) bool {
			if len(list[i].text) != len(list[j].text) {
				return len(list[i].text) > len(list[j].text)
			}
			return list[i].text < list[j].text
		})
	}
	return n
}

func (n *needles) find(input string) []rawReplacement {
	if len(n.byPrefix) == 0 || len(input) < minKnownLen {
		return nil
	}
	var repls []rawReplacement
	limit := len(input) - minKnownLen
	for pos := 0; pos <= limit; {
		pair := uint16(input[pos])<<8 | uint16(input[pos+1])
		if n.pairBits[pair>>6]&(1<<(pair&63)) == 0 {
			pos++
			continue
		}
		end := 0
		for _, needle := range n.byPrefix[input[pos:pos+minKnownLen]] {
			if !strings.HasPrefix(input[pos:], needle.text) {
				continue
			}
			start := pos
			end = pos + len(needle.text)
			if needle.encoded {
				for start > 0 && tokenByteTable[input[start-1]] && (len(repls) == 0 || start > repls[len(repls)-1].end) {
					start--
				}
				for end < len(input) && (tokenByteTable[input[end]] || input[end] == '=') {
					end++
				}
			}
			repls = append(repls, rawReplacement{start: start, end: end})
			break
		}
		pos = max(pos+1, end)
	}
	return repls
}

// A finalScan goes over all the text that is left after the values were scrubbed one by one. It looks for
// the secrets that need no context, and also in places that are no values: the keys of maps, the
// addresses of resources and the paths in the report.
type finalScan struct {
	known needles
	// keys numbers the secrets that stand in keys and addresses, by rule. Two of them must not become the
	// same key.
	keys map[string]map[string]int
	rep  *Report
}

func hideKnownSecrets(p *plan.Plan, rep *Report) {
	s := finalScan{known: rep.known.needles(), keys: make(map[string]map[string]int), rep: rep}
	findings := rep.Findings
	rep.Findings = nil
	for i := range findings {
		findings[i].Resource = s.name(findings[i].Resource)
		findings[i].Path = s.name(findings[i].Path)
	}
	for _, list := range [][]plan.ResourceChange{p.ResourceChanges, p.ResourceDrift} {
		for i := range list {
			rc := &list[i]
			rc.Address = s.name(rc.Address)
			rc.ModuleAddress = s.name(rc.ModuleAddress)
			if index, ok := rc.Index.(string); ok {
				rc.Index = s.name(index)
			}
			s.change(rc.Address, &rc.Change)
		}
	}
	for i := range p.DeferredChanges {
		meta := &p.DeferredChanges[i].ResourceChange
		meta.Address, meta.ModuleAddress = s.name(meta.Address), s.name(meta.ModuleAddress)
	}
	p.TerraformVersion = s.name(p.TerraformVersion)
	names := make([]string, 0, len(p.OutputChanges))
	for name := range p.OutputChanges {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ch := p.OutputChanges[name]
		s.change("output."+name, &ch)
		delete(p.OutputChanges, name)
		p.OutputChanges[s.name(name)] = ch
	}
	rep.Findings = append(findings, rep.Findings...)
}

func (s *finalScan) change(resource string, ch *plan.Change) {
	path := ""
	if name, ok := strings.CutPrefix(resource, "output."); ok {
		path = name // the name of an output is the key of its value
	}
	ch.Before, ch.After = s.pair(resource, path, ch.Before, ch.After)
	ch.AfterUnknown = s.renameKeys(ch.AfterUnknown)
	ch.BeforeSensitive = s.renameKeys(ch.BeforeSensitive)
	ch.AfterSensitive = s.renameKeys(ch.AfterSensitive)
	for _, path := range ch.ReplacePaths {
		for i, step := range path {
			if key, ok := step.(string); ok {
				path[i] = s.name(key)
			}
		}
	}
}

// name hides the secrets in the key of a map or an address.
func (s *finalScan) name(text string) string {
	if len(text) < minKnownLen {
		return text
	}
	out, _ := s.replace(text, "", true)
	return out
}

func (s *finalScan) renameKeys(v any) any {
	switch v := v.(type) {
	case map[string]any:
		for _, k := range unionKeys(v, nil) {
			child := s.renameKeys(v[k])
			if name := s.name(k); name != k {
				delete(v, k)
				k = name
			}
			v[k] = child
		}
	case []any:
		for i := range v {
			v[i] = s.renameKeys(v[i])
		}
	}
	return v
}

// pair hides the secrets that are left in two values. They are compared by index, as before.
func (s *finalScan) pair(resource, path string, before, after any) (any, any) {
	bm, bIsMap := before.(map[string]any)
	am, aIsMap := after.(map[string]any)
	if bIsMap || aIsMap {
		for _, k := range unionKeys(bm, am) {
			bv, inBefore := bm[k]
			av, inAfter := am[k]
			name := s.name(k)
			b, a := s.pair(resource, joinPath(path, name), bv, av)
			if inBefore {
				delete(bm, k)
				bm[name] = b
			}
			if inAfter {
				delete(am, k)
				am[name] = a
			}
		}
		if bIsMap && aIsMap {
			return before, after
		}
	}
	bs, bIsList := before.([]any)
	as, aIsList := after.([]any)
	if bIsList || aIsList {
		for i := range max(len(bs), len(as)) {
			b, a := s.pair(resource, fmt.Sprintf("%s[%d]", path, i), at(bs, i), at(as, i))
			if i < len(bs) {
				bs[i] = b
			}
			if i < len(as) {
				as[i] = a
			}
		}
		if bIsList && aIsList {
			return before, after
		}
	}
	// What is left are two scalars, or one next to a map or list that is done.
	bOut, bSlots := s.scalar(resource, path, before)
	if reflect.DeepEqual(before, after) {
		return bOut, bOut
	}
	aOut, aSlots := s.scalar(resource, path, after)
	bText, bIsText := bOut.(string)
	aText, aIsText := aOut.(string)
	if bIsText && aIsText {
		return bText, markChangedSlots(fmt.Sprint(before), fmt.Sprint(after), bText, aText, bSlots, aSlots)
	}
	return bOut, aOut
}

func (s *finalScan) scalar(resource, path string, v any) (any, []redactedSlot) {
	number, isNumber := v.(json.Number)
	text, ok := v.(string)
	if isNumber {
		text = number.String()
	} else if !ok {
		return v, nil
	}
	if len(text) < minKnownLen {
		return v, nil
	}
	_, key := splitPath("", listIndexRe.ReplaceAllString(path, ""))
	out, slots := s.replace(text, key, false)
	if len(slots) == 0 {
		return v, nil
	}
	seen := make(map[string]struct{})
	for _, slot := range slots {
		s.rep.SecondaryRedactions++
		if _, dup := seen[slot.ruleID]; !dup {
			seen[slot.ruleID] = struct{}{}
			s.rep.Findings = append(s.rep.Findings, Finding{Resource: resource, Path: path, RuleID: slot.ruleID})
		}
	}
	return out, slots
}

// replace hides the secrets in a text. key is the name of the text, and isKey says whether it is a name
// itself.
func (s *finalScan) replace(text, key string, isKey bool) (string, []redactedSlot) {
	out := text
	var slots []redactedSlot
	apply := func(ruleID string, repls []rawReplacement) {
		out, slots = replaceSlots(out, slots, repls, ruleID, func(raw string, end int) string {
			// In JSON, two secrets that are keys must stay two keys.
			if isKey || endsKey(out, end) {
				return s.numbered(ruleID, raw)
			}
			return ruleID
		})
	}
	for _, rule := range defaultSecretRules {
		if rule.fullToken {
			apply(rule.id, rule.matches(out))
		}
	}
	apply("known-secret", withoutMarkers(out, s.known.find(out)))
	apply("random-token", findRandomTokens(out, key))
	return out, slots
}

// numbered returns the rule ID for a secret that is a key.
func (s *finalScan) numbered(ruleID, raw string) string {
	numbers := s.keys[ruleID]
	if numbers == nil {
		numbers = make(map[string]int)
		s.keys[ruleID] = numbers
	}
	if numbers[raw] == 0 {
		numbers[raw] = len(numbers) + 1
	}
	return fmt.Sprintf("%s-%d", ruleID, numbers[raw])
}

// endsKey reports whether the text that ends at pos is a quoted key in JSON.
func endsKey(input string, pos int) bool {
	quote := skipAny(input, pos, `\`)
	if quote >= len(input) || input[quote] != '"' {
		return false
	}
	next := skipAny(input, quote+1, " \t")
	return next < len(input) && input[next] == ':'
}

func withoutMarkers(input string, repls []rawReplacement) []rawReplacement {
	if len(repls) == 0 {
		return nil
	}
	markers := markerRe.FindAllStringIndex(input, -1)
	kept := repls[:0]
	for _, r := range repls {
		i := sort.Search(len(markers), func(i int) bool { return markers[i][1] > r.start })
		if i == len(markers) || markers[i][0] >= r.end {
			kept = append(kept, r)
		}
	}
	return kept
}
