package scrub

import (
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

// This file finds secrets in lists that have the name of a secret, or stand next to one:
//
//	password = ["hunter2"]
//	{ name = "DB_PASSWORD", value = ["hunter2"] }

var (
	// listIndexRe matches the indexes at the end of the path to an element of a list.
	listIndexRe = regexp.MustCompile(`(?:\[\d+\])+$`)
	// listPairRe matches what is no element of a list in brackets: a loop, or a name and its value.
	listPairRe = regexp.MustCompile(`^(?:for\s|[A-Za-z_][\w.-]*\s*[:=]>?[ \t]+\S)`)
	// yamlPairRe matches a name and its value in YAML.
	yamlPairRe = regexp.MustCompile(`^[\w.$/-]+\s*:(?:\s|$)`)
)

// elementKey returns the name that the elements of the list key have: api_key for api_keys. A list with
// a name such as secrets or pull_secrets mostly holds the names of secrets, so that name stays as it is.
func elementKey(key string) string {
	n := len(key)
	if n < 2 || (key[n-1] != 's' && key[n-1] != 'S') || (key[n-2] == 's' || key[n-2] == 'S') {
		return key
	}
	singular := key[:n-1]
	if isSecretKey(key) || !isSecretKey(singular) {
		return key
	}
	var kt keyTokens
	kt.parse(singular)
	if kt.n > 0 && kt.equal(kt.n-1, "secret") {
		if kt.n == 1 {
			return key
		}
		if kt.in(secretsElsewhere, kt.n-2) {
			return key
		}
	}
	return singular
}

// scrubSecretValue redacts the value of a secret, and every element if it is a list.
func scrubSecretValue(resource, path string, val any, opts Options, rep *Report, depth int) any {
	if list, ok := val.([]any); ok {
		out := make([]any, len(list))
		for i, v := range list {
			out[i] = scrubSecretValue(resource, fmt.Sprintf("%s[%d]", path, i), v, opts, rep, depth)
		}
		return out
	}
	if !isSecretScalar(val) {
		return scrubLeafDepth(resource, path, val, opts, rep, depth)
	}
	out, _, _ := redactSecretKeyValue(resource, path, "", val, rep)
	return out
}

// scrubSecretValuePair is scrubSecretValue for both sides of a change. What Terraform marks as sensitive
// is masked as usual.
func scrubSecretValuePair(resource, path string, before, after, beforeSens, afterSens any, opts Options, rep *Report, depth int) (any, any) {
	bList, bIsList := before.([]any)
	aList, aIsList := after.([]any)
	if bIsList && aIsList || !marksNothing(beforeSens, before) || !marksNothing(afterSens, after) {
		bMasks, bFits := elementMasks(beforeSens, before)
		aMasks, aFits := elementMasks(afterSens, after)
		if !bFits || !aFits {
			return scrubPairDepth(resource, path, before, after, beforeSens, afterSens, opts, rep, depth)
		}
		bOut, aOut := make([]any, len(bList)), make([]any, len(aList))
		for i := range max(len(bList), len(aList)) {
			b, a := scrubSecretValuePair(resource, fmt.Sprintf("%s[%d]", path, i), at(bList, i), at(aList, i), at(bMasks, i), at(aMasks, i), opts, rep, depth)
			if i < len(bList) {
				bOut[i] = b
			}
			if i < len(aList) {
				aOut[i] = a
			}
		}
		var bRet, aRet any
		if bIsList {
			bRet = bOut
		}
		if aIsList {
			aRet = aOut
		}
		return bRet, aRet
	}
	if isSecretScalar(before) && isSecretScalar(after) {
		return scrubSecretKeyPair(resource, path, "", before, after, rep)
	}
	if !bIsList && !aIsList && !isSecretScalar(before) && !isSecretScalar(after) {
		return scrubPairDepth(resource, path, before, after, nil, nil, opts, rep, depth)
	}
	return scrubSecretValue(resource, path, before, opts, rep, depth), scrubSecretValue(resource, path, after, opts, rep, depth)
}

// marksNothing reports whether mask, which is Terraform's before_sensitive or after_sensitive for val, has
// the shape of val and marks no part of it as sensitive. Terraform writes [false] for a list without
// sensitive elements.
func marksNothing(mask, val any) bool {
	if isNoSens(mask) {
		return true
	}
	switch mask := mask.(type) {
	case []any:
		list, ok := val.([]any)
		if !ok || len(mask) > 0 && len(mask) < len(list) {
			return false
		}
		for i, m := range mask {
			if !marksNothing(m, at(list, i)) {
				return false
			}
		}
		return true
	case map[string]any:
		fields, ok := val.(map[string]any)
		if !ok {
			return false
		}
		for k, m := range mask {
			if !marksNothing(m, fields[k]) {
				return false
			}
		}
		return true
	}
	return false
}

// elementMasks returns the masks of the elements of val. It returns false if val is no list or mask does
// not fit it, but a value that does not exist has no elements. If the mask is too short, the other
// elements get one that fits no value, so that they are redacted.
func elementMasks(mask, val any) ([]any, bool) {
	list, ok := val.([]any)
	if !ok && val != nil {
		return nil, false
	}
	if isNoSens(mask) {
		return nil, true
	}
	masks, ok := mask.([]any)
	if !ok || len(masks) == 0 {
		return nil, ok
	}
	masks = slices.Clone(masks)
	for len(masks) < len(list) {
		masks = append(masks, "missing")
	}
	return masks, true
}

// at returns the element of list at i, or nil if there is none.
func at(list []any, i int) any {
	if i < len(list) {
		return list[i]
	}
	return nil
}

// sameSecret reports whether two values of a field are the same scalar or list.
func sameSecret(before, after any) bool {
	if isSecretScalar(before) && isSecretScalar(after) {
		return fmt.Sprint(before) == fmt.Sprint(after)
	}
	_, isList := before.([]any)
	return isList && reflect.DeepEqual(before, after)
}

// listItems collects the elements of a list in a text.
type listItems struct {
	all    []listItem
	secret bool // one of them is not a placeholder
}

// A listItem is an element with its quotes, which are this wide.
type listItem struct{ start, end, quote int }

func (l *listItems) add(input string, item listItem) {
	l.all = append(l.all, item)
	l.secret = l.secret || isSecretKeyValueCandidate("", input[item.start+item.quote:item.end-item.quote])
}

// span returns the span from the first element to the last one. It is empty if there is no secret. The
// outer quotes stay, if both have them.
func (l *listItems) span() (start, end int) {
	if !l.secret {
		return 0, 0
	}
	first, last := l.all[0], l.all[len(l.all)-1]
	if first.quote == last.quote {
		return first.start + first.quote, last.end - last.quote
	}
	return first.start, last.end
}

// bracketItems returns the elements of the list whose bracket stands at pos, on one or more lines. It ends
// before the first object, because its own names and values are scanned separately.
func bracketItems(input string, pos int) listItems {
	var items listItems
	depth, separated := 0, true
	for i := pos; i < len(input); {
		c := input[i]
		switch {
		case strings.IndexByte(" \t\r\n", c) >= 0:
			i++
			continue
		case c == '\\' && i+1 < len(input) && strings.IndexByte("nrt", input[i+1]) >= 0:
			i += 2
			continue
		case c == '#', strings.HasPrefix(input[i:], "//"):
			i += len(lineAt(input, i))
			continue
		case c == ',':
			separated = true
			i++
			continue
		case c == ']':
			if depth--; depth == 0 {
				return items
			}
			i++
			continue
		}
		// Without a comma this is not an element, but the text behind a list that was never closed.
		if !separated || listPairRe.MatchString(input[i:min(len(input), i+maxPairLen)]) {
			break
		}
		isReference := referenceEnd(input, i) > 0
		if c == '[' && !isReference {
			depth++
			i++
			continue
		}
		if c == '{' && !isReference {
			break
		}
		item := listItem{start: i}
		if item.end, item.quote = quotedEnd(input, i); item.end < 0 {
			item.end = i
			for item.end < len(input) && strings.IndexByte(",]\r\n", input[item.end]) < 0 {
				item.end = max(item.end+1, referenceEnd(input, item.end))
			}
			item.end = i + len(strings.TrimRight(input[i:item.end], " \t"))
		}
		if item.quote > 0 && isPairSeparator(input, item.end) {
			break
		}
		items.add(input, item)
		i, separated = item.end, false
	}
	return items
}

// blockList returns the span of the elements of a YAML list, as blockItems does.
func blockList(input string, pos int) (start, end int, ok bool) {
	items, ok := blockItems(input, pos)
	start, end = items.span()
	return start, end, ok
}

// blockItems returns the elements of the YAML list whose first "-" stands at pos, below its name. There
// are none if they are objects. It returns false if there is no such list.
func blockItems(input string, pos int) (items listItems, ok bool) {
	line := strings.LastIndexByte(input[:pos], '\n') + 1
	column := pos - line
	if !isListDash(input, pos) || strings.Trim(input[line:pos], " \t") != "" ||
		!strings.HasSuffix(strings.TrimRight(input[:line], " \t\r\n"), ":") {
		return items, false
	}
loop:
	for line < len(input) {
		text := lineAt(input, line)
		first := skipAny(input, line, " \t")
		rest := strings.TrimRight(input[first:line+len(text)], " \t\r")
		switch {
		case rest == "", rest[0] == '#', strings.HasPrefix(rest, "{{"), strings.HasPrefix(rest, "{%"):
		case first-line > column && len(items.all) > 0:
			// The rest of an element that spans lines.
			last := &items.all[len(items.all)-1]
			*last = listItem{start: last.start, end: first + len(rest)}
			items.secret = true
		case first-line != column || !isListDash(input, first):
			break loop
		default:
			item := listItem{start: skipAny(input, first+1, " \t")}
			rest = rest[min(len(rest), item.start-first):]
			if yamlPairRe.MatchString(rest) || strings.HasPrefix(rest, "- ") || strings.HasPrefix(rest, "{") && !strings.HasPrefix(rest, "{{") {
				break loop
			}
			if item.end, item.quote = quotedEnd(rest, 0); item.end > 0 && isPairSeparator(rest, item.end) {
				break loop
			} else if item.end < 0 {
				if i := strings.Index(rest, " #"); i >= 0 {
					rest = strings.TrimRight(rest[:i], " \t")
				}
				item.end = len(rest)
			}
			if item.end += item.start; item.end > item.start {
				items.add(input, item)
			}
		}
		line += len(text) + 1
	}
	return items, true
}

// beginsList reports whether the value behind the separator that ends at pos is a list. Its name ends at
// keyEnd.
func beginsList(input string, keyEnd, pos int) bool {
	if _, _, ok := blockList(input, pos); ok {
		return true
	}
	pos = skipOperator(input, keyEnd, pos)
	return pos < len(input) && input[pos] == '[' && referenceEnd(input, pos) < 0
}

// isListDash reports whether the character at pos is the "-" of a YAML list element.
func isListDash(input string, pos int) bool {
	return strings.HasPrefix(input[pos:], "- ") || strings.HasPrefix(input[pos:], "-\t")
}

// lineAt returns the rest of the line at pos, without its end.
func lineAt(input string, pos int) string {
	if i := strings.IndexByte(input[pos:], '\n'); i >= 0 {
		return input[pos : pos+i]
	}
	return input[pos:]
}

// maxQuotedLen bounds the search for the end of a quoted text that may span lines.
const maxQuotedLen = 1 << 14

// quotedEnd returns the end of the quoted text that begins at pos and the width of its quotes, or -1. In
// JSON inside a string the quotes stand behind backslashes.
func quotedEnd(input string, pos int) (end, width int) {
	quote := skipAny(input, pos, "\\")
	if quote >= len(input) || input[quote] != '"' && input[quote] != '\'' {
		return -1, 0
	}
	escapes := quote - pos
	for i := quote + 1; i < min(len(input), quote+maxQuotedLen); {
		// A template may contain the same quote.
		if end := referenceEnd(input, i); end > 0 {
			i = end
			continue
		}
		next := skipAny(input, i, "\\")
		if next == len(input) {
			break
		}
		if input[next] != input[quote] {
			i = max(next, i+1)
			continue
		}
		switch n := next - i; {
		case n < escapes:
			return -1, 0
		case n%(2*escapes+2) == escapes, input[quote] == '\'' && escapes == 0:
			return next + 1, escapes + 1
		}
		i = next + 1
	}
	return -1, 0
}

// isPairSeparator reports whether the text at pos separates a name from its value.
func isPairSeparator(input string, pos int) bool {
	pos = skipAny(input, pos, " \t")
	return pos < len(input) && (input[pos] == ':' || input[pos] == '=')
}
