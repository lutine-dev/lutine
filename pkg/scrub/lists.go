package scrub

import (
	"fmt"
	"reflect"
	"regexp"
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
// a name such as pull_secrets mostly holds the names of secrets, so that name stays as it is.
func elementKey(key string) string {
	singular := strings.TrimRight(key, "sS")
	if len(singular) != len(key)-1 || isSecretKey(key) || !isSecretKey(singular) {
		return key
	}
	if tokens := splitKeyTokens(singular); tokens[len(tokens)-1] == "secret" {
		return key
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

// scrubSecretValuePair is scrubSecretValue for both sides of a change.
func scrubSecretValuePair(resource, path string, before, after any, opts Options, rep *Report, depth int) (any, any) {
	if isSecretScalar(before) && isSecretScalar(after) {
		return scrubSecretKeyPair(resource, path, "", before, after, rep)
	}
	bList, bIsList := before.([]any)
	aList, aIsList := after.([]any)
	if bIsList && aIsList {
		bOut, aOut := make([]any, len(bList)), make([]any, len(aList))
		for i := range max(len(bList), len(aList)) {
			elementPath := fmt.Sprintf("%s[%d]", path, i)
			switch {
			case i >= len(aList):
				bOut[i] = scrubSecretValue(resource, elementPath, bList[i], opts, rep, depth)
			case i >= len(bList):
				aOut[i] = scrubSecretValue(resource, elementPath, aList[i], opts, rep, depth)
			default:
				bOut[i], aOut[i] = scrubSecretValuePair(resource, elementPath, bList[i], aList[i], opts, rep, depth)
			}
		}
		return bOut, aOut
	}
	if !bIsList && !aIsList && !isSecretScalar(before) && !isSecretScalar(after) {
		return scrubPairDepth(resource, path, before, after, nil, nil, opts, rep, depth)
	}
	return scrubSecretValue(resource, path, before, opts, rep, depth), scrubSecretValue(resource, path, after, opts, rep, depth)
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
	first, last listItem
	secret      bool // one of them is not a placeholder
}

// A listItem is an element with its quotes, which are this wide.
type listItem struct{ start, end, quote int }

func (l *listItems) add(input string, item listItem) {
	if l.first.end == 0 {
		l.first = item
	}
	l.last = item
	l.secret = l.secret || isSecretKeyValueCandidate("", input[item.start+item.quote:item.end-item.quote])
}

// span returns the span from the first element to the last one. It is empty if there is no secret. The
// outer quotes stay, if both have them.
func (l *listItems) span() (start, end int) {
	if !l.secret {
		return 0, 0
	}
	if l.first.quote == l.last.quote {
		return l.first.start + l.first.quote, l.last.end - l.last.quote
	}
	return l.first.start, l.last.end
}

// bracketList returns the span of the elements of the list whose bracket stands at pos, on one or more
// lines. It ends before the first object, because its own names and values are scanned separately.
func bracketList(input string, pos int) (start, end int) {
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
				return items.span()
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
	return items.span()
}

// blockList returns the span of the elements of the YAML list whose first "-" stands at pos, below its
// name. It is empty if they are objects. It returns false if there is no such list.
func blockList(input string, pos int) (start, end int, ok bool) {
	line := strings.LastIndexByte(input[:pos], '\n') + 1
	column := pos - line
	if !isListDash(input, pos) || strings.Trim(input[line:pos], " \t") != "" ||
		!strings.HasSuffix(strings.TrimRight(input[:line], " \t\r\n"), ":") {
		return 0, 0, false
	}
	var items listItems
loop:
	for line < len(input) {
		text := lineAt(input, line)
		first := skipAny(input, line, " \t")
		rest := strings.TrimRight(input[first:line+len(text)], " \t\r")
		switch {
		case rest == "", rest[0] == '#', strings.HasPrefix(rest, "{{"), strings.HasPrefix(rest, "{%"):
		case first-line > column && items.first.end > 0:
			// The rest of an element that spans lines.
			items.last = listItem{start: items.last.start, end: first + len(rest)}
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
	start, end = items.span()
	return start, end, true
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
