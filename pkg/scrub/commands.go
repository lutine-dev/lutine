package scrub

import (
	"fmt"
	"sort"
	"strings"
)

// This file finds secrets in the arguments of a command that stands in another field:
//
//	{ command = ["curl"], args = ["-u", "app:hunter2"] }
//	{"entryPoint": ["mysql"], "command": ["-phunter2"]}

// commandParts are the last words of the fields with the parts of a command, in the order in which they
// are put together. In a container the command holds the arguments if there is an entry point.
var commandParts = map[string]int{
	"entrypoint": 1,
	"command":    2, "cmd": 2, "executable": 2, "program": 2,
	"args": 3, "arguments": 3, "argv": 3,
}

// commandPart returns which part of a command the field called key holds, or 0.
func commandPart(key string) int {
	var kt keyTokens
	kt.parse(key)
	n := kt.n
	if n == 0 {
		return 0
	}
	if n >= 2 && kt.equal(n-1, "point") && kt.equal(n-2, "entry") {
		return commandParts["entrypoint"]
	}
	if kt.extra != nil {
		return commandParts[kt.extra[n-1]]
	}
	sp := kt.spans[n-1]
	return commandParts[string(kt.lower[sp[0]:sp[1]])]
}

// commandBefore returns the command whose arguments the field called key holds: the parts of it in the
// fields next to it.
func commandBefore[K comparable](fields map[K]any, key string) commandLine {
	var line commandLine
	part := commandPart(key)
	if part < 2 {
		return line
	}
	type field struct {
		part int
		key  string
		val  any
	}
	var before []field
	for k, v := range fields {
		name := fmt.Sprint(k)
		if p := commandPart(name); p > 0 && p < part {
			before = append(before, field{p, name, v})
		}
	}
	sort.Slice(before, func(i, j int) bool {
		if before[i].part != before[j].part {
			return before[i].part < before[j].part
		}
		return before[i].key < before[j].key
	})
	if len(before) == 0 {
		// The image alone says which command runs: { image = "curlimages/curl:8", args = ["-u", "app:x"] }
		for k, v := range fields {
			if name, ok := v.(string); ok && isImageField(fmt.Sprint(k)) {
				line.nextImage(name)
			}
		}
	}
	for _, f := range before {
		switch val := f.val.(type) {
		case string:
			line.nextWords(val)
		case []any:
			for _, arg := range val {
				if isSecretScalar(arg) {
					line.next(fmt.Sprint(arg))
				}
			}
		}
	}
	return line
}

// isImageField reports whether key is a field such as image or container_image.
func isImageField(key string) bool {
	var kt keyTokens
	kt.parse(key)
	return kt.n > 0 && kt.equal(kt.n-1, "image")
}

// nextImage goes through the name of an image, which mostly is the one of its command.
func (c *commandLine) nextImage(image string) {
	image = image[strings.LastIndexByte(image, '/')+1:]
	if i := strings.IndexAny(image, ":@"); i >= 0 {
		image = image[:i]
	}
	c.next(image)
	c.expects = expectsNothing
}

// nextWords goes through a command that is a text, or a list in JSON.
func (c *commandLine) nextWords(text string) {
	if list, ok := tryParseJSONBlob(text); ok {
		if list, ok := list.([]any); ok {
			for _, arg := range list {
				if isSecretScalar(arg) {
					c.next(fmt.Sprint(arg))
				}
			}
		}
		return
	}
	for _, word := range strings.Fields(text) {
		c.next(strings.Trim(word, `"'`))
	}
}

// prefix returns a command that puts a commandLine in the same state as c, to scan arguments that are a
// text. It holds no secrets itself.
func (c *commandLine) prefix() string {
	var names, first strings.Builder
	for i, o := range shortOptions {
		if !c.seen[i] {
			continue
		}
		b := &names
		if o.first {
			b = &first
		}
		b.WriteString(strings.TrimSuffix(o.commands[0], "*") + " ")
	}
	if c.login && names.Len() > 0 {
		names.WriteString("login ")
	}
	prefix := names.String() + first.String()
	switch c.expects {
	case expectsSecret:
		prefix += "--password "
	case expectsUser:
		prefix += "curl -u "
	}
	return prefix
}

// scanArguments is scanAndRedactStringSlots for a text that may hold the arguments of a command.
func scanArguments(resource, path, input string, command commandLine, rep *Report) (string, []redactedSlot) {
	prefix := command.prefix()
	if prefix == "" || input == "" {
		return scanAndRedactStringSlots(resource, path, input, rep)
	}
	out, spans := scanAndRedactStringSlots(resource, path, prefix+input, rep)
	for i := range spans {
		spans[i].start -= len(prefix)
		spans[i].end -= len(prefix)
	}
	return strings.TrimPrefix(out, prefix), spans
}

var commandFieldSuffixes = []string{
	"entrypoint", "entry_point", "entry-point", "command", "cmd",
	"executable", "program", "args", "arguments", "argv", "image",
}

func hasCommandFieldSuffix(key string) bool {
	n := len(key)
	if n < 3 {
		return false
	}
	// Quick last-byte filter: t, d, e, m, s, v.
	switch asciiLowerTable[key[n-1]] {
	case 't', 'd', 'e', 'm', 's', 'v':
	default:
		return false
	}
	for _, suf := range commandFieldSuffixes {
		if hasSuffixFoldASCII(key, suf) {
			return true
		}
	}
	return false
}

// findSplitCommands finds the secrets in commands whose parts stand in several fields.
func (s *argumentScan) findSplitCommands() {
	if !strings.ContainsAny(s.input, ":=") {
		return
	}
	var fields []namedField
	hasCommand := false
	input := s.input
	lastSep := -1
	for sepPos := 0; sepPos < len(input); sepPos++ {
		c := input[sepPos]
		if c != ':' && c != '=' {
			continue
		}
		sep := sepPos + 1
		if sep < len(input) && input[sep] == '>' {
			sep++
		}
		p := sepPos
		if p > 0 && (input[p-1] == '?' || input[p-1] == '+' || input[p-1] == '!') {
			p--
		}
		for p > 0 && spaceByteTable[input[p-1]] {
			p--
		}
		if p > 0 && (input[p-1] == '"' || input[p-1] == '\'' || input[p-1] == '`') {
			p--
		}
		for p > 0 && input[p-1] == '\\' {
			p--
		}
		end := p
		start := end
		for start > 0 && fieldKeyByteTable[input[start-1]] {
			start--
		}
		if start <= lastSep || end-start < 3 {
			continue
		}
		key := input[start:end]
		if !hasCommandFieldSuffix(key) {
			continue
		}
		f := namedField{start: start, end: end, sep: sep}
		if commandPart(key) > 0 {
			fields, hasCommand = append(fields, f), true
		} else if isImageField(key) {
			fields = append(fields, f)
		}
		lastSep = sep
		if sep > sepPos+1 {
			sepPos = sep - 1
		}
	}
	if !hasCommand {
		return
	}
	s.budget = 4*len(s.input) + 1<<16
	scan := newNamedScan(s.input, fields)
	parts := make(map[*fieldGroup][]namedField)
	scan.add = func(f namedField) int {
		g := scan.group(f)
		parts[g] = append(parts[g], f)
		return f.sep
	}
	scan.scan()

	for _, g := range scan.groups {
		fields := parts[g]
		partOf := func(f namedField) int { return commandPart(s.input[f.start:f.end]) }
		sort.SliceStable(fields, func(i, j int) bool { return partOf(fields[i]) < partOf(fields[j]) })
		var before commandLine // the parts before the one of the current field
		from := 0
		for ; from < len(fields) && partOf(fields[from]) == 0; from++ {
			if pos := skipAny(s.input, fields[from].sep, " \t"); pos < len(s.input) {
				start, end, _ := argumentAt(s.input, pos)
				before.nextImage(s.input[start:end])
			}
		}
		if from < len(fields) && partOf(fields[from]) < commandParts["args"] {
			before = commandLine{}
		}
		for from < len(fields) {
			to := from
			after := before
			for ; to < len(fields) && partOf(fields[to]) == partOf(fields[from]); to++ {
				line := before
				s.scanField(&line, fields[to].sep, true)
				s.scanField(&after, fields[to].sep, false)
			}
			before, from = after, to
		}
	}
}

// scanField goes through the arguments in the field whose separator ends at pos.
func (s *argumentScan) scanField(line *commandLine, pos int, redact bool) {
	if s.budget <= 0 {
		return
	}
	pos = skipAny(s.input, pos, " \t")
	if next := skipAny(s.input, pos, "\r\n"); next > pos {
		if pos = skipAny(s.input, next, " \t"); pos == len(s.input) || !isListDash(s.input, pos) {
			return
		}
		items, _ := blockItems(s.input, pos)
		s.scanItems(line, items, redact)
		return
	}
	if pos == len(s.input) {
		return
	}
	if loc := blockScalarRe.FindStringIndex(s.input[pos:min(len(s.input), pos+maxReferenceLen)]); loc != nil {
		pos = skipAny(s.input, pos+loc[1], " \t")
	}
	switch {
	case pos == len(s.input) || s.input[pos] == '{' && referenceEnd(s.input, pos) < 0:
		return
	case s.input[pos] == '[' && referenceEnd(s.input, pos) < 0:
		s.scanItems(line, bracketItems(s.input, pos), redact)
		return
	}
	if end, width := quotedEnd(s.input, pos); end > 0 {
		pos += width
	}
	s.scan(line, pos, redact)
}

// scanItems goes through a list of arguments.
func (s *argumentScan) scanItems(line *commandLine, items listItems, redact bool) {
	for _, item := range items.all {
		start, end := item.start+item.quote, item.end-item.quote
		if from, to := line.next(s.input[start:end]); redact && to > from {
			s.repls = append(s.repls, rawReplacement{start: start + from, end: start + to})
		}
		s.budget -= item.end - item.start
	}
}
