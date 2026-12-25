package scrub

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// This file finds secrets whose name is not the key of the value, but stands in a field next to it or
// belongs to the object around it:
//
//	env { name = "DB_PASSWORD", value = "hunter2" }
//	{"adminPassword": {"value": "hunter2"}}

// nameFields are the last words of the fields that can hold the name of the value next to them.
var nameFields = map[string]struct{}{
	"name": {}, "key": {}, "path": {}, "id": {}, "label": {}, "type": {}, "kind": {},
	"env": {}, "variable": {}, "var": {}, "parameter": {}, "param": {}, "option": {},
	"property": {}, "field": {}, "header": {}, "attribute": {}, "setting": {}, "k": {}, "filename": {}, "file": {}, "flag": {},
}

// isNameField reports whether key is a field such as name, key or ParameterKey.
func isNameField(key string) bool {
	var kt keyTokens
	kt.parse(key)
	if kt.n == 0 {
		return false
	}
	return kt.in(nameFields, kt.n-1)
}

// isValueField reports whether key is a field such as value, values or ParameterValue, but not max_value.
func isValueField(key string) bool {
	singular := key
	if n := len(key); n > 0 && key[n-1]|0x20 == 's' {
		singular = key[:n-1]
	}
	if n := len(singular); (n < 5 || !equalFoldASCII(singular[n-5:], "value")) && (n < 3 || !equalFoldASCII(singular[n-3:], "val")) {
		return false
	}
	var kt keyTokens
	kt.parse(singular)
	if kt.n == 0 || (!kt.equal(kt.n-1, "value") && !kt.equal(kt.n-1, "val")) {
		return false
	}
	if kt.in(nonSecretKeyPrefixes, 0) {
		return false
	}
	// allowed_values and valid_values say what the value can be.
	return singular == key || !kt.equal(0, "allowed") && !kt.equal(0, "valid")
}

// contentFields are the names of fields that hold a value next to a name field, but often something else.
var contentFields = map[string]struct{}{
	"content": {}, "contents": {}, "text": {}, "default": {}, "v": {}, "s": {}, "plaintext": {}, "default_value": {},
}

func isContentField(key string) bool {
	_, ok := contentFields[strings.ToLower(key)]
	return ok
}

// secretFlags are fields that say that the value next to them is a secret.
var secretFlags = map[string]struct{}{
	"secret": {}, "issecret": {}, "sensitive": {}, "issensitive": {}, "secure": {}, "issecure": {}, "noecho": {}, "masked": {}, "ismasked": {},
	"encrypted": {}, "isencrypted": {}, "private": {}, "hidden": {},
}

// marksSecret reports whether a field such as is_secret = true or type = "SecureString" says that the
// value next to it is a secret.
func marksSecret(key string, val any) bool {
	switch val := val.(type) {
	case bool:
		_, ok := secretFlags[strings.ReplaceAll(strings.Join(splitKeyTokens(key), ""), "_", "")]
		return val && ok
	case string:
		switch strings.ToLower(strings.ReplaceAll(val, "_", "")) {
		case "securestring", "secrettext", "secretstring":
			return true
		case "true":
			return marksSecret(key, true)
		}
	}
	return false
}

// unwrapped returns the text in an object that only says what type it has, as in {"S": "hunter2"} and
// {"stringValue": "hunter2"}.
func unwrapped(val any) any {
	if m, ok := val.(map[string]any); ok && len(m) == 1 {
		for k, v := range m {
			if k == "S" || k == "s" || k == "N" || strings.EqualFold(strings.ReplaceAll(k, "_", ""), "stringValue") {
				return v
			}
		}
	}
	return val
}

// namesSecretValue reports whether a name, which may be a path or an address in the values of a Helm
// chart, belongs to a secret.
func namesSecretValue(name string) bool {
	if isSecretKey(strings.TrimSuffix(strings.TrimSuffix(name, ".txt"), ".secret")) {
		return true
	}
	// secrets.stripe, but not auth.secretKeys.adminPasswordKey, which holds the name of a key.
	parent, key := splitPath("", name)
	_, owner := splitPath("", parent)
	switch strings.ToLower(owner) {
	case "secrets", "passwords", "tokens":
		return !strings.ContainsAny(name, "/ ") && !isDescribingField(key)
	}
	return false
}

// namedInList returns which elements of a list hold the value of a secret that another element names:
//
//	set { name = "env[0].name", value = "DB_PASSWORD" }
//	set { name = "env[0].value", value = "hunter2" }
func namedInList(list []any) map[int]bool {
	if len(list) < 2 {
		return nil
	}
	var secrets map[string]struct{}
	each := func(visit func(i int, prefix, field, value string)) {
		for i, v := range list {
			fields, ok := v.(map[string]any)
			if !ok {
				return
			}
			name, _ := fields["name"].(string)
			value, _ := fields["value"].(string)
			if dot := strings.LastIndexByte(name, '.'); dot > 0 {
				visit(i, name[:dot], name[dot+1:], value)
			}
		}
	}
	each(func(_ int, prefix, field, value string) {
		if isNameField(field) && isSecretKey(value) {
			if secrets == nil {
				secrets = make(map[string]struct{})
			}
			secrets[prefix] = struct{}{}
		}
	})
	if secrets == nil {
		return nil
	}
	named := make(map[int]bool)
	each(func(i int, prefix, field, _ string) {
		if _, ok := secrets[prefix]; ok && isValueField(field) {
			named[i] = true
		}
	})
	return named
}

// isDocumentList reports whether val is a list with a JSON or YAML document, such as the values of a
// helm_release. The name of the release says nothing about them, and they are scrubbed on their own.
func isDocumentList(val any) bool {
	list, ok := val.([]any)
	return ok && slices.ContainsFunc(list, func(v any) bool {
		s, ok := v.(string)
		if !ok {
			return false
		}
		if _, ok = tryParseJSONBlob(s); !ok {
			_, ok = tryParseYAMLBlob(s)
		}
		return ok
	})
}

// namesSecret reports whether a field next to val, such as name or key, says that val is a secret or a
// list of them.
func namesSecret[K comparable](fields map[K]any, val any) bool {
	val = unwrapped(val)
	_, isList := val.([]any)
	if !isList && !isSecretScalar(val) || isDocumentList(val) {
		return false
	}
	for k, v := range fields {
		if marksSecret(fmt.Sprint(k), v) && holdsSecret("", val) {
			return true
		}
		name, ok := unwrapped(v).(string)
		if !ok || !isNameField(fmt.Sprint(k)) {
			continue
		}
		if isList {
			name = elementKey(name)
		}
		if namesSecretValue(name) && holdsSecret(name, val) || !isList && isWeakSecret(name, fmt.Sprint(val)) {
			return true
		}
	}
	return false
}

// isNamedSecret reports whether the field called key holds a secret that the fields next to it, or
// another element of the list around them, name.
func isNamedSecret[K comparable](around surroundings, fields map[K]any, key string, val any) bool {
	if isValueField(key) && around.namedSecret && holdsSecret("", val) {
		return true
	}
	return (isValueField(key) || isContentField(key)) && namesSecret(fields, val)
}

// holdsSecret reports whether val, or an element if it is a list, can be the secret called name.
func holdsSecret(name string, val any) bool {
	if list, ok := val.([]any); ok {
		return slices.ContainsFunc(list, func(v any) bool { return holdsSecret(name, v) })
	}
	return isSecretScalar(val) && isSecretKeyValueCandidate(name, fmt.Sprint(val))
}

// secretNames returns the names of secrets that the fields such as name and key hold, in a fixed order.
func secretNames[K comparable](fields map[K]any) string {
	var names []string
	for k, v := range fields {
		if name, ok := v.(string); ok && isNameField(fmt.Sprint(k)) && isSecretKey(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return strings.Join(names, "\n")
}

// resourceNameRe captures the name of a resource and its key in for_each.
var resourceNameRe = regexp.MustCompile(`(?:^|\.)([\w-]+)(?:\[(?:"((?:[^"\\]|\\.)*)"|\d+)\])?$`)

// resourceName returns the name of a resource, or its key, if that is the name of a secret, as in
// random_string.db_password and random_string.this["db_password"].
func resourceName(resource string) string {
	if strings.HasPrefix(resource, "output.") {
		return ""
	}
	if m := resourceNameRe.FindStringSubmatch(resource); m != nil {
		for _, name := range []string{m[2], m[1]} {
			if isSecretKey(name) {
				return name
			}
		}
	}
	return ""
}

// isResourceValue reports whether an attribute holds what its resource is there for.
func isResourceValue(key string) bool {
	switch key {
	case "result", "value", "input", "output", "content", "plaintext", "hex", "b64_std", "b64_url", "b64":
		return true
	}
	return false
}

// isReferenceField reports whether path is a field of a reference to a secret, which holds its name:
// { secret_key_ref = { secret = "db", version = "latest" } }.
func isReferenceField(resource, path string) bool {
	parent, key := splitPath(resource, path)
	switch strings.ToLower(key) {
	case "secret", "key":
	default:
		return false
	}
	_, name := splitPath(resource, listIndexRe.ReplaceAllString(parent, ""))
	tokens := splitKeyTokens(name)
	return len(tokens) > 1 && (tokens[len(tokens)-1] == "ref" || tokens[len(tokens)-1] == "reference")
}

// scrubField scrubs the value of the field k of a map.
func scrubField[K comparable](resource, path string, k K, fields map[K]any, opts Options, rep *Report, depth int) any {
	key := fmt.Sprint(k)
	childPath := joinPath(path, key)
	isSecret := opts.around.secretEntries || inSecretMap(resource, path, key, fields) || isNamedSecret(opts.around, fields, key, fields[k])
	opts.around = surroundings{secretEntries: holdsSecretEntries(fields, key), before: commandBefore(fields, key)}
	if !opts.Paranoid && !opts.DisableSecondaryScanner && isSecret {
		opts.around.secretEntries = opts.around.secretEntries || isSecretScalar(unwrapped(fields[k]))
		return scrubSecretValue(resource, childPath, fields[k], opts, rep, depth)
	}
	return scrubLeafDepth(resource, childPath, fields[k], opts, rep, depth)
}

// scrubFieldPair scrubs the values of the field k in two maps. In a list the fields around one of them
// can belong to an unrelated element that moved to this index. So if only one side names a secret, the
// other value is redacted as well only if it is the same.
func scrubFieldPair[K comparable](resource, path string, k K, bFields, aFields map[K]any, beforeSens, afterSens any, opts Options, rep *Report, depth int) (any, any) {
	key, before, after := fmt.Sprint(k), bFields[k], aFields[k]
	childPath := joinPath(path, key)
	bSecret, aSecret := false, false
	outer := opts.around
	isEntry := outer.secretEntries || inSecretMap(resource, path, key, bFields) || inSecretMap(resource, path, key, aFields)
	opts.around = surroundings{
		secretEntries: holdsSecretEntries(bFields, key) || holdsSecretEntries(aFields, key),
		before:        commandBefore(bFields, key),
		after:         commandBefore(aFields, key),
	}
	if !opts.Paranoid && !opts.DisableSecondaryScanner {
		bSecret = isEntry || isNamedSecret(outer, bFields, key, before)
		aSecret = isEntry || isNamedSecret(outer, aFields, key, after)
		opts.around.secretEntries = opts.around.secretEntries ||
			bSecret && isSecretScalar(unwrapped(before)) || aSecret && isSecretScalar(unwrapped(after))
	}
	switch {
	case !bSecret && !aSecret:
		return scrubPairDepth(resource, childPath, before, after, beforeSens, afterSens, opts, rep, depth)
	case bSecret && aSecret, sameSecret(before, after), !marksNothing(beforeSens, before), !marksNothing(afterSens, after):
		return scrubSecretValuePair(resource, childPath, before, after, beforeSens, afterSens, opts, rep, depth)
	}
	opts.around = outer
	bOut, aOut := scrubField(resource, path, k, bFields, opts, rep, depth), scrubField(resource, path, k, aFields, opts, rep, depth)
	if b, ok := bOut.(string); ok && aOut == any(b) {
		aOut = strings.TrimSuffix(b, "]") + ":changed]"
	}
	return bOut, aOut
}

// authSchemeRe matches the scheme before the credentials in the value of an Authorization header.
var authSchemeRe = regexp.MustCompile(`(?i)^(?:bearer|basic|token)[ \t]+`)

// A namedField is a name or value field in a text.
type namedField struct {
	start, end int // of the key
	sep        int // the end of the separator
	isValue    bool
}

// A fieldGroup holds the values of the fields that belong together, such as name and value.
type fieldGroup struct {
	keys      map[string]struct{}
	nameFirst bool
	secret    bool // one of the names is the name of a secret
	isBlock   bool // it is a block in HCL such as tokens { }, which may hold other things
	allSecret bool // not even fields such as type describe the secret
	values    []rawReplacement
}

// A fieldFrame is an object in a text: what stands between brackets, or lines with the same indentation.
type fieldFrame struct {
	bracket   byte // the opening bracket, or 0
	column    int  // the indentation, if there is no bracket
	owner     int  // the end of the text that may name the object, or 0
	isElement bool // it is an element of a YAML list
	group     *fieldGroup
}

// findNamedSecretValues finds the values that stand next to the name of a secret in a text that is not
// valid JSON or YAML, such as a template, HCL or a shell script.
func findNamedSecretValues(input string) []rawReplacement {
	fields, hasValue := namedFields(input)
	if !hasValue {
		return nil
	}
	s := newNamedScan(input, fields)
	s.add = s.addField
	s.scan()

	var repls []rawReplacement
	for _, g := range s.groups {
		if g.secret {
			repls = append(repls, g.values...)
		}
	}
	return mergeReplacements(repls)
}

// namedFieldSuffixes are the suffixes matched by namedFieldRe.
var namedFieldSuffixes = []string{
	"name", "key", "path", "id", "label", "type", "kind", "env", "variable", "var",
	"parameter", "param", "option", "property", "field", "header", "attribute", "setting",
	"values", "value", "vals", "val",
}

func hasNamedFieldSuffix(key string) bool {
	n := len(key)
	if n < 2 {
		return false
	}
	// Quick last-byte filter: suffixes end in e, y, h, d, l, v, r, n, g, s.
	switch asciiLowerTable[key[n-1]] {
	case 'e', 'y', 'h', 'd', 'l', 'v', 'r', 'n', 'g', 's':
	default:
		return false
	}
	for _, suf := range namedFieldSuffixes {
		if hasSuffixFoldASCII(key, suf) {
			return true
		}
	}
	return false
}

func namedFields(input string) (fields []namedField, hasValue bool) {
	if !containsFoldASCII(input, "val") || !strings.ContainsAny(input, ":=") {
		return nil, false
	}
	// Scan separators ':' and '=' directly, matching namedFieldRe exactly without regex overhead.
	// lastSep tracks the end of the previous match (in input coordinates) so non-overlapping
	// [^a-z0-9_-] prefix requirement is preserved.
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
		// Match requires one preceding [^a-z0-9_-] byte at or after lastSep (virtual '\n' at -1 for first match).
		if start <= lastSep || end-start < 2 {
			continue
		}
		key := input[start:end]
		if !hasNamedFieldSuffix(key) {
			continue
		}
		isVal := isValueField(key)
		if isVal || isNameField(key) {
			fields = append(fields, namedField{start: start, end: end, sep: sep, isValue: isVal})
			hasValue = hasValue || isVal
		}
		lastSep = sep
		if sep > sepPos+1 {
			sepPos = sep - 1
		}
	}
	return fields, hasValue
}

// namedScan goes through a text once and groups its fields by the object they belong to.
type namedScan struct {
	input  string
	fields []namedField                  // the ones that are left
	add    func(f namedField) (next int) // adds a field to the object around it, and returns where to go on
	groups []*fieldGroup

	// Lines that are commented out have frames of their own, so that a comment between a name and its
	// value does not separate them.
	code, comments fieldFrames
	frames         *fieldFrames // of the current line
	lineStart      int          // the first character of the current line behind its indentation
	lineEnd        int          // the end of the last line that is not a comment, template or empty

	valueEnd int // the end of the values so far
	budget   int // how much text may still be read again to find the ends of values inside other values
}

func newNamedScan(input string, fields []namedField) *namedScan {
	return &namedScan{input: input, fields: fields, budget: 4*len(input) + 1<<16}
}

func (s *namedScan) scan() {
	s.code, s.comments = newFieldFrames(), newFieldFrames()
	s.beginLine(0)
	var quoteEnds [3]int // the ends of the strings around i that contain fields
	for i := 0; i < len(s.input) && len(s.fields) > 0; {
		if f := s.fields[0]; i >= f.start {
			s.fields = s.fields[1:]
			i = max(i, s.add(f))
			continue
		}
		c := s.input[i]
		switch c {
		case '\n':
			s.beginLine(i + 1)
		case '\\', '"':
			// Skip a string without fields, because its brackets mean nothing. In JSON inside a string its
			// quotes are escaped.
			quote := skipAny(s.input, i, "\\")
			escapes := quote - i
			if quote == len(s.input) || s.input[quote] != '"' || escapes > 3 || escapes == 2 {
				i = quote - 1
				break
			}
			i = quote
			if open := &quoteEnds[(escapes+1)/2]; *open != quote {
				if *open = stringEnd(s.input, quote, escapes); *open > 0 && *open < s.fields[0].start {
					i = *open
				}
			}
		case '$', '{':
			if end := referenceEnd(s.input, i); end > 0 && end <= s.fields[0].start {
				i = end - 1
			} else if c == '{' {
				s.frames.open(c, i)
			}
		case '(':
			s.frames.open(c, 0)
		case '<':
			// Only a tag that ends is an object, not a comparison.
			next := s.input[i+1 : min(len(s.input), i+maxReferenceLen)]
			if j := strings.IndexAny(next, "<>"); j > 0 && next[j] == '>' && isASCIILetter(next[0]) && (i == 0 || s.input[i-1] != '<') {
				s.frames.open(c, 0)
			}
		case '}', ')', '>':
			s.frames.close(c)
		}
		i++
	}
}

// beginLine selects the frame of the line that begins at pos.
func (s *namedScan) beginLine(pos int) {
	first := skipAny(s.input, pos, " \t")
	s.frames, s.lineStart = &s.code, first
	rest := s.input[first:]
	switch {
	case rest == "", rest[0] == '\n', rest[0] == '\r', strings.HasPrefix(rest, "{{"), strings.HasPrefix(rest, "{%"):
		return
	case rest[0] == '#', strings.HasPrefix(rest, "//"):
		first = skipAny(s.input, first, "#/ \t")
		s.frames, s.lineStart = &s.comments, first
	}
	owner := 0
	if s.lineEnd > 0 && s.input[s.lineEnd-1] == ':' {
		owner = s.lineEnd
	}
	for {
		column := first - pos
		next := first + 1
		if next >= len(s.input) || s.input[first] != '-' || strings.IndexByte(" \t", s.input[next]) < 0 {
			s.frames.indent(column, owner)
			break
		}
		// "- " begins a new list element, even if the last one had the same indentation.
		s.frames.indent(column, owner)
		first = skipAny(s.input, next, " \t")
		s.frames.push(fieldFrame{column: first - pos, owner: max(owner, s.frames.top().owner), isElement: true})
		s.lineStart = first
	}
	if s.frames == &s.code {
		end := len(s.input)
		if i := strings.IndexByte(s.input[pos:], '\n'); i >= 0 {
			end = pos + i
		}
		s.lineEnd = pos + len(strings.TrimRight(s.input[pos:end], " \t\r"))
	}
}

// addField adds f to the group of the object around it and returns the position behind its value. That
// is the beginning of the value if it contains fields of its own.
func (s *namedScan) addField(f namedField) int {
	next := len(s.input)
	if len(s.fields) > 0 {
		next = s.fields[0].start
	}
	pos := skipAny(s.input, f.sep, " \t")
	g := s.group(f)
	if !f.isValue {
		from := skipOperator(s.input, f.end, pos)
		name := fieldName(s.input[from:max(from, next)])
		g.secret = g.secret || isSecretKey(name) || isSecretKey(firstWord(name))
		return pos
	}
	// "The key has two values: a" is prose, unless a list follows.
	if s.input[f.end-1]|0x20 == 's' && !beginsList(s.input, f.end, skipAny(s.input, pos, " \t\r\n")) {
		return pos
	}
	start, end, ok := s.valueSpan(f, pos, next)
	if !ok || end <= start {
		return pos
	}
	// A reference is never this long, and checking many long values would take quadratic time.
	if end-start > 4*maxReferenceLen || isSecretKeyValueCandidate("", s.input[start:end]) {
		g.values = append(g.values, rawReplacement{start: start, end: end})
	}
	if next < end {
		return start
	}
	if quote := skipAny(s.input, end, "\\"); quote < len(s.input) && s.input[quote] == '"' {
		return quote + 1
	}
	return end
}

// group returns the group that f belongs to. A key that appears twice begins the next object, as in
// "name=A value=b name=C value=d". A second value for the same name does not.
func (s *namedScan) group(f namedField) *fieldGroup {
	top := s.frames.top()
	key := strings.ToLower(s.input[f.start:f.end])
	g := top.group
	if g != nil {
		if _, seen := g.keys[key]; seen && !(f.isValue && g.nameFirst) {
			g = nil
		}
	}
	if g == nil {
		g = &fieldGroup{keys: make(map[string]struct{}), nameFirst: !f.isValue}
		if top.owner > 0 {
			if owner := matchNamedOwner(s.input, top.owner); owner != "" {
				g.secret = isSecretKey(owner)
			}
		}
		top.group = g
		s.groups = append(s.groups, g)
	}
	g.keys[key] = struct{}{}
	return g
}

// valueSpan returns the span of the value of f that begins at pos. next is the start of the next field.
func (s *namedScan) valueSpan(f namedField, pos, next int) (start, end int, ok bool) {
	yamlLike := s.input[f.sep-1] == ':'
	if line := skipAny(s.input, pos, "\r\n"); line > pos {
		// The value may stand on the next line, but that line may also be the next field or element.
		pos = skipAny(s.input, line, " \t")
		rest := s.input[pos:min(len(s.input), pos+maxPairLen)]
		if yamlLike && isListDash(s.input, pos) {
			return blockList(s.input, pos)
		}
		if !yamlLike || nextLinePairRe.MatchString(rest) {
			return 0, 0, false
		}
	}
	if pos >= len(s.input) {
		return 0, 0, false
	}
	if pos < s.valueEnd {
		// A text such as "value=value=value=" would take quadratic time otherwise.
		if s.budget <= 0 {
			return pos, s.valueEnd, true
		}
		defer func() { s.budget -= max(end, pos) - pos }()
	}
	defer func() { s.valueEnd = max(s.valueEnd, end) }()
	if start, end, ok = assignedValueSpan(s.input, f.start, f.end, pos); !ok || start != pos {
		return start, end, ok
	}
	if loc := authSchemeRe.FindStringIndex(s.input[start:min(len(s.input), start+maxPairLen)]); loc != nil {
		end = max(end, headerValueEnd(s.input, start+loc[1]))
	}
	// Unquoted YAML text goes on to the end of the line.
	if yamlLike && s.frames.top().bracket == 0 && f.start <= s.lineStart+1 {
		line := s.input[end:]
		if i := strings.IndexByte(line, '\n'); i >= 0 {
			line = line[:i]
		}
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		if end+len(line) <= next {
			end += len(strings.TrimRight(line, " \t\r"))
		}
	}
	return start, end, true
}

// fieldName returns the name that a text begins with, up to the end of the quotes, the line or the text
// around it. Templates belong to it.
func fieldName(text string) string {
	trimmed := strings.TrimLeft(text, "\\\"'`")
	ends := "\\\"'`\r\n"
	if len(trimmed) == len(text) {
		ends += ",;&}<"
	}
	for i := 0; i < len(trimmed); i++ {
		if end := referenceEnd(trimmed, i); end > 0 {
			i = end - 1
		} else if strings.IndexByte(ends, trimmed[i]) >= 0 {
			return trimmed[:i]
		}
	}
	return trimmed
}

func firstWord(s string) string {
	s = strings.TrimLeft(s, " \t")
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i]
	}
	return s
}

// stringEnd returns the position of the quote that ends the string at pos, or -1 if it is not on the
// same line. The quotes of the string stand behind this number of backslashes.
func stringEnd(input string, pos, escapes int) int {
	if escapes == 0 {
		for i := pos + 1; i < len(input); i++ {
			c := input[i]
			if c == '\n' {
				return -1
			}
			if c == '"' {
				return i
			}
			if c == '\\' {
				if i+1 < len(input) && input[i+1] != '\n' {
					i++
				}
			}
		}
		return -1
	}
	for i := pos + 1; i < len(input) && input[i] != '\n'; i++ {
		quote := skipAny(input, i, "\\")
		if quote < len(input) && input[quote] == '"' {
			if n := quote - i; n < escapes {
				return -1
			} else if n%(2*escapes+2) == escapes {
				return quote
			}
		}
		i = max(i, quote-1)
	}
	return -1
}

func skipAny(input string, pos int, chars string) int {
	for pos < len(input) && strings.IndexByte(chars, input[pos]) >= 0 {
		pos++
	}
	return pos
}

func isASCIILetter(c byte) bool {
	return c|0x20 >= 'a' && c|0x20 <= 'z'
}

// matchNamedOwner matches namedOwnerRe (`([\w.-]+)\\*["']?\s*(?:=>|[:=])?\s*\[?\s*$`) ending at owner.
func matchNamedOwner(input string, owner int) string {
	from := max(0, owner-maxPairLen)
	p := owner
	for p > from && spaceByteTable[input[p-1]] {
		p--
	}
	if p > from && input[p-1] == '[' {
		p--
		for p > from && spaceByteTable[input[p-1]] {
			p--
		}
	}
	if p > from {
		if input[p-1] == '>' && p-1 > from && input[p-2] == '=' {
			p -= 2
		} else if input[p-1] == ':' || input[p-1] == '=' {
			p--
		}
	}
	for p > from && spaceByteTable[input[p-1]] {
		p--
	}
	if p > from && (input[p-1] == '"' || input[p-1] == '\'') {
		p--
	}
	for p > from && input[p-1] == '\\' {
		p--
	}
	end := p
	for p > from && identByteTable[input[p-1]] {
		p--
	}
	if p == end {
		return ""
	}
	return input[p:end]
}

// fieldFrames is the stack of the objects around a position in a text. The first one is the whole text.
type fieldFrames struct {
	stack    []fieldFrame
	brackets []int // the indexes of the ones with a bracket
	braces   int   // how many of them are "{"
}

func newFieldFrames() fieldFrames {
	return fieldFrames{stack: []fieldFrame{{column: -1}}}
}

func (f *fieldFrames) top() *fieldFrame {
	return &f.stack[len(f.stack)-1]
}

func (f *fieldFrames) push(frame fieldFrame) {
	f.stack = append(f.stack, frame)
}

// indent selects the object that a line with this indentation belongs to. Between brackets the
// indentation means nothing.
func (f *fieldFrames) indent(column, owner int) {
	for f.top().bracket == 0 && f.top().column > column {
		f.stack = f.stack[:len(f.stack)-1]
	}
	if f.top().bracket == 0 && f.top().column < column {
		f.push(fieldFrame{column: column, owner: owner})
	}
}

func (f *fieldFrames) open(bracket byte, owner int) {
	f.brackets = append(f.brackets, len(f.stack))
	f.push(fieldFrame{bracket: bracket, owner: owner})
	if bracket == '{' {
		f.braces++
	}
}

// close ends the object that the bracket closes, if there is one. "}" also ends the ones inside it that
// were not closed.
func (f *fieldFrames) close(bracket byte) {
	for len(f.brackets) > 0 {
		last := f.brackets[len(f.brackets)-1]
		opening := f.stack[last].bracket
		matches := opening == '{' && bracket == '}' || opening == '(' && bracket == ')' || opening == '<' && bracket == '>'
		if !matches && (bracket != '}' || f.braces == 0) {
			return
		}
		f.stack, f.brackets = f.stack[:last], f.brackets[:len(f.brackets)-1]
		if opening == '{' {
			f.braces--
		}
		if matches {
			return
		}
	}
}
