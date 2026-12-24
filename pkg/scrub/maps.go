package scrub

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// This file finds secrets in maps whose name says that they hold secrets, whatever their keys are:
//
//	passwords = { admin = "hunter2" }
//	{"kind": "Secret", "stringData": {"admin": "hunter2"}}

// secretsElsewhere are the words before "secrets" in the names of lists and maps that hold the names of
// secrets, and not the secrets themselves.
var secretsElsewhere = map[string]struct{}{
	"pull": {}, "image": {}, "external": {}, "sealed": {}, "kubernetes": {}, "k8s": {}, "kube": {},
	"docker": {}, "vault": {}, "aws": {}, "gcp": {}, "manager": {}, "existing": {}, "allowed": {},
	"required": {}, "managed": {}, "mounted": {}, "mount": {}, "volume": {}, "tls": {},
}

// describingFields are the last words of fields that describe the secrets next to them.
var describingFields = map[string]struct{}{
	"name": {}, "id": {}, "type": {}, "kind": {}, "arn": {}, "ttl": {}, "length": {}, "size": {}, "count": {},
	"version": {}, "policy": {}, "algorithm": {}, "url": {}, "path": {}, "file": {}, "description": {},
	"expiration": {}, "expiry": {}, "enabled": {},
}

// surroundings are what the fields around a value say about it.
type surroundings struct {
	secretEntries bool // every value in this map is a secret

	// before and after are the parts of a command before the value, on both sides of a change. If only one
	// side is scrubbed, it is before.
	before, after commandLine
}

// afterSide returns opts for the value after the change.
func (opts Options) afterSide() Options {
	opts.around.before = opts.around.after
	return opts
}

// isSecretMapName reports whether a map with this name holds a secret under each of its keys.
func isSecretMapName(name string) bool {
	if elementKey(name) != name {
		return true
	}
	// A list called secrets mostly holds names, but a map gives each of them a value.
	tokens := splitKeyTokens(name)
	return len(tokens) == 1 && tokens[0] == "secrets"
}

// isDescribingField reports whether key describes the secrets next to it, such as type or max_length.
func isDescribingField(key string) bool {
	tokens := splitKeyTokens(key)
	if len(tokens) == 0 {
		return false
	}
	_, skip := nonSecretKeyPrefixes[tokens[0]]
	_, describes := describingFields[tokens[len(tokens)-1]]
	return skip || describes
}

// inSecretMap reports whether key names a secret because of the name of the map around it, which is at
// path.
func inSecretMap(resource, path, key string) bool {
	if isDescribingField(key) {
		return false
	}
	for {
		parent, name := splitPath(resource, path)
		if path == "" || !isValueField(name) {
			return isSecretMapName(name)
		}
		path = parent // { passwords = { value = { admin = "hunter2" } } }
	}
}

// splitPath returns the last key of path and the path before it. The name of an output is the key of its
// whole value.
func splitPath(resource, path string) (parent, key string) {
	if path == "" {
		if name, ok := strings.CutPrefix(resource, "output."); ok {
			return "", name
		}
		return "", ""
	}
	if i := strings.LastIndexByte(path, '.'); i >= 0 {
		return path[:i], path[i+1:]
	}
	return "", path
}

// holdsSecretEntries reports whether the fields around the map called key say that all of its values are
// secrets.
func holdsSecretEntries[K comparable](fields map[K]any, key string) bool {
	if isData, always := isSecretData(key); isData {
		if k, ok := any("kind").(K); always || ok && fields[k] == any("Secret") {
			return true
		}
	}
	if !isValueField(key) {
		return false
	}
	for k, v := range fields {
		if name, ok := v.(string); ok && isNameField(fmt.Sprint(k)) && isSecretMapName(name) {
			return true
		}
	}
	return false
}

// isSecretData reports whether key is the field of a Kubernetes Secret that holds its values, and whether
// it always is. A ConfigMap has data as well.
func isSecretData(key string) (isData, always bool) {
	switch key {
	case "stringData", "string_data":
		return true, true
	case "data", "binaryData", "binary_data":
		return true, false
	}
	return false, false
}

var (
	// secretMapRe matches the names of all the maps that findSecretMapValues looks for.
	secretMapRe = regexp.MustCompile(`(?i)(?:passwords|passwds|passphrases|pwds|tokens|keys|pats|secrets|string_?data|kind\\*["']?\s*[:=]\s*\\*["']?Secret\b)`)
	// mapEntryRe matches a name, which may be quoted, and the separator after it.
	mapEntryRe = regexp.MustCompile(`(?:\\*["']([^"'\\\r\n]{1,128})\\*["']|([\w./@+-]+))\s*[?+!]?[:=]>?`)
	// mapOwnerRe matches the name in front of a map. Unlike in namedOwnerRe the map can't be the element of
	// a list, because those have fields of their own: api_keys = [{ id = "a", stage = "b" }].
	mapOwnerRe = regexp.MustCompile(`([\w.-]+)\\*["']?\s*(?:=>|[:=])\s*$`)
	// secretKindRe matches the kind of a Kubernetes Secret, and documentRe the line between two documents.
	secretKindRe = regexp.MustCompile(`(?:^|[^\w.-])kind\\*["']?\s*[:=]\s*\\*["']?Secret(?:[^\w.-]|$)`)
	documentRe   = regexp.MustCompile(`(?m)^---`)
)

// findSecretMapValues finds the values of maps that hold secrets in a text that is not valid JSON or YAML.
func findSecretMapValues(input string) []rawReplacement {
	if !secretMapRe.MatchString(input) {
		return nil
	}
	var fields []namedField
	markers := markerRe.FindAllStringIndex(input, -1)
	for _, loc := range mapEntryRe.FindAllStringSubmatchIndex(input, -1) {
		if loc[2] < 0 {
			loc[2], loc[3] = loc[4], loc[5]
		}
		// [REDACTED:secret-key] is no name with a value.
		for len(markers) > 0 && markers[0][1] <= loc[2] {
			markers = markers[1:]
		}
		if len(markers) > 0 && markers[0][0] < loc[2] {
			continue
		}
		fields = append(fields, namedField{start: loc[2], end: loc[3], sep: loc[1]})
	}
	s := newNamedScan(input, fields)
	m := mapScan{namedScan: s, manifests: secretManifests(input)}
	s.add = m.addEntry
	s.scan()
	return mergeReplacements(m.values)
}

// A mapScan collects the values of the maps that hold secrets.
type mapScan struct {
	*namedScan
	manifests [][2]int // the spans of the documents with a Kubernetes Secret
	entryEnd  int      // the end of the last value
	values    []rawReplacement
}

// addEntry adds the value of f if the map around it holds secrets.
func (m *mapScan) addEntry(f namedField) int {
	if f.start < m.entryEnd {
		return 0 // a part of the last value, such as the scheme of a URL
	}
	top := m.frames.top()
	if top.group == nil {
		top.group = &fieldGroup{}
		if owner := mapOwnerRe.FindStringSubmatch(m.input[max(0, top.owner-maxPairLen):top.owner]); owner != nil && !top.isElement {
			isData, always := isSecretData(owner[1])
			top.group.allSecret = always || isData && m.inManifest(top.owner)
			top.group.secret = top.group.allSecret || isSecretMapName(owner[1])
		}
	}
	pos := skipAny(m.input, f.sep, " \t")
	if !top.group.secret {
		return pos
	}
	start, end, ok := m.valueSpan(f, pos, len(m.input))
	if !ok || end <= start {
		return pos
	}
	m.entryEnd = end
	if (top.group.allSecret || !isDescribingField(m.input[f.start:f.end])) &&
		(end-start > 4*maxReferenceLen || isSecretKeyValueCandidate("", m.input[start:end])) {
		m.values = append(m.values, rawReplacement{start: start, end: end})
	}
	if quote := skipAny(m.input, end, "\\"); quote < len(m.input) && m.input[quote] == '"' {
		return quote + 1
	}
	return end
}

// inManifest reports whether pos is in a document with a Kubernetes Secret.
func (m *mapScan) inManifest(pos int) bool {
	i := sort.Search(len(m.manifests), func(i int) bool { return m.manifests[i][1] >= pos })
	return i < len(m.manifests) && m.manifests[i][0] <= pos
}

// secretManifests returns the spans of the YAML documents that contain a Kubernetes Secret.
func secretManifests(input string) [][2]int {
	kinds := secretKindRe.FindAllStringIndex(input, -1)
	if len(kinds) == 0 {
		return nil
	}
	var manifests [][2]int
	start := 0
	for _, loc := range append(documentRe.FindAllStringIndex(input, -1), []int{len(input), len(input)}) {
		if len(kinds) > 0 && kinds[0][0] < loc[0] {
			manifests = append(manifests, [2]int{start, loc[0]})
		}
		for len(kinds) > 0 && kinds[0][0] < loc[0] {
			kinds = kinds[1:]
		}
		start = loc[0]
	}
	return manifests
}
