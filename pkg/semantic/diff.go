package semantic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/lutine-dev/lutine/pkg/plan"
	"github.com/lutine-dev/lutine/pkg/scrub"
	"github.com/pmezard/go-difflib/difflib"
	"gopkg.in/yaml.v3"
)

// AttrDiff represents a single changed attribute on a resource, or a whole list element that was
// added or removed. A list index in Path is the new one, except for removed elements.
type AttrDiff struct {
	Path              string `json:"path"`
	Action            string `json:"action"` // add, remove, update
	Format            string `json:"format"` // scalar, json, yaml, hcl, text
	Before            string `json:"before,omitempty"`
	After             string `json:"after,omitempty"`
	UnifiedDiff       string `json:"unified_diff,omitempty"`
	AddedLines        int    `json:"added_lines,omitempty"`
	RemovedLines      int    `json:"removed_lines,omitempty"`
	TotalBeforeLines  int    `json:"total_before_lines,omitempty"`
	TotalAfterLines   int    `json:"total_after_lines,omitempty"`
	FormattingOnly    bool   `json:"formatting_only,omitempty"`
	Sensitive         bool   `json:"sensitive,omitempty"`
	ForcesReplacement bool   `json:"forces_replacement,omitempty"`
}

// KnownAfterApply stands for a new value that Terraform only learns during apply.
const KnownAfterApply = "(known after apply)"

// DiffChange extracts only changed attributes from a scrubbed Change,
// using semantic JSON/YAML/HCL diffing for multi-line or large string blobs.
func DiffChange(ch plan.Change) []AttrDiff {
	before, after := plan.CanonicalNumbers(ch.Before), plan.CanonicalNumbers(ch.After)
	w := walker{whole: before == nil || after == nil}
	w.walk(diffPath{}, before, after, ch.AfterUnknown, ch.AfterSensitive)
	for _, rp := range plan.FormatReplacePaths(ch.ReplacePaths) {
		w.markForcesReplacement(rp)
	}
	var diffs []AttrDiff
	for _, e := range w.entries {
		diffs = append(diffs, e.diff)
	}
	sort.SliceStable(diffs, func(i, j int) bool {
		return diffs[i].Path < diffs[j].Path
	})
	return diffs
}

// diffPath locates a value in before and in after. The two differ below a list element that was
// matched at another index.
type diffPath struct {
	before, after string
}

func (p diffPath) key(k string) diffPath {
	if p.after == "" {
		return diffPath{k, k}
	}
	return diffPath{p.before + "." + k, p.after + "." + k}
}

func (p diffPath) index(before, after int) diffPath {
	return diffPath{fmt.Sprintf("%s[%d]", p.before, before), fmt.Sprintf("%s[%d]", p.after, after)}
}

// related reports whether rp is this path, an ancestor of it, or inside it.
func (p diffPath) related(rp string) bool {
	return isWithin(p.before, rp) || isWithin(p.after, rp) || isWithin(rp, p.before) || isWithin(rp, p.after)
}

func isWithin(path, parent string) bool {
	rest, ok := strings.CutPrefix(path, parent)
	return ok && (parent == "" || rest == "" || rest[0] == '.' || rest[0] == '[')
}

type walker struct {
	whole   bool // the resource itself is created or deleted: list every attribute
	entries []walkEntry
}

type walkEntry struct {
	path diffPath
	diff AttrDiff
}

func (w *walker) add(p diffPath, d AttrDiff) {
	d.Path = p.after
	w.entries = append(w.entries, walkEntry{p, d})
}

// markForcesReplacement flags the entries that a replace path refers to. Terraform compares lists
// by index, so the path may name an element that was only shifted here and has no entry; the change
// that shifted it is then elsewhere in the same list.
func (w *walker) markForcesReplacement(rp string) {
	for {
		found := false
		for i := range w.entries {
			if w.entries[i].path.related(rp) {
				w.entries[i].diff.ForcesReplacement = true
				found = true
			}
		}
		list := strings.LastIndexByte(rp, '[')
		if found || list <= 0 {
			return
		}
		rp = rp[:list]
	}
}

func (w *walker) walk(p diffPath, before, after, unknown, sensitive any) {
	if isTrueBool(unknown) {
		w.addUnknown(p, before, containsTrue(sensitive))
		return
	}

	// Maps (including create/delete where one side is nil, or computed-only after_unknown maps)
	bm, bIsMap := before.(map[string]any)
	am, aIsMap := after.(map[string]any)
	um, uIsMap := unknown.(map[string]any)
	if (bIsMap || before == nil) && (aIsMap || after == nil) && (bIsMap || aIsMap || uIsMap) {
		if reflect.DeepEqual(before, after) && !containsTrue(unknown) {
			return
		}
		for _, k := range unionKeys(bm, am, um) {
			w.walk(p.key(k), bm[k], am[k], um[k], metaKey(sensitive, k))
		}
		return
	}

	// Slices (including create/delete where one side is nil, or after_unknown slices)
	bs, bIsSlice := before.([]any)
	as, aIsSlice := after.([]any)
	us, uIsSlice := unknown.([]any)
	if (bIsSlice || before == nil) && (aIsSlice || after == nil) && (bIsSlice || aIsSlice || uIsSlice) {
		if reflect.DeepEqual(before, after) && !containsTrue(unknown) {
			return
		}
		if !w.whole {
			w.diffList(p, bs, as, us, sensitive)
			return
		}
		for i := range max(len(bs), len(as), len(us)) {
			w.walk(p.index(i, i), valueAt(bs, i), valueAt(as, i), valueAt(us, i), metaIndex(sensitive, i))
		}
		return
	}

	if reflect.DeepEqual(before, after) {
		// A masked block looks the same on both sides even if part of it is not known yet.
		if containsTrue(unknown) {
			w.addUnknown(p, before, sensitiveUnknown(unknown, sensitive))
		}
		return
	}

	// Sensitive sentinel short-circuit
	if isSensitiveVal(before) || isSensitiveVal(after) {
		w.add(p, AttrDiff{
			Action:    changeAction(before, after),
			Format:    "scalar",
			Before:    formatScalar(before),
			After:     formatScalar(after),
			Sensitive: true,
		})
		return
	}

	// String blob semantic diffing
	bStr, bIsStr := before.(string)
	aStr, aIsStr := after.(string)
	if (bIsStr || before == nil) && (aIsStr || after == nil) && (bIsStr || aIsStr) {
		if isBlob(bStr) || isBlob(aStr) {
			d := DiffBlob(bStr, aStr)
			d.Action = changeAction(before, after)
			w.add(p, d)
			return
		}
	}

	w.add(p, AttrDiff{
		Action: changeAction(before, after),
		Format: "scalar",
		Before: formatScalar(before),
		After:  formatScalar(after),
	})
}

// addUnknown reports a value that is only known after apply. What it replaces can no longer be
// compared, so the entry is sensitive if either side is.
func (w *walker) addUnknown(p diffPath, before any, sensitive bool) {
	d := AttrDiff{
		Action:    changeAction(before, KnownAfterApply),
		Format:    "scalar",
		After:     KnownAfterApply,
		Sensitive: sensitive || containsString(before, scrub.HasRedaction),
	}
	if before != nil {
		d.Before = formatScalar(before)
	}
	w.add(p, d)
}

func changeAction(before, after any) string {
	switch {
	case before == nil:
		return "add"
	case after == nil:
		return "remove"
	default:
		return "update"
	}
}

// DiffBlob auto-detects JSON, YAML, or HCL embedded inside string attributes,
// canonicalizes both sides to eliminate formatting/key-order noise, and produces
// a compact unified diff with minimal context.
func DiffBlob(before, after string) AttrDiff {
	totalB := countLines(before)
	totalA := countLines(after)

	format, normB, normA := canonicalizePair(before, after)
	if normB == normA && before != after {
		return AttrDiff{
			Format:           format,
			UnifiedDiff:      fmt.Sprintf("(formatting-only %s change; semantically identical)", format),
			TotalBeforeLines: totalB,
			TotalAfterLines:  totalA,
			FormattingOnly:   true,
		}
	}

	d := unifiedDiff(format, difflib.SplitLines(ensureTrailingNewline(normB)), difflib.SplitLines(ensureTrailingNewline(normA)))
	d.TotalBeforeLines, d.TotalAfterLines = totalB, totalA
	if format == "hcl" {
		d.UnifiedDiff = annotateHCLHunks(d.UnifiedDiff, normA, normB)
	}
	return d
}

// unifiedDiff compares lines that each end in a newline.
func unifiedDiff(format string, before, after []string) AttrDiff {
	// Writing to a string cannot fail.
	text, _ := difflib.GetUnifiedDiffString(difflib.UnifiedDiff{A: before, B: after, Context: 3})
	added, removed := countDiffLines(text)
	return AttrDiff{
		Format:           format,
		UnifiedDiff:      strings.TrimRight(text, "\n"),
		AddedLines:       added,
		RemovedLines:     removed,
		TotalBeforeLines: len(before),
		TotalAfterLines:  len(after),
	}
}

func canonicalizePair(before, after string) (string, string, string) {
	// 1. JSON (only objects/arrays so plain quoted strings or numbers aren't treated as JSON blobs)
	if nb, okB := canonicalJSON(before); okB {
		if na, okA := canonicalJSON(after); okA {
			return "json", nb, na
		}
	}

	// 2. HCL (try before YAML because HCL blocks can sometimes look loosely YAML-ish)
	if nb, okB := canonicalHCL(before); okB {
		if na, okA := canonicalHCL(after); okA {
			return "hcl", nb, na
		}
	}

	// 3. YAML (objects/arrays only)
	if nb, okB := canonicalYAML(before); okB {
		if na, okA := canonicalYAML(after); okA {
			return "yaml", nb, na
		}
	}

	return "text", before, after
}

func canonicalJSON(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "", true
	}
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return "", false
	}
	v, err := plan.DecodeJSON([]byte(trimmed))
	if err != nil {
		return "", false
	}
	out, err := marshalJSON(v, "  ")
	if err != nil {
		return "", false
	}
	return out + "\n", true
}

// marshalJSON encodes v for display: "<", ">" and "&" stay readable instead of becoming \u003e.
func marshalJSON(v any, indent string) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", indent)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

// maxHCLNesting is how many brackets may stand inside each other in a text that is parsed as HCL. The
// parser calls itself for each of them, and Go ends the whole program when the stack is full.
const maxHCLNesting = 500

func nestsTooDeep(s string) bool {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{', '[', '(':
			if depth++; depth > maxHCLNesting {
				return true
			}
		case '}', ']', ')':
			depth = max(depth-1, 0)
		}
	}
	return false
}

func canonicalHCL(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "", true
	}
	// Quick heuristic: HCL blobs have blocks `{` or `=` assignments.
	if !strings.Contains(trimmed, "{") && !strings.Contains(trimmed, "=") {
		return "", false
	}
	if nestsTooDeep(trimmed) {
		return "", false
	}
	file, diags := hclsyntax.ParseConfig([]byte(trimmed), "blob.hcl", hcl.Pos{Line: 1, Column: 1})
	if diags.HasErrors() || file == nil {
		return "", false
	}
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok || (len(body.Blocks) == 0 && len(body.Attributes) == 0) {
		return "", false
	}
	formatted := hclwrite.Format([]byte(trimmed))
	return strings.TrimRight(string(formatted), "\n") + "\n", true
}

func canonicalYAML(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "", true
	}
	// Avoid misclassifying plain prose or HCL as YAML.
	if !strings.Contains(trimmed, ":") {
		return "", false
	}

	docs, ok := scrub.ParseYAMLDocs(trimmed)
	if !ok {
		return "", false
	}

	parts := make([]string, 0, len(docs))
	for _, doc := range docs {
		var buf bytes.Buffer
		enc := yaml.NewEncoder(&buf)
		enc.SetIndent(2)
		if err := enc.Encode(doc); err != nil {
			_ = enc.Close()
			return "", false
		}
		if err := enc.Close(); err != nil {
			return "", false
		}
		parts = append(parts, buf.String())
	}

	if len(parts) == 1 {
		return parts[0], true
	}
	return strings.Join(parts, "---\n"), true
}

var hunkHeaderRe = regexp.MustCompile(`^@@ -(\d+(?:,\d+)?) \+(\d+(?:,\d+)?) @@(.*)$`)

// annotateHCLHunks attaches the enclosing HCL block path (e.g. `job "api" > group "web" > task "app" > config`)
// to each unified diff hunk header for immediate reviewer context.
func annotateHCLHunks(diffText, normAfter, normBefore string) string {
	afterScopeMap := buildHCLScopeMap(normAfter)
	beforeScopeMap := buildHCLScopeMap(normBefore)
	if len(afterScopeMap) == 0 && len(beforeScopeMap) == 0 {
		return diffText
	}

	lines := strings.Split(diffText, "\n")
	for i, line := range lines {
		m := hunkHeaderRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		var oldLine, newLine int
		_, _ = fmt.Sscanf(m[1], "%d", &oldLine)
		_, _ = fmt.Sscanf(m[2], "%d", &newLine)

		curOld, curNew := oldLine, newLine
		var firstAddLine, firstNonBlankAddLine int
		var firstDelLine, firstNonBlankDelLine int
		var hasAdd, hasNonBlankAdd, hasDel, hasNonBlankDel bool

		for j := i + 1; j < len(lines); j++ {
			hl := lines[j]
			if hunkHeaderRe.MatchString(hl) {
				break
			}
			if strings.HasPrefix(hl, "+") {
				if !hasAdd {
					firstAddLine = curNew
					hasAdd = true
				}
				if !hasNonBlankAdd && strings.TrimSpace(hl[1:]) != "" {
					firstNonBlankAddLine = curNew
					hasNonBlankAdd = true
					break
				}
				curNew++
			} else if strings.HasPrefix(hl, "-") {
				if !hasDel {
					firstDelLine = curOld
					hasDel = true
				}
				if !hasNonBlankDel && strings.TrimSpace(hl[1:]) != "" {
					firstNonBlankDelLine = curOld
					hasNonBlankDel = true
				}
				curOld++
			} else if strings.HasPrefix(hl, " ") {
				curOld++
				curNew++
			}
		}

		var scope string
		switch {
		case hasNonBlankAdd:
			scope = afterScopeMap[firstNonBlankAddLine]
		case hasAdd:
			scope = afterScopeMap[firstAddLine]
		case hasNonBlankDel:
			scope = beforeScopeMap[firstNonBlankDelLine]
		case hasDel:
			scope = beforeScopeMap[firstDelLine]
		default:
			scope = afterScopeMap[newLine]
			if scope == "" {
				scope = beforeScopeMap[oldLine]
			}
		}
		if scope != "" {
			lines[i] = fmt.Sprintf("@@ -%s +%s @@ %s", m[1], m[2], scope)
		}
	}
	return strings.Join(lines, "\n")
}

func buildHCLScopeMap(src string) map[int]string {
	if strings.TrimSpace(src) == "" || nestsTooDeep(src) {
		return nil
	}
	file, diags := hclsyntax.ParseConfig([]byte(src), "blob.hcl", hcl.Pos{Line: 1, Column: 1})
	if diags.HasErrors() || file == nil {
		return nil
	}
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return nil
	}
	scopes := make(map[int]string)
	var walk func(b *hclsyntax.Body, prefix string)
	walk = func(b *hclsyntax.Body, prefix string) {
		for _, blk := range b.Blocks {
			label := formatHCLBlockHeader(blk)
			scope := label
			if prefix != "" {
				scope = prefix + " > " + label
			}
			r := blk.Range()
			for line := r.Start.Line; line <= r.End.Line; line++ {
				scopes[line] = scope
			}
			if blk.Body != nil {
				walk(blk.Body, scope)
			}
		}
	}
	walk(body, "")
	return scopes
}

func formatHCLBlockHeader(b *hclsyntax.Block) string {
	if len(b.Labels) == 0 {
		return b.Type
	}
	var sb strings.Builder
	sb.WriteString(b.Type)
	for _, lbl := range b.Labels {
		sb.WriteByte(' ')
		fmt.Fprintf(&sb, "%q", lbl)
	}
	return sb.String()
}

func isBlob(s string) bool {
	if len(s) > 120 || strings.Contains(s, "\n") {
		return true
	}
	trimmed := strings.TrimSpace(s)
	if (strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}")) ||
		(strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")) {
		return json.Valid([]byte(trimmed))
	}
	return false
}

func isSensitiveVal(v any) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	if s == scrub.SensitiveSentinel || s == scrub.SensitiveChangedSentinel {
		return true
	}
	return strings.HasPrefix(s, "[REDACTED:") && strings.HasSuffix(s, "]") && strings.IndexByte(s, ']') == len(s)-1
}

func formatScalar(v any) string {
	if v == nil {
		return "null"
	}
	switch x := v.(type) {
	case string:
		return x
	default:
		text, err := marshalJSON(x, "")
		if err != nil {
			return fmt.Sprintf("%v", v)
		}
		return text
	}
}

func countLines(s string) int {
	if s == "" {
		return 0
	}
	return strings.Count(strings.TrimRight(s, "\n"), "\n") + 1
}

func countDiffLines(diff string) (added, removed int) {
	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			added++
		} else if strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---") {
			removed++
		}
	}
	return added, removed
}

func ensureTrailingNewline(s string) string {
	if s == "" || strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}

func isTrueBool(v any) bool {
	b, ok := v.(bool)
	return ok && b
}

// containsTrue reports whether after_unknown or after_sensitive metadata marks anything.
func containsTrue(meta any) bool {
	switch x := meta.(type) {
	case bool:
		return x
	case map[string]any:
		for _, cv := range x {
			if containsTrue(cv) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(x, containsTrue)
	}
	return false
}

// metaKey and metaIndex return the metadata of one child. A bare true covers the whole subtree.
func metaKey(meta any, k string) any {
	if m, ok := meta.(map[string]any); ok {
		return m[k]
	}
	return isTrueBool(meta)
}

func metaIndex(meta any, i int) any {
	if m, ok := meta.([]any); ok {
		return valueAt(m, i)
	}
	return isTrueBool(meta)
}

func valueAt(list []any, i int) any {
	if i < len(list) {
		return list[i]
	}
	return nil
}

// sensitiveUnknown reports whether any part marked unknown is marked sensitive as well.
func sensitiveUnknown(unknown, sensitive any) bool {
	switch u := unknown.(type) {
	case bool:
		return u && containsTrue(sensitive)
	case map[string]any:
		for k, cu := range u {
			if sensitiveUnknown(cu, metaKey(sensitive, k)) {
				return true
			}
		}
	case []any:
		for i, cu := range u {
			if sensitiveUnknown(cu, metaIndex(sensitive, i)) {
				return true
			}
		}
	}
	return false
}

// withUnknown returns v with "(known after apply)" in place of every part marked unknown.
func withUnknown(v, unknown any) any {
	if !containsTrue(unknown) {
		return v
	}
	switch u := unknown.(type) {
	case map[string]any:
		m, ok := v.(map[string]any)
		if !ok && v != nil {
			return v
		}
		out := make(map[string]any, len(m)+len(u))
		maps.Copy(out, m)
		for k, cu := range u {
			if containsTrue(cu) {
				out[k] = withUnknown(m[k], cu)
			}
		}
		return out
	case []any:
		l, ok := v.([]any)
		if !ok && v != nil {
			return v
		}
		out := make([]any, max(len(l), len(u)))
		for i := range out {
			out[i] = withUnknown(valueAt(l, i), valueAt(u, i))
		}
		return out
	}
	return KnownAfterApply
}

func isContainer(v any) bool {
	switch v.(type) {
	case map[string]any, []any:
		return true
	default:
		return false
	}
}

// containsString reports whether match accepts any string value in v.
func containsString(v any, match func(string) bool) bool {
	switch x := v.(type) {
	case string:
		return match(x)
	case map[string]any:
		for _, cv := range x {
			if containsString(cv, match) {
				return true
			}
		}
	case []any:
		for _, cv := range x {
			if containsString(cv, match) {
				return true
			}
		}
	}
	return false
}

func unionKeys(maps ...map[string]any) []string {
	total := 0
	for _, m := range maps {
		total += len(m)
	}
	seen := make(map[string]struct{}, total)
	for _, m := range maps {
		for k := range m {
			seen[k] = struct{}{}
		}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
