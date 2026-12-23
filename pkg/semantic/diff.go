package semantic

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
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

// AttrDiff represents a single changed attribute on a resource.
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

// DiffChange extracts only changed attributes from a scrubbed Change,
// using semantic JSON/YAML/HCL diffing for multi-line or large string blobs.
func DiffChange(ch plan.Change) []AttrDiff {
	var diffs []AttrDiff
	walkDiff("", ch.Before, ch.After, ch.AfterUnknown, &diffs)
	if len(ch.ReplacePaths) > 0 {
		replacePaths := make([]string, 0, len(ch.ReplacePaths))
		for _, rp := range ch.ReplacePaths {
			if formatted := formatReplacePath(rp); formatted != "" {
				replacePaths = append(replacePaths, formatted)
			}
		}
		for i := range diffs {
			if matchesReplacePath(diffs[i].Path, replacePaths) {
				diffs[i].ForcesReplacement = true
			}
		}
	}
	sort.Slice(diffs, func(i, j int) bool {
		return diffs[i].Path < diffs[j].Path
	})
	return diffs
}

func formatReplacePath(parts []any) string {
	var b strings.Builder
	for _, part := range parts {
		switch p := part.(type) {
		case string:
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(p)
		case int:
			fmt.Fprintf(&b, "[%d]", p)
		case int64:
			fmt.Fprintf(&b, "[%d]", p)
		case float64:
			fmt.Fprintf(&b, "[%d]", int64(p))
		default:
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			fmt.Fprintf(&b, "%v", p)
		}
	}
	return b.String()
}

func matchesReplacePath(path string, replacePaths []string) bool {
	for _, rp := range replacePaths {
		if rp == "" {
			continue
		}
		if path == rp || strings.HasPrefix(path, rp+".") || strings.HasPrefix(path, rp+"[") {
			return true
		}
	}
	return false
}

func walkDiff(path string, before, after, unknown any, out *[]AttrDiff) {
	if isTrueBool(unknown) {
		bStr := formatScalar(before)
		if before == nil {
			*out = append(*out, AttrDiff{
				Path:   path,
				Action: "add",
				Format: "scalar",
				After:  "(known after apply)",
			})
		} else {
			*out = append(*out, AttrDiff{
				Path:   path,
				Action: "update",
				Format: "scalar",
				Before: bStr,
				After:  "(known after apply)",
			})
		}
		return
	}

	// Maps (including create/delete where one side is nil, or computed-only after_unknown maps)
	bm, bIsMap := before.(map[string]any)
	am, aIsMap := after.(map[string]any)
	um, uIsMap := unknown.(map[string]any)
	if (bIsMap || before == nil) && (aIsMap || after == nil) && (bIsMap || aIsMap || uIsMap) {
		if reflect.DeepEqual(before, after) && !hasUnknown(unknown) {
			return
		}
		keys := unionKeys(bm, am, um)
		for _, k := range keys {
			var bv, av, uv any
			if bIsMap {
				bv = bm[k]
			}
			if aIsMap {
				av = am[k]
			}
			if uIsMap {
				uv = um[k]
			}
			child := k
			if path != "" {
				child = path + "." + k
			}
			walkDiff(child, bv, av, uv, out)
		}
		return
	}

	// Slices (including create/delete where one side is nil, or after_unknown slices)
	bs, bIsSlice := before.([]any)
	as, aIsSlice := after.([]any)
	us, uIsSlice := unknown.([]any)
	if (bIsSlice || before == nil) && (aIsSlice || after == nil) && (bIsSlice || aIsSlice || uIsSlice) {
		if reflect.DeepEqual(before, after) && !hasUnknown(unknown) {
			return
		}
		maxLen := max(len(bs), len(as), len(us))
		for i := 0; i < maxLen; i++ {
			var bv, av, uv any
			if i < len(bs) {
				bv = bs[i]
			}
			if i < len(as) {
				av = as[i]
			}
			if i < len(us) {
				uv = us[i]
			}
			walkDiff(fmt.Sprintf("%s[%d]", path, i), bv, av, uv, out)
		}
		return
	}

	if reflect.DeepEqual(before, after) {
		return
	}

	// Sensitive sentinel short-circuit
	if isSensitiveVal(before) || isSensitiveVal(after) {
		act := "update"
		if before == nil {
			act = "add"
		} else if after == nil {
			act = "remove"
		}
		*out = append(*out, AttrDiff{
			Path:      path,
			Action:    act,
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
			d.Path = path
			if before == nil {
				d.Action = "add"
			} else if after == nil {
				d.Action = "remove"
			} else {
				d.Action = "update"
			}
			*out = append(*out, d)
			return
		}
	}

	act := "update"
	if before == nil {
		act = "add"
	} else if after == nil {
		act = "remove"
	}
	*out = append(*out, AttrDiff{
		Path:   path,
		Action: act,
		Format: "scalar",
		Before: formatScalar(before),
		After:  formatScalar(after),
	})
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

	rawDiff, err := difflib.GetUnifiedDiffString(difflib.UnifiedDiff{
		A:       difflib.SplitLines(ensureTrailingNewline(normB)),
		B:       difflib.SplitLines(ensureTrailingNewline(normA)),
		Context: 3,
	})
	if err != nil {
		rawDiff = fmt.Sprintf("- %s\n+ %s", normB, normA)
	}

	if format == "hcl" {
		rawDiff = annotateHCLHunks(rawDiff, normA, normB)
	}

	added, removed := countDiffLines(rawDiff)
	return AttrDiff{
		Format:           format,
		UnifiedDiff:      strings.TrimRight(rawDiff, "\n"),
		AddedLines:       added,
		RemovedLines:     removed,
		TotalBeforeLines: totalB,
		TotalAfterLines:  totalA,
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
	var v any
	if err := json.Unmarshal([]byte(trimmed), &v); err != nil {
		return "", false
	}
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", false
	}
	return string(out) + "\n", true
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

	dec := yaml.NewDecoder(strings.NewReader(trimmed))
	var docs []any
	for {
		var v any
		err := dec.Decode(&v)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", false
		}
		if v == nil {
			continue
		}
		switch v.(type) {
		case map[string]any, []any:
			docs = append(docs, v)
		default:
			return "", false
		}
	}
	if len(docs) == 0 {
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
	if strings.TrimSpace(src) == "" {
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
		b, err := json.Marshal(x)
		if err != nil {
			return fmt.Sprintf("%v", v)
		}
		return string(b)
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

func hasUnknown(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case map[string]any:
		for _, cv := range x {
			if hasUnknown(cv) {
				return true
			}
		}
	case []any:
		for _, cv := range x {
			if hasUnknown(cv) {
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
