package render

import (
	"fmt"
	"strings"

	"github.com/lutine-dev/lutine/pkg/bundle"
	"github.com/lutine-dev/lutine/pkg/risk"
	"github.com/lutine-dev/lutine/pkg/semantic"
)

const (
	AtlantisStartMarker = "<!-- LUTINE_START -->"
	AtlantisEndMarker   = "<!-- LUTINE_END -->"
	DefaultMaxBytes     = 55000 // safely under GitHub's 65,536-byte comment limit
)

// MarkdownOptions customizes PR comment rendering.
type MarkdownOptions struct {
	MaxBytes        int
	ViewURL         string
	AtlantisMarkers bool
}

// RenderMarkdown produces a high-signal, single-comment GitHub/GitLab Markdown summary.
func RenderMarkdown(b *bundle.Bundle, opts MarkdownOptions) string {
	out := renderMarkdown(b, opts)
	if !opts.AtlantisMarkers {
		return neutralizeMarkers(out)
	}
	// Only the outer markers are ours. Any other came from a plan value and could make
	// a consumer that splits on markers cut the review short.
	body := strings.TrimSuffix(strings.TrimPrefix(out, AtlantisStartMarker+"\n"), AtlantisEndMarker+"\n")
	return AtlantisStartMarker + "\n" + neutralizeMarkers(body) + AtlantisEndMarker + "\n"
}

// neutralizeMarkers breaks Lutine's HTML comment markers without changing the length of
// s, so the byte budget still holds.
func neutralizeMarkers(s string) string {
	return strings.ReplaceAll(s, "<!-- LUTINE_", "<!-- LUTINE-")
}

func renderMarkdown(b *bundle.Bundle, opts MarkdownOptions) string {
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}

	endMarker := ""
	if opts.AtlantisMarkers {
		endMarker = AtlantisEndMarker + "\n"
	}

	var sb strings.Builder
	if opts.AtlantisMarkers {
		sb.WriteString(AtlantisStartMarker + "\n")
	}

	// Header + Risk badge
	maxRisk := b.Summary.MaxRisk
	if maxRisk == "" {
		maxRisk = risk.Low
	}
	sb.WriteString(fmt.Sprintf("### %s Plan Review — `%s` risk\n\n", riskBadge(maxRisk), strings.ToUpper(maxRisk)))

	driftCount := b.Summary.Drift
	if driftCount == 0 && len(b.DriftGroups) > 0 {
		for _, g := range b.DriftGroups {
			driftCount += len(g.Members)
		}
		if driftCount == 0 {
			driftCount = len(b.DriftGroups)
		}
	}
	outputsCount := b.Summary.OutputsChanged
	if outputsCount == 0 && len(b.OutputChanges) > 0 {
		outputsCount = len(b.OutputChanges)
	}

	// Summary bar (add Drift / Outputs columns dynamically when non-zero)
	headers := []string{"Projects Changed", "Add", "Change", "Replace", "Destroy"}
	values := []string{
		fmt.Sprintf("%d / %d", b.Summary.ProjectsChanged, b.Summary.ProjectsTotal),
		fmt.Sprintf("+%d", b.Summary.Add),
		fmt.Sprintf("~%d", b.Summary.Change),
		fmt.Sprintf("±%d", b.Summary.Replace),
		fmt.Sprintf("-%d", b.Summary.Destroy),
	}
	if driftCount > 0 {
		headers = append(headers, "Drift")
		values = append(values, fmt.Sprintf("%d", driftCount))
	}
	if outputsCount > 0 {
		headers = append(headers, "Outputs")
		values = append(values, fmt.Sprintf("%d", outputsCount))
	}
	if b.Summary.DeferredChanges > 0 {
		headers = append(headers, "Deferred")
		values = append(values, fmt.Sprintf("%d", b.Summary.DeferredChanges))
	}
	headers = append(headers, "Sensitive Changes", "Redactions")
	values = append(values,
		fmt.Sprintf("%d", b.Summary.SensitiveChanges),
		fmt.Sprintf("%d", b.Summary.SecondaryRedactions),
	)

	aligns := make([]string, len(headers))
	for i := range aligns {
		aligns[i] = "---:"
	}
	sb.WriteString("| " + strings.Join(headers, " | ") + " |\n")
	sb.WriteString("|" + strings.Join(aligns, "|") + "|\n")
	sb.WriteString("| " + strings.Join(values, " | ") + " |\n\n")

	// Metadata bar
	var metaParts []string
	if b.PlanHash != "" {
		metaParts = append(metaParts, fmt.Sprintf("Plan hash: `%s`", shortHash(b.PlanHash)))
	}
	if b.Summary.RawBytes > 0 {
		pct := 0.0
		if b.Summary.RawBytes > b.Summary.CompactBytes {
			pct = float64(b.Summary.RawBytes-b.Summary.CompactBytes) / float64(b.Summary.RawBytes) * 100
		}
		metaParts = append(metaParts, fmt.Sprintf("Compressed %s → %s (%.0f%% smaller)",
			formatBytes(b.Summary.RawBytes), formatBytes(b.Summary.CompactBytes), pct))
	}
	if driftCount > 0 {
		metaParts = append(metaParts, fmt.Sprintf("Drift: %d", driftCount))
	}
	if outputsCount > 0 {
		metaParts = append(metaParts, fmt.Sprintf("Outputs: %d", outputsCount))
	}
	if b.Summary.Incomplete {
		if b.Summary.DeferredChanges > 0 {
			metaParts = append(metaParts, fmt.Sprintf("⚠️ **Incomplete plan** (%d deferred)", b.Summary.DeferredChanges))
		} else {
			metaParts = append(metaParts, "⚠️ **Incomplete plan**")
		}
	}
	if opts.ViewURL != "" {
		metaParts = append(metaParts, fmt.Sprintf("**[Open full interactive diff](%s)**", opts.ViewURL))
	}
	if len(metaParts) > 0 {
		sb.WriteString(strings.Join(metaParts, " · ") + "\n\n")
	}

	// Risk findings callout
	if len(b.RiskFindings) > 0 {
		sb.WriteString("#### Risk Findings\n")
		for _, rf := range b.RiskFindings {
			sb.WriteString(fmt.Sprintf("- %s **`%s`**: %s\n", riskBadge(rf.Severity), rf.RuleID, rf.Message))
		}
		sb.WriteString("\n")
	}

	if len(b.DiffGroups) == 0 && len(b.DriftGroups) == 0 && len(b.OutputChanges) == 0 {
		if b.Summary.Incomplete {
			sb.WriteString("_Plan is incomplete (deferred or partial changes reported); full impact cannot be verified._\n")
		} else {
			sb.WriteString("_No infrastructure changes detected._\n")
		}
		sb.WriteString(endMarker)
		return sb.String()
	}

	// Planned resource changes
	if len(b.DiffGroups) == 0 {
		switch {
		case len(b.DriftGroups) > 0 && len(b.OutputChanges) > 0:
			sb.WriteString("_No planned resource changes; resource drift and output changes detected below._\n\n")
		case len(b.DriftGroups) > 0:
			sb.WriteString("_No planned resource changes; resource drift detected below._\n\n")
		default:
			sb.WriteString("_No planned resource changes; output changes detected below._\n\n")
		}
	} else {
		sb.WriteString(fmt.Sprintf("#### Grouped Changes (%d unique diff group(s))\n\n", len(b.DiffGroups)))
		renderGroupListMarkdown(&sb, b.DiffGroups, "lower-risk diff group(s)", maxBytes, len(endMarker), opts.ViewURL)
	}

	// Detected Drift section
	if len(b.DriftGroups) > 0 {
		sectionHeader := fmt.Sprintf("#### Detected Drift (%d group(s))\n\n", len(b.DriftGroups))
		minReserve := len(endMarker)
		if sb.Len()+len(sectionHeader)+minReserve < maxBytes {
			sb.WriteString(sectionHeader)
			renderGroupListMarkdown(&sb, b.DriftGroups, "drift group(s)", maxBytes, len(endMarker), opts.ViewURL)
		} else {
			footer := omittedFooter(len(b.DriftGroups), "drift group(s)", opts.ViewURL)
			if sb.Len()+len(footer)+len(endMarker) <= maxBytes {
				sb.WriteString(footer)
			}
		}
	}

	// Output Changes section
	if len(b.OutputChanges) > 0 {
		renderOutputChangesMarkdown(&sb, b.OutputChanges, maxBytes, len(endMarker), opts.ViewURL)
	}

	sb.WriteString(endMarker)
	return sb.String()
}

func renderGroupListMarkdown(sb *strings.Builder, groups []bundle.DiffGroup, omittedKind string, maxBytes, endMarkerBytes int, viewURL string) {
	maxFooterBytes := max(300, len(omittedFooter(len(groups), omittedKind, viewURL))+endMarkerBytes)
	omitted := 0

	for idx, g := range groups {
		reserve := endMarkerBytes
		if idx+1 < len(groups) {
			reserve = maxFooterBytes
		}
		remaining := maxBytes - sb.Len() - reserve
		section := renderGroupMarkdown(idx+1, g)
		if len(section) <= remaining {
			sb.WriteString(section)
			continue
		}

		// Graceful truncation: never blank out group #1, and truncate later groups when >= 600 bytes remain.
		if (idx == 0 || remaining >= 600) && remaining > 0 {
			truncated := renderGroupMarkdownWithBudget(idx+1, g, remaining)
			if len(truncated) <= remaining {
				sb.WriteString(truncated)
				omitted = len(groups) - (idx + 1)
				break
			}
		}

		omitted = len(groups) - idx
		break
	}

	if omitted > 0 {
		footer := omittedFooter(omitted, omittedKind, viewURL)
		if sb.Len()+len(footer)+endMarkerBytes <= maxBytes {
			sb.WriteString(footer)
		}
	}
}

func renderOutputChangesMarkdown(sb *strings.Builder, outputs []bundle.OutputChange, maxBytes, endMarkerBytes int, viewURL string) {
	sectionHeader := fmt.Sprintf("#### Output Changes (%d)\n\n", len(outputs))
	maxFooterBytes := len(omittedFooter(len(outputs), "output change(s)", viewURL))

	if sb.Len()+len(sectionHeader)+endMarkerBytes >= maxBytes {
		footer := omittedFooter(len(outputs), "output change(s)", viewURL)
		if sb.Len()+len(footer)+endMarkerBytes <= maxBytes {
			sb.WriteString(footer)
		}
		return
	}

	sb.WriteString(sectionHeader)
	omitted := 0
	for idx, oc := range outputs {
		reserve := endMarkerBytes
		if idx+1 < len(outputs) {
			reserve += maxFooterBytes
		}
		remaining := maxBytes - sb.Len() - reserve
		item := renderOutputChangeItem(oc)
		if len(item) <= remaining {
			sb.WriteString(item)
			continue
		}
		// Try budget-truncated output diff if it has a UnifiedDiff and is first or plenty of budget remains.
		if oc.Diff.UnifiedDiff != "" && (idx == 0 || remaining >= 400) && remaining > 0 {
			if trunc, ok := renderOutputChangeItemWithBudget(oc, remaining); ok && len(trunc) <= remaining {
				sb.WriteString(trunc)
				omitted = len(outputs) - (idx + 1)
				break
			}
		}
		omitted = len(outputs) - idx
		break
	}
	sb.WriteString("\n")
	if omitted > 0 {
		footer := omittedFooter(omitted, "output change(s)", viewURL)
		if sb.Len()+len(footer)+endMarkerBytes <= maxBytes {
			sb.WriteString(footer)
		}
	}
}

func renderOutputChangeItem(oc bundle.OutputChange) string {
	target := oc.Name
	if oc.Project != "" {
		target = oc.Project + ":" + oc.Name
	}
	sensTag := ""
	if oc.Sensitive || oc.Diff.Sensitive {
		sensTag = " _(sensitive)_"
	}
	if oc.Diff.UnifiedDiff != "" {
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("- %s (%s)%s _(%s: +%d/-%d of %d lines)_\n",
			wrapInlineCode(target, 0), oc.Action, sensTag,
			oc.Diff.Format, oc.Diff.AddedLines, oc.Diff.RemovedLines,
			max(oc.Diff.TotalBeforeLines, oc.Diff.TotalAfterLines)))
		fence := codeFence(oc.Diff.UnifiedDiff)
		sb.WriteString(fence + "diff\n")
		sb.WriteString(oc.Diff.UnifiedDiff)
		if !strings.HasSuffix(oc.Diff.UnifiedDiff, "\n") {
			sb.WriteByte('\n')
		}
		sb.WriteString(fence + "\n")
		return sb.String()
	}
	beforeStr, afterStr := formatScalarTransition(oc.Diff)
	return fmt.Sprintf("- %s (%s)%s: %s → %s\n", wrapInlineCode(target, 0), oc.Action, sensTag, beforeStr, afterStr)
}

func renderOutputChangeItemWithBudget(oc bundle.OutputChange, budget int) (string, bool) {
	target := oc.Name
	if oc.Project != "" {
		target = oc.Project + ":" + oc.Name
	}
	sensTag := ""
	if oc.Sensitive || oc.Diff.Sensitive {
		sensTag = " _(sensitive)_"
	}
	heading := fmt.Sprintf("- %s (%s)%s _(%s: +%d/-%d of %d lines)_\n",
		wrapInlineCode(target, 0), oc.Action, sensTag,
		oc.Diff.Format, oc.Diff.AddedLines, oc.Diff.RemovedLines,
		max(oc.Diff.TotalBeforeLines, oc.Diff.TotalAfterLines))
	return renderFencedDiffWithBudget(heading, oc.Diff.UnifiedDiff, budget)
}

func omittedFooter(omitted int, kind, viewURL string) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("\n> **%d additional %s omitted** to stay within GitHub's single-comment limit.", omitted, kind))
	if viewURL != "" {
		sb.WriteString(fmt.Sprintf(" [View all groups](%s).", viewURL))
	}
	sb.WriteString("\n")
	return sb.String()
}

const detailsCloseTag = "\n</details>\n\n"

func formatGroupAction(g bundle.DiffGroup) string {
	if (g.Action == "replace" || g.Action == "unsupported") && len(g.Actions) > 0 {
		return g.Action + ": " + strings.Join(g.Actions, " → ")
	}
	return g.Action
}

func renderGroupHeaderMarkdown(num int, g bundle.DiffGroup) string {
	var sb strings.Builder
	open := ""
	if risk.Rank(g.Risk) >= risk.Rank(risk.High) || g.Action == "delete" || g.Action == "replace" || g.Action == "unsupported" {
		open = " open"
	}

	title := fmt.Sprintf("%s **%d. %s (%s)** — %d resource(s)",
		riskBadge(g.Risk), num, wrapInlineCode(g.ResourceType, 0), formatGroupAction(g), len(g.Members))
	if g.Parameterized {
		title += " _(parameterized)_"
	}
	if g.FormattingOnly {
		title += " _(formatting-only)_"
	}

	sb.WriteString(fmt.Sprintf("<details%s>\n<summary>%s</summary>\n\n", open, title))

	if len(g.RiskReasons) > 0 {
		sb.WriteString("Risk: " + strings.Join(g.RiskReasons, "; ") + "\n\n")
	}

	if len(g.ReplacePaths) > 0 {
		paths := make([]string, 0, len(g.ReplacePaths))
		for _, p := range g.ReplacePaths {
			paths = append(paths, wrapInlineCode(p, 0))
		}
		sb.WriteString("**Forces replacement:** " + strings.Join(paths, ", ") + "\n\n")
	}

	// Targets list (compact)
	sb.WriteString("**Affected targets:** ")
	maxTargets := 8
	shown := make([]string, 0, min(len(g.Members), maxTargets))
	for i, m := range g.Members {
		if i >= maxTargets {
			break
		}
		shown = append(shown, wrapInlineCode(m.Project+":"+m.Address, 0))
	}
	sb.WriteString(strings.Join(shown, ", "))
	if len(g.Members) > maxTargets {
		sb.WriteString(fmt.Sprintf(" _(+%d more)_", len(g.Members)-maxTargets))
	}
	sb.WriteString("\n\n")
	return sb.String()
}

func renderGroupMarkdown(num int, g bundle.DiffGroup) string {
	var sb strings.Builder
	sb.WriteString(renderGroupHeaderMarkdown(num, g))
	for _, d := range g.AttrDiffs {
		sb.WriteString(renderAttrDiffMarkdown(d))
	}
	sb.WriteString(detailsCloseTag)
	return sb.String()
}

func renderGroupMarkdownWithBudget(num int, g bundle.DiffGroup, budget int) string {
	header := renderGroupHeaderMarkdown(num, g)
	if len(header)+len(detailsCloseTag) > budget {
		// Fall back to minimal details/summary wrapper so group #1 is never blanked out.
		open := ""
		if risk.Rank(g.Risk) >= risk.Rank(risk.High) || g.Action == "delete" || g.Action == "replace" || g.Action == "unsupported" {
			open = " open"
		}
		title := fmt.Sprintf("%s **%d. %s (%s)** — %d resource(s)",
			riskBadge(g.Risk), num, wrapInlineCode(g.ResourceType, 0), formatGroupAction(g), len(g.Members))
		prefix := fmt.Sprintf("<details%s>\n<summary>", open)
		suffix := "</summary>\n\n... (truncated)\n" + detailsCloseTag
		avail := budget - len(prefix) - len(suffix)
		if avail <= 0 {
			return truncateBytesUTF8(prefix+title+suffix, budget)
		}
		return prefix + truncateBytesUTF8(title, avail) + suffix
	}

	var sb strings.Builder
	sb.WriteString(header)

	for i, d := range g.AttrDiffs {
		remainingAfter := len(g.AttrDiffs) - (i + 1)
		moreNote := ""
		if remainingAfter > 0 {
			moreNote = fmt.Sprintf("\n_… %d additional attribute diff(s) truncated._\n", remainingAfter)
		}

		full := renderAttrDiffMarkdown(d)
		if sb.Len()+len(full)+len(moreNote)+len(detailsCloseTag) <= budget {
			sb.WriteString(full)
			continue
		}

		attrBudget := budget - sb.Len() - len(moreNote) - len(detailsCloseTag)
		if d.UnifiedDiff != "" && attrBudget > 0 {
			if trunc, ok := renderUnifiedDiffAttrWithBudget(d, attrBudget); ok {
				sb.WriteString(trunc)
				if remainingAfter > 0 {
					sb.WriteString(moreNote)
				}
				break
			}
		}

		unrendered := len(g.AttrDiffs) - i
		note := fmt.Sprintf("\n_… %d attribute diff(s) truncated._\n", unrendered)
		if sb.Len()+len(note)+len(detailsCloseTag) <= budget {
			sb.WriteString(note)
		}
		break
	}

	sb.WriteString(detailsCloseTag)
	return sb.String()
}

func renderAttrDiffMarkdown(d semantic.AttrDiff) string {
	replTag := ""
	if d.ForcesReplacement {
		replTag = " **(forces replacement)**"
	}
	if d.UnifiedDiff != "" {
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("%s _(%s: +%d/-%d of %d lines)_%s\n",
			wrapInlineCode(d.Path, 0), d.Format, d.AddedLines, d.RemovedLines,
			max(d.TotalBeforeLines, d.TotalAfterLines), replTag))
		fence := codeFence(d.UnifiedDiff)
		sb.WriteString(fence + "diff\n")
		sb.WriteString(d.UnifiedDiff)
		if !strings.HasSuffix(d.UnifiedDiff, "\n") {
			sb.WriteByte('\n')
		}
		sb.WriteString(fence + "\n")
		return sb.String()
	}
	beforeStr, afterStr := formatScalarTransition(d)
	return fmt.Sprintf("- %s: %s → %s%s\n", wrapInlineCode(d.Path, 0), beforeStr, afterStr, replTag)
}

func renderUnifiedDiffAttrWithBudget(d semantic.AttrDiff, budget int) (string, bool) {
	replTag := ""
	if d.ForcesReplacement {
		replTag = " **(forces replacement)**"
	}
	heading := fmt.Sprintf("%s _(%s: +%d/-%d of %d lines)_%s\n",
		wrapInlineCode(d.Path, 0), d.Format, d.AddedLines, d.RemovedLines,
		max(d.TotalBeforeLines, d.TotalAfterLines), replTag)
	return renderFencedDiffWithBudget(heading, d.UnifiedDiff, budget)
}

func renderFencedDiffWithBudget(heading, unifiedDiff string, budget int) (string, bool) {
	fence := codeFence(unifiedDiff)
	openFence := fence + "diff\n"
	closeFence := fence + "\n"

	trimmed := strings.TrimRight(unifiedDiff, "\n")
	lines := strings.Split(trimmed, "\n")
	maxTruncNoteLen := len(fmt.Sprintf("... (truncated %d lines)\n", len(lines)))

	overhead := len(heading) + len(openFence) + len(closeFence) + maxTruncNoteLen
	lineBudget := budget - overhead
	if lineBudget < 20 {
		return "", false
	}

	var body strings.Builder
	kept := 0
	for _, line := range lines {
		if body.Len()+len(line)+1 > lineBudget {
			break
		}
		body.WriteString(line)
		body.WriteByte('\n')
		kept++
	}

	truncatedLines := len(lines) - kept
	if kept == 0 && len(lines) > 0 {
		body.WriteString(truncateBytesUTF8(lines[0], lineBudget-1))
		body.WriteByte('\n')
		truncatedLines = len(lines)
	}
	if truncatedLines > 0 {
		if truncatedLines == 1 {
			body.WriteString("... (truncated 1 line)\n")
		} else {
			body.WriteString(fmt.Sprintf("... (truncated %d lines)\n", truncatedLines))
		}
	}

	return heading + openFence + body.String() + closeFence, true
}

func formatScalarTransition(d semantic.AttrDiff) (string, string) {
	beforeStr := inlineCode(d.Before)
	afterStr := inlineCode(d.After)
	if d.Action == "add" && d.Before == "" {
		beforeStr = "_(none)_"
	}
	if d.Action == "remove" && d.After == "" {
		afterStr = "_(removed)_"
	}
	return beforeStr, afterStr
}

func riskBadge(level string) string {
	switch level {
	case risk.Critical:
		return "🔴"
	case risk.High:
		return "🟠"
	case risk.Medium:
		return "🟡"
	default:
		return "🟢"
	}
}

func shortHash(h string) string {
	h = strings.TrimPrefix(h, "sha256:")
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func formatBytes(n int) string {
	switch {
	case n >= 1024*1024:
		return fmt.Sprintf("%.1f MB", float64(n)/(1024*1024))
	case n >= 1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	default:
		return fmt.Sprintf("%d B", n)
	}
}

// codeFence returns a backtick fence strictly longer than any consecutive backtick
// run in content, with a minimum length of 3.
func codeFence(content string) string {
	n := longestBacktickRun(content) + 1
	if n < 3 {
		n = 3
	}
	return strings.Repeat("`", n)
}

func longestBacktickRun(s string) int {
	longest := 0
	cur := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			cur++
			if cur > longest {
				longest = cur
			}
		} else {
			cur = 0
		}
	}
	return longest
}

// inlineCode normalizes newlines, truncates by rune count (80 runes), and wraps s
// in a CommonMark-safe backtick code span.
func inlineCode(s string) string {
	return wrapInlineCode(s, 80)
}

func wrapInlineCode(s string, maxRunes int) string {
	s = strings.ReplaceAll(s, "\r\n", " ↵ ")
	s = strings.ReplaceAll(s, "\n", " ↵ ")
	s = strings.ReplaceAll(s, "\r", " ↵ ")
	if maxRunes > 0 {
		s = truncate(s, maxRunes)
	}
	if s == "" {
		return "``"
	}
	fence := strings.Repeat("`", longestBacktickRun(s)+1)
	needsPad := strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") ||
		((strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ")) && strings.Trim(s, " ") != "")
	if needsPad {
		return fence + " " + s + " " + fence
	}
	return fence + s + fence
}

// truncate slices s by Unicode rune count so multi-byte UTF-8 characters are never split.
func truncate(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	if maxLen == 1 {
		return "…"
	}
	return string(runes[:maxLen-1]) + "…"
}

func truncateBytesUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	const ellipsis = "…"
	if maxBytes <= len(ellipsis) {
		end := 0
		for i := range s {
			if i > maxBytes {
				break
			}
			end = i
		}
		return s[:end]
	}
	limit := maxBytes - len(ellipsis)
	end := 0
	for i := range s {
		if i > limit {
			break
		}
		end = i
	}
	return s[:end] + ellipsis
}
