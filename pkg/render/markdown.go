package render

import (
	"fmt"
	"html"
	"regexp"
	"slices"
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
	// MaxBytes is a hard ceiling on the whole output, markers included. Zero or less means
	// DefaultMaxBytes. As space runs out, the last entries of each section give way to a note
	// saying how many were left out, then the summary table goes, then the notes. The title
	// with the risk level goes last: if it and the Atlantis markers do not both fit, the
	// markers are left out, and if it does not fit alone, the output is just the risk level,
	// cut to MaxBytes.
	MaxBytes        int
	ViewURL         string
	AtlantisMarkers bool
}

// RenderMarkdown produces a high-signal, single-comment GitHub/GitLab Markdown summary.
func RenderMarkdown(b *bundle.Bundle, opts MarkdownOptions) string {
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	level := b.Summary.MaxRisk
	if level == "" {
		level = risk.Low
	}
	title := fmt.Sprintf("### %s Plan Review — `%s` risk\n\n", riskBadge(level), strings.ToUpper(level))
	if len(title) > maxBytes {
		return truncateBytesUTF8(strings.ToUpper(level), maxBytes)
	}

	start, end := "", ""
	if opts.AtlantisMarkers {
		start, end = AtlantisStartMarker+"\n", AtlantisEndMarker+"\n"
		if len(start)+len(title)+len(end) > maxBytes {
			start, end = "", ""
		}
	}
	body := title + renderBody(b, opts.ViewURL, maxBytes-len(start)-len(title)-len(end))
	// Only the outer markers are ours. Any other came from a plan value and could make
	// a consumer that splits on markers cut the review short.
	return start + neutralizeMarkers(body) + end
}

// neutralizeMarkers breaks Lutine's HTML comment markers without changing the length of
// s, so the byte budget still holds.
func neutralizeMarkers(s string) string {
	return strings.ReplaceAll(s, "<!-- LUTINE_", "<!-- LUTINE-")
}

// renderBody renders everything below the title in at most budget bytes.
func renderBody(b *bundle.Bundle, viewURL string, budget int) string {
	findings := findingList(b.RiskFindings)
	changes := changeLists(b)
	intro := changesIntro(b)

	reserve := func() int {
		n := len(intro) + findings.noteBytes(viewURL)
		for _, l := range changes {
			n += l.noteBytes(viewURL)
		}
		return n
	}

	var head strings.Builder
	if viewURL != "" {
		if link := fmt.Sprintf("**[Open full interactive diff](%s)**\n\n", viewURL); len(link) <= budget {
			head.WriteString(link)
		}
		// The link is already at the top, so do not let repeats of it crowd out a small comment.
		if reserve() > budget/4 {
			viewURL = ""
		}
	}
	for _, part := range []string{renderSummaryTable(b), renderMetadata(b)} {
		if head.Len()+len(part)+reserve() <= budget {
			head.WriteString(part)
		}
	}
	budget -= head.Len()

	// Findings are sure of a third of the space and the changes get the rest. Findings then
	// also use whatever the changes did not need.
	share := len(findings.render(max(budget/3, findings.noteBytes(viewURL)), viewURL))
	rest := renderChanges(intro, changes, budget-share, viewURL)
	return head.String() + findings.render(budget-len(rest), viewURL) + rest
}

func driftCount(b *bundle.Bundle) int {
	n := b.Summary.Drift
	if n == 0 {
		for _, g := range b.DriftGroups {
			n += len(g.Members)
		}
	}
	if n == 0 {
		n = len(b.DriftGroups)
	}
	return n
}

func outputsCount(b *bundle.Bundle) int {
	if b.Summary.OutputsChanged == 0 {
		return len(b.OutputChanges)
	}
	return b.Summary.OutputsChanged
}

// renderSummaryTable adds Drift / Outputs / Deferred columns only when non-zero.
func renderSummaryTable(b *bundle.Bundle) string {
	headers := []string{"Projects Changed", "Add", "Change", "Replace", "Destroy"}
	values := []string{
		fmt.Sprintf("%d / %d", b.Summary.ProjectsChanged, b.Summary.ProjectsTotal),
		fmt.Sprintf("+%d", b.Summary.Add),
		fmt.Sprintf("~%d", b.Summary.Change),
		fmt.Sprintf("±%d", b.Summary.Replace),
		fmt.Sprintf("-%d", b.Summary.Destroy),
	}
	if b.Summary.Forget > 0 {
		headers = append(headers, "Forget (stop managing)")
		values = append(values, fmt.Sprintf("%d", b.Summary.Forget))
	}
	if b.Summary.Import > 0 {
		headers = append(headers, "Import")
		values = append(values, fmt.Sprintf("%d", b.Summary.Import))
	}
	if b.Summary.Move > 0 {
		headers = append(headers, "Move")
		values = append(values, fmt.Sprintf("%d", b.Summary.Move))
	}
	if n := driftCount(b); n > 0 {
		headers = append(headers, "Drift")
		values = append(values, fmt.Sprintf("%d", n))
	}
	if n := outputsCount(b); n > 0 {
		headers = append(headers, "Outputs")
		values = append(values, fmt.Sprintf("%d", n))
	}
	if b.Summary.DeferredChanges > 0 {
		headers = append(headers, "Deferred")
		values = append(values, fmt.Sprintf("%d", b.Summary.DeferredChanges))
	}
	if b.Summary.ActionInvocations > 0 {
		headers = append(headers, "Actions")
		values = append(values, fmt.Sprintf("%d", b.Summary.ActionInvocations))
	}
	headers = append(headers, "Sensitive Changes", "Redactions")
	values = append(values,
		fmt.Sprintf("%d", b.Summary.SensitiveChanges),
		fmt.Sprintf("%d", b.Summary.SecondaryRedactions),
	)

	aligns := slices.Repeat([]string{"---:"}, len(headers))
	return "| " + strings.Join(headers, " | ") + " |\n" +
		"|" + strings.Join(aligns, "|") + "|\n" +
		"| " + strings.Join(values, " | ") + " |\n\n"
}

func renderMetadata(b *bundle.Bundle) string {
	var parts []string
	if b.PlanHash != "" {
		parts = append(parts, fmt.Sprintf("Plan hash: `%s`", shortHash(b.PlanHash)))
	}
	if b.Summary.RawBytes > 0 && b.Summary.CompactBytes > 0 && b.Summary.RawBytes > b.Summary.CompactBytes {
		pct := float64(b.Summary.RawBytes-b.Summary.CompactBytes) / float64(b.Summary.RawBytes) * 100
		if pct >= 1 {
			parts = append(parts, fmt.Sprintf("Compressed %s → %s (%.0f%% smaller)",
				formatBytes(b.Summary.RawBytes), formatBytes(b.Summary.CompactBytes), pct))
		}
	}
	if n := driftCount(b); n > 0 {
		parts = append(parts, fmt.Sprintf("Drift: %d", n))
	}
	if n := outputsCount(b); n > 0 {
		parts = append(parts, fmt.Sprintf("Outputs: %d", n))
	}
	if len(b.Projects) > 1 {
		unknownRegions := 0
		for _, p := range b.Projects {
			if p.Region == "" {
				unknownRegions++
			}
		}
		if unknownRegions > 0 {
			parts = append(parts, fmt.Sprintf("Region unknown for %d/%d project(s) (set `--region` or `regions.overrides`)", unknownRegions, len(b.Projects)))
		}
	}
	if b.Summary.Incomplete {
		switch {
		case b.Summary.ActionInvocations > 0 && b.Summary.DeferredChanges > 0:
			parts = append(parts, fmt.Sprintf("⚠️ **Review incomplete** (%d action invocation(s), %d deferred)", b.Summary.ActionInvocations, b.Summary.DeferredChanges))
		case b.Summary.ActionInvocations > 0:
			parts = append(parts, fmt.Sprintf("⚠️ **Review incomplete** (%d provider action invocation(s))", b.Summary.ActionInvocations))
		case b.Summary.DeferredChanges > 0:
			parts = append(parts, fmt.Sprintf("⚠️ **Incomplete plan** (%d deferred)", b.Summary.DeferredChanges))
		default:
			parts = append(parts, "⚠️ **Incomplete plan**")
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " · ") + "\n\n"
}

func maxDriftRisk(b *bundle.Bundle) string {
	maxR := ""
	for _, g := range b.DriftGroups {
		if maxR == "" || risk.Rank(g.Risk) > risk.Rank(maxR) {
			maxR = g.Risk
		}
	}
	return maxR
}

// changesIntro says so when there are no planned resource changes.
func changesIntro(b *bundle.Bundle) string {
	drift, outputs := len(b.DriftGroups) > 0, len(b.OutputChanges) > 0
	driftNote := ""
	if drift {
		if dr := maxDriftRisk(b); dr != "" && risk.Rank(dr) >= risk.Rank(risk.High) {
			driftNote = fmt.Sprintf(" (**Detected drift reaches `%s` risk** — observed outside this plan; `--fail-on` evaluates proposed changes only.)", strings.ToUpper(dr))
		}
	}
	switch {
	case len(b.DiffGroups) > 0:
		return ""
	case drift && outputs:
		return "_No planned resource changes; resource drift and output changes detected below._" + driftNote + "\n\n"
	case drift:
		return "_No planned resource changes; resource drift detected below._" + driftNote + "\n\n"
	case outputs:
		return "_No planned resource changes; output changes detected below._\n\n"
	case b.Summary.Incomplete:
		if b.Summary.ActionInvocations > 0 {
			return "_Review incomplete: plan includes provider action invocation(s) that require manual review._\n"
		}
		return "_Plan is incomplete (deferred or partial changes reported); full impact cannot be verified._\n"
	default:
		return "_No infrastructure changes detected._\n"
	}
}

func renderChanges(intro string, lists []entryList, budget int, viewURL string) string {
	// Every list keeps room for a note, so a large one cannot silently push out the others.
	reserve := 0
	for _, l := range lists {
		reserve += l.noteBytes(viewURL)
	}
	var sb strings.Builder
	if len(intro)+reserve <= budget {
		sb.WriteString(intro)
	}
	for _, l := range lists {
		reserve -= l.noteBytes(viewURL)
		sb.WriteString(l.render(budget-sb.Len()-reserve, viewURL))
	}
	return sb.String()
}

// entryList is a section whose entries can be left out from the end to fit a byte budget.
type entryList struct {
	heading string
	kind    string
	end     string // closes the entries, before any note
	n       int
	// entry renders entry i in at most budget bytes. It returns false if the entry had to
	// be cut, and "" if it does not fit at all.
	entry func(i, budget int) (string, bool)
}

func (l entryList) note(omitted int, viewURL string) string {
	if omitted == 0 {
		return ""
	}
	link := ""
	if viewURL != "" {
		link = fmt.Sprintf(" [View all](%s).", viewURL)
	}
	return fmt.Sprintf("> **%d %s omitted** to stay within GitHub's single-comment limit.%s\n\n", omitted, l.kind, link)
}

// noteBytes is the most room a note about omitted entries can take.
func (l entryList) noteBytes(viewURL string) int {
	return len(l.note(l.n, viewURL))
}

func (l entryList) render(budget int, viewURL string) string {
	var sb strings.Builder
	sb.WriteString(l.heading)
	shown := 0
	for shown < l.n {
		remaining := budget - sb.Len() - len(l.end)
		if shown+1 < l.n {
			remaining -= l.noteBytes(viewURL)
		}
		text, whole := l.entry(shown, remaining)
		if text == "" {
			break
		}
		sb.WriteString(text)
		shown++
		if !whole {
			break
		}
	}
	note := l.note(l.n-shown, viewURL)
	if shown > 0 {
		return sb.String() + l.end + note
	}
	if len(note) > budget {
		return ""
	}
	return note
}

func findingList(findings []bundle.RiskFinding) entryList {
	return entryList{
		heading: "#### Risk Findings\n",
		kind:    "risk finding(s)",
		end:     "\n",
		n:       len(findings),
		entry: func(i, budget int) (string, bool) {
			f := findings[i]
			// The cap keeps one long message from using up the space of the findings after it.
			line := fmt.Sprintf("- %s **%s**: %s\n", riskBadge(f.Severity), inlineCode(f.RuleID), plainText(truncate(f.Message, 500), wrapCode))
			if len(line) > budget {
				return "", false
			}
			return line, true
		},
	}
}

func changeLists(b *bundle.Bundle) []entryList {
	var lists []entryList
	if n := len(b.DiffGroups); n > 0 {
		lists = append(lists, groupList(fmt.Sprintf("#### Grouped Changes (%d unique diff group(s))\n\n", n), "diff group(s)", b.DiffGroups))
	}
	if n := len(b.DriftGroups); n > 0 {
		lists = append(lists, groupList(fmt.Sprintf("#### Detected Drift (%d group(s))\n\n", n), "drift group(s)", b.DriftGroups))
	}
	if n := len(b.OutputChanges); n > 0 {
		lists = append(lists, entryList{
			heading: fmt.Sprintf("#### Output Changes (%d)\n\n", n),
			kind:    "output change(s)",
			end:     "\n",
			n:       n,
			entry: func(i, budget int) (string, bool) {
				oc := b.OutputChanges[i]
				if s := renderOutputChangeItem(oc); len(s) <= budget {
					return s, true
				}
				if oc.Diff.UnifiedDiff == "" || (i > 0 && budget < 400) {
					return "", false
				}
				s, _ := renderOutputChangeItemWithBudget(oc, budget)
				return s, false
			},
		})
	}
	return lists
}

func groupList(heading, kind string, groups []bundle.DiffGroup) entryList {
	return entryList{
		heading: heading,
		kind:    kind,
		n:       len(groups),
		entry: func(i, budget int) (string, bool) {
			if s := renderGroupMarkdown(i+1, groups[i]); len(s) <= budget {
				return s, true
			}
			// Always try to cut the first group rather than show none, but cut a later one
			// only when enough of it would be left to be useful.
			if i > 0 && budget < 600 {
				return "", false
			}
			return renderGroupMarkdownWithBudget(i+1, groups[i], budget), false
		},
	}
}

// outputTarget names the output, or the part of it that changed if the diff covers only that part.
func outputTarget(oc bundle.OutputChange) string {
	target := oc.Name
	if strings.HasPrefix(oc.Diff.Path, oc.Name) {
		target = oc.Diff.Path
	}
	if oc.Project != "" {
		target = oc.Project + ":" + target
	}
	return target
}

func renderOutputChangeItem(oc bundle.OutputChange) string {
	target := outputTarget(oc)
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
	target := outputTarget(oc)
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

const detailsCloseTag = "\n</details>\n\n"

func formatGroupAction(g bundle.DiffGroup) string {
	if g.Action == "forget" {
		return "forget (stop managing)"
	}
	if (g.Action == "replace" || g.Action == "unsupported") && len(g.Actions) > 0 {
		return g.Action + ": " + strings.Join(g.Actions, " → ")
	}
	return g.Action
}

// renderGroupOpening opens a group's <details>. Markdown is not parsed inside <summary>, so
// this line is HTML.
func renderGroupOpening(num int, g bundle.DiffGroup) string {
	open := ""
	if risk.Rank(g.Risk) >= risk.Rank(risk.High) || g.Action == "delete" || g.Action == "replace" || g.Action == "unsupported" {
		open = " open"
	}
	title := fmt.Sprintf("%s <b>%d. %s (%s)</b> — %d resource(s)",
		riskBadge(g.Risk), num, htmlCode(truncate(g.ResourceType, 120)), plainText(truncate(formatGroupAction(g), 120), htmlCode), len(g.Members))
	if g.Parameterized {
		title += " <i>(parameterized)</i>"
	}
	if g.FormattingOnly {
		title += " <i>(formatting-only)</i>"
	}
	return fmt.Sprintf("<details%s>\n<summary>%s</summary>\n\n", open, title)
}

func renderGroupHeaderMarkdown(num int, g bundle.DiffGroup) string {
	var sb strings.Builder
	sb.WriteString(renderGroupOpening(num, g))

	if len(g.RiskReasons) > 0 {
		sb.WriteString("Risk: " + plainText(strings.Join(g.RiskReasons, "; "), wrapCode) + "\n\n")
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

// renderGroupMarkdownWithBudget cuts a group down to budget bytes, or returns "" if not even
// its title fits.
func renderGroupMarkdownWithBudget(num int, g bundle.DiffGroup, budget int) string {
	header := renderGroupHeaderMarkdown(num, g)
	if len(header)+len(detailsCloseTag) > budget {
		minimal := renderGroupOpening(num, g) + "... (truncated)\n" + detailsCloseTag
		if len(minimal) > budget {
			return ""
		}
		return minimal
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
	s = lineBreaks.Replace(s)
	if maxRunes > 0 {
		s = truncate(s, maxRunes)
	}
	if s == "" {
		// Bare backticks would pair up with those of the next value and let it out of its code span.
		return "_(empty)_"
	}
	fence := strings.Repeat("`", longestBacktickRun(s)+1)
	needsPad := strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") ||
		((strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ")) && strings.Trim(s, " ") != "")
	if needsPad {
		return fence + " " + s + " " + fence
	}
	return fence + s + fence
}

var lineBreaks = strings.NewReplacer("\r\n", " ↵ ", "\n", " ↵ ", "\r", " ↵ ")

func wrapCode(s string) string {
	return wrapInlineCode(s, 0)
}

func htmlCode(s string) string {
	return "<code>" + html.EscapeString(lineBreaks.Replace(s)) + "</code>"
}

// plainWord matches words that mean nothing to Markdown, HTML or GitHub's autolinker.
var plainWord = regexp.MustCompile(`^(\pL+([-/'()]+\pL+)*|[0-9]{1,6}|->|→|[-–—+=&/])$`)

// plainText renders prose that may quote plan values. Ordinary words stay as they are, and
// any other word goes through code, so it cannot become markup, a link or a mention.
func plainText(s string, code func(string) string) string {
	words := strings.Fields(s)
	for i, w := range words {
		core := strings.TrimLeft(w, `([{"'`)
		lead := w[:len(w)-len(core)]
		trail := core
		core = strings.TrimRight(core, `)]}"'.,;:!?…`)
		trail = trail[len(core):]
		if core != "" && !plainWord.MatchString(core) {
			core = code(core)
		}
		words[i] = lead + core + trail
	}
	return strings.Join(words, " ")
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
