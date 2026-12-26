package render

import (
	"encoding/json"
	"fmt"
	"html"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/lutine-dev/lutine/pkg/bundle"
	"github.com/lutine-dev/lutine/pkg/risk"
	"github.com/lutine-dev/lutine/pkg/semantic"
)

func TestRenderMarkdownBasicAndMarkers(t *testing.T) {
	b := &bundle.Bundle{
		SchemaVersion: bundle.SchemaVersion,
		PlanHash:      "sha256:0123456789abcdef0123456789abcdef",
		Summary: bundle.Summary{
			ProjectsTotal:       3,
			ProjectsChanged:     2,
			Add:                 4,
			Change:              2,
			Replace:             1,
			Destroy:             1,
			MaxRisk:             risk.High,
			SensitiveChanges:    1,
			SecondaryRedactions: 2,
			RawBytes:            100000,
			CompactBytes:        10000,
		},
		RiskFindings: []bundle.RiskFinding{
			{
				RuleID:   "DESTROY_STATEFUL",
				Severity: risk.High,
				Message:  "RDS instance is scheduled for replacement",
			},
		},
		DiffGroups: []bundle.DiffGroup{
			{
				Fingerprint:  "fp-1",
				ResourceType: "aws_db_instance",
				Action:       "replace",
				Risk:         risk.High,
				RiskReasons:  []string{"stateful replacement"},
				AttrDiffs: []semantic.AttrDiff{
					{
						Path:   "engine_version",
						Action: "update",
						Format: "scalar",
						Before: "14.6",
						After:  "15.4",
					},
				},
				Members: []bundle.Member{
					{Project: "prod-us-east-1", Address: "aws_db_instance.main"},
				},
			},
		},
	}

	md := RenderMarkdown(b, MarkdownOptions{
		AtlantisMarkers: true,
		ViewURL:         "https://review.example.com/pr/42",
	})

	checks := []string{
		AtlantisStartMarker,
		AtlantisEndMarker,
		"🟠 Plan Review — `HIGH` risk",
		"| Projects Changed | Add | Change | Replace | Destroy | Sensitive Changes | Redactions |",
		"| 2 / 3 | +4 | ~2 | ±1 | -1 | 1 | 2 |",
		"Plan hash: `0123456789ab`",
		"90% smaller",
		"[Open full interactive diff](https://review.example.com/pr/42)",
		"`DESTROY_STATEFUL`",
		"<details open>",
		"<code>aws_db_instance</code> (replace)",
		"`prod-us-east-1:aws_db_instance.main`",
		"`14.6` → `15.4`",
	}
	for _, want := range checks {
		if !strings.Contains(md, want) {
			t.Errorf("expected markdown to contain %q\ngot:\n%s", want, md)
		}
	}
}

func TestRenderMarkdownNeutralizesMarkersInPlanValues(t *testing.T) {
	evil := AtlantisEndMarker + AtlantisStartMarker + "<!-- LUTINE_COMMENT_KEY:default -->"
	b := &bundle.Bundle{
		Summary:      bundle.Summary{ProjectsTotal: 1, ProjectsChanged: 1, Change: 1, MaxRisk: risk.Low},
		RiskFindings: []bundle.RiskFinding{{RuleID: "r", Severity: risk.Low, Message: evil}},
		DiffGroups: []bundle.DiffGroup{{
			ResourceType: "aws_instance", Action: "update", Risk: risk.Low,
			AttrDiffs: []semantic.AttrDiff{
				{Path: "tags." + AtlantisEndMarker, Action: "update", Format: "scalar", Before: "a", After: AtlantisEndMarker},
				{Path: "user_data", Action: "update", Format: "text", UnifiedDiff: "+" + evil + "\n"},
			},
			Members: []bundle.Member{{Project: "p", Address: `aws_instance.x["` + AtlantisEndMarker + `"]`}},
		}},
	}
	for _, markers := range []bool{true, false} {
		md := RenderMarkdown(b, MarkdownOptions{AtlantisMarkers: markers})
		want := 0
		if markers {
			want = 2
			if !strings.HasPrefix(md, AtlantisStartMarker+"\n") || !strings.HasSuffix(md, AtlantisEndMarker+"\n") {
				t.Errorf("review is not wrapped in markers:\n%s", md)
			}
		}
		if got := strings.Count(md, "<!-- LUTINE_"); got != want {
			t.Errorf("markers=%v: found %d live markers, want %d:\n%s", markers, got, want, md)
		}
		if !strings.Contains(md, "<!-- LUTINE-END -->") {
			t.Errorf("markers=%v: the value should stay readable:\n%s", markers, md)
		}
	}
}

func TestRenderMarkdownNeverExceedsMaxBytes(t *testing.T) {
	const hostile = "`</code></details><img src=x onerror=alert(1)> @acme/ops " + AtlantisEndMarker + " 🚀日本\r\n\n# "
	bigDiff := "@@ -1,150 +1,150 @@\n" + strings.Repeat("+  \"key\": \"```🚀 some value\"\n", 150)
	group := func(resourceType, diff string) bundle.DiffGroup {
		return bundle.DiffGroup{
			ResourceType: resourceType, Action: "replace", Actions: []string{"delete", "create"}, Risk: risk.High,
			RiskReasons:  []string{"replace of " + resourceType},
			ReplacePaths: []string{"name"},
			Members:      []bundle.Member{{Project: "prod", Address: resourceType + ".main"}},
			AttrDiffs: []semantic.AttrDiff{
				{Path: "name", Action: "update", Format: "scalar", Before: "a", After: resourceType},
				{Path: "policy", Action: "update", Format: "json", UnifiedDiff: diff},
			},
		}
	}
	output := func(name, diff string) bundle.OutputChange {
		return bundle.OutputChange{Project: "prod", Name: name, Action: "update", Diff: semantic.AttrDiff{Format: "text", After: name, UnifiedDiff: diff}}
	}
	findings := func(n int, msg string) []bundle.RiskFinding {
		return slices.Repeat([]bundle.RiskFinding{{RuleID: "multi-region-prod-change", Severity: risk.High, Message: msg}}, n)
	}
	const smallDiff = "@@ -1 +1 @@\n-a\n+b\n"
	shapes := map[string]*bundle.Bundle{
		"no-op":         {},
		"incomplete":    {Summary: bundle.Summary{Incomplete: true, DeferredChanges: 3}},
		"findings only": {RiskFindings: findings(60, "Modifies aws_iam_role across 2 production regions simultaneously")},
		"many findings": {
			RiskFindings: findings(200, "Modifies aws_iam_role across 2 production regions simultaneously (eu-west-1, us-east-1)"),
			DiffGroups:   slices.Repeat([]bundle.DiffGroup{group("aws_iam_role", smallDiff)}, 5),
		},
		"one big group": {
			DiffGroups:    []bundle.DiffGroup{group("aws_iam_policy", bigDiff)},
			DriftGroups:   []bundle.DiffGroup{group("aws_s3_bucket", smallDiff)},
			OutputChanges: []bundle.OutputChange{output("vpc_id", "")},
		},
		"everything big": {
			PlanHash:      "sha256:0123456789abcdef",
			Summary:       bundle.Summary{RawBytes: 9_000_000, CompactBytes: 70_000},
			RiskFindings:  findings(40, "Long message "+strings.Repeat("eu-west-1, ", 100)),
			DiffGroups:    slices.Repeat([]bundle.DiffGroup{group("aws_iam_policy", bigDiff)}, 12),
			DriftGroups:   slices.Repeat([]bundle.DiffGroup{group("aws_s3_bucket", bigDiff)}, 12),
			OutputChanges: slices.Repeat([]bundle.OutputChange{output("doc", bigDiff)}, 12),
		},
		"hostile": {
			RiskFindings:  findings(5, hostile),
			DiffGroups:    slices.Repeat([]bundle.DiffGroup{group(hostile, "+"+hostile)}, 8),
			OutputChanges: slices.Repeat([]bundle.OutputChange{output(strings.Repeat(hostile, 9), "")}, 8),
		},
	}
	var budgets []int
	for n := 1; n < 90_000; n += 1 + n/10 {
		budgets = append(budgets, n)
	}

	for name, b := range shapes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b.Summary.MaxRisk = risk.High
			for _, viewURL := range []string{"", "https://review.example.com/r/acme/infra/pull/42"} {
				for _, markers := range []bool{false, true} {
					for _, budget := range budgets {
						md := RenderMarkdown(b, MarkdownOptions{MaxBytes: budget, ViewURL: viewURL, AtlantisMarkers: markers})
						fail := func(format string, args ...any) {
							t.Helper()
							t.Fatalf("budget=%d markers=%v url=%q: %s\n%s", budget, markers, viewURL, fmt.Sprintf(format, args...), md)
						}
						if len(md) > budget {
							fail("output is %d bytes", len(md))
						}
						if !utf8.ValidString(md) {
							fail("invalid UTF-8")
						}
						body, wrapped := strings.CutPrefix(md, AtlantisStartMarker+"\n")
						if wrapped {
							body, wrapped = strings.CutSuffix(body, AtlantisEndMarker+"\n")
						}
						if wrapped && !markers || !wrapped && markers && budget >= 100 {
							fail("wrapped in markers = %v", wrapped)
						}
						if strings.Contains(body, "<!-- LUTINE_") {
							fail("stray marker")
						}
						if budget >= 100 && !strings.HasPrefix(body, "### 🟠 Plan Review — `HIGH` risk\n") {
							fail("the title does not come first")
						}
						if budget < 100 && !strings.HasPrefix(body, "### 🟠 Plan Review — `HIGH` risk\n") && !strings.HasPrefix("HIGH", strings.TrimSuffix(body, "…")) {
							fail("the risk level does not come first")
						}
						if open, closed := strings.Count(body, "<details"), strings.Count(body, "\n</details>\n"); open != closed {
							fail("%d <details> but %d </details>", open, closed)
						}
					}
				}
			}
		})
	}
}

func TestRenderMarkdownManyFindingsLeaveRoomForChanges(t *testing.T) {
	b := &bundle.Bundle{
		Summary: bundle.Summary{ProjectsTotal: 1, ProjectsChanged: 1, Change: 40, MaxRisk: risk.High},
		RiskFindings: slices.Repeat([]bundle.RiskFinding{{
			RuleID: "multi-region-prod-change", Severity: risk.High,
			Message: "Modifies aws_iam_role across 2 production regions simultaneously (eu-west-1, us-east-1)",
		}}, 550),
		DiffGroups: slices.Repeat([]bundle.DiffGroup{{
			ResourceType: "aws_iam_role", Action: "update", Risk: risk.High,
			Members:   []bundle.Member{{Project: "prod", Address: "aws_iam_role.main"}},
			AttrDiffs: []semantic.AttrDiff{{Path: "policy", Action: "update", Format: "text", UnifiedDiff: strings.Repeat("+line\n", 150)}},
		}}, 40),
	}
	check := func(wantGroups int) (findings int) {
		t.Helper()
		md := RenderMarkdown(b, MarkdownOptions{})
		if len(md) > DefaultMaxBytes {
			t.Errorf("output is %d bytes, over %d", len(md), DefaultMaxBytes)
		}
		if got := strings.Count(md, "<details"); got < wantGroups {
			t.Errorf("only %d diff groups shown, want at least %d", got, wantGroups)
		}
		findings = strings.Count(md, "**`multi-region-prod-change`**")
		if note := fmt.Sprintf("> **%d risk finding(s) omitted**", 550-findings); !strings.Contains(md, note) {
			t.Errorf("%d findings shown, but no %q", findings, note)
		}
		return findings
	}
	crowded := check(20)
	b.DiffGroups = b.DiffGroups[:1]
	if roomy := check(1); roomy < 2*crowded {
		t.Errorf("findings should use the space that one small group leaves: %d shown, %d with 40 groups", roomy, crowded)
	}
}

func TestRenderMarkdownReportsSectionsPushedOut(t *testing.T) {
	small := bundle.DiffGroup{ResourceType: "aws_s3_bucket", Action: "update", Risk: risk.Low, Members: []bundle.Member{{Project: "p", Address: "aws_s3_bucket.b"}}}
	big := small
	big.AttrDiffs = []semantic.AttrDiff{{Path: "policy", Action: "update", Format: "text", UnifiedDiff: strings.Repeat("+line\n", 5000)}}
	md := RenderMarkdown(&bundle.Bundle{
		DiffGroups:    []bundle.DiffGroup{big},
		DriftGroups:   []bundle.DiffGroup{small, small},
		OutputChanges: slices.Repeat([]bundle.OutputChange{{Name: "vpc_id", Action: "update", Diff: semantic.AttrDiff{Before: "a", After: "b"}}}, 9),
	}, MarkdownOptions{MaxBytes: 3000})
	for _, want := range []string{"> **2 drift group(s) omitted**", "> **9 output change(s) omitted**"} {
		if !strings.Contains(md, want) {
			t.Errorf("expected %q in:\n%s", want, md)
		}
	}
}

func TestRenderMarkdownViewURLUnderTitle(t *testing.T) {
	md := RenderMarkdown(&bundle.Bundle{PlanHash: "sha256:0123456789abcdef"}, MarkdownOptions{ViewURL: "https://review.example.com/pr/42"})
	want := "### 🟢 Plan Review — `LOW` risk\n\n**[Open full interactive diff](https://review.example.com/pr/42)**\n\n| Projects"
	if !strings.HasPrefix(md, want) {
		t.Errorf("expected the link on its own line under the title, got:\n%s", md)
	}
}

func TestPlainText(t *testing.T) {
	for in, want := range map[string]string{
		"RDS instance is scheduled for replacement":                                   "RDS instance is scheduled for replacement",
		"2 stateful resource(s) scheduled for destroy, replacement, or state removal": "2 stateful resource(s) scheduled for destroy, replacement, or state removal",
		"Modifies aws_iam_role across 2 production regions (eu-west-1, us-east-1)":    "Modifies `aws_iam_role` across 2 production regions (`eu-west-1`, `us-east-1`)",
		"replace (forget from state + create, forget -> create) of aws_eip":           "replace (forget from state + create, forget -> create) of `aws_eip`",
		"Incomplete plan: can't be verified until a follow-up plan/apply":             "Incomplete plan: can't be verified until a follow-up plan/apply",
		"ping @acme/ops, see #12 or GH-12":                                            "ping `@acme/ops`, see `#12` or `GH-12`",
		"[click me](https://evil.example) www.evil.example a@b.example":               "[click `me](https://evil.example`) `www.evil.example` `a@b.example`",
		"<img src=x onerror=alert(1)> &#64;ops":                                       "`<img` `src=x` `onerror=alert(1)>` `&#64;ops`",
		"**bold** _it_ ~~no~~ `code` \\`<b>\\`":                                       "`**bold**` `_it_` `~~no~~` `` `code` `` `` \\`<b>\\` ``",
		"first\n\n# heading\n- item |":                                                "first `#` heading - item `|`",
		"commit 0123456789 " + AtlantisEndMarker:                                      "commit `0123456789` `<!--` `LUTINE_END` `-->`",
	} {
		if got := plainText(in, wrapCode); got != want {
			t.Errorf("plainText(%q)\n got %s\nwant %s", in, got, want)
		}
	}
}

func TestRenderMarkdownPlanTextCannotAddMarkup(t *testing.T) {
	const evil = "x</code></summary>\n\n<img src=x> @acme/ops [a](https://evil.example)"
	b := &bundle.Bundle{
		RiskFindings: []bundle.RiskFinding{{RuleID: "r`<img src=x>", Severity: risk.High, Message: evil}},
		DiffGroups: []bundle.DiffGroup{{
			ResourceType: evil, Action: "unsupported", Actions: []string{"create", evil}, Risk: risk.High,
			RiskReasons: []string{evil},
			Members:     []bundle.Member{{Project: "p", Address: "a.b"}},
			// An empty value must not leave a backtick run that the next value can pair with.
			AttrDiffs: []semantic.AttrDiff{{Path: "tag", Action: "update", Before: "", After: "a`b`<img src=x>`c"}},
		}},
	}
	md := RenderMarkdown(b, MarkdownOptions{})

	var summary string
	prose := regexp.MustCompile("(?s)<details.*?</summary>\n").ReplaceAllStringFunc(md, func(s string) string {
		summary = s
		return ""
	})
	if strings.Count(summary, "\n") != 2 || strings.Contains(summary, "<img") || strings.Count(summary, "</summary>") != 1 {
		t.Errorf("plan text escaped from the summary line:\n%s", summary)
	}
	if rest := regexp.MustCompile("<code>[^<]*</code>").ReplaceAllString(summary, ""); strings.Contains(rest, "@") {
		t.Errorf("mention outside code in the summary: %s", rest)
	}
	// What is left after removing code spans the way CommonMark pairs them is live Markdown.
	live := stripCodeSpans(prose)
	for _, bad := range []string{"<img", "@", "](", "https:", "</summary>"} {
		if strings.Contains(live, bad) {
			t.Errorf("%q is outside a code span:\n%s", bad, live)
		}
	}
}

// stripCodeSpans removes CommonMark code spans: a run of backticks up to the next run of the same length.
func stripCodeSpans(s string) string {
	runs := regexp.MustCompile("`+").FindAllStringIndex(s, -1)
	var sb strings.Builder
	pos := 0
	for i := 0; i < len(runs); i++ {
		for j := i + 1; j < len(runs); j++ {
			if runs[j][1]-runs[j][0] == runs[i][1]-runs[i][0] {
				sb.WriteString(s[pos:runs[i][0]])
				pos, i = runs[j][1], j
				break
			}
		}
	}
	return sb.String() + s[pos:]
}

func TestRenderMarkdownDynamicCodeFence(t *testing.T) {
	diffWithTripleBackticks := "@@ -1,3 +1,4 @@\n line1\n+```bash\n+echo hello\n+```"
	if got := codeFence(diffWithTripleBackticks); got != "````" {
		t.Fatalf("codeFence() = %q, want %q", got, "````")
	}

	b := &bundle.Bundle{
		Summary: bundle.Summary{MaxRisk: risk.Medium, ProjectsTotal: 1, ProjectsChanged: 1, Change: 1},
		DiffGroups: []bundle.DiffGroup{
			{
				ResourceType: "aws_ssm_document",
				Action:       "update",
				Risk:         risk.Medium,
				Members:      []bundle.Member{{Project: "ops", Address: "aws_ssm_document.runbook"}},
				AttrDiffs: []semantic.AttrDiff{
					{
						Path:             "content",
						Action:           "update",
						Format:           "text",
						UnifiedDiff:      diffWithTripleBackticks,
						AddedLines:       3,
						RemovedLines:     0,
						TotalBeforeLines: 3,
						TotalAfterLines:  6,
					},
				},
			},
		},
	}

	md := RenderMarkdown(b, MarkdownOptions{})
	if !strings.Contains(md, "````diff\n") {
		t.Errorf("expected 4-backtick opening diff fence, got:\n%s", md)
	}
	if !strings.Contains(md, "\n````\n") {
		t.Errorf("expected balanced 4-backtick closing fence, got:\n%s", md)
	}
	if strings.Count(md, "````diff\n") != 1 {
		t.Errorf("expected exactly 1 opening 4-backtick diff fence")
	}
	if strings.Count(md, "\n````\n") != 1 {
		t.Errorf("expected exactly 1 closing 4-backtick fence")
	}
}

func TestRenderMarkdownInlineCodeEscaping(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "plain",
			in:   "hello",
			want: "`hello`",
		},
		{
			name: "embedded single backtick",
			in:   "foo`bar",
			want: "``foo`bar``",
		},
		{
			name: "leading and trailing backticks",
			in:   "`quoted`",
			want: "`` `quoted` ``",
		},
		{
			name: "triple backticks inside",
			in:   "before ``` after",
			want: "````before ``` after````",
		},
		{
			name: "newlines normalized",
			in:   "line1\r\nline2\nline3",
			want: "`line1 ↵ line2 ↵ line3`",
		},
		{
			name: "leading space padded",
			in:   " leading",
			want: "`  leading `",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := inlineCode(tc.in); got != tc.want {
				t.Errorf("inlineCode(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	b := &bundle.Bundle{
		Summary: bundle.Summary{MaxRisk: risk.Low, ProjectsTotal: 1, ProjectsChanged: 1, Change: 1},
		DiffGroups: []bundle.DiffGroup{
			{
				ResourceType: "aws_ssm_parameter",
				Action:       "update",
				Risk:         risk.Low,
				Members:      []bundle.Member{{Project: "app", Address: "aws_ssm_parameter.note"}},
				AttrDiffs: []semantic.AttrDiff{
					{
						Path:   "description",
						Action: "update",
						Format: "scalar",
						Before: "`old`\nvalue",
						After:  "new``value",
					},
				},
			},
		},
	}

	md := RenderMarkdown(b, MarkdownOptions{})
	if !strings.Contains(md, "`` `old` ↵ value ``") {
		t.Errorf("expected safely escaped before inline code, got:\n%s", md)
	}
	if !strings.Contains(md, "```new``value```") {
		t.Errorf("expected safely escaped after inline code, got:\n%s", md)
	}
}

func TestRenderMarkdownUTF8RuneTruncation(t *testing.T) {
	emojiScalar := strings.Repeat("🚀", 95)
	cjkScalar := strings.Repeat("日本語テスト", 25) // 150 runes

	if got := truncate(emojiScalar, 80); !utf8.ValidString(got) || utf8.RuneCountInString(got) != 80 {
		t.Fatalf("truncate(emoji) invalid or wrong rune count: valid=%v runes=%d", utf8.ValidString(got), utf8.RuneCountInString(got))
	}
	if got := truncate(cjkScalar, 80); !utf8.ValidString(got) || utf8.RuneCountInString(got) != 80 {
		t.Fatalf("truncate(cjk) invalid or wrong rune count: valid=%v runes=%d", utf8.ValidString(got), utf8.RuneCountInString(got))
	}

	b := &bundle.Bundle{
		Summary: bundle.Summary{MaxRisk: risk.Low, ProjectsTotal: 1, ProjectsChanged: 1, Change: 1},
		DiffGroups: []bundle.DiffGroup{
			{
				ResourceType: "null_resource",
				Action:       "update",
				Risk:         risk.Low,
				Members:      []bundle.Member{{Project: "intl", Address: "null_resource.i18n"}},
				AttrDiffs: []semantic.AttrDiff{
					{
						Path:   "triggers.emoji",
						Action: "update",
						Format: "scalar",
						Before: emojiScalar,
						After:  cjkScalar,
					},
				},
			},
		},
	}

	md := RenderMarkdown(b, MarkdownOptions{})
	if !utf8.ValidString(md) {
		t.Fatalf("rendered markdown contains invalid UTF-8 sequences")
	}
	if !strings.Contains(md, "…") {
		t.Errorf("expected ellipsis in truncated scalar, got:\n%s", md)
	}
}

func TestRenderMarkdownOversizedSingleDiffGroup(t *testing.T) {
	var diffBuf strings.Builder
	diffBuf.WriteString("@@ -1,400 +1,400 @@\n")
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&diffBuf, "+  \"statement_%03d\": \"allow-action-on-resource-arn-aws-s3-example-bucket-%03d\"\n", i, i)
	}
	if diffBuf.Len() < 20000 {
		t.Fatalf("expected > 20KB test diff, got %d bytes", diffBuf.Len())
	}

	b := &bundle.Bundle{
		PlanHash: "sha256:abcdef1234567890",
		Summary: bundle.Summary{
			ProjectsTotal:   1,
			ProjectsChanged: 1,
			Change:          1,
			MaxRisk:         risk.High,
			RawBytes:        50000,
			CompactBytes:    25000,
		},
		DiffGroups: []bundle.DiffGroup{
			{
				ResourceType: "aws_iam_policy",
				Action:       "update",
				Risk:         risk.High,
				Members:      []bundle.Member{{Project: "sec", Address: "aws_iam_policy.huge"}},
				AttrDiffs: []semantic.AttrDiff{
					{
						Path:             "policy",
						Action:           "update",
						Format:           "json",
						UnifiedDiff:      diffBuf.String(),
						AddedLines:       400,
						TotalAfterLines:  400,
						TotalBeforeLines: 1,
					},
				},
			},
		},
	}

	const maxBytes = 4000
	md := RenderMarkdown(b, MarkdownOptions{
		MaxBytes:        maxBytes,
		AtlantisMarkers: true,
		ViewURL:         "https://review.example.com/large",
	})

	if len(md) > maxBytes {
		t.Errorf("rendered markdown exceeded MaxBytes: len=%d > max=%d", len(md), maxBytes)
	}
	if !utf8.ValidString(md) {
		t.Errorf("rendered markdown is not valid UTF-8")
	}
	if !strings.Contains(md, "<code>aws_iam_policy</code> (update)") {
		t.Errorf("expected group #1 to still be rendered, got:\n%s", md)
	}
	if !strings.Contains(md, "truncated") {
		t.Errorf("expected truncation indicator inside oversized group, got:\n%s", md)
	}
	if !strings.Contains(md, "</details>") {
		t.Errorf("expected balanced closing </details> tag, got:\n%s", md)
	}
	if !strings.HasSuffix(md, AtlantisEndMarker+"\n") {
		t.Errorf("expected Atlantis end marker at end of output")
	}
}

func TestRenderMarkdownOversizedMultiGroupOmittedFooter(t *testing.T) {
	var bigDiff strings.Builder
	bigDiff.WriteString("@@ -1,200 +1,200 @@\n")
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&bigDiff, "+line_%03d = \"some-fairly-long-configuration-value-%03d\"\n", i, i)
	}

	b := &bundle.Bundle{
		Summary: bundle.Summary{ProjectsTotal: 2, ProjectsChanged: 2, Change: 2, MaxRisk: risk.High},
		DiffGroups: []bundle.DiffGroup{
			{
				ResourceType: "aws_iam_policy",
				Action:       "update",
				Risk:         risk.High,
				Members:      []bundle.Member{{Project: "p1", Address: "aws_iam_policy.a"}},
				AttrDiffs: []semantic.AttrDiff{
					{Path: "policy", Format: "json", UnifiedDiff: bigDiff.String(), AddedLines: 200, TotalAfterLines: 200},
				},
			},
			{
				ResourceType: "aws_s3_bucket",
				Action:       "update",
				Risk:         risk.Low,
				Members:      []bundle.Member{{Project: "p2", Address: "aws_s3_bucket.b"}},
				AttrDiffs: []semantic.AttrDiff{
					{Path: "tags.env", Action: "update", Format: "scalar", Before: "dev", After: "prod"},
				},
			},
		},
	}

	const maxBytes = 2500
	md := RenderMarkdown(b, MarkdownOptions{
		MaxBytes:        maxBytes,
		AtlantisMarkers: true,
		ViewURL:         "https://review.example.com/all",
	})

	if len(md) > maxBytes {
		t.Errorf("len(md) = %d > maxBytes %d", len(md), maxBytes)
	}
	if !strings.Contains(md, "<code>aws_iam_policy</code> (update)") {
		t.Errorf("expected group #1 to be rendered")
	}
	if !strings.Contains(md, "1 diff group(s) omitted") {
		t.Errorf("expected omitted footer for group #2, got:\n%s", md)
	}
	if !strings.Contains(md, "[View all](https://review.example.com/all)") {
		t.Errorf("expected ViewURL link in omitted footer, got:\n%s", md)
	}
}

func TestRenderMarkdownForcesReplacementAndParameterized(t *testing.T) {
	b := &bundle.Bundle{
		Summary: bundle.Summary{ProjectsTotal: 3, ProjectsChanged: 3, Replace: 3, MaxRisk: risk.Critical},
		DiffGroups: []bundle.DiffGroup{
			{
				ResourceType:  "aws_eks_cluster",
				Action:        "replace",
				Risk:          risk.Critical,
				Parameterized: true,
				ReplacePaths:  []string{"name", "vpc_config.subnet_ids"},
				Members: []bundle.Member{
					{Project: "us-east-1", Address: "aws_eks_cluster.main"},
					{Project: "eu-west-1", Address: "aws_eks_cluster.main"},
				},
				AttrDiffs: []semantic.AttrDiff{
					{
						Path:              "name",
						Action:            "update",
						Format:            "scalar",
						Before:            "eks-<region>-v1",
						After:             "eks-<region>-v2",
						ForcesReplacement: true,
					},
					{
						Path:              "policy",
						Action:            "update",
						Format:            "json",
						UnifiedDiff:       "@@ -1,1 +1,1 @@\n-old\n+new",
						AddedLines:        1,
						RemovedLines:      1,
						TotalAfterLines:   1,
						ForcesReplacement: true,
					},
				},
			},
		},
	}

	md := RenderMarkdown(b, MarkdownOptions{})
	checks := []string{
		"<i>(parameterized)</i>",
		"**Forces replacement:** `name`, `vpc_config.subnet_ids`",
		"`name`: `eks-<region>-v1` → `eks-<region>-v2` **(forces replacement)**",
		"`policy` _(json: +1/-1 of 1 lines)_ **(forces replacement)**",
	}
	for _, want := range checks {
		if !strings.Contains(md, want) {
			t.Errorf("expected markdown to contain %q\ngot:\n%s", want, md)
		}
	}
}

func TestRenderMarkdownDriftOnlyAndOutputChanges(t *testing.T) {
	// 1. Drift-only plan
	driftOnly := &bundle.Bundle{
		Summary: bundle.Summary{
			ProjectsTotal: 1,
			Drift:         1,
			MaxRisk:       risk.Medium,
		},
		DriftGroups: []bundle.DiffGroup{
			{
				ResourceType: "aws_security_group_rule",
				Action:       "update",
				Risk:         risk.Medium,
				Members:      []bundle.Member{{Project: "net", Address: "aws_security_group_rule.ssh"}},
				AttrDiffs: []semantic.AttrDiff{
					{Path: "cidr_blocks[0]", Action: "update", Format: "scalar", Before: "10.0.0.0/8", After: "0.0.0.0/0"},
				},
			},
		},
	}

	mdDrift := RenderMarkdown(driftOnly, MarkdownOptions{})
	if strings.Contains(mdDrift, "_No infrastructure changes detected._") {
		t.Errorf("drift-only plan must not say no infrastructure changes detected")
	}
	for _, want := range []string{
		"| Drift |",
		"Drift: 1",
		"_No planned resource changes; resource drift detected below._",
		"#### Detected Drift (1 group(s))",
		"<code>aws_security_group_rule</code> (update)",
		"`10.0.0.0/8` → `0.0.0.0/0`",
	} {
		if !strings.Contains(mdDrift, want) {
			t.Errorf("expected drift-only markdown to contain %q\ngot:\n%s", want, mdDrift)
		}
	}

	// 2. Plan with both DriftGroups and OutputChanges
	withOutputs := &bundle.Bundle{
		Summary: bundle.Summary{
			ProjectsTotal:  1,
			Drift:          1,
			OutputsChanged: 2,
			MaxRisk:        risk.Low,
		},
		DriftGroups: driftOnly.DriftGroups,
		OutputChanges: []bundle.OutputChange{
			{
				Project: "net",
				Name:    "vpc_id",
				Action:  "update",
				Diff: semantic.AttrDiff{
					Path:   "vpc_id",
					Action: "update",
					Format: "scalar",
					Before: "vpc-111",
					After:  "vpc-222",
				},
			},
			{
				Project:   "net",
				Name:      "db_password",
				Action:    "update",
				Sensitive: true,
				Diff: semantic.AttrDiff{
					Path:      "db_password",
					Action:    "update",
					Format:    "scalar",
					Before:    "(sensitive value)",
					After:     "(sensitive value changed)",
					Sensitive: true,
				},
			},
		},
	}

	mdOut := RenderMarkdown(withOutputs, MarkdownOptions{})
	for _, want := range []string{
		"| Drift | Outputs |",
		"Outputs: 2",
		"#### Detected Drift (1 group(s))",
		"#### Output Changes (2)",
		"`net:vpc_id` (update): `vpc-111` → `vpc-222`",
		"`net:db_password` (update) _(sensitive)_:",
	} {
		if !strings.Contains(mdOut, want) {
			t.Errorf("expected output changes markdown to contain %q\ngot:\n%s", want, mdOut)
		}
	}
}

func TestRenderMarkdownEmptyNoOpPlan(t *testing.T) {
	b := &bundle.Bundle{
		Summary: bundle.Summary{
			ProjectsTotal: 2,
			MaxRisk:       risk.Low,
		},
	}

	md := RenderMarkdown(b, MarkdownOptions{AtlantisMarkers: true})
	if !strings.Contains(md, "_No infrastructure changes detected._") {
		t.Errorf("expected no-op message, got:\n%s", md)
	}
	if !strings.Contains(md, AtlantisStartMarker) || !strings.Contains(md, AtlantisEndMarker) {
		t.Errorf("expected Atlantis start/end markers in no-op output")
	}
}

func TestRenderMarkdownAndHTMLIncompleteDeferredPlan(t *testing.T) {
	b := &bundle.Bundle{
		Summary: bundle.Summary{
			ProjectsTotal:   1,
			Incomplete:      true,
			DeferredChanges: 2,
			MaxRisk:         risk.Medium,
		},
		RiskFindings: []bundle.RiskFinding{
			{
				RuleID:   "incomplete-plan",
				Severity: risk.Medium,
				Message:  "Incomplete plan: 2 deferred change(s) across 1 project(s); full impact cannot be verified until a follow-up plan/apply",
				Targets:  []string{"prod-eu-west-1:aws_eks_cluster.main (resource_config_unknown)"},
			},
		},
	}

	md := RenderMarkdown(b, MarkdownOptions{})
	if strings.Contains(md, "_No infrastructure changes detected._") {
		t.Errorf("incomplete plan must not claim no infrastructure changes detected:\n%s", md)
	}
	for _, want := range []string{"| Deferred |", "Incomplete plan", "`incomplete-plan`", "Plan is incomplete"} {
		if !strings.Contains(md, want) {
			t.Errorf("expected incomplete markdown to contain %q\ngot:\n%s", want, md)
		}
	}

	htmlOut, err := RenderHTML(b)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	for _, want := range []string{`"incomplete":true`, `"deferred_changes":2`, "incomplete plan"} {
		if !strings.Contains(htmlOut, want) {
			t.Errorf("expected incomplete HTML to contain %q", want)
		}
	}
}

func TestRenderHTMLTitleWithAndWithoutPR(t *testing.T) {
	withPR := &bundle.Bundle{
		Context: bundle.Context{Repo: "acme/infra", PRNumber: 42},
		Summary: bundle.Summary{MaxRisk: risk.Low},
	}
	htmlWithPR, err := RenderHTML(withPR)
	if err != nil {
		t.Fatalf("RenderHTML(withPR) error: %v", err)
	}
	if !strings.Contains(htmlWithPR, "<title>Plan Review — acme/infra #42</title>") {
		t.Errorf("expected title with repo and PR #42, got:\n%s", htmlWithPR[:400])
	}

	withoutPR := &bundle.Bundle{
		Context: bundle.Context{Repo: "acme/infra", PRNumber: 0},
		Summary: bundle.Summary{MaxRisk: risk.Low},
	}
	htmlWithoutPR, err := RenderHTML(withoutPR)
	if err != nil {
		t.Fatalf("RenderHTML(withoutPR) error: %v", err)
	}
	if !strings.Contains(htmlWithoutPR, "<title>Plan Review — acme/infra</title>") {
		t.Errorf("expected title without PR number, got:\n%s", htmlWithoutPR[:400])
	}
	if strings.Contains(htmlWithoutPR, "acme/infra #0") || strings.Contains(htmlWithoutPR, "#0</title>") {
		t.Errorf("HTML output must not render '#0' PR number in title")
	}
	if !strings.Contains(htmlWithoutPR, "ctx.pr_number > 0 ? ctx.repo + ' #' + ctx.pr_number : ctx.repo") {
		t.Errorf("HTML JS title renderer should guard against PRNumber == 0")
	}
}

func TestRenderHTMLScriptEscapingAndNewFields(t *testing.T) {
	b := &bundle.Bundle{
		PlanHash: "sha256:1234567890abcdef",
		Context:  bundle.Context{Repo: "acme/infra", PRNumber: 7},
		Summary: bundle.Summary{
			ProjectsTotal:   2,
			ProjectsChanged: 1,
			Replace:         1,
			Drift:           1,
			OutputsChanged:  1,
			MaxRisk:         risk.Critical,
		},
		DiffGroups: []bundle.DiffGroup{
			{
				ResourceType:  "aws_launch_template",
				Action:        "replace",
				Risk:          risk.Critical,
				Parameterized: true,
				ReplacePaths:  []string{"user_data"},
				Members:       []bundle.Member{{Project: "web", Address: "aws_launch_template.app"}},
				AttrDiffs: []semantic.AttrDiff{
					{
						Path:              "user_data",
						Action:            "update",
						Format:            "text",
						UnifiedDiff:       "@@ -1 +1 @@\n-<script>alert(1)</script>\n+<script>alert(2)</script>",
						AddedLines:        1,
						RemovedLines:      1,
						ForcesReplacement: true,
					},
				},
			},
		},
		DriftGroups: []bundle.DiffGroup{
			{
				ResourceType: "aws_s3_bucket",
				Action:       "update",
				Risk:         risk.Medium,
				Members:      []bundle.Member{{Project: "web", Address: "aws_s3_bucket.assets"}},
				AttrDiffs: []semantic.AttrDiff{
					{Path: "acl", Action: "update", Format: "scalar", Before: "private", After: "public-read"},
				},
			},
		},
		OutputChanges: []bundle.OutputChange{
			{
				Project: "web",
				Name:    "endpoint",
				Action:  "update",
				Diff: semantic.AttrDiff{
					Path:   "endpoint",
					Action: "update",
					Format: "scalar",
					Before: "https://old.example.com",
					After:  "https://new.example.com",
				},
			},
		},
	}

	htmlOut, err := RenderHTML(b)
	if err != nil {
		t.Fatalf("RenderHTML() error: %v", err)
	}

	if got, want := strings.Count(htmlOut, "</script>"), strings.Count(htmlTemplate, "</script>"); got != want {
		t.Errorf("found %d closing </script> tags in HTML output, want the page's own %d", got, want)
	}

	// Verify embedded JSON + UI template support ForcesReplacement, ReplacePaths, Parameterized, DriftGroups, OutputChanges.
	checks := []string{
		`"forces_replacement":true`,
		`"replace_paths":["user_data"]`,
		`"parameterized":true`,
		`"drift_groups":[`,
		`"output_changes":[`,
		"forces replacement",
		"parameterized",
		"Detected Drift",
		"Output Changes",
		"Projects",
		"action_reason",
		"prefers-color-scheme: light",
		`id="action-filter"`,
		`id="project-filter"`,
		"Expand all",
		"Collapse all",
	}
	for _, want := range checks {
		if !strings.Contains(htmlOut, want) {
			t.Errorf("expected HTML output to contain %q", want)
		}
	}
}

// embeddedBundle returns the JSON between the page's data script tags.
func embeddedBundle(t *testing.T, page string) string {
	t.Helper()
	_, rest, ok := strings.Cut(page, `<script id="bundle" type="application/json">`)
	if !ok {
		t.Fatal("no bundle script element")
	}
	raw, _, _ := strings.Cut(rest, "</script>")
	return raw
}

func TestRenderHTMLKeepsHostileValuesInert(t *testing.T) {
	// Placeholders of the template, fmt verbs, and everything that can end or confuse a script element.
	const hostile = "{{bundle}} {{title}} %s %d%% </script><!--<script> </SCRIPT ]]> & \u2028\u2029 \"'`${x}"
	b := &bundle.Bundle{
		Context:      bundle.Context{Repo: hostile, PRNumber: 7},
		RiskFindings: []bundle.RiskFinding{{RuleID: hostile, Severity: risk.Low, Message: hostile}},
		DiffGroups: []bundle.DiffGroup{{
			ResourceType: hostile, Action: "update", Risk: risk.Low,
			AttrDiffs: []semantic.AttrDiff{{Path: hostile, UnifiedDiff: "+" + hostile}},
			Members:   []bundle.Member{{Project: hostile, Address: hostile, ActionReason: hostile}},
		}},
	}
	page, err := RenderHTML(b)
	if err != nil {
		t.Fatal(err)
	}

	raw := embeddedBundle(t, page)
	if strings.ContainsAny(raw, "<>&\u2028\u2029") {
		t.Errorf("embedded JSON is not safe inside a script element:\n%s", raw)
	}
	var got bundle.Bundle
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatalf("embedded JSON does not parse: %v", err)
	}
	if !reflect.DeepEqual(&got, b) {
		t.Errorf("embedded bundle changed:\n got %+v\nwant %+v", got, b)
	}

	wantTitle := "<title>" + html.EscapeString("Plan Review — "+hostile+" #7") + "</title>"
	if !strings.Contains(page, wantTitle) {
		t.Errorf("expected %s", wantTitle)
	}
	// Apart from the two inserted values, the page is the template, byte for byte.
	template := strings.Replace(strings.Replace(page, raw, "{{bundle}}", 1), wantTitle, "<title>{{title}}</title>", 1)
	if template != htmlTemplate {
		t.Error("rendering changed the template around the values")
	}
}

func TestHTMLTemplateIsOfflineAndBuildsNoMarkupFromValues(t *testing.T) {
	for _, bad := range []string{
		"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "createContextualFragment", "DOMParser", "eval(",
		"http:", "https:", "src=", "href=", "url(", "@import", "fetch(",
	} {
		if strings.Contains(htmlTemplate, bad) {
			t.Errorf("review.html contains %q", bad)
		}
	}
}

func TestRenderMarkdownSmallPlanOmitsZeroCompressionAndFlagsDriftAndUnknownRegions(t *testing.T) {
	b := &bundle.Bundle{
		SchemaVersion: bundle.SchemaVersion,
		PlanHash:      "sha256:abcdef0123456789",
		Summary: bundle.Summary{
			ProjectsTotal: 2,
			Drift:         1,
			MaxRisk:       risk.Low,
			RawBytes:      290,
			CompactBytes:  988,
		},
		Projects: []bundle.ProjectSummary{
			{Name: "prod-eastus", Environment: "production", Drift: 1},
			{Name: "prod-westeurope", Environment: "production"},
		},
		DriftGroups: []bundle.DiffGroup{
			{
				ResourceType: "aws_db_instance",
				Action:       "delete",
				Risk:         risk.Critical,
				Members:      []bundle.Member{{Project: "prod-eastus", Address: "aws_db_instance.primary"}},
			},
		},
	}
	md := RenderMarkdown(b, MarkdownOptions{})
	if strings.Contains(md, "0% smaller") || strings.Contains(md, "Compressed ") {
		t.Errorf("should omit meaningless compression stats when compact >= raw:\n%s", md)
	}
	if !strings.Contains(md, "Detected drift reaches `CRITICAL` risk") {
		t.Errorf("expected explicit high/critical drift distinction when proposed changes are empty:\n%s", md)
	}
	if !strings.Contains(md, "Region unknown for 2/2 project(s)") {
		t.Errorf("expected unknown region note for multi-project plan without regions:\n%s", md)
	}
}

func TestRenderHTMLAutoExpandsHighFindingsAndLabelsResourceRisk(t *testing.T) {
	for _, want := range []string{
		"All resource risks",
		"groupMatchesFinding",
		"highFindings.some",
		"Inferred Region",
		"Inferred Environment",
	} {
		if !strings.Contains(htmlTemplate, want) {
			t.Errorf("expected review.html to contain %q", want)
		}
	}
}
