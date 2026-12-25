package dedup

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/bundle"
	"github.com/lutine-dev/lutine/pkg/config"
	"github.com/lutine-dev/lutine/pkg/plan"
	"github.com/lutine-dev/lutine/pkg/render"
	"github.com/lutine-dev/lutine/pkg/risk"
	"github.com/lutine-dev/lutine/pkg/scrub"
	"github.com/lutine-dev/lutine/pkg/semantic"
)

func TestEndToEndMultiRegionDedupAndRisk(t *testing.T) {
	fixtures := []string{
		filepath.Join("..", "..", "testdata", "prod-eu-west-1.json"),
		filepath.Join("..", "..", "testdata", "prod-us-east-1.json"),
	}

	var inputs []ProjectInput
	for _, f := range fixtures {
		p, rawBytes, err := plan.LoadFile(f)
		if err != nil {
			t.Fatalf("LoadFile(%s): %v", f, err)
		}
		name := strings.TrimSuffix(filepath.Base(f), ".json")
		inputs = append(inputs, ProjectInput{
			Name:     name,
			Scrubbed: scrub.Plan(p, scrub.Options{}),
			RawBytes: rawBytes,
		})
	}

	b := Build(inputs, bundle.Context{
		Repo:     "acme/infra",
		PRNumber: 42,
		Runner:   "atlantis",
	})

	// The two regional nomad_job plans share an identical image bump and must collapse into 1 DiffGroup.
	nomadGroups := 0
	for _, g := range b.DiffGroups {
		if g.ResourceType == "nomad_job" {
			nomadGroups++
			if len(g.Members) != 2 {
				t.Errorf("expected 2 members in deduplicated nomad_job group, got %d", len(g.Members))
			}
		}
	}
	if nomadGroups != 1 {
		t.Errorf("expected 1 deduplicated nomad_job group, got %d", nomadGroups)
	}

	// Simultaneous prod multi-region workload update must raise critical multi-region-prod-change.
	if b.Summary.MaxRisk != risk.Critical {
		t.Errorf("expected max risk critical, got %s", b.Summary.MaxRisk)
	}
	foundMultiRegion := false
	for _, rf := range b.RiskFindings {
		if rf.RuleID == "multi-region-prod-change" {
			foundMultiRegion = true
		}
	}
	if !foundMultiRegion {
		t.Errorf("expected multi-region-prod-change finding, got %+v", b.RiskFindings)
	}

	// Render Markdown & HTML and ensure no leaked fixture secrets exist.
	md := render.RenderMarkdown(b, render.MarkdownOptions{AtlantisMarkers: true})
	if !strings.Contains(md, render.AtlantisStartMarker) || !strings.Contains(md, "multi-region-prod-change") {
		t.Errorf("unexpected markdown output:\n%s", md)
	}
	if strings.Contains(md, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(md, "super-secret-prod-token") {
		t.Fatalf("secret leaked into rendered markdown:\n%s", md)
	}

	htmlOut, err := render.RenderHTML(b)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	if !strings.Contains(htmlOut, "acme/infra #42") {
		t.Errorf("expected repo/PR title in HTML output")
	}
}

func TestOutputChanges(t *testing.T) {
	pB := &plan.Plan{
		FormatVersion:    "1.2",
		TerraformVersion: "1.9.0",
		OutputChanges: map[string]plan.Change{
			"zeta_url": {
				Actions: []string{"create"},
				Before:  nil,
				After:   "https://zeta.example.com",
			},
			"alpha_secret": {
				Actions:         []string{"update"},
				Before:          "old-secret-token-value",
				After:           "new-secret-token-value",
				BeforeSensitive: true,
				AfterSensitive:  true,
			},
			"noop_output": {
				Actions: []string{"no-op"},
				Before:  "same",
				After:   "same",
			},
		},
	}
	pA := &plan.Plan{
		FormatVersion:    "1.2",
		TerraformVersion: "1.9.0",
		OutputChanges: map[string]plan.Change{
			"endpoints": {
				Actions: []string{"update"},
				Before:  map[string]any{"api": "https://v1", "metrics": "https://m1"},
				After:   map[string]any{"api": "https://v2", "metrics": "https://m2"},
			},
		},
	}

	b := Build([]ProjectInput{
		{Name: "proj-b-us-east-1", Scrubbed: scrub.Plan(pB, scrub.Options{})},
		{Name: "proj-a-eu-west-1", Scrubbed: scrub.Plan(pA, scrub.Options{})},
	}, bundle.Context{})

	if b.Summary.OutputsChanged != 3 {
		t.Fatalf("Summary.OutputsChanged = %d, want 3", b.Summary.OutputsChanged)
	}
	if b.Summary.ProjectsChanged != 2 {
		t.Fatalf("Summary.ProjectsChanged = %d, want 2", b.Summary.ProjectsChanged)
	}
	if len(b.OutputChanges) != 3 {
		t.Fatalf("len(OutputChanges) = %d, want 3", len(b.OutputChanges))
	}

	// Sorted by (Project, Name).
	if b.OutputChanges[0].Project != "proj-a-eu-west-1" || b.OutputChanges[0].Name != "endpoints" {
		t.Fatalf("unexpected OutputChanges[0]: %+v", b.OutputChanges[0])
	}
	if b.OutputChanges[0].Diff.Path != "endpoints" || b.OutputChanges[0].Diff.UnifiedDiff == "" {
		t.Fatalf("expected multi-key output diff with Path=endpoints and UnifiedDiff, got %+v", b.OutputChanges[0].Diff)
	}

	if b.OutputChanges[1].Project != "proj-b-us-east-1" || b.OutputChanges[1].Name != "alpha_secret" {
		t.Fatalf("unexpected OutputChanges[1]: %+v", b.OutputChanges[1])
	}
	if !b.OutputChanges[1].Sensitive || !b.OutputChanges[1].Diff.Sensitive {
		t.Fatalf("expected alpha_secret to be marked sensitive: %+v", b.OutputChanges[1])
	}
	if strings.Contains(b.OutputChanges[1].Diff.Before, "old-secret") || strings.Contains(b.OutputChanges[1].Diff.After, "new-secret") {
		t.Fatalf("secret leaked into output diff: %+v", b.OutputChanges[1].Diff)
	}

	if b.OutputChanges[2].Project != "proj-b-us-east-1" || b.OutputChanges[2].Name != "zeta_url" || b.OutputChanges[2].Diff.Path != "zeta_url" {
		t.Fatalf("unexpected OutputChanges[2]: %+v", b.OutputChanges[2])
	}
}

func TestResourceDriftAndDriftOnlyPlan(t *testing.T) {
	driftPlanUS := &plan.Plan{
		FormatVersion:    "1.2",
		TerraformVersion: "1.9.0",
		ResourceDrift: []plan.ResourceChange{
			{
				Address: "aws_security_group.edge",
				Type:    "aws_security_group",
				Name:    "edge",
				Change: plan.Change{
					Actions: []string{"update"},
					Before:  map[string]any{"description": "edge-us-east-1-v1"},
					After:   map[string]any{"description": "edge-us-east-1-manual"},
				},
			},
			{
				Address: "aws_instance.unchanged",
				Type:    "aws_instance",
				Name:    "unchanged",
				Change: plan.Change{
					Actions: []string{"no-op"},
					Before:  map[string]any{"id": "i-1"},
					After:   map[string]any{"id": "i-1"},
				},
			},
		},
	}
	driftPlanEU := &plan.Plan{
		FormatVersion:    "1.2",
		TerraformVersion: "1.9.0",
		ResourceDrift: []plan.ResourceChange{
			{
				Address: "aws_security_group.edge",
				Type:    "aws_security_group",
				Name:    "edge",
				Change: plan.Change{
					Actions: []string{"update"},
					Before:  map[string]any{"description": "edge-eu-west-1-v1"},
					After:   map[string]any{"description": "edge-eu-west-1-manual"},
				},
			},
		},
	}

	b := Build([]ProjectInput{
		{Name: "prod-us-east-1", Scrubbed: scrub.Plan(driftPlanUS, scrub.Options{})},
		{Name: "prod-eu-west-1", Scrubbed: scrub.Plan(driftPlanEU, scrub.Options{})},
	}, bundle.Context{})

	if b.Summary.Drift != 2 {
		t.Fatalf("Summary.Drift = %d, want 2", b.Summary.Drift)
	}
	if b.Summary.ProjectsChanged != 0 || b.Summary.Add != 0 || b.Summary.Change != 0 || b.Summary.Destroy != 0 || b.Summary.Replace != 0 {
		t.Fatalf("drift-only plan must not increment mutation counts: %+v", b.Summary)
	}
	if len(b.DiffGroups) != 0 {
		t.Fatalf("expected 0 DiffGroups for drift-only plan, got %d", len(b.DiffGroups))
	}
	if len(b.DriftGroups) != 1 {
		t.Fatalf("expected 1 deduplicated DriftGroup, got %d", len(b.DriftGroups))
	}
	dg := b.DriftGroups[0]
	if len(dg.Members) != 2 || dg.Risk != risk.High {
		t.Fatalf("unexpected DriftGroup: %+v", dg)
	}
	if !dg.Parameterized || dg.AttrDiffs[0].After != "edge-<REGION>-manual" {
		t.Fatalf("expected parameterized DriftGroup diff with <REGION>, got Parameterized=%v diffs=%+v", dg.Parameterized, dg.AttrDiffs)
	}
	for _, ps := range b.Projects {
		if ps.Drift != 1 || ps.Add != 0 || ps.Change != 0 || ps.Destroy != 0 || ps.Replace != 0 {
			t.Fatalf("unexpected ProjectSummary for drift-only project: %+v", ps)
		}
	}
}

func TestReplacePathsPropagation(t *testing.T) {
	mkPlan := func(region string, rps [][]any) *plan.Plan {
		return &plan.Plan{
			FormatVersion: "1.2",
			ResourceChanges: []plan.ResourceChange{
				{
					Address: "aws_instance.app",
					Type:    "aws_instance",
					Name:    "app",
					Change: plan.Change{
						Actions:      []string{"delete", "create"},
						Before:       map[string]any{"availability_zone": region + "a", "ebs_block_device": []any{map[string]any{"volume_size": 50}}},
						After:        map[string]any{"availability_zone": region + "b", "ebs_block_device": []any{map[string]any{"volume_size": 100}}},
						ReplacePaths: rps,
					},
				},
			},
		}
	}

	// Matching replace_paths (even in different order in the raw plan) merge into 1 group.
	b := Build([]ProjectInput{
		{Name: "prod-us-east-1", Scrubbed: scrub.Plan(mkPlan("us-east-1", [][]any{{"ebs_block_device", 0, "volume_size"}, {"availability_zone"}}), scrub.Options{})},
		{Name: "prod-eu-west-1", Scrubbed: scrub.Plan(mkPlan("eu-west-1", [][]any{{"availability_zone"}, {"ebs_block_device", 0, "volume_size"}}), scrub.Options{})},
	}, bundle.Context{})

	if len(b.DiffGroups) != 1 {
		t.Fatalf("expected 1 deduplicated DiffGroup, got %d", len(b.DiffGroups))
	}
	got := b.DiffGroups[0].ReplacePaths
	if len(got) != 2 || got[0] != "availability_zone" || got[1] != "ebs_block_device[0].volume_size" {
		t.Fatalf("unexpected ReplacePaths: %v", got)
	}
	for _, ad := range b.DiffGroups[0].AttrDiffs {
		if !ad.ForcesReplacement {
			t.Errorf("expected attr %s ForcesReplacement=true", ad.Path)
		}
	}

	// Differing replace_paths stay in separate groups so replacement causes are never misattributed.
	bSplit := Build([]ProjectInput{
		{Name: "prod-us-east-1", Scrubbed: scrub.Plan(mkPlan("us-east-1", [][]any{{"ebs_block_device", 0, "volume_size"}}), scrub.Options{})},
		{Name: "prod-eu-west-1", Scrubbed: scrub.Plan(mkPlan("eu-west-1", [][]any{{"ebs_block_device", 0, "volume_size"}, {"availability_zone"}}), scrub.Options{})},
	}, bundle.Context{})
	if len(bSplit.DiffGroups) != 2 {
		t.Fatalf("expected 2 DiffGroups when replace_paths differ, got %d", len(bSplit.DiffGroups))
	}
}

func TestMultiRegionDiffNormalization(t *testing.T) {
	mkPlan := func(region string) *plan.Plan {
		return &plan.Plan{
			FormatVersion: "1.2",
			ResourceChanges: []plan.ResourceChange{
				{
					Address: "aws_s3_bucket.logs",
					Type:    "aws_s3_bucket",
					Name:    "logs",
					Change: plan.Change{
						Actions: []string{"update"},
						Before:  map[string]any{"bucket": "acme-logs-" + region + "-v1"},
						After:   map[string]any{"bucket": "acme-logs-" + region + "-v2"},
					},
				},
			},
		}
	}

	// Single-region plan should NOT parameterize.
	single := Build([]ProjectInput{
		{Name: "prod-us-east-1", Scrubbed: scrub.Plan(mkPlan("us-east-1"), scrub.Options{})},
	}, bundle.Context{})
	if single.DiffGroups[0].Parameterized {
		t.Fatalf("single-region group should not be parameterized")
	}
	if single.DiffGroups[0].AttrDiffs[0].After != "acme-logs-us-east-1-v2" {
		t.Fatalf("single-region diff should retain concrete region, got %q", single.DiffGroups[0].AttrDiffs[0].After)
	}

	// Multi-region plan collapses and replaces representative region with <REGION>.
	multi := Build([]ProjectInput{
		{Name: "prod-us-east-1", Scrubbed: scrub.Plan(mkPlan("us-east-1"), scrub.Options{})},
		{Name: "prod-eu-west-1", Scrubbed: scrub.Plan(mkPlan("eu-west-1"), scrub.Options{})},
	}, bundle.Context{})
	if len(multi.DiffGroups) != 1 {
		t.Fatalf("expected 1 collapsed group, got %d", len(multi.DiffGroups))
	}
	g := multi.DiffGroups[0]
	if !g.Parameterized {
		t.Fatalf("expected multi-region group to set Parameterized=true")
	}
	if g.AttrDiffs[0].Before != "acme-logs-<REGION>-v1" || g.AttrDiffs[0].After != "acme-logs-<REGION>-v2" {
		t.Fatalf("expected <REGION> normalized AttrDiffs, got %+v", g.AttrDiffs[0])
	}
}

func TestBuildWithConfig(t *testing.T) {
	cfg := &config.Config{
		Environments: []config.EnvironmentRule{
			{Name: "production", Match: []string{"live"}},
		},
		Regions: config.RegionConfig{
			Patterns: []string{`(?i)\bdc-[a-z]{2}\d+\b`},
			Overrides: map[string]config.ProjectOverride{
				"payments-core": {
					Region:      "dc-eu2",
					Environment: "production",
				},
			},
		},
		Risk: config.RiskConfig{
			WorkloadResources: []string{"custom_app_service"},
			Overrides: []config.RiskOverride{
				{
					ResourceType: "aws_ssm_*",
					Actions:      []string{"update"},
					Risk:         "high",
					Reason:       "SSM parameter changes require approval",
				},
			},
		},
	}

	p1 := &plan.Plan{
		FormatVersion: "1.2",
		ResourceChanges: []plan.ResourceChange{
			{
				Address: "custom_app_service.api",
				Type:    "custom_app_service",
				Name:    "api",
				Change: plan.Change{
					Actions: []string{"update"},
					Before:  map[string]any{"image": "app:v1", "dc": "dc-us1"},
					After:   map[string]any{"image": "app:v2", "dc": "dc-us1"},
				},
			},
			{
				Address: "aws_ssm_parameter.flag",
				Type:    "aws_ssm_parameter",
				Name:    "flag",
				Change: plan.Change{
					Actions: []string{"update"},
					Before:  map[string]any{"value": "off"},
					After:   map[string]any{"value": "on"},
				},
			},
		},
	}
	p2 := &plan.Plan{
		FormatVersion: "1.2",
		ResourceChanges: []plan.ResourceChange{
			{
				Address: "custom_app_service.api",
				Type:    "custom_app_service",
				Name:    "api",
				Change: plan.Change{
					Actions: []string{"update"},
					Before:  map[string]any{"image": "app:v1", "dc": "dc-eu2"},
					After:   map[string]any{"image": "app:v2", "dc": "dc-eu2"},
				},
			},
		},
	}

	b := BuildWithConfig([]ProjectInput{
		{Name: "live-dc-us1", Scrubbed: scrub.Plan(p1, scrub.Options{})},
		{Name: "payments-core", Scrubbed: scrub.Plan(p2, scrub.Options{})},
	}, bundle.Context{}, cfg)

	// Verify region & environment detection from custom pattern, environment rule, and override.
	projByName := make(map[string]bundle.ProjectSummary)
	for _, ps := range b.Projects {
		projByName[ps.Name] = ps
	}
	if ps := projByName["live-dc-us1"]; ps.Region != "dc-us1" || ps.Environment != "production" {
		t.Fatalf("unexpected live-dc-us1 metadata: %+v", ps)
	}
	if ps := projByName["payments-core"]; ps.Region != "dc-eu2" || ps.Environment != "production" {
		t.Fatalf("unexpected payments-core metadata: %+v", ps)
	}

	// Verify wildcard risk override applied to aws_ssm_parameter.
	foundSSM := false
	foundCustomWorkload := false
	for _, g := range b.DiffGroups {
		if g.ResourceType == "aws_ssm_parameter" {
			foundSSM = true
			if g.Risk != risk.High || !strings.Contains(strings.Join(g.RiskReasons, "; "), "SSM parameter changes require approval") {
				t.Fatalf("expected SSM override to high with reason, got %+v", g)
			}
		}
		if g.ResourceType == "custom_app_service" {
			foundCustomWorkload = true
			if g.Risk != risk.Medium || len(g.Members) != 2 {
				t.Fatalf("expected deduplicated medium-risk custom workload, got %+v", g)
			}
		}
	}
	if !foundSSM || !foundCustomWorkload {
		t.Fatalf("missing expected groups: foundSSM=%v foundCustomWorkload=%v", foundSSM, foundCustomWorkload)
	}

	// Custom workload across 2 production regions triggers critical multi-region-prod-change.
	if b.Summary.MaxRisk != risk.Critical {
		t.Fatalf("expected MaxRisk=critical from custom multi-region prod workload, got %q", b.Summary.MaxRisk)
	}
	foundMultiRegionCrit := false
	for _, rf := range b.RiskFindings {
		if rf.RuleID == "multi-region-prod-change" && rf.Severity == risk.Critical {
			foundMultiRegionCrit = true
		}
	}
	if !foundMultiRegionCrit {
		t.Fatalf("expected critical multi-region-prod-change finding, got %+v", b.RiskFindings)
	}
}

func TestReplacementOrdersDistinguishedAndUnsupportedFlagged(t *testing.T) {
	// Ensure forget-based replacement and destroy-based replacement do not merge into one group.
	pDeleteCreate := &plan.Plan{
		FormatVersion: "1.2",
		ResourceChanges: []plan.ResourceChange{
			{
				Address: "aws_db_instance.main",
				Type:    "aws_db_instance",
				Name:    "main",
				Change: plan.Change{
					Actions: []string{"delete", "create"},
					Before:  map[string]any{"engine_version": "14.6"},
					After:   map[string]any{"engine_version": "15.4"},
				},
			},
		},
	}
	pCreateForget := &plan.Plan{
		FormatVersion: "1.2",
		ResourceChanges: []plan.ResourceChange{
			{
				Address: "aws_db_instance.main",
				Type:    "aws_db_instance",
				Name:    "main",
				Change: plan.Change{
					Actions: []string{"create", "forget"},
					Before:  map[string]any{"engine_version": "14.6"},
					After:   map[string]any{"engine_version": "15.4"},
				},
			},
		},
	}

	b := Build([]ProjectInput{
		{Name: "staging-eu-west-1", Scrubbed: scrub.Plan(pDeleteCreate, scrub.Options{})},
		{Name: "staging-us-east-1", Scrubbed: scrub.Plan(pCreateForget, scrub.Options{})},
	}, bundle.Context{})

	if b.Summary.Replace != 2 || b.Summary.Add != 0 || b.Summary.Destroy != 0 {
		t.Fatalf("expected Replace=2 Add=0 Destroy=0, got %+v", b.Summary)
	}
	if len(b.DiffGroups) != 2 {
		t.Fatalf("expected destroy-replace and forget-replace to remain distinct DiffGroups, got %d", len(b.DiffGroups))
	}
	seenSeqs := map[string]bool{}
	for _, g := range b.DiffGroups {
		if g.Action != "replace" || g.Risk != risk.Critical {
			t.Fatalf("expected critical replace group, got %+v", g)
		}
		seenSeqs[strings.Join(g.Actions, ",")] = true
		if len(g.Members) != 1 || strings.Join(g.Members[0].Actions, ",") != strings.Join(g.Actions, ",") {
			t.Fatalf("expected member Actions to match group Actions: %+v", g)
		}
	}
	if !seenSeqs["delete,create"] || !seenSeqs["create,forget"] {
		t.Fatalf("expected both original action sequences retained, got %+v", seenSeqs)
	}

	// Unsupported action sequences in resources and outputs must be surfaced and flagged.
	pUnsupported := &plan.Plan{
		FormatVersion: "1.2",
		ResourceChanges: []plan.ResourceChange{
			{
				Address: "aws_instance.weird",
				Type:    "aws_instance",
				Name:    "weird",
				Change: plan.Change{
					Actions: []string{"refresh", "update"},
					Before:  map[string]any{"tags": map[string]any{"a": "1"}},
					After:   map[string]any{"tags": map[string]any{"a": "2"}},
				},
			},
		},
		OutputChanges: map[string]plan.Change{
			"weird_out": {
				Actions: []string{"mystery"},
				Before:  "a",
				After:   "b",
			},
		},
	}
	bu := Build([]ProjectInput{
		{Name: "dev-eu-west-1", Scrubbed: scrub.Plan(pUnsupported, scrub.Options{})},
	}, bundle.Context{})
	if bu.Summary.MaxRisk != risk.High {
		t.Fatalf("expected unsupported action sequence to raise max_risk=high, got %q", bu.Summary.MaxRisk)
	}
	if len(bu.DiffGroups) != 1 || bu.DiffGroups[0].Action != plan.ActionUnsupported {
		t.Fatalf("expected unsupported DiffGroup, got %+v", bu.DiffGroups)
	}
	foundUnsupported := false
	for _, rf := range bu.RiskFindings {
		if rf.RuleID == "unsupported-action-sequence" && len(rf.Targets) == 2 {
			foundUnsupported = true
		}
	}
	if !foundUnsupported {
		t.Fatalf("expected unsupported-action-sequence finding covering resource and output, got %+v", bu.RiskFindings)
	}
}

func TestEnvironmentMatchingPreprodNonprodRegexAndCustomProd(t *testing.T) {
	mkWorkloadPlan := func(region string) *plan.Plan {
		return &plan.Plan{
			FormatVersion: "1.2",
			ResourceChanges: []plan.ResourceChange{
				{
					Address: "nomad_job.api",
					Type:    "nomad_job",
					Name:    "api",
					Change: plan.Change{
						Actions: []string{"update"},
						Before:  map[string]any{"image": "app:v1", "dc": region},
						After:   map[string]any{"image": "app:v2", "dc": region},
					},
				},
			},
		}
	}

	t.Run("built-in avoids preprod and nonprod false positives", func(t *testing.T) {
		b := Build([]ProjectInput{
			{Name: "preprod-eu-west-1", Scrubbed: scrub.Plan(mkWorkloadPlan("eu-west-1"), scrub.Options{})},
			{Name: "nonprod-us-east-1", Scrubbed: scrub.Plan(mkWorkloadPlan("us-east-1"), scrub.Options{})},
			{Name: "pre-prod-ap-south-1", Scrubbed: scrub.Plan(mkWorkloadPlan("ap-south-1"), scrub.Options{})},
			{Name: "non-prod-eu-central-1", Scrubbed: scrub.Plan(mkWorkloadPlan("eu-central-1"), scrub.Options{})},
		}, bundle.Context{})

		for _, ps := range b.Projects {
			if ps.Environment == "production" {
				t.Errorf("project %q falsely classified as production", ps.Name)
			}
		}
		for _, rf := range b.RiskFindings {
			if rf.RuleID == "multi-region-prod-change" {
				t.Fatalf("unexpected multi-region-prod-change for preprod/nonprod projects: %+v", b.RiskFindings)
			}
		}
		if b.Summary.MaxRisk == risk.Critical {
			t.Fatalf("expected non-critical max risk for preprod/nonprod, got %q", b.Summary.MaxRisk)
		}
	})

	t.Run("example config classifies preprod/nonprod as non-production and prd regex as production", func(t *testing.T) {
		exCfg, err := config.LoadFile(filepath.Join("..", "..", "examples", ".lutine.yaml"))
		if err != nil {
			t.Fatalf("LoadFile(examples/.lutine.yaml): %v", err)
		}

		bNonProd := BuildWithConfig([]ProjectInput{
			{Name: "preprod-eu-west-1", Scrubbed: scrub.Plan(mkWorkloadPlan("eu-west-1"), scrub.Options{})},
			{Name: "nonprod-us-east-1", Scrubbed: scrub.Plan(mkWorkloadPlan("us-east-1"), scrub.Options{})},
		}, bundle.Context{}, exCfg)

		envByProj := map[string]string{}
		for _, ps := range bNonProd.Projects {
			envByProj[ps.Name] = ps.Environment
		}
		if envByProj["preprod-eu-west-1"] != "staging" {
			t.Errorf("preprod-eu-west-1 env = %q, want staging", envByProj["preprod-eu-west-1"])
		}
		if envByProj["nonprod-us-east-1"] != "development" {
			t.Errorf("nonprod-us-east-1 env = %q, want development", envByProj["nonprod-us-east-1"])
		}
		for _, rf := range bNonProd.RiskFindings {
			if rf.RuleID == "multi-region-prod-change" {
				t.Fatalf("example config must not trigger multi-region-prod-change for preprod/nonprod: %+v", bNonProd.RiskFindings)
			}
		}
	})

	t.Run("custom production name and Go regex match trigger multi-region-prod-change", func(t *testing.T) {
		cfg, err := config.Parse([]byte(`
environments:
  - name: prod
    production: true
    match:
      - '^prd-.*'
      - prod
`))
		if err != nil {
			t.Fatalf("config.Parse: %v", err)
		}

		b := BuildWithConfig([]ProjectInput{
			{Name: "prd-eu-west-1", Scrubbed: scrub.Plan(mkWorkloadPlan("eu-west-1"), scrub.Options{})},
			{Name: "prd-us-east-1", Scrubbed: scrub.Plan(mkWorkloadPlan("us-east-1"), scrub.Options{})},
		}, bundle.Context{}, cfg)

		for _, ps := range b.Projects {
			if ps.Environment != "prod" {
				t.Errorf("project %q env = %q, want prod", ps.Name, ps.Environment)
			}
		}
		if b.Summary.MaxRisk != risk.Critical {
			t.Fatalf("expected critical max_risk for custom production name 'prod', got %q", b.Summary.MaxRisk)
		}
		found := false
		for _, rf := range b.RiskFindings {
			if rf.RuleID == "multi-region-prod-change" && rf.Severity == risk.Critical {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected critical multi-region-prod-change for custom production name 'prod', got %+v", b.RiskFindings)
		}
	})
}

func TestReplacementMetadataOrderIndependence(t *testing.T) {
	mkPlan := func(replaceAttr string) *plan.Plan {
		return &plan.Plan{
			FormatVersion: "1.2",
			ResourceChanges: []plan.ResourceChange{
				{
					Address: "aws_instance.web",
					Type:    "aws_instance",
					Name:    "web",
					Change: plan.Change{
						Actions:      []string{"delete", "create"},
						Before:       map[string]any{"attr_a": "1", "attr_b": "3"},
						After:        map[string]any{"attr_a": "2", "attr_b": "4"},
						ReplacePaths: [][]any{{replaceAttr}},
					},
				},
			},
		}
	}

	inA := ProjectInput{
		Name:       "staging-eu-west-1",
		Scrubbed:   scrub.Plan(mkPlan("attr_a"), scrub.Options{}),
		RawBytes:   100,
		PlanDigest: bundle.DigestBytes([]byte("plan-a")),
	}
	inB := ProjectInput{
		Name:       "staging-us-east-1",
		Scrubbed:   scrub.Plan(mkPlan("attr_b"), scrub.Options{}),
		RawBytes:   200,
		PlanDigest: bundle.DigestBytes([]byte("plan-b")),
	}

	// Identical attribute diffs with different replace_paths must stay
	// in separate groups with accurate ForcesReplacement flags, and reversing input
	// order must produce identical DiffGroups and PlanHash.
	bForward := Build([]ProjectInput{inA, inB}, bundle.Context{})
	bReverse := Build([]ProjectInput{inB, inA}, bundle.Context{})

	if err := bForward.Validate(); err != nil {
		t.Fatalf("bForward.Validate(): %v", err)
	}
	if err := bReverse.Validate(); err != nil {
		t.Fatalf("bReverse.Validate(): %v", err)
	}
	if len(bForward.DiffGroups) != 2 {
		t.Fatalf("expected 2 groups for distinct replace_paths, got %d: %+v", len(bForward.DiffGroups), bForward.DiffGroups)
	}
	if bForward.PlanHash != bReverse.PlanHash {
		t.Fatalf("plan_hash changed when input order reversed: %s vs %s", bForward.PlanHash, bReverse.PlanHash)
	}
	if !reflect.DeepEqual(bForward.DiffGroups, bReverse.DiffGroups) {
		t.Fatalf("DiffGroups changed when input order reversed:\nforward: %+v\nreverse: %+v", bForward.DiffGroups, bReverse.DiffGroups)
	}

	for _, g := range bForward.DiffGroups {
		if len(g.Members) != 1 || len(g.ReplacePaths) != 1 {
			t.Fatalf("expected 1 member and 1 replace_path per group, got members=%d replace_paths=%v", len(g.Members), g.ReplacePaths)
		}
		wantPath := g.ReplacePaths[0]
		for _, ad := range g.AttrDiffs {
			wantForce := ad.Path == wantPath
			if ad.ForcesReplacement != wantForce {
				t.Errorf("group %s attr %s ForcesReplacement=%v, want %v", g.Members[0].Project, ad.Path, ad.ForcesReplacement, wantForce)
			}
		}
	}

	// Two inputs with identical replace_paths still collapse into 1 group regardless of order.
	inB2 := ProjectInput{
		Name:     "staging-us-east-1",
		Scrubbed: scrub.Plan(mkPlan("attr_a"), scrub.Options{}),
		RawBytes: 300,
	}
	bMerged1 := Build([]ProjectInput{inA, inB2}, bundle.Context{})
	bMerged2 := Build([]ProjectInput{inB2, inA}, bundle.Context{})
	if len(bMerged1.DiffGroups) != 1 || len(bMerged1.DiffGroups[0].Members) != 2 {
		t.Fatalf("expected identical replace_paths to merge into 1 group of 2 members, got %+v", bMerged1.DiffGroups)
	}
	if bMerged1.PlanHash != bMerged2.PlanHash {
		t.Fatalf("merged plan_hash differed on order reversal: %s vs %s", bMerged1.PlanHash, bMerged2.PlanHash)
	}
}

func TestBundleOptionalFieldsPlanDigestAndParanoid(t *testing.T) {
	p := &plan.Plan{
		FormatVersion: "1.2",
		ResourceChanges: []plan.ResourceChange{
			{
				Address: "aws_instance.app",
				Type:    "aws_instance",
				Name:    "app",
				Change: plan.Change{
					Actions: []string{"update"},
					Before:  map[string]any{"instance_type": "t3.small"},
					After:   map[string]any{"instance_type": "t3.medium"},
				},
			},
		},
	}

	digestKey := []byte("0123456789abcdef-test-key")
	compactDigest, err := bundle.KeyedDigestBytes(digestKey, []byte(`{"compact":true}`))
	if err != nil {
		t.Fatal(err)
	}
	prettyDigest, err := bundle.KeyedDigestBytes(digestKey, []byte("{\n  \"compact\": true\n}\n"))
	if err != nil {
		t.Fatal(err)
	}

	bCompact := Build([]ProjectInput{
		{
			Name:       "dev-eu-west-1",
			Scrubbed:   scrub.Plan(p, scrub.Options{Paranoid: true}),
			RawBytes:   512,
			PlanDigest: compactDigest,
			Paranoid:   true,
		},
	}, bundle.Context{Author: "alice"})

	bPretty := Build([]ProjectInput{
		{
			Name:       "dev-eu-west-1",
			Scrubbed:   scrub.Plan(p, scrub.Options{Paranoid: true}),
			RawBytes:   4096,
			PlanDigest: prettyDigest,
			Paranoid:   true,
		},
	}, bundle.Context{Author: "bob"})

	if err := bCompact.Validate(); err != nil {
		t.Fatalf("bCompact.Validate(): %v", err)
	}
	if err := bPretty.Validate(); err != nil {
		t.Fatalf("bPretty.Validate(): %v", err)
	}
	if !bCompact.Paranoid {
		t.Errorf("expected bCompact.Paranoid=true")
	}
	if bCompact.Context.Author != "alice" {
		t.Errorf("Context.Author = %q, want alice", bCompact.Context.Author)
	}
	if bCompact.Projects[0].PlanDigest == bPretty.Projects[0].PlanDigest {
		t.Errorf("expected distinct raw plan_digest values")
	}
	if bCompact.PlanHash != bPretty.PlanHash {
		t.Errorf("expected identical plan_hash regardless of raw_bytes/plan_digest/author: %s vs %s", bCompact.PlanHash, bPretty.PlanHash)
	}
}

// buildAttr builds one plan per project, in which aws_instance.web changes attribute "v".
func buildAttr(t *testing.T, cfg *config.Config, values map[string][2]string) *bundle.Bundle {
	t.Helper()
	var inputs []ProjectInput
	for name, v := range values {
		p := &plan.Plan{
			FormatVersion: "1.2",
			ResourceChanges: []plan.ResourceChange{{
				Address: "aws_instance.web", Type: "aws_instance", Name: "web",
				Change: plan.Change{Actions: []string{"update"}, Before: map[string]any{"v": v[0]}, After: map[string]any{"v": v[1]}},
			}},
		}
		inputs = append(inputs, ProjectInput{Name: name, Scrubbed: scrub.Plan(p, scrub.Options{})})
	}
	return BuildWithConfig(inputs, bundle.Context{}, cfg)
}

func TestTokensMatchWholeWordsOnly(t *testing.T) {
	cases := []struct {
		name      string
		values    map[string][2]string
		groups    int
		wantAfter string // of the first group, if there is one group
	}{
		{"region inside a word",
			map[string][2]string{"prod-us": {"status: ok", "status: down"}, "prod-eu": {"status: ok", "status: down"}}, 1, "status: down"},
		{"project inside a word",
			map[string][2]string{"web": {"webhook on", "webhook off"}, "api": {"webhook on", "webhook off"}}, 1, "webhook off"},
		{"region as a word in identical text",
			map[string][2]string{"prod-us": {"en-us a", "en-us b"}, "prod-eu": {"en-us a", "en-us b"}}, 1, "en-us b"},
		{"same literal region everywhere",
			map[string][2]string{"prod-us-east-1": {"s3.us-east-1 a", "s3.us-east-1 b"}, "prod-eu-west-1": {"s3.us-east-1 a", "s3.us-east-1 b"}}, 1, "s3.us-east-1 b"},
		{"own region",
			map[string][2]string{"prod-us": {"logs-us-1", "logs-us-2"}, "prod-eu": {"logs-eu-1", "logs-eu-2"}}, 1, "logs-<REGION>-2"},
		{"availability zone",
			map[string][2]string{"prod-us-east-1": {"us-east-1a", "us-east-1b"}, "prod-eu-west-1": {"eu-west-1a", "eu-west-1b"}}, 1, "<REGION>b"},
		{"region after an escaped newline",
			map[string][2]string{"prod-us-east-1": {`x\nus-east-1 a`, `x\nus-east-1 b`}, "prod-eu-west-1": {`x\neu-west-1 a`, `x\neu-west-1 b`}}, 1, `x\n<REGION> b`},
		{"longer region with the same prefix",
			map[string][2]string{"prod-us-east-1": {"us-east-10 a", "us-east-10 b"}, "prod-eu-west-1": {"eu-west-10 a", "eu-west-10 b"}}, 2, ""},
		{"one project points at another region",
			map[string][2]string{"a-us-east-1": {"us-east-1 a", "us-east-1 b"}, "b-eu-west-1": {"eu-west-1 a", "eu-west-1 b"}, "c-ap-south-1": {"us-east-1 a", "us-east-1 b"}}, 2, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := buildAttr(t, nil, tc.values)
			if len(b.DiffGroups) != tc.groups {
				t.Fatalf("got %d groups, want %d: %+v", len(b.DiffGroups), tc.groups, b.DiffGroups)
			}
			if tc.groups != 1 {
				return
			}
			g := b.DiffGroups[0]
			if len(g.Members) != len(tc.values) {
				t.Errorf("got %d members, want %d", len(g.Members), len(tc.values))
			}
			if g.AttrDiffs[0].After != tc.wantAfter {
				t.Errorf("After = %q, want %q", g.AttrDiffs[0].After, tc.wantAfter)
			}
			if want := strings.Contains(tc.wantAfter, "<"); g.Parameterized != want {
				t.Errorf("Parameterized = %v, want %v", g.Parameterized, want)
			}
		})
	}
}

// Regions named only by continent must still count for the multi-region rule.
func TestShortRegionNamesTriggerMultiRegionFinding(t *testing.T) {
	b := buildAttr(t, nil, map[string][2]string{"prod-us": {"a", "b"}, "prod-eu": {"a", "b"}})
	for _, f := range b.RiskFindings {
		if f.RuleID == "multi-region-prod-change" {
			return
		}
	}
	t.Fatalf("no multi-region-prod-change in %+v", b.RiskFindings)
}

func TestOverrideLowersMaxRisk(t *testing.T) {
	p := &plan.Plan{
		FormatVersion: "1.2",
		ResourceChanges: []plan.ResourceChange{{
			Address: "aws_iam_policy.ci", Type: "aws_iam_policy", Name: "ci",
			Change: plan.Change{Actions: []string{"update"}, Before: map[string]any{"name": "a"}, After: map[string]any{"name": "b"}},
		}},
	}
	in := []ProjectInput{{Name: "sandbox", Scrubbed: scrub.Plan(p, scrub.Options{})}}
	if b := Build(in, bundle.Context{}); b.Summary.MaxRisk != risk.High {
		t.Fatalf("without override: max risk %q, want high", b.Summary.MaxRisk)
	}
	cfg := &config.Config{Risk: config.RiskConfig{Overrides: []config.RiskOverride{{ResourceType: "aws_iam_policy", Risk: "low"}}}}
	if b := BuildWithConfig(in, bundle.Context{}, cfg); b.Summary.MaxRisk != risk.Low {
		t.Fatalf("with override: max risk %q, want low; findings %+v", b.Summary.MaxRisk, b.RiskFindings)
	}
}

func TestOutputDiffIsNotHTMLEscaped(t *testing.T) {
	p := &plan.Plan{
		FormatVersion: "1.2",
		OutputChanges: map[string]plan.Change{"alerts": {
			Actions: []string{"update"},
			Before:  map[string]any{"cpu": "a > 1", "mem": "b > 1"},
			After:   map[string]any{"cpu": "a > 2 && x < 3", "mem": "b > 2"},
		}},
	}
	b := Build([]ProjectInput{{Name: "p", Scrubbed: scrub.Plan(p, scrub.Options{})}}, bundle.Context{})
	if d := b.OutputChanges[0].Diff.UnifiedDiff; !strings.Contains(d, "a > 2 && x < 3") {
		t.Fatalf("escaped output diff:\n%s", d)
	}
}

// An output entry must say which part of the output it covers, or removing one element reads as if the
// whole output changed.
func TestOutputDiffNamesTheChangedPart(t *testing.T) {
	cases := []struct {
		name          string
		before, after any
		wantPath      string
		wantLine      string
	}{
		{"whole value", "a", "b", "o", "- `p:o` (update): `a` → `b`"},
		{"list element removed", []any{"a", "b", "c"}, []any{"b", "c"}, "o[0]", "- `p:o[0]` (update): `a` → `null`"},
		{"object removed", []any{map[string]any{"id": "a"}, map[string]any{"id": "b"}}, []any{map[string]any{"id": "b"}}, "o[0]", "- `p:o[0]` (update) _("},
		{"map key", map[string]any{"api": "v1", "web": "v1"}, map[string]any{"api": "v2", "web": "v1"}, "o.api", "- `p:o.api` (update): `v1` → `v2`"},
		{"several keys", map[string]any{"api": "v1", "web": "v1"}, map[string]any{"api": "v2", "web": "v2"}, "o", "- `p:o` (update) _("},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &plan.Plan{FormatVersion: "1.2", OutputChanges: map[string]plan.Change{
				"o": {Actions: []string{"update"}, Before: tc.before, After: tc.after},
			}}
			b := Build([]ProjectInput{{Name: "p", Scrubbed: scrub.Plan(p, scrub.Options{})}}, bundle.Context{})
			if got := b.OutputChanges[0].Diff.Path; got != tc.wantPath {
				t.Errorf("path %q, want %q", got, tc.wantPath)
			}
			if md := render.RenderMarkdown(b, render.MarkdownOptions{}); !strings.Contains(md, tc.wantLine) {
				t.Errorf("no %q in:\n%s", tc.wantLine, md)
			}
		})
	}
}

// Two projects that reorder different lists must not share a group, which would show only one of them.
func TestDifferentReordersAreNotGrouped(t *testing.T) {
	var inputs []ProjectInput
	for name, letters := range map[string]string{"one": "abc", "two": "xyz"} {
		var l []any
		for _, c := range letters {
			l = append(l, strings.Repeat(string(c), 40))
		}
		p := &plan.Plan{FormatVersion: "1.2", ResourceChanges: []plan.ResourceChange{{
			Address: "aws_x.y", Type: "aws_x", Name: "y",
			Change: plan.Change{Actions: []string{"update"}, Before: map[string]any{"l": l}, After: map[string]any{"l": []any{l[2], l[0], l[1]}}},
		}}}
		inputs = append(inputs, ProjectInput{Name: name, Scrubbed: scrub.Plan(p, scrub.Options{})})
	}
	if b := Build(inputs, bundle.Context{}); len(b.DiffGroups) != 2 {
		t.Fatalf("got %d groups, want 2: %+v", len(b.DiffGroups), b.DiffGroups)
	}
}

// Project names often come from file names, which need not be valid UTF-8.
func TestProjectNameWithInvalidUTF8SurvivesRoundTrip(t *testing.T) {
	b := buildAttr(t, nil, map[string][2]string{"caf\xe9\xe8": {"a", "b"}})
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := bundle.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if want := "caf\ufffd\ufffd"; got.Projects[0].Name != want || b.Projects[0].Name != want {
		t.Errorf("name %q before and %q after, want %q", b.Projects[0].Name, got.Projects[0].Name, want)
	}
}

// Validate runs on every pushed bundle, so it must accept whatever Build makes of a plan.
func TestEveryBuiltBundleIsValid(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	pick := func(options ...string) string { return options[r.Intn(len(options))] }
	changes := func(prefix string) string {
		var out []string
		for i := range r.Intn(6) {
			typ := pick("aws_db_instance", "aws_iam_policy", "null_resource", "nomad_job")
			actions := pick(`"create"`, `"update"`, `"delete"`, `"no-op"`, `"read"`, `"forget"`, `"delete","create"`,
				`"create","delete"`, `"forget","create"`, `"create","forget"`, `"create","update"`)
			value := func() string {
				return pick(`null`, `{"n":9007199254740993}`, `{"n":1.0,"l":["a","b"]}`, `{"n":1,"l":["b"],"password":"hunter2hunter2"}`,
					`{"l":[{"x":"a"},{"x":"us-east-1"}],"blob":"{\"a\": \"<b>\"}"}`)
			}
			out = append(out, fmt.Sprintf(`{"address":"%s.%s%d","mode":"managed","type":%q,"name":"n","change":{"actions":[%s],"before":%s,"after":%s,"after_unknown":%s,"before_sensitive":%s,"after_sensitive":{}}}`,
				typ, prefix, i, typ, actions, value(), value(), pick(`{}`, `{"n":true}`), pick(`{}`, `{"n":true}`)))
		}
		return strings.Join(out, ",")
	}
	for i := range 500 {
		var inputs []ProjectInput
		for _, name := range []string{"prod-us-east-1", "prod-eu-west-1", "dev"}[:1+r.Intn(3)] {
			raw := fmt.Sprintf(`{"format_version":"1.2","complete":%s,"resource_changes":[%s],"resource_drift":[%s],"output_changes":{"o":{"actions":[%s],"before":1,"after":%s}}}`,
				pick("true", "false"), changes("r"), changes("d"), pick(`"update"`, `"no-op"`, `"create"`), pick("1", "1.0", "2", `"x"`))
			p, n, err := plan.LoadReader(strings.NewReader(raw))
			if err != nil {
				t.Fatalf("%v in %s", err, raw)
			}
			paranoid := r.Intn(4) == 0
			inputs = append(inputs, ProjectInput{Name: name, Scrubbed: scrub.Plan(p, scrub.Options{Paranoid: paranoid}), RawBytes: n, Paranoid: paranoid})
		}
		b := Build(inputs, bundle.Context{Repo: "acme/infra"})
		if err := b.Validate(); err != nil {
			t.Fatalf("plan %d: %v", i, err)
		}
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bundle.Parse(raw); err != nil {
			t.Fatalf("plan %d after a round trip: %v", i, err)
		}
	}
}

// planInput builds a plan from the JSON of its resource_changes and resource_drift.
func planInput(t *testing.T, name, changes, drift string) ProjectInput {
	t.Helper()
	p, n, err := plan.LoadReader(strings.NewReader(fmt.Sprintf(`{"format_version":"1.2","resource_changes":[%s],"resource_drift":[%s]}`, changes, drift)))
	if err != nil {
		t.Fatal(err)
	}
	return ProjectInput{Name: name, Scrubbed: scrub.Plan(p, scrub.Options{}), RawBytes: n}
}

func attrDiff(t *testing.T, g bundle.DiffGroup, path string) semantic.AttrDiff {
	t.Helper()
	for _, d := range g.AttrDiffs {
		if d.Path == path {
			return d
		}
	}
	t.Fatalf("no entry for %q in %+v", path, g.AttrDiffs)
	return semantic.AttrDiff{}
}

// The two changes are cut down from real plans of the Nomad and AWS providers. Terraform lists a computed
// attribute with its old value, which depends on how often each target was applied before.
func TestOldValuesOfUnknownAttributesDoNotSplitGroups(t *testing.T) {
	changes := func(region, image, index, revision string) string {
		return strings.NewReplacer("REGION", region, "IMAGE", image, "INDEX", index, "REVISION", revision).Replace(`
			{"address":"nomad_job.api","type":"nomad_job","name":"api","change":{"actions":["update"],
				"before":{"allocation_ids":[],"jobspec":"job \"api-REGION\" {\n  image = \"api:v1\"\n}\n","modify_index":"INDEX","region":"global"},
				"after":{"jobspec":"job \"api-REGION\" {\n  image = \"api:IMAGE\"\n}\n"},
				"after_unknown":{"allocation_ids":true,"modify_index":true,"region":true}}},
			{"address":"aws_ecs_task_definition.api","type":"aws_ecs_task_definition","name":"api","change":{"actions":["delete","create"],
				"before":{"arn":"arn:aws:ecs:REGION:123456789012:task-definition/api:REVISION","arn_without_revision":"arn:aws:ecs:REGION:123456789012:task-definition/api","container_definitions":"[{\"image\":\"api:v1\"}]","id":"api","revision":REVISION},
				"after":{"container_definitions":"[{\"image\":\"api:IMAGE\"}]"},
				"after_unknown":{"arn":true,"arn_without_revision":true,"id":true,"revision":true},
				"replace_paths":[["container_definitions"]]}}`)
	}
	b := Build([]ProjectInput{
		planInput(t, "prod-eu-west-1", changes("eu-west-1", "v2", "9", "1"), ""),
		planInput(t, "prod-us-east-1", changes("us-east-1", "v2", "14", "3"), ""),
		planInput(t, "prod-us-west-2", changes("us-west-2", "v3", "14", "3"), ""),
	}, bundle.Context{})
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}

	// us-west-2 gets another image, so it stays on its own.
	if len(b.DiffGroups) != 4 {
		t.Fatalf("got %d groups, want 4: %+v", len(b.DiffGroups), b.DiffGroups)
	}
	for _, g := range b.DiffGroups {
		want := map[string]string{"allocation_ids": "[]", "modify_index": "(differs by target)", "region": "global"}
		if g.ResourceType == "aws_ecs_task_definition" {
			want = map[string]string{
				"arn":                  "(differs by target)",
				"arn_without_revision": "arn:aws:ecs:<REGION>:123456789012:task-definition/api",
				"id":                   "api",
				"revision":             "(differs by target)",
			}
		}
		if len(g.Members) == 1 {
			if g.Members[0].Project != "prod-us-west-2" {
				t.Fatalf("%s is not grouped: %+v", g.ResourceType, g.Members)
			}
			for path := range want {
				if before := attrDiff(t, g, path).Before; before == "(differs by target)" || strings.Contains(before, "<REGION>") {
					t.Errorf("%s %s of a single target: old value %q is not shown", g.ResourceType, path, before)
				}
			}
			continue
		}
		if len(g.Members) != 2 || !g.Parameterized {
			t.Errorf("%s: want 2 members and a parameterized group, got %+v", g.ResourceType, g)
		}
		for path, before := range want {
			if d := attrDiff(t, g, path); d.Before != before || d.After != "(known after apply)" {
				t.Errorf("%s %s: got %q -> %q, want %q", g.ResourceType, path, d.Before, d.After, before)
			}
		}
	}
}

func TestOldValueDisplay(t *testing.T) {
	for name, tc := range map[string]struct {
		old  map[string]string // project -> old value
		want string
	}{
		"same text that holds the region of one target": {map[string]string{"prod-us": "en-us", "prod-eu": "en-us"}, "en-us"},
		"only the region differs":                       {map[string]string{"prod-us": "fn-us", "prod-eu": "fn-eu"}, "fn-<REGION>"},
		"more than the region differs":                  {map[string]string{"prod-us": "fn-us", "prod-eu": "fn-eu-2"}, "(differs by target)"},
		"one of three differs":                          {map[string]string{"prod-ap": "7", "prod-eu": "7", "prod-us": "8"}, "(differs by target)"},
		"project named like the text for unknown":       {map[string]string{"apply": "1", "target": "2"}, "(differs by target)"},
	} {
		t.Run(name, func(t *testing.T) {
			var inputs []ProjectInput
			for project, old := range tc.old {
				inputs = append(inputs, planInput(t, project, fmt.Sprintf(`{"address":"x.y","type":"x","name":"y","change":{"actions":["update"],
					"before":{"name":"%[1]s","v":%[2]q},"after":{"name":"%[1]s-2"},"after_unknown":{"v":true}}}`, project, old), ""))
			}
			b := Build(inputs, bundle.Context{})
			if len(b.DiffGroups) != 1 {
				t.Fatalf("got %d groups, want 1: %+v", len(b.DiffGroups), b.DiffGroups)
			}
			if d := attrDiff(t, b.DiffGroups[0], "v"); d.Before != tc.want || d.After != "(known after apply)" {
				t.Errorf("got %q -> %q, want %q -> (known after apply)", d.Before, d.After, tc.want)
			}
		})
	}
}

// After the first refresh, providers often store {} or [] where the state had null. Terraform reports that
// as drift. The first two are cut down from real plans of the AWS and Nomad providers.
func TestDriftFromNullToEmptyIsLeftOut(t *testing.T) {
	const update = `{"address":"x.y","type":"aws_iam_policy","name":"y","change":{"actions":["update"],"before":%s,"after":%s}}`
	for name, tc := range map[string]struct {
		before, after string
		want          int
		paths         []string
	}{
		"empty map":            {`{"name":"a","tags":null}`, `{"name":"a","tags":{}}`, 0, nil},
		"empty list in a list": {`{"g":[{"count":4,"name":"a","volumes":null}]}`, `{"g":[{"count":4,"name":"a","volumes":[]}]}`, 0, nil},
		"empty to null":        {`{"tags":{}}`, `{"tags":null}`, 0, nil},
		"next to a change":     {`{"policy":"a","tags":null}`, `{"policy":"b","tags":{}}`, 1, []string{"policy"}},
		"null in a list":       {`{"l":[]}`, `{"l":[null]}`, 1, []string{"l[0]"}},
		"tag added":            {`{"tags":null}`, `{"tags":{"a":"b"}}`, 1, []string{"tags.a"}},
	} {
		t.Run(name, func(t *testing.T) {
			b := Build([]ProjectInput{planInput(t, "prod", "", fmt.Sprintf(update, tc.before, tc.after))}, bundle.Context{})
			if err := b.Validate(); err != nil {
				t.Fatal(err)
			}
			if b.Summary.Drift != tc.want || b.Projects[0].Drift != tc.want || len(b.DriftGroups) != tc.want {
				t.Fatalf("drift: got %d, %d in the project and %d groups, want %d", b.Summary.Drift, b.Projects[0].Drift, len(b.DriftGroups), tc.want)
			}
			var paths []string
			for _, g := range b.DriftGroups {
				for _, d := range g.AttrDiffs {
					paths = append(paths, d.Path)
				}
			}
			if !reflect.DeepEqual(paths, tc.paths) {
				t.Errorf("got paths %v, want %v", paths, tc.paths)
			}
		})
	}

	// A planned update is carried out whatever it changes, so it is always listed.
	b := Build([]ProjectInput{planInput(t, "prod", fmt.Sprintf(update, `{"tags":null}`, `{"tags":{}}`), "")}, bundle.Context{})
	if b.Summary.Change != 1 || len(b.DiffGroups) != 1 {
		t.Errorf("planned update left out: %+v", b.Summary)
	}

	// Masking can make both sides look the same. That must not hide the drift.
	masked := map[string]any{"password": "[REDACTED:secret]"}
	b = Build([]ProjectInput{{Name: "prod", Scrubbed: &scrub.ScrubbedPlan{Plan: &plan.Plan{ResourceDrift: []plan.ResourceChange{{
		Address: "x.y", Type: "x", Name: "y", Change: plan.Change{Actions: []string{"update"}, Before: masked, After: masked},
	}}}}}}, bundle.Context{})
	if b.Summary.Drift != 1 {
		t.Errorf("masked drift left out: %+v", b.Summary)
	}
}

func TestInferRegionGCPAndCloudRegions(t *testing.T) {
	cases := map[string]string{
		"prod-us-central1":             "us-central1",
		"prod-us-east4":                "us-east4",
		"prod-us-south1":               "us-south1",
		"prod-europe-west1":            "europe-west1",
		"prod-europe-west12":           "europe-west12",
		"prod-europe-central2":         "europe-central2",
		"prod-europe-southwest1":       "europe-southwest1",
		"prod-asia-southeast1":         "asia-southeast1",
		"prod-asia-northeast3":         "asia-northeast3",
		"prod-northamerica-northeast1": "northamerica-northeast1",
		"prod-southamerica-east1":      "southamerica-east1",
		"prod-australia-southeast2":    "australia-southeast2",
		"prod-me-central1":             "me-central1",
		"prod-me-west1":                "me-west1",
		"prod-africa-south1":           "africa-south1",
		"prod_us-central1":             "us-central1",
		"prod-ca-central-1":            "ca-central-1",
		"prod-sa-east-1":               "sa-east-1",
		"prod-af-south-1":              "af-south-1",
		"prod-us-gov-west-1":           "us-gov-west-1",
		"eu-app-europe-west4":          "europe-west4",
		"us-app-us-central1":           "us-central1",
		"prod-us":                      "us",
		"prod-eu":                      "eu",
		"status-service":               "",
		"europe-notes":                 "",
	}
	for name, want := range cases {
		if got := inferRegion(name); got != want {
			t.Errorf("inferRegion(%q) = %q, want %q", name, got, want)
		}
	}

	// GCP multi-region prod changes group with <REGION> (including zones like us-central1-a) and trigger multi-region-prod-change.
	b := buildAttr(t, nil, map[string][2]string{
		"prod-us-central1":  {"projects/p/zones/us-central1-a", "projects/p/zones/us-central1-b"},
		"prod-europe-west1": {"projects/p/zones/europe-west1-a", "projects/p/zones/europe-west1-b"},
	})
	if len(b.DiffGroups) != 1 || !b.DiffGroups[0].Parameterized || b.DiffGroups[0].AttrDiffs[0].After != "projects/p/zones/<REGION>-b" {
		t.Fatalf("expected parameterized GCP group, got %+v", b.DiffGroups)
	}
	foundMultiRegion := false
	for _, rf := range b.RiskFindings {
		if rf.RuleID == "multi-region-prod-change" {
			foundMultiRegion = true
		}
	}
	if !foundMultiRegion {
		t.Fatalf("expected multi-region-prod-change for GCP regions, got %+v", b.RiskFindings)
	}
}

func TestDeletesGroupAcrossRegionsWhenOnlyGeneratedValuesDiffer(t *testing.T) {
	t.Run("ECS task definition, IAM policy, security group, and Kubernetes deployment deletes group across regions", func(t *testing.T) {
		mkChanges := func(region, account, sgID, vpcID, policyID, revision, uid, image string) string {
			return strings.NewReplacer(
				"REGION", region, "ACCOUNT", account, "SGID", sgID, "VPCID", vpcID,
				"POLID", policyID, "REV", revision, "UID", uid, "IMAGE", image,
			).Replace(`
				{"address":"aws_ecs_task_definition.api","type":"aws_ecs_task_definition","name":"api","change":{"actions":["delete"],
					"before":{"arn":"arn:aws:ecs:REGION:ACCOUNT:task-definition/api:REV","arn_without_revision":"arn:aws:ecs:REGION:ACCOUNT:task-definition/api","container_definitions":"[{\"image\":\"api:IMAGE\"}]","id":"api","revision":REV},
					"after":null}},
				{"address":"aws_iam_policy.reader","type":"aws_iam_policy","name":"reader","change":{"actions":["delete"],
					"before":{"arn":"arn:aws:iam::ACCOUNT:policy/REGION-reader","id":"arn:aws:iam::ACCOUNT:policy/REGION-reader","name":"REGION-reader","policy":"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\"],\"Resource\":\"*\"}]}","policy_id":"POLID"},
					"after":null}},
				{"address":"aws_security_group.api","type":"aws_security_group","name":"api","change":{"actions":["delete"],
					"before":{"arn":"arn:aws:ec2:REGION:ACCOUNT:security-group/SGID","description":"API SG","id":"SGID","ingress":[{"cidr_blocks":["10.0.0.0/8"],"from_port":443,"protocol":"tcp","to_port":443}],"name":"REGION-api","owner_id":"ACCOUNT","vpc_id":"VPCID"},
					"after":null}},
				{"address":"kubernetes_deployment.api","type":"kubernetes_deployment","name":"api","change":{"actions":["delete"],
					"before":{"id":"default/api","metadata":[{"generation":REV,"name":"api","namespace":"default","resource_version":"100REV","uid":"UID"}],"spec":[{"replicas":2}]},
					"after":null}}`)
		}

		inEU := planInput(t, "prod-eu-west-1", mkChanges("eu-west-1", "111111111111", "sg-01111111111111111", "vpc-01111111111111111", "ANPA1111111111111", "1", "1111-aaaa", "v2"), "")
		inUS := planInput(t, "prod-us-east-1", mkChanges("us-east-1", "222222222222", "sg-02222222222222222", "vpc-02222222222222222", "ANPA2222222222222", "3", "2222-bbbb", "v2"), "")
		// us-west-2 has a different container image and must stay in its own group.
		inWest := planInput(t, "prod-us-west-2", mkChanges("us-west-2", "333333333333", "sg-03333333333333333", "vpc-03333333333333333", "ANPA3333333333333", "5", "3333-cccc", "v3"), "")

		b := Build([]ProjectInput{inEU, inUS, inWest}, bundle.Context{})
		if err := b.Validate(); err != nil {
			t.Fatal(err)
		}
		// Order independence check.
		bRev := Build([]ProjectInput{inWest, inUS, inEU}, bundle.Context{})
		if b.PlanHash != bRev.PlanHash {
			t.Fatalf("plan_hash depended on input order: %s vs %s", b.PlanHash, bRev.PlanHash)
		}

		// 4 resource types, with aws_ecs_task_definition split into 2 groups (v2 vs v3) => 5 groups total.
		if len(b.DiffGroups) != 5 {
			t.Fatalf("got %d groups, want 5: %+v", len(b.DiffGroups), b.DiffGroups)
		}

		for _, g := range b.DiffGroups {
			switch g.ResourceType {
			case "aws_ecs_task_definition":
				if len(g.Members) == 1 {
					if g.Members[0].Project != "prod-us-west-2" {
						t.Fatalf("unexpected single ECS member: %+v", g.Members)
					}
					if got := attrDiff(t, g, "revision").Before; got != "5" {
						t.Errorf("single-target revision = %q, want literal 5", got)
					}
				} else {
					if len(g.Members) != 2 {
						t.Fatalf("ECS grouped members = %d, want 2", len(g.Members))
					}
					if got := attrDiff(t, g, "id").Before; got != "api" {
						t.Errorf("identical id = %q, want api", got)
					}
					if got := attrDiff(t, g, "arn").Before; got != differsByTarget {
						t.Errorf("arn = %q, want %q", got, differsByTarget)
					}
					if got := attrDiff(t, g, "revision").Before; got != differsByTarget {
						t.Errorf("revision = %q, want %q", got, differsByTarget)
					}
				}
			case "aws_iam_policy":
				if len(g.Members) != 3 {
					t.Fatalf("IAM policy members = %d, want 3", len(g.Members))
				}
				if got := attrDiff(t, g, "policy_id").Before; got != differsByTarget {
					t.Errorf("policy_id = %q, want %q", got, differsByTarget)
				}
				if got := attrDiff(t, g, "name").Before; got != "<REGION>-reader" {
					t.Errorf("name = %q, want <REGION>-reader", got)
				}
			case "aws_security_group":
				if len(g.Members) != 3 {
					t.Fatalf("security group members = %d, want 3", len(g.Members))
				}
				for _, path := range []string{"id", "arn", "owner_id", "vpc_id"} {
					if got := attrDiff(t, g, path).Before; got != differsByTarget {
						t.Errorf("sg %s = %q, want %q", path, got, differsByTarget)
					}
				}
			case "kubernetes_deployment":
				if len(g.Members) != 3 {
					t.Fatalf("k8s deployment members = %d, want 3", len(g.Members))
				}
				if got := attrDiff(t, g, "id").Before; got != "default/api" {
					t.Errorf("k8s identical id = %q, want default/api", got)
				}
				for _, path := range []string{"metadata[0].uid", "metadata[0].resource_version", "metadata[0].generation"} {
					if got := attrDiff(t, g, path).Before; got != differsByTarget {
						t.Errorf("k8s %s = %q, want %q", path, got, differsByTarget)
					}
				}
			}
		}
	})

	t.Run("region-only ARN difference parameterizes instead of differs by target", func(t *testing.T) {
		mkPolicy := func(region, polID string) string {
			return fmt.Sprintf(`{"address":"aws_iam_policy.r","type":"aws_iam_policy","name":"r","change":{"actions":["delete"],
				"before":{"arn":"arn:aws:iam::123456789012:policy/%s-r","id":"arn:aws:iam::123456789012:policy/%s-r","policy_id":%q,"name":"%s-r"},
				"after":null}}`, region, region, polID, region)
		}
		b := Build([]ProjectInput{
			planInput(t, "prod-eu-west-1", mkPolicy("eu-west-1", "ANPA111"), ""),
			planInput(t, "prod-us-east-1", mkPolicy("us-east-1", "ANPA222"), ""),
		}, bundle.Context{})
		if len(b.DiffGroups) != 1 || !b.DiffGroups[0].Parameterized {
			t.Fatalf("expected 1 parameterized group, got %+v", b.DiffGroups)
		}
		if got := attrDiff(t, b.DiffGroups[0], "arn").Before; got != "arn:aws:iam::123456789012:policy/<REGION>-r" {
			t.Errorf("arn = %q, want region-parameterized ARN", got)
		}
		if got := attrDiff(t, b.DiffGroups[0], "policy_id").Before; got != differsByTarget {
			t.Errorf("policy_id = %q, want %q", got, differsByTarget)
		}
	})

	t.Run("forget actions also group across regions", func(t *testing.T) {
		mkForget := func(region, id string) string {
			return fmt.Sprintf(`{"address":"aws_s3_bucket.logs","type":"aws_s3_bucket","name":"logs","change":{"actions":["forget"],
				"before":{"arn":"arn:aws:s3:::%s-logs","bucket":"%s-logs","hosted_zone_id":%q,"id":"%s-logs"},
				"after":null}}`, region, region, id, region)
		}
		b := Build([]ProjectInput{
			planInput(t, "prod-eu-west-1", mkForget("eu-west-1", "Z111111"), ""),
			planInput(t, "prod-us-east-1", mkForget("us-east-1", "Z222222"), ""),
		}, bundle.Context{})
		if len(b.DiffGroups) != 1 || b.DiffGroups[0].Action != "forget" {
			t.Fatalf("expected 1 forget group, got %+v", b.DiffGroups)
		}
		if got := attrDiff(t, b.DiffGroups[0], "hosted_zone_id").Before; got != differsByTarget {
			t.Errorf("hosted_zone_id = %q, want %q", got, differsByTarget)
		}
	})

	t.Run("genuinely different deleted resources stay separate", func(t *testing.T) {
		cases := []struct {
			name string
			a, b string
		}{
			{
				name: "different IAM policy attachment ARNs",
				a:    `{"address":"aws_iam_role_policy_attachment.a","type":"aws_iam_role_policy_attachment","name":"a","change":{"actions":["delete"],"before":{"id":"app-1","policy_arn":"arn:aws:iam::aws:policy/ReadOnlyAccess","role":"app"},"after":null}}`,
				b:    `{"address":"aws_iam_role_policy_attachment.b","type":"aws_iam_role_policy_attachment","name":"b","change":{"actions":["delete"],"before":{"id":"app-2","policy_arn":"arn:aws:iam::aws:policy/AdministratorAccess","role":"app"},"after":null}}`,
			},
			{
				name: "different security group ingress ports",
				a:    `{"address":"aws_security_group.api","type":"aws_security_group","name":"api","change":{"actions":["delete"],"before":{"id":"sg-01111111111111111","ingress":[{"from_port":443,"to_port":443}],"vpc_id":"vpc-01111111111111111"},"after":null}}`,
				b:    `{"address":"aws_security_group.api","type":"aws_security_group","name":"api","change":{"actions":["delete"],"before":{"id":"sg-02222222222222222","ingress":[{"from_port":22,"to_port":22}],"vpc_id":"vpc-02222222222222222"},"after":null}}`,
			},
			{
				name: "different user map key named id (tags.id)",
				a:    `{"address":"aws_instance.a","type":"aws_instance","name":"a","change":{"actions":["delete"],"before":{"id":"i-01111111111111111","instance_type":"t3.medium","tags":{"id":"blue"}},"after":null}}`,
				b:    `{"address":"aws_instance.a","type":"aws_instance","name":"a","change":{"actions":["delete"],"before":{"id":"i-02222222222222222","instance_type":"t3.medium","tags":{"id":"green"}},"after":null}}`,
			},
			{
				name: "different helm release versions",
				a:    `{"address":"helm_release.app","type":"helm_release","name":"app","change":{"actions":["delete"],"before":{"id":"app","revision":1,"version":"1.2.0"},"after":null}}`,
				b:    `{"address":"helm_release.app","type":"helm_release","name":"app","change":{"actions":["delete"],"before":{"id":"app","revision":2,"version":"2.0.0"},"after":null}}`,
			},
			{
				name: "non-AWS-ID vpc_id vs empty vpc_id does not collide or panic",
				a:    `{"address":"aws_security_group.a","type":"aws_security_group","name":"a","change":{"actions":["delete"],"before":{"id":"sg-1","vpc_id":"vpc-01111111111111111"},"after":null}}`,
				b:    `{"address":"aws_security_group.b","type":"aws_security_group","name":"b","change":{"actions":["delete"],"before":{"id":"sg-2","vpc_id":""},"after":null}}`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				b := Build([]ProjectInput{
					planInput(t, "prod-eu-west-1", tc.a, ""),
					planInput(t, "prod-us-east-1", tc.b, ""),
				}, bundle.Context{})
				if err := b.Validate(); err != nil {
					t.Fatal(err)
				}
				if len(b.DiffGroups) != 2 {
					t.Fatalf("got %d groups, want 2 (must not group genuinely different deletes): %+v", len(b.DiffGroups), b.DiffGroups)
				}
			})
		}
	})
}
