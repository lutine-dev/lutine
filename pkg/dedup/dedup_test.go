package dedup

import (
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

	// Finding #8: identical attribute diffs with different replace_paths must stay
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

	bCompact := Build([]ProjectInput{
		{
			Name:       "dev-eu-west-1",
			Scrubbed:   scrub.Plan(p, scrub.Options{Paranoid: true}),
			RawBytes:   512,
			PlanDigest: bundle.DigestBytes([]byte(`{"compact":true}`)),
			Paranoid:   true,
		},
	}, bundle.Context{Author: "alice"})

	bPretty := Build([]ProjectInput{
		{
			Name:       "dev-eu-west-1",
			Scrubbed:   scrub.Plan(p, scrub.Options{Paranoid: true}),
			RawBytes:   4096,
			PlanDigest: bundle.DigestBytes([]byte("{\n  \"compact\": true\n}\n")),
			Paranoid:   true,
		},
	}, bundle.Context{Author: "bob"})

	if err := bCompact.Validate(); err != nil {
		t.Fatalf("bCompact.Validate(): %v", err)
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
