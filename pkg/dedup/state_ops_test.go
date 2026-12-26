package dedup_test

import (
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/bundle"
	"github.com/lutine-dev/lutine/pkg/dedup"
	"github.com/lutine-dev/lutine/pkg/plan"
	"github.com/lutine-dev/lutine/pkg/render"
	"github.com/lutine-dev/lutine/pkg/risk"
	"github.com/lutine-dev/lutine/pkg/scrub"
)

func buildFromRawPlan(t *testing.T, raw string, opts scrub.Options) (*bundle.Bundle, *scrub.Artifact) {
	t.Helper()
	p, n, err := plan.LoadReader(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}
	sc := scrub.Plan(p, opts)
	art := scrub.NewArtifact("prod-eu-west-1", "eu-west-1", "production", n, opts, sc)
	b := dedup.Build([]dedup.ProjectInput{{
		Name:        art.Project,
		Region:      art.Region,
		Environment: art.Environment,
		Scrubbed:    sc,
		RawBytes:    n,
		Paranoid:    opts.Paranoid,
	}}, bundle.Context{Repo: "acme/infra", PRNumber: 7})
	if err := b.Validate(); err != nil {
		t.Fatalf("b.Validate: %v", err)
	}
	return b, art
}

func TestStateOperationsAndActionInvocationsAreNotEmptyPlans(t *testing.T) {
	t.Run("action_invocations alone triggers Review incomplete and high risk", func(t *testing.T) {
		raw := `{
			"format_version": "1.2",
			"terraform_version": "1.14.0",
			"action_invocations": [
				{"address": "action.aws_lambda_invoke.notify", "type": "aws_lambda_invoke", "name": "notify", "provider_name": "registry.terraform.io/hashicorp/aws", "config_values": {"payload": "SuperSecretPayload99!"}}
			],
			"resource_changes": []
		}`
		b, art := buildFromRawPlan(t, raw, scrub.Options{})
		if !b.Summary.Incomplete || b.Summary.ActionInvocations != 1 || b.Summary.ProjectsChanged != 1 {
			t.Fatalf("expected incomplete plan with 1 action invocation, got %+v", b.Summary)
		}
		if risk.Rank(b.Summary.MaxRisk) < risk.Rank(risk.High) {
			t.Fatalf("expected >= high risk for action_invocations, got %q", b.Summary.MaxRisk)
		}
		md := render.RenderMarkdown(b, render.MarkdownOptions{})
		if strings.Contains(md, "No infrastructure changes detected") || !strings.Contains(md, "Review incomplete") {
			t.Fatalf("markdown must report Review incomplete, got:\n%s", md)
		}
		if strings.Contains(md, "SuperSecretPayload99!") {
			t.Fatalf("raw action config_values must never appear in markdown")
		}
		snaps := bundle.ComputeProjectSnapshots(b)
		if len(snaps) != 1 || !snaps[0].HasChanges || !snaps[0].Incomplete {
			t.Fatalf("expected snapshot HasChanges=true Incomplete=true, got %+v", snaps)
		}

		// Hash must differ from a genuine empty plan.
		emptyB, emptyArt := buildFromRawPlan(t, `{"format_version":"1.2","terraform_version":"1.14.0","resource_changes":[]}`, scrub.Options{})
		if scrub.ProjectChangesHash(art) == scrub.ProjectChangesHash(emptyArt) {
			t.Fatal("action_invocations plan hash must differ from empty plan hash")
		}
		if emptyB.Summary.Incomplete || emptyB.Summary.ProjectsChanged != 0 || emptyB.Summary.MaxRisk != risk.Low {
			t.Fatalf("genuine no-op control regressed: %+v", emptyB.Summary)
		}
	})

	t.Run("no-op with change.importing is detected, hashed, and scrubbed", func(t *testing.T) {
		raw := `{
			"format_version": "1.2",
			"terraform_version": "1.13.11",
			"resource_changes": [{
				"address": "aws_db_instance.main",
				"type": "aws_db_instance",
				"name": "main",
				"change": {
					"actions": ["no-op"],
					"before": {"identifier": "prod-db"},
					"after": {"identifier": "prod-db"},
					"importing": {"id": "postgres://admin:ImportSecret99!@db.internal/main"}
				}
			}]
		}`
		b, art := buildFromRawPlan(t, raw, scrub.Options{})
		if b.Summary.Import != 1 || b.Summary.ProjectsChanged != 1 || len(b.DiffGroups) != 1 {
			t.Fatalf("expected 1 import group, got summary=%+v groups=%+v", b.Summary, b.DiffGroups)
		}
		if b.DiffGroups[0].Action != "import" || risk.Rank(b.Summary.MaxRisk) < risk.Rank(risk.High) {
			t.Fatalf("expected stateful import to be >= high risk, got group=%+v", b.DiffGroups[0])
		}
		md := render.RenderMarkdown(b, render.MarkdownOptions{})
		if strings.Contains(md, "ImportSecret99!") {
			t.Fatalf("secret in importing.id leaked into markdown:\n%s", md)
		}
		if strings.Contains(md, "No infrastructure changes detected") {
			t.Fatalf("import plan must not look empty:\n%s", md)
		}
		if art.HashVersion != scrub.PlanHashVersion {
			t.Fatalf("expected hash_version=%d, got %d", scrub.PlanHashVersion, art.HashVersion)
		}
	})

	t.Run("no-op with previous_address move is detected and hashed", func(t *testing.T) {
		raw := `{
			"format_version": "1.2",
			"terraform_version": "1.13.11",
			"resource_changes": [{
				"address": "aws_s3_bucket.new_name",
				"previous_address": "aws_s3_bucket.old_name",
				"type": "aws_s3_bucket",
				"name": "new_name",
				"change": {
					"actions": ["no-op"],
					"before": {"bucket": "my-bucket"},
					"after": {"bucket": "my-bucket"}
				}
			}]
		}`
		b, art := buildFromRawPlan(t, raw, scrub.Options{})
		if b.Summary.Move != 1 || b.Summary.ProjectsChanged != 1 || len(b.DiffGroups) != 1 || b.DiffGroups[0].Action != "move" {
			t.Fatalf("expected 1 move group, got summary=%+v groups=%+v", b.Summary, b.DiffGroups)
		}
		if risk.Rank(b.Summary.MaxRisk) < risk.Rank(risk.High) {
			t.Fatalf("expected stateful move >= high risk, got %q", b.Summary.MaxRisk)
		}
		// Compare against identical no-op without previous_address.
		noop := `{
			"format_version": "1.2",
			"terraform_version": "1.13.11",
			"resource_changes": [{
				"address": "aws_s3_bucket.new_name",
				"type": "aws_s3_bucket",
				"name": "new_name",
				"change": {"actions": ["no-op"], "before": {"bucket": "my-bucket"}, "after": {"bucket": "my-bucket"}}
			}]
		}`
		_, noopArt := buildFromRawPlan(t, noop, scrub.Options{})
		if scrub.ProjectChangesHash(art) == scrub.ProjectChangesHash(noopArt) {
			t.Fatal("move plan hash must differ from plain no-op hash")
		}
	})

	t.Run("forget does not increment Destroy and renders stop managing", func(t *testing.T) {
		raw := `{
			"format_version": "1.2",
			"terraform_version": "1.13.11",
			"resource_changes": [{
				"address": "aws_s3_bucket.legacy",
				"type": "aws_s3_bucket",
				"name": "legacy",
				"change": {"actions": ["forget"], "before": {"bucket": "legacy"}, "after": null}
			}]
		}`
		b, _ := buildFromRawPlan(t, raw, scrub.Options{})
		if b.Summary.Destroy != 0 || b.Summary.Forget != 1 {
			t.Fatalf("forget should increment Forget (1) and leave Destroy (0), got %+v", b.Summary)
		}
		md := render.RenderMarkdown(b, render.MarkdownOptions{})
		if !strings.Contains(md, "Forget (stop managing)") || !strings.Contains(md, "forget (stop managing)") {
			t.Fatalf("markdown must explain forget as stop managing:\n%s", md)
		}
	})

	t.Run("multi-field output with nested after_unknown shows known after apply instead of deleted", func(t *testing.T) {
		raw := `{
			"format_version": "1.2",
			"terraform_version": "1.13.11",
			"resource_changes": [],
			"output_changes": {
				"service_config": {
					"actions": ["update"],
					"before": {"endpoint": "old.internal", "revision": "v1"},
					"after": {"endpoint": "new.internal"},
					"after_unknown": {"revision": true}
				}
			}
		}`
		b, _ := buildFromRawPlan(t, raw, scrub.Options{})
		if len(b.OutputChanges) != 1 {
			t.Fatalf("expected 1 output change, got %d", len(b.OutputChanges))
		}
		ud := b.OutputChanges[0].Diff.UnifiedDiff
		if !strings.Contains(ud, "(known after apply)") {
			t.Fatalf("expected nested after_unknown key to render as (known after apply), got:\n%s", ud)
		}
		if !strings.Contains(ud, `+  "revision": "(known after apply)"`) {
			t.Fatalf("expected revision to be updated to known after apply rather than deleted, got:\n%s", ud)
		}
	})
}
