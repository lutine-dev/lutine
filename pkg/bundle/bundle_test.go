package bundle

import (
	"strings"
	"testing"
	"time"

	"github.com/lutine-dev/lutine/pkg/semantic"
)

func sampleBundle() *Bundle {
	return &Bundle{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Context:       Context{Repo: "acme/infra", PRNumber: 10},
		Summary: Summary{
			ProjectsTotal: 1,
			CompactBytes:  1024,
		},
		DiffGroups: []DiffGroup{
			{
				Fingerprint:  "abc123",
				ResourceType: "aws_instance",
				Action:       "update",
				Risk:         "low",
				AttrDiffs: []semantic.AttrDiff{
					{Path: "instance_type", Action: "update", Format: "scalar", Before: "t3.small", After: "t3.medium"},
				},
				Members: []Member{
					{Project: "prod-us-east-1", Region: "us-east-1", Environment: "production", Address: "aws_instance.web"},
				},
			},
		},
		DriftGroups: []DiffGroup{
			{
				Fingerprint:  "drift1",
				ResourceType: "aws_security_group",
				Action:       "update",
				Risk:         "high",
				Members: []Member{
					{Project: "prod-us-east-1", Region: "us-east-1", Address: "aws_security_group.api"},
				},
			},
		},
		OutputChanges: []OutputChange{
			{
				Project: "prod-us-east-1",
				Region:  "us-east-1",
				Name:    "endpoint",
				Action:  "update",
				Diff:    semantic.AttrDiff{Path: "endpoint", Action: "update", Format: "scalar", Before: "v1", After: "v2"},
			},
		},
		RiskFindings: []RiskFinding{
			{RuleID: "security-boundary-change", Severity: "high", Message: "1 boundary modified", Targets: []string{"prod-us-east-1:aws_security_group.api"}},
		},
		Projects: []ProjectSummary{
			{Name: "prod-us-east-1", Region: "us-east-1", Environment: "production", Change: 1, Drift: 1, OutputsChanged: 1},
		},
	}
}

func TestComputePlanHashDeterminism(t *testing.T) {
	b1 := sampleBundle()
	b2 := sampleBundle()
	b2.GeneratedAt = b1.GeneratedAt.Add(24 * time.Hour)
	b2.Summary.CompactBytes = 99999
	b2.Summary.RawBytes = 55555
	b2.Context.CommitSHA = "deadbeef"

	h1 := ComputePlanHash(b1)
	h2 := ComputePlanHash(b2)

	if !strings.HasPrefix(h1, "sha256:") || len(h1) != len("sha256:")+64 {
		t.Fatalf("unexpected hash format: %q", h1)
	}
	if h1 != h2 {
		t.Fatalf("expected identical hash across GeneratedAt/CompactBytes/Context changes, got %s vs %s", h1, h2)
	}
}

func TestComputePlanHashSensitivity(t *testing.T) {
	base := ComputePlanHash(sampleBundle())

	t.Run("DiffGroups", func(t *testing.T) {
		b := sampleBundle()
		b.DiffGroups[0].AttrDiffs[0].After = "t3.large"
		if h := ComputePlanHash(b); h == base {
			t.Fatalf("expected hash to change when DiffGroups changes")
		}
	})

	t.Run("DriftGroups", func(t *testing.T) {
		b := sampleBundle()
		b.DriftGroups[0].Action = "delete"
		if h := ComputePlanHash(b); h == base {
			t.Fatalf("expected hash to change when DriftGroups changes")
		}
	})

	t.Run("OutputChanges", func(t *testing.T) {
		b := sampleBundle()
		b.OutputChanges[0].Diff.After = "v3"
		if h := ComputePlanHash(b); h == base {
			t.Fatalf("expected hash to change when OutputChanges changes")
		}
	})

	t.Run("RiskFindings", func(t *testing.T) {
		b := sampleBundle()
		b.RiskFindings[0].Severity = "critical"
		if h := ComputePlanHash(b); h == base {
			t.Fatalf("expected hash to change when RiskFindings changes")
		}
	})

	t.Run("Projects", func(t *testing.T) {
		b := sampleBundle()
		b.Projects[0].Change = 2
		if h := ComputePlanHash(b); h == base {
			t.Fatalf("expected hash to change when Projects changes")
		}
	})
}
