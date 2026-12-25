package bundle

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lutine-dev/lutine/pkg/semantic"
)

func sampleBundle() *Bundle {
	b := &Bundle{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Context:       Context{Repo: "acme/infra", PRNumber: 10, Author: "octocat"},
		Summary: Summary{
			ProjectsTotal:   1,
			ProjectsChanged: 1,
			Change:          1,
			Drift:           1,
			OutputsChanged:  1,
			MaxRisk:         "high",
			RawBytes:        4096,
			CompactBytes:    1024,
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
			{
				Name:           "prod-us-east-1",
				Region:         "us-east-1",
				Environment:    "production",
				PlanDigest:     DigestBytes([]byte(`{"format_version":"1.2"}`)),
				Change:         1,
				Drift:          1,
				OutputsChanged: 1,
				RawBytes:       4096,
			},
		},
	}
	b.PlanHash = ComputePlanHash(b)
	return b
}

func TestComputePlanHashDeterminism(t *testing.T) {
	b1 := sampleBundle()
	b2 := sampleBundle()
	b2.GeneratedAt = b1.GeneratedAt.Add(24 * time.Hour)
	b2.Summary.CompactBytes = 99999
	b2.Summary.RawBytes = 55555
	b2.Context.CommitSHA = "deadbeef"
	b2.Context.Author = "another-author"
	// Pretty-printing changes raw_bytes and raw plan_digest,
	// but must NOT change the canonical scrubbed review plan_hash.
	b2.Projects[0].RawBytes = 98765
	b2.Projects[0].PlanDigest = DigestBytes([]byte("{\n  \"format_version\": \"1.2\"\n}\n"))

	h1 := ComputePlanHash(b1)
	h2 := ComputePlanHash(b2)

	if !IsValidSHA256Digest(h1) {
		t.Fatalf("unexpected hash format: %q", h1)
	}
	if h1 != h2 {
		t.Fatalf("expected identical hash across GeneratedAt/CompactBytes/RawBytes/PlanDigest/Context changes, got %s vs %s", h1, h2)
	}
}

func TestComputePlanHashSensitivity(t *testing.T) {
	base := ComputePlanHash(sampleBundle())

	t.Run("Paranoid", func(t *testing.T) {
		b := sampleBundle()
		b.Paranoid = true
		if h := ComputePlanHash(b); h == base {
			t.Fatalf("expected hash to change when Paranoid changes")
		}
	})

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

func TestParseAndValidate(t *testing.T) {
	valid := sampleBundle()
	raw, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatalf("expected valid bundle to parse: %v", err)
	}
	if parsed.Context.Author != "octocat" {
		t.Errorf("Context.Author = %q, want octocat", parsed.Context.Author)
	}

	cases := []struct {
		name    string
		mutate  func(b *Bundle)
		wantErr string
	}{
		{
			name: "unsupported schema version",
			mutate: func(b *Bundle) {
				b.SchemaVersion = "2"
				b.PlanHash = ComputePlanHash(b)
			},
			wantErr: "unsupported bundle schema_version",
		},
		{
			name: "missing plan_hash",
			mutate: func(b *Bundle) {
				b.PlanHash = ""
			},
			wantErr: "invalid or missing bundle plan_hash",
		},
		{
			name: "tampered plan_hash",
			mutate: func(b *Bundle) {
				b.DiffGroups[0].AttrDiffs[0].After = "t3.2xlarge"
			},
			wantErr: "plan_hash mismatch",
		},
		{
			name: "downgraded summary max_risk",
			mutate: func(b *Bundle) {
				b.Summary.MaxRisk = "low"
			},
			wantErr: "summary.max_risk mismatch",
		},
		{
			name: "invalid summary max_risk",
			mutate: func(b *Bundle) {
				b.Summary.MaxRisk = "extreme"
			},
			wantErr: "invalid bundle summary.max_risk",
		},
		{
			name: "summary counts mismatch",
			mutate: func(b *Bundle) {
				b.Summary.Change = 99
			},
			wantErr: "summary counts do not match",
		},
		{
			name: "action relabelled in diff_groups",
			mutate: func(b *Bundle) {
				b.DiffGroups[0].Action = "delete"
				b.PlanHash = ComputePlanHash(b)
			},
			wantErr: "do not match diff_groups members",
		},
		{
			name: "diff group dropped",
			mutate: func(b *Bundle) {
				b.DiffGroups = nil
				b.PlanHash = ComputePlanHash(b)
			},
			wantErr: "do not match diff_groups members",
		},
		{
			name: "extra diff group member",
			mutate: func(b *Bundle) {
				g := &b.DiffGroups[0]
				g.Members = append(g.Members, Member{Project: "prod-us-east-1", Address: "aws_instance.other"})
				b.PlanHash = ComputePlanHash(b)
			},
			wantErr: "do not match diff_groups members",
		},
		{
			name: "drift group dropped",
			mutate: func(b *Bundle) {
				b.DriftGroups = nil
				b.PlanHash = ComputePlanHash(b)
			},
			wantErr: "does not match drift_groups members",
		},
		{
			name: "invalid project plan_digest",
			mutate: func(b *Bundle) {
				b.Projects[0].PlanDigest = "md5:deadbeef"
			},
			wantErr: "invalid plan_digest",
		},
		{
			name: "deferred without incomplete flag",
			mutate: func(b *Bundle) {
				b.Projects[0].DeferredChanges = 1
				b.Summary.DeferredChanges = 1
				b.PlanHash = ComputePlanHash(b)
			},
			wantErr: "requires incomplete=true",
		},
		{
			name: "empty group members",
			mutate: func(b *Bundle) {
				b.DiffGroups[0].Members = nil
				b.PlanHash = ComputePlanHash(b)
			},
			wantErr: "at least one member is required",
		},
		{
			name: "invalid finding severity",
			mutate: func(b *Bundle) {
				b.RiskFindings[0].Severity = "urgent"
				b.PlanHash = ComputePlanHash(b)
			},
			wantErr: "invalid severity",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := sampleBundle()
			tc.mutate(b)
			err := b.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}

	t.Run("counts every action against its members", func(t *testing.T) {
		b := sampleBundle()
		member := b.DiffGroups[0].Members
		b.DiffGroups = nil
		for _, action := range []string{"create", "update", "replace", "delete", "forget", "unsupported"} {
			b.DiffGroups = append(b.DiffGroups, DiffGroup{ResourceType: "aws_instance", Action: action, Risk: "high", Members: member})
		}
		b.DriftGroups = append(b.DriftGroups, DiffGroup{ResourceType: "aws_instance", Action: "unsupported", Risk: "high", Members: member})
		b.Projects[0].Add, b.Projects[0].Change, b.Projects[0].Replace, b.Projects[0].Destroy, b.Projects[0].Drift = 1, 1, 1, 2, 2
		b.Summary.Add, b.Summary.Change, b.Summary.Replace, b.Summary.Destroy, b.Summary.Drift = 1, 1, 1, 2, 2
		b.PlanHash = ComputePlanHash(b)
		if err := b.Validate(); err != nil {
			t.Fatalf("expected valid bundle: %v", err)
		}
	})

	t.Run("reject trailing JSON tokens", func(t *testing.T) {
		if _, err := Parse(append(raw, []byte(` {"extra":true}`)...)); err == nil || !strings.Contains(err.Error(), "trailing") {
			t.Fatalf("expected trailing data error, got %v", err)
		}
	})
}

func TestKeyedDigestBytesAndPlanDigestValidation(t *testing.T) {
	keyA := []byte("0123456789abcdef") // exactly MinPlanDigestKeyBytes (16)
	keyB := []byte("fedcba9876543210")

	for _, shortKey := range [][]byte{nil, {}, []byte("short"), []byte("123456789012345")} {
		if _, err := KeyedDigestBytes(shortKey, []byte(`{}`)); err == nil {
			t.Fatalf("KeyedDigestBytes(len=%d): expected error, got nil", len(shortKey))
		}
	}

	dCompact, err := KeyedDigestBytes(keyA, []byte(`{"format_version":"1.2"}`))
	if err != nil {
		t.Fatalf("KeyedDigestBytes(compact): %v", err)
	}
	dPretty, err := KeyedDigestBytes(keyA, []byte("{\n  \"format_version\": \"1.2\"\n}\n"))
	if err != nil {
		t.Fatalf("KeyedDigestBytes(pretty): %v", err)
	}
	dOtherKey, err := KeyedDigestBytes(keyB, []byte(`{"format_version":"1.2"}`))
	if err != nil {
		t.Fatalf("KeyedDigestBytes(other key): %v", err)
	}

	if !strings.HasPrefix(dCompact, "hmac-sha256:") || !IsValidPlanDigest(dCompact) {
		t.Fatalf("unexpected keyed digest: %q", dCompact)
	}
	if IsValidSHA256Digest(dCompact) {
		t.Fatalf("IsValidSHA256Digest(%q) = true, want false (plan_hash remains sha256-only)", dCompact)
	}
	if dCompact == dPretty {
		t.Fatalf("expected compact and pretty inputs to produce different keyed digests")
	}
	if dCompact == dOtherKey {
		t.Fatalf("expected distinct keys to produce different keyed digests")
	}

	// Validate accepts omitted, keyed hmac-sha256, and legacy sha256 plan_digest values.
	for _, digest := range []string{"", dCompact, DigestBytes([]byte(`{"format_version":"1.2"}`))} {
		b := sampleBundle()
		b.Projects[0].PlanDigest = digest
		if err := b.Validate(); err != nil {
			t.Fatalf("Validate(plan_digest=%q): unexpected error: %v", digest, err)
		}
	}

	// Validate rejects malformed plan_digest values and rejects hmac-sha256 as plan_hash.
	hex64 := strings.Repeat("a", 64)
	for _, bad := range []string{
		"hmac-sha256:" + strings.Repeat("A", 64),
		"hmac-sha256:" + hex64[:63],
		"hmac-sha256:" + hex64 + "0",
		"sha256:" + strings.Repeat("A", 64),
		"sha512:" + hex64,
		"not-a-digest",
	} {
		b := sampleBundle()
		b.Projects[0].PlanDigest = bad
		if err := b.Validate(); err == nil || !strings.Contains(err.Error(), "invalid plan_digest") {
			t.Fatalf("Validate(bad plan_digest=%q) = %v, want invalid plan_digest error", bad, err)
		}
	}

	b := sampleBundle()
	b.PlanHash = dCompact
	if err := b.Validate(); err == nil || !strings.Contains(err.Error(), "invalid or missing bundle plan_hash") {
		t.Fatalf("Validate(hmac plan_hash) = %v, want invalid plan_hash error", err)
	}
}
