package risk

import (
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/bundle"
	"github.com/lutine-dev/lutine/pkg/config"
	"github.com/lutine-dev/lutine/pkg/semantic"
)

func TestRankMaxAndIsValid(t *testing.T) {
	if !(Rank("unknown") < Rank(Low) && Rank(Low) < Rank(Medium) && Rank(Medium) < Rank(High) && Rank(High) < Rank(Critical)) {
		t.Fatalf("unexpected Rank ordering")
	}
	if got := Max(Low, High); got != High {
		t.Fatalf("Max(low, high) = %q, want high", got)
	}
	if got := Max(Critical, Medium); got != Critical {
		t.Fatalf("Max(critical, medium) = %q, want critical", got)
	}

	for _, valid := range []string{"low", "medium", "high", "critical", "HIGH", "Critical"} {
		if !IsValid(valid) {
			t.Errorf("IsValid(%q) = false, want true", valid)
		}
	}
	for _, invalid := range []string{"", "info", "severe", "urgent"} {
		if IsValid(invalid) {
			t.Errorf("IsValid(%q) = true, want false", invalid)
		}
	}
}

func TestEvaluateResource(t *testing.T) {
	normalDiff := []semantic.AttrDiff{{Path: "name", Action: "update", Format: "scalar", Before: "a", After: "b"}}
	fmtOnlyDiff := []semantic.AttrDiff{{Path: "policy", Action: "update", Format: "json", FormattingOnly: true}}
	sensDiff := []semantic.AttrDiff{{Path: "password", Action: "update", Format: "scalar", Sensitive: true}}

	cases := []struct {
		name       string
		resType    string
		action     string
		diffs      []semantic.AttrDiff
		wantLevel  string
		wantReason string
	}{
		{
			name:      "regular create is low",
			resType:   "aws_instance",
			action:    "create",
			diffs:     normalDiff,
			wantLevel: Low,
		},
		{
			name:       "delete non-stateful is high",
			resType:    "aws_instance",
			action:     "delete",
			diffs:      normalDiff,
			wantLevel:  High,
			wantReason: "delete of aws_instance",
		},
		{
			name:       "replace stateful is critical",
			resType:    "aws_db_instance",
			action:     "replace",
			diffs:      normalDiff,
			wantLevel:  Critical,
			wantReason: "replace of stateful resource aws_db_instance",
		},
		{
			name:       "forget stateful is critical",
			resType:    "aws_s3_bucket",
			action:     "forget",
			diffs:      nil,
			wantLevel:  Critical,
			wantReason: "forget (remove from state) of stateful resource aws_s3_bucket",
		},
		{
			name:       "forget non-stateful is high",
			resType:    "aws_instance",
			action:     "forget",
			diffs:      nil,
			wantLevel:  High,
			wantReason: "forget (remove from state) of aws_instance",
		},
		{
			name:       "security boundary change is high",
			resType:    "aws_iam_policy",
			action:     "update",
			diffs:      normalDiff,
			wantLevel:  High,
			wantReason: "security/access boundary change on aws_iam_policy",
		},
		{
			name:      "formatting-only security boundary change stays low",
			resType:   "aws_iam_policy",
			action:    "update",
			diffs:     fmtOnlyDiff,
			wantLevel: Low,
		},
		{
			name:       "workload update is medium",
			resType:    "nomad_job",
			action:     "update",
			diffs:      normalDiff,
			wantLevel:  Medium,
			wantReason: "in-place update may restart workload (nomad_job)",
		},
		{
			name:      "formatting-only workload update stays low",
			resType:   "nomad_job",
			action:    "update",
			diffs:     fmtOnlyDiff,
			wantLevel: Low,
		},
		{
			name:       "sensitive attribute change is medium",
			resType:    "vault_generic_secret",
			action:     "update",
			diffs:      sensDiff,
			wantLevel:  Medium,
			wantReason: "sensitive attribute changed",
		},
		{
			name:       "sensitive attribute unknown until apply is medium",
			resType:    "vault_generic_secret",
			action:     "update",
			diffs:      []semantic.AttrDiff{{Path: "password", Action: "update", Format: "scalar", After: "(known after apply)", Sensitive: true}},
			wantLevel:  Medium,
			wantReason: "sensitive attribute may change (known after apply)",
		},
		{
			name:      "initial sensitive value of a new resource is low",
			resType:   "vault_generic_secret",
			action:    "create",
			diffs:     []semantic.AttrDiff{{Path: "password", Action: "add", Format: "scalar", Sensitive: true}},
			wantLevel: Low,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			level, reasons := EvaluateResource(tc.resType, tc.action, tc.diffs)
			if level != tc.wantLevel {
				t.Fatalf("level = %q, want %q (reasons=%v)", level, tc.wantLevel, reasons)
			}
			if tc.wantReason != "" {
				joined := strings.Join(reasons, "; ")
				if !strings.Contains(joined, tc.wantReason) {
					t.Fatalf("reasons %q does not contain %q", joined, tc.wantReason)
				}
			}
		})
	}
}

func TestEvaluateResourceWithConfig(t *testing.T) {
	normalDiff := []semantic.AttrDiff{{Path: "spec", Action: "update", Format: "scalar", Before: "a", After: "b"}}
	cfg := &config.Config{
		Risk: config.RiskConfig{
			StatefulResources: []string{"Custom_Ledger"},
			SecurityResources: []string{"Custom_ACL"},
			WorkloadResources: []string{"Custom_Worker"},
			Overrides: []config.RiskOverride{
				{
					ResourceType: "aws_s3_*",
					Actions:      []string{"update"},
					Risk:         "high",
					Reason:       "S3 updates require storage review",
				},
				{
					ResourceType: "aws_db_instance",
					Actions:      []string{"delete"},
					Risk:         "low",
					Reason:       "Ephemeral test DB cleanup",
				},
				{
					ResourceType: "aws_instance",
					Actions:      []string{"delete"},
					Risk:         "low",
				},
			},
		},
	}

	// Custom stateful resource delete -> Critical
	if lvl, _ := EvaluateResourceWithConfig("my_custom_ledger_v1", "delete", normalDiff, cfg); lvl != Critical {
		t.Fatalf("custom stateful delete = %q, want critical", lvl)
	}
	// Custom stateful resource forget -> Critical
	if lvl, reasons := EvaluateResourceWithConfig("my_custom_ledger_v1", "forget", nil, cfg); lvl != Critical || !strings.Contains(strings.Join(reasons, " "), "forget (remove from state) of stateful resource") {
		t.Fatalf("custom stateful forget = (%q, %v), want critical", lvl, reasons)
	}
	// Custom security resource update -> High
	if lvl, _ := EvaluateResourceWithConfig("my_custom_acl", "update", normalDiff, cfg); lvl != High {
		t.Fatalf("custom security update = %q, want high", lvl)
	}
	// Custom workload resource update -> Medium
	if lvl, _ := EvaluateResourceWithConfig("my_custom_worker", "update", normalDiff, cfg); lvl != Medium {
		t.Fatalf("custom workload update = %q, want medium", lvl)
	}

	// Wildcard override raising risk appends reason.
	lvl, reasons := EvaluateResourceWithConfig("aws_s3_bucket_versioning", "update", normalDiff, cfg)
	if lvl != High {
		t.Fatalf("wildcard override raise = %q, want high", lvl)
	}
	if !strings.Contains(strings.Join(reasons, "; "), "S3 updates require storage review") {
		t.Fatalf("expected override reason appended, got %v", reasons)
	}

	// Action filter mismatch does not apply override.
	if lvl, _ := EvaluateResourceWithConfig("aws_s3_bucket_versioning", "create", normalDiff, cfg); lvl != Low {
		t.Fatalf("action mismatch should stay low, got %q", lvl)
	}

	// Override lowering risk replaces contradictory high/critical reasons with override reason.
	lvl, reasons = EvaluateResourceWithConfig("aws_db_instance", "delete", normalDiff, cfg)
	if lvl != Low {
		t.Fatalf("lowered override = %q, want low", lvl)
	}
	if len(reasons) != 1 || reasons[0] != "Ephemeral test DB cleanup" {
		t.Fatalf("expected contradictory reasons replaced by override reason, got %v", reasons)
	}

	// Override lowering risk with empty reason clears contradictory reasons.
	lvl, reasons = EvaluateResourceWithConfig("aws_instance", "delete", normalDiff, cfg)
	if lvl != Low || len(reasons) != 0 {
		t.Fatalf("lowered override without reason = (%q, %v), want (low, empty)", lvl, reasons)
	}
}

func TestEvaluatePRAndWithConfig(t *testing.T) {
	groups := []bundle.DiffGroup{
		{
			ResourceType: "aws_db_instance",
			Action:       "forget",
			Risk:         Critical,
			Members: []bundle.Member{
				{Project: "prod-us-east-1", Region: "us-east-1", Environment: "production", Address: "aws_db_instance.main"},
			},
		},
		{
			ResourceType: "aws_route53_record",
			Action:       "update",
			Risk:         Low,
			Members: []bundle.Member{
				{Project: "prod-us-east-1", Region: "us-east-1", Environment: "production", Address: "aws_route53_record.api"},
				{Project: "prod-eu-west-1", Region: "eu-west-1", Environment: "production", Address: "aws_route53_record.api"},
			},
		},
		{
			ResourceType: "nomad_job",
			Action:       "update",
			Risk:         Medium,
			Members: []bundle.Member{
				{Project: "prod-us-east-1", Region: "us-east-1", Environment: "production", Address: "nomad_job.api"},
				{Project: "prod-eu-west-1", Region: "eu-west-1", Environment: "production", Address: "nomad_job.api"},
			},
		},
		{
			ResourceType: "aws_iam_role",
			Action:       "update",
			Risk:         High,
			Members: []bundle.Member{
				{Project: "prod-us-east-1", Region: "us-east-1", Environment: "production", Address: "aws_iam_role.app"},
			},
		},
		{
			ResourceType:   "aws_iam_policy",
			Action:         "update",
			Risk:           Low,
			FormattingOnly: true,
			Members: []bundle.Member{
				{Project: "prod-us-east-1", Region: "us-east-1", Environment: "production", Address: "aws_iam_policy.fmt"},
			},
		},
	}

	findings := EvaluatePR(groups)
	byKey := make(map[string]bundle.RiskFinding)
	for _, f := range findings {
		key := f.RuleID + ":" + f.Severity
		byKey[key] = f
	}

	if f, ok := byKey["stateful-destructive-change:critical"]; !ok || len(f.Targets) != 1 || f.Targets[0] != "prod-us-east-1:aws_db_instance.main" {
		t.Fatalf("expected critical stateful-destructive-change for forget, got findings=%+v", findings)
	}
	if _, ok := byKey["multi-region-prod-change:critical"]; !ok {
		t.Fatalf("expected critical multi-region-prod-change for nomad_job, got findings=%+v", findings)
	}
	if _, ok := byKey["multi-region-prod-change:high"]; !ok {
		t.Fatalf("expected high multi-region-prod-change for aws_route53_record, got findings=%+v", findings)
	}
	if f, ok := byKey["security-boundary-change:high"]; !ok || len(f.Targets) != 1 || f.Targets[0] != "prod-us-east-1:aws_iam_role.app" {
		t.Fatalf("expected security-boundary-change excluding formatting-only policy, got findings=%+v", findings)
	}

	// Custom config elevates custom workload in multi-region prod, custom stateful, and custom security.
	cfg := &config.Config{
		Risk: config.RiskConfig{
			StatefulResources: []string{"custom_store"},
			SecurityResources: []string{"custom_gate"},
			WorkloadResources: []string{"custom_service"},
		},
	}
	customGroups := []bundle.DiffGroup{
		{
			ResourceType: "custom_store",
			Action:       "delete",
			Risk:         Critical,
			Members:      []bundle.Member{{Project: "p1", Address: "custom_store.s"}},
		},
		{
			ResourceType: "custom_service",
			Action:       "update",
			Risk:         Medium,
			Members: []bundle.Member{
				{Project: "p1", Region: "us-east-1", Environment: "production", Address: "custom_service.a"},
				{Project: "p2", Region: "eu-west-1", Environment: "production", Address: "custom_service.a"},
			},
		},
		{
			ResourceType: "custom_gate",
			Action:       "update",
			Risk:         High,
			Members:      []bundle.Member{{Project: "p1", Address: "custom_gate.g"}},
		},
	}
	customFindings := EvaluatePRWithConfig(customGroups, cfg)
	if len(customFindings) != 3 {
		t.Fatalf("expected 3 findings for custom config, got %+v", customFindings)
	}
	foundCustomWorkloadCrit := false
	foundCustomSec := false
	foundCustomStateful := false
	for _, f := range customFindings {
		switch f.RuleID {
		case "stateful-destructive-change":
			foundCustomStateful = f.Severity == Critical
		case "multi-region-prod-change":
			foundCustomWorkloadCrit = f.Severity == Critical
		case "security-boundary-change":
			foundCustomSec = f.Severity == High
		}
	}
	if !foundCustomStateful || !foundCustomWorkloadCrit || !foundCustomSec {
		t.Fatalf("missing expected custom findings: %+v", customFindings)
	}
}

func TestEvaluateResourceActionsReplacementsAndUnsupported(t *testing.T) {
	normalDiff := []semantic.AttrDiff{{Path: "engine_version", Action: "update", Format: "scalar", Before: "14", After: "15"}}

	cases := []struct {
		name       string
		resType    string
		action     string
		actions    []string
		wantLevel  string
		wantReason string
	}{
		{
			name:       "stateful delete-create",
			resType:    "aws_db_instance",
			action:     "replace",
			actions:    []string{"delete", "create"},
			wantLevel:  Critical,
			wantReason: "replace of stateful resource aws_db_instance",
		},
		{
			name:       "stateful create-delete",
			resType:    "aws_db_instance",
			action:     "replace",
			actions:    []string{"create", "delete"},
			wantLevel:  Critical,
			wantReason: "replace of stateful resource aws_db_instance",
		},
		{
			name:       "stateful forget-create",
			resType:    "aws_db_instance",
			action:     "replace",
			actions:    []string{"forget", "create"},
			wantLevel:  Critical,
			wantReason: "replace (forget from state + create, forget -> create) of stateful resource aws_db_instance",
		},
		{
			name:       "stateful create-forget",
			resType:    "aws_db_instance",
			action:     "replace",
			actions:    []string{"create", "forget"},
			wantLevel:  Critical,
			wantReason: "replace (forget from state + create, create -> forget) of stateful resource aws_db_instance",
		},
		{
			name:       "non-stateful create-forget",
			resType:    "aws_instance",
			action:     "replace",
			actions:    []string{"create", "forget"},
			wantLevel:  High,
			wantReason: "replace (forget from state + create, create -> forget) of aws_instance",
		},
		{
			name:       "unsupported sequence non-stateful",
			resType:    "aws_instance",
			action:     "unsupported",
			actions:    []string{"refresh", "update"},
			wantLevel:  High,
			wantReason: "unsupported action sequence [refresh, update] on aws_instance",
		},
		{
			name:       "unsupported sequence stateful",
			resType:    "aws_db_instance",
			action:     "unsupported",
			actions:    []string{"import"},
			wantLevel:  Critical,
			wantReason: "unsupported action sequence [import] on stateful resource aws_db_instance",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lvl, reasons := EvaluateResourceActionsWithConfig(tc.resType, tc.action, tc.actions, normalDiff, nil)
			if lvl != tc.wantLevel {
				t.Fatalf("level = %q, want %q (reasons=%v)", lvl, tc.wantLevel, reasons)
			}
			if !strings.Contains(strings.Join(reasons, "; "), tc.wantReason) {
				t.Fatalf("reasons %v do not contain %q", reasons, tc.wantReason)
			}
		})
	}

	// PR-level finding for unsupported action sequences.
	findings := EvaluatePR([]bundle.DiffGroup{
		{
			ResourceType: "aws_instance",
			Action:       "unsupported",
			Actions:      []string{"refresh", "update"},
			Risk:         High,
			Members:      []bundle.Member{{Project: "prod-eu-west-1", Address: "aws_instance.odd"}},
		},
	})
	if len(findings) != 1 || findings[0].RuleID != "unsupported-action-sequence" || findings[0].Severity != High {
		t.Fatalf("expected unsupported-action-sequence finding at high, got %+v", findings)
	}
	if len(findings[0].Targets) != 1 || findings[0].Targets[0] != "prod-eu-west-1:aws_instance.odd [refresh,update]" {
		t.Fatalf("unexpected targets: %+v", findings[0].Targets)
	}
}

func TestStatefulTypes(t *testing.T) {
	stateful := []string{
		"aws_db_instance", "aws_rds_cluster", "aws_rds_cluster_instance", "aws_s3_bucket", "aws_kms_key",
		"aws_dynamodb_table", "aws_ebs_volume", "aws_efs_file_system",
		"google_sql_database", "google_sql_database_instance", "google_storage_bucket", "google_bigquery_dataset",
		"aws_s3_bucket_object", "google_storage_bucket_object",
		"google_spanner_instance", "google_kms_key_ring", "google_alloydb_instance",
		"azurerm_mssql_database", "azurerm_postgresql_flexible_server", "postgresql_database", "scaleway_rdb_instance",
		"kubernetes_stateful_set", "kubernetes_stateful_set_v1", "kubernetes_persistent_volume_claim_v1",
		"vault_mount", "vault_auth_backend", "nomad_volume", "nomad_dynamic_host_volume_registration",
	}
	for _, rt := range stateful {
		if lvl, _ := EvaluateResource(rt, "delete", nil); lvl != Critical {
			t.Errorf("delete of %s = %q, want critical", rt, lvl)
		}
	}
	// Settings of a stateful resource hold no data themselves.
	for _, rt := range []string{"aws_s3_bucket_policy", "aws_s3_bucket_versioning", "aws_s3_bucket_object_lock_configuration", "aws_db_instance_role_association", "aws_kms_key_policy", "google_storage_bucket_iam_member"} {
		if lvl, _ := EvaluateResource(rt, "delete", nil); lvl != High {
			t.Errorf("delete of %s = %q, want high", rt, lvl)
		}
	}
}

func TestSecurityBoundaryResources(t *testing.T) {
	normalDiff := []semantic.AttrDiff{{Path: "policy", Action: "update", Format: "scalar", Before: "a", After: "b"}}
	fmtOnlyDiff := []semantic.AttrDiff{{Path: "policy", Action: "update", Format: "json", FormattingOnly: true}}

	securityTypes := []string{
		"aws_s3_bucket_policy",
		"aws_s3_bucket_public_access_block",
		"aws_s3_account_public_access_block",
		"aws_s3_bucket_acl",
		"google_storage_bucket_acl",
		"google_storage_default_object_acl",
		"google_storage_object_acl",
		"aws_wafv2_web_acl",
		"consul_acl_policy",
	}
	for _, rt := range securityTypes {
		if lvl, reasons := EvaluateResource(rt, "update", normalDiff); lvl != High || !strings.Contains(strings.Join(reasons, "; "), "security/access boundary change") {
			t.Errorf("update of %s = (%q, %v), want high security boundary", rt, lvl, reasons)
		}
		if lvl, _ := EvaluateResource(rt, "update", fmtOnlyDiff); lvl != Low {
			t.Errorf("formatting-only update of %s = %q, want low", rt, lvl)
		}
		findings := EvaluatePR([]bundle.DiffGroup{{
			ResourceType: rt,
			Action:       "update",
			Risk:         High,
			Members:      []bundle.Member{{Project: "p1", Address: rt + ".main"}},
		}})
		if len(findings) != 1 || findings[0].RuleID != "security-boundary-change" {
			t.Errorf("EvaluatePR(%s) = %+v, want security-boundary-change", rt, findings)
		}
	}

	// Non-security S3 bucket settings stay low on create/update.
	for _, rt := range []string{"aws_s3_bucket_versioning", "aws_s3_bucket_lifecycle_configuration", "aws_s3_bucket_logging"} {
		if lvl, _ := EvaluateResource(rt, "update", normalDiff); lvl != Low {
			t.Errorf("update of %s = %q, want low", rt, lvl)
		}
	}
}

func TestOverridesApplyToSecurityFinding(t *testing.T) {
	member := []bundle.Member{{Project: "p1", Address: "aws_iam_policy.ci"}}
	finding := func(level string) bool {
		for _, f := range EvaluatePR([]bundle.DiffGroup{{ResourceType: "aws_iam_policy", Action: "update", Risk: level, Members: member}}) {
			if f.RuleID == "security-boundary-change" {
				return true
			}
		}
		return false
	}
	for level, want := range map[string]bool{Low: false, Medium: false, High: true, Critical: true} {
		if got := finding(level); got != want {
			t.Errorf("security-boundary-change for a group rated %s = %v, want %v", level, got, want)
		}
	}
}
