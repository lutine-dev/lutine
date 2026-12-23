package scrub

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/plan"
)

func TestScrubNestedAndAsymmetricSensitivity(t *testing.T) {
	raw := `{
		"format_version": "1.2",
		"terraform_version": "1.9.0",
		"resource_changes": [
			{
				"address": "vault_generic_secret.api",
				"type": "vault_generic_secret",
				"name": "api",
				"change": {
					"actions": ["update"],
					"before": {
						"path": "secret/api",
						"data_json": "{\"key\":\"old-super-secret-value\"}",
						"nested": {
							"public": "visible-a",
							"token": "old-nested-secret",
							"unchanged_secret": "same-secret"
						},
						"items": [
							{"name": "first", "secret": "s1"},
							{"name": "second", "secret": "s2"}
						]
					},
					"after": {
						"path": "secret/api",
						"data_json": "{\"key\":\"new-super-secret-value\"}",
						"nested": {
							"public": "visible-b",
							"token": "new-nested-secret",
							"unchanged_secret": "same-secret"
						},
						"items": [
							{"name": "first", "secret": "s1"},
							{"name": "second", "secret": "s2-rotated"}
						]
					},
					"before_sensitive": {
						"data_json": true,
						"nested": {
							"unchanged_secret": true
						},
						"items": [
							{"secret": true},
							{"secret": true}
						]
					},
					"after_sensitive": {
						"nested": {
							"token": true,
							"unchanged_secret": true
						},
						"items": [
							{"secret": true},
							{"secret": true}
						]
					}
				}
			}
		],
		"output_changes": {
			"db_password": {
				"actions": ["update"],
				"before": "old-db-pass-123",
				"after": "new-db-pass-456",
				"before_sensitive": true,
				"after_sensitive": true
			}
		}
	}`

	p, _, err := plan.LoadReader(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}

	res := Plan(p, Options{})
	serialized, err := json.Marshal(res.Plan)
	if err != nil {
		t.Fatalf("marshal scrubbed: %v", err)
	}
	s := string(serialized)

	leaks := []string{
		"old-super-secret-value",
		"new-super-secret-value",
		"old-nested-secret",
		"new-nested-secret",
		"same-secret",
		"s1",
		"s2",
		"s2-rotated",
		"old-db-pass-123",
		"new-db-pass-456",
	}
	for _, secret := range leaks {
		if strings.Contains(s, secret) {
			t.Errorf("secret %q leaked into scrubbed plan: %s", secret, s)
		}
	}

	// Non-sensitive sibling fields must remain intact.
	if !strings.Contains(s, "visible-a") || !strings.Contains(s, "visible-b") {
		t.Errorf("expected non-sensitive fields to remain visible: %s", s)
	}

	// Check sensitive change detection: data_json, nested.token, items[1].secret, output.db_password = 4 changes.
	if res.Report.SensitiveChanges != 4 {
		t.Errorf("expected 4 sensitive changes, got %d", res.Report.SensitiveChanges)
	}
}

func TestScrubSecondarySecretScannerInNonSensitiveBlob(t *testing.T) {
	raw := `{
		"format_version": "1.2",
		"resource_changes": [
			{
				"address": "nomad_job.worker",
				"type": "nomad_job",
				"name": "worker",
				"change": {
					"actions": ["update"],
					"before": {
						"jobspec": "job \"worker\" {\n  env {\n    AWS_KEY = \"AKIAIOSFODNN7EXAMPLE\"\n    VAULT_TOKEN = \"hvs.CAESIJ1234567890abcdefghijklmno\"\n    DB_PASSWORD = \"Sup3rS3cr3tP@ssw0rd!\"\n    TEMPLATE = \"${var.db_password}\"\n  }\n}\n"
					},
					"after": {
						"jobspec": "job \"worker\" {\n  env {\n    AWS_KEY = \"AKIAIOSFODNN7EXAMPLE\"\n    VAULT_TOKEN = \"hvs.CAESIJ9999999999zyxwvutsrqponml\"\n    DB_PASSWORD = \"N3wS3cr3tP@ssw0rd!99\"\n    TEMPLATE = \"${var.db_password}\"\n  }\n}\n"
					},
					"before_sensitive": {},
					"after_sensitive": {}
				}
			}
		]
	}`

	p, _, err := plan.LoadReader(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}
	res := Plan(p, Options{})
	serialized, _ := json.Marshal(res.Plan)
	s := string(serialized)

	for _, secret := range []string{
		"AKIAIOSFODNN7EXAMPLE",
		"hvs.CAESIJ1234567890abcdefghijklmno",
		"hvs.CAESIJ9999999999zyxwvutsrqponml",
		"Sup3rS3cr3tP@ssw0rd!",
		"N3wS3cr3tP@ssw0rd!99",
	} {
		if strings.Contains(s, secret) {
			t.Errorf("inline secret %q leaked: %s", secret, s)
		}
	}
	if !strings.Contains(s, "${var.db_password}") {
		t.Errorf("template placeholder should not be redacted: %s", s)
	}
	if res.Report.SecondaryRedactions < 6 {
		t.Errorf("expected at least 6 secondary redactions, got %d", res.Report.SecondaryRedactions)
	}

	beforeJob := res.Plan.ResourceChanges[0].Change.Before.(map[string]any)["jobspec"].(string)
	afterJob := res.Plan.ResourceChanges[0].Change.After.(map[string]any)["jobspec"].(string)

	// Unchanged inline secret remains [REDACTED:aws-access-key] on both sides.
	if !strings.Contains(beforeJob, `AWS_KEY = "[REDACTED:aws-access-key]"`) {
		t.Errorf("expected unchanged aws key on before, got: %s", beforeJob)
	}
	if !strings.Contains(afterJob, `AWS_KEY = "[REDACTED:aws-access-key]"`) {
		t.Errorf("expected unchanged aws key on after (no :changed), got: %s", afterJob)
	}
	if strings.Contains(afterJob, `[REDACTED:aws-access-key:changed]`) {
		t.Errorf("unchanged aws key must not be marked :changed, got: %s", afterJob)
	}

	// Rotated inline secrets are marked :changed on after.
	if !strings.Contains(beforeJob, `VAULT_TOKEN = "[REDACTED:vault-token]"`) {
		t.Errorf("expected redacted vault token on before, got: %s", beforeJob)
	}
	if !strings.Contains(afterJob, `VAULT_TOKEN = "[REDACTED:vault-token:changed]"`) {
		t.Errorf("expected rotated vault token marked :changed on after, got: %s", afterJob)
	}
	if !strings.Contains(beforeJob, `DB_PASSWORD = "[REDACTED:inline-secret-assignment]"`) {
		t.Errorf("expected redacted db password on before, got: %s", beforeJob)
	}
	if !strings.Contains(afterJob, `DB_PASSWORD = "[REDACTED:inline-secret-assignment:changed]"`) {
		t.Errorf("expected rotated db password marked :changed on after, got: %s", afterJob)
	}
}

func TestScrubParanoidMode(t *testing.T) {
	raw := `{
		"format_version": "1.2",
		"resource_changes": [
			{
				"address": "aws_s3_bucket.logs",
				"type": "aws_s3_bucket",
				"name": "logs",
				"change": {
					"actions": ["create"],
					"before": null,
					"after": {"bucket": "my-internal-bucket-name", "acl": "private"}
				}
			}
		]
	}`
	p, _, err := plan.LoadReader(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}
	res := Plan(p, Options{Paranoid: true})
	serialized, _ := json.Marshal(res.Plan)
	if strings.Contains(string(serialized), "my-internal-bucket-name") {
		t.Fatalf("paranoid mode leaked raw config value: %s", string(serialized))
	}
	if !strings.Contains(string(serialized), "[string:23]") {
		t.Fatalf("expected length placeholder in paranoid mode: %s", string(serialized))
	}
}

func TestScrubEmptySensitivitySliceDoesNotFalseRedact(t *testing.T) {
	raw := `{
		"format_version": "1.2",
		"resource_changes": [
			{
				"address": "aws_instance.app",
				"type": "aws_instance",
				"name": "app",
				"change": {
					"actions": ["update"],
					"before": {"tags": ["a", "b"]},
					"after": {"tags": ["a", "b", "c"]},
					"before_sensitive": {"tags": []},
					"after_sensitive": {"tags": []}
				}
			}
		]
	}`

	p, _, err := plan.LoadReader(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}
	res := Plan(p, Options{})
	if res.Report.FailClosedRedactions != 0 {
		t.Fatalf("expected 0 fail-closed redactions, got %d", res.Report.FailClosedRedactions)
	}
	if res.Report.SensitiveFieldsMasked != 0 {
		t.Fatalf("expected 0 sensitive fields masked, got %d", res.Report.SensitiveFieldsMasked)
	}

	gotBefore := res.Plan.ResourceChanges[0].Change.Before.(map[string]any)["tags"].([]any)
	gotAfter := res.Plan.ResourceChanges[0].Change.After.(map[string]any)["tags"].([]any)
	if !reflect.DeepEqual(gotBefore, []any{"a", "b"}) {
		t.Errorf("before tags = %v, want [a b]", gotBefore)
	}
	if !reflect.DeepEqual(gotAfter, []any{"a", "b", "c"}) {
		t.Errorf("after tags = %v, want [a b c]", gotAfter)
	}
}

func TestScrubAsymmetricSliceLengthGrowth(t *testing.T) {
	raw := `{
		"format_version": "1.2",
		"resource_changes": [
			{
				"address": "example_list.items",
				"type": "example_list",
				"name": "items",
				"change": {
					"actions": ["update"],
					"before": {"vals": ["pub0", "secret1"]},
					"after": {"vals": ["pub0", "secret1-new", "pub2"]},
					"before_sensitive": {"vals": [false, true]},
					"after_sensitive": {"vals": []}
				}
			}
		]
	}`

	p, _, err := plan.LoadReader(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}
	res := Plan(p, Options{})

	if res.Report.FailClosedRedactions != 0 {
		t.Fatalf("expected 0 fail-closed redactions on slice growth with empty after_sensitive, got %d", res.Report.FailClosedRedactions)
	}

	gotBefore := res.Plan.ResourceChanges[0].Change.Before.(map[string]any)["vals"].([]any)
	gotAfter := res.Plan.ResourceChanges[0].Change.After.(map[string]any)["vals"].([]any)

	wantBefore := []any{"pub0", SensitiveSentinel}
	wantAfter := []any{"pub0", SensitiveChangedSentinel, "pub2"}
	if !reflect.DeepEqual(gotBefore, wantBefore) {
		t.Errorf("before vals = %v, want %v", gotBefore, wantBefore)
	}
	if !reflect.DeepEqual(gotAfter, wantAfter) {
		t.Errorf("after vals = %v, want %v", gotAfter, wantAfter)
	}
}

func TestScrubTruncatedNonEmptySensitivitySliceFailsClosed(t *testing.T) {
	raw := `{
		"format_version": "1.2",
		"resource_changes": [
			{
				"address": "example_list.truncated",
				"type": "example_list",
				"name": "truncated",
				"change": {
					"actions": ["update"],
					"before": {"vals": ["pub0", "pub1", "hidden-secret"]},
					"after": {"vals": ["pub0", "pub1", "hidden-secret-2"]},
					"before_sensitive": {"vals": [false, false]},
					"after_sensitive": {"vals": []}
				}
			}
		]
	}`

	p, _, err := plan.LoadReader(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}
	res := Plan(p, Options{})

	if res.Report.FailClosedRedactions != 1 {
		t.Fatalf("expected 1 fail-closed redaction, got %d", res.Report.FailClosedRedactions)
	}
	foundFinding := false
	for _, f := range res.Report.Findings {
		if f.RuleID == "fail-closed-shape-mismatch" && f.Path == "vals[2]" {
			foundFinding = true
		}
	}
	if !foundFinding {
		t.Errorf("expected fail-closed-shape-mismatch finding at vals[2], got %+v", res.Report.Findings)
	}

	gotBefore := res.Plan.ResourceChanges[0].Change.Before.(map[string]any)["vals"].([]any)
	gotAfter := res.Plan.ResourceChanges[0].Change.After.(map[string]any)["vals"].([]any)
	if !reflect.DeepEqual(gotBefore, []any{"pub0", "pub1", SensitiveSentinel}) {
		t.Errorf("before vals = %v", gotBefore)
	}
	if !reflect.DeepEqual(gotAfter, []any{"pub0", "pub1", SensitiveChangedSentinel}) {
		t.Errorf("after vals = %v", gotAfter)
	}
}

func TestScrubUnexpectedSensitivityTypeFailsClosed(t *testing.T) {
	raw := `{
		"format_version": "1.2",
		"resource_changes": [
			{
				"address": "example_res.bad_sens",
				"type": "example_res",
				"name": "bad_sens",
				"change": {
					"actions": ["update"],
					"before": {
						"a": "raw-secret-a",
						"m": {"k": "raw-secret-m"},
						"s": ["raw-secret-s"]
					},
					"after": {
						"a": "raw-secret-a-new",
						"m": {"k": "raw-secret-m-new"},
						"s": ["raw-secret-s-new"]
					},
					"before_sensitive": {
						"a": "bad",
						"m": [],
						"s": {"wrong": true}
					},
					"after_sensitive": {}
				}
			}
		]
	}`

	p, _, err := plan.LoadReader(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}
	res := Plan(p, Options{})

	if res.Report.FailClosedRedactions != 3 {
		t.Fatalf("expected 3 fail-closed redactions, got %d", res.Report.FailClosedRedactions)
	}

	serialized, _ := json.Marshal(res.Plan)
	s := string(serialized)
	for _, leak := range []string{"raw-secret-a", "raw-secret-m", "raw-secret-s"} {
		if strings.Contains(s, leak) {
			t.Errorf("secret %q leaked despite unexpected sensitivity type: %s", leak, s)
		}
	}
}

func TestScrubTypeMismatchNodeRecursesAndDoesNotMutateInput(t *testing.T) {
	raw := `{
		"format_version": "1.2",
		"resource_changes": [
			{
				"address": "example_dynamic.cfg",
				"type": "example_dynamic",
				"name": "cfg",
				"change": {
					"actions": ["update"],
					"before": {
						"val": "plain",
						"list_or_str": "plain-2"
					},
					"after": {
						"val": {"nested": "AKIAIOSFODNN7EXAMPLE", "safe": "ok"},
						"list_or_str": ["AKIAIOSFODNN7EXAMPLE", {"inner": "hvs.CAESIJ1234567890abcdefghijklmno"}]
					},
					"before_sensitive": {},
					"after_sensitive": {}
				}
			}
		]
	}`

	p, _, err := plan.LoadReader(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}

	res := Plan(p, Options{})
	serialized, _ := json.Marshal(res.Plan)
	s := string(serialized)
	if strings.Contains(s, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(s, "hvs.CAESIJ1234567890abcdefghijklmno") {
		t.Fatalf("nested secret leaked on type-mismatched node: %s", s)
	}

	// Verify original input Plan was NOT mutated and is NOT aliased.
	origAfter := p.ResourceChanges[0].Change.After.(map[string]any)
	origVal := origAfter["val"].(map[string]any)
	if origVal["nested"] != "AKIAIOSFODNN7EXAMPLE" {
		t.Fatalf("input Plan was mutated: got %v", origVal["nested"])
	}

	scrubbedVal := res.Plan.ResourceChanges[0].Change.After.(map[string]any)["val"].(map[string]any)
	scrubbedVal["safe"] = "mutated-in-copy"
	if origVal["safe"] != "ok" {
		t.Fatalf("scrubbed map aliases input Plan map: orig safe=%v", origVal["safe"])
	}
}

func TestScrubInlineSecretRotationWithSurroundingChangesAndOrder(t *testing.T) {
	raw := `{
		"format_version": "1.2",
		"resource_changes": [
			{
				"address": "example_cfg.app",
				"type": "example_cfg",
				"name": "app",
				"change": {
					"actions": ["update"],
					"before": {
						"cfg": "version = 1\npassword = \"OldP@ssw0rd1234!\"\naws = \"AKIAIOSFODNN7EXAMPLE\"\n",
						"only_secret": "AKIAIOSFODNN7EXAMPLE",
						"same_secret": "AKIAIOSFODNN7EXAMPLE"
					},
					"after": {
						"cfg": "version = 2\npassword = \"NewP@ssw0rd5678!\"\naws = \"AKIAIOSFODNN7EXAMPLE\"\n",
						"only_secret": "AKIAIOSFODNN7ROTATED",
						"same_secret": "AKIAIOSFODNN7EXAMPLE"
					},
					"before_sensitive": {},
					"after_sensitive": {}
				}
			}
		]
	}`

	p, _, err := plan.LoadReader(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}

	res := Plan(p, Options{})
	bMap := res.Plan.ResourceChanges[0].Change.Before.(map[string]any)
	aMap := res.Plan.ResourceChanges[0].Change.After.(map[string]any)

	// Rule order check: inline-secret-assignment appears before aws-access-key in string.
	if bCfg := bMap["cfg"].(string); !strings.Contains(bCfg, `password = "[REDACTED:inline-secret-assignment]"`) || !strings.Contains(bCfg, `aws = "[REDACTED:aws-access-key]"`) {
		t.Errorf("unexpected before cfg: %s", bCfg)
	}
	if aCfg := aMap["cfg"].(string); !strings.Contains(aCfg, `password = "[REDACTED:inline-secret-assignment:changed]"`) || !strings.Contains(aCfg, `aws = "[REDACTED:aws-access-key]"`) || strings.Contains(aCfg, `[REDACTED:aws-access-key:changed]`) {
		t.Errorf("unexpected after cfg: %s", aCfg)
	}

	// Standalone rotated secret vs unchanged secret.
	if bMap["only_secret"] != "[REDACTED:aws-access-key]" || aMap["only_secret"] != "[REDACTED:aws-access-key:changed]" {
		t.Errorf("only_secret before=%v after=%v", bMap["only_secret"], aMap["only_secret"])
	}
	if bMap["same_secret"] != "[REDACTED:aws-access-key]" || aMap["same_secret"] != "[REDACTED:aws-access-key]" {
		t.Errorf("same_secret before=%v after=%v", bMap["same_secret"], aMap["same_secret"])
	}
}

func TestScrubParanoidModePreservesSameLengthAndScalarEdits(t *testing.T) {
	raw := `{
		"format_version": "1.2",
		"resource_changes": [
			{
				"address": "aws_eks_cluster.main",
				"type": "aws_eks_cluster",
				"name": "main",
				"change": {
					"actions": ["update"],
					"before": {
						"version": "v2.4.0",
						"same_str": "abcdef",
						"diff_len": "v1",
						"replicas": 3,
						"same_num": 10,
						"enabled": true,
						"same_bool": false
					},
					"after": {
						"version": "v2.5.0",
						"same_str": "abcdef",
						"diff_len": "v10",
						"replicas": 5,
						"same_num": 10,
						"enabled": false,
						"same_bool": false
					}
				}
			}
		]
	}`

	p, _, err := plan.LoadReader(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}

	res := Plan(p, Options{Paranoid: true})
	bMap := res.Plan.ResourceChanges[0].Change.Before.(map[string]any)
	aMap := res.Plan.ResourceChanges[0].Change.After.(map[string]any)

	checks := []struct {
		key        string
		wantBefore any
		wantAfter  any
	}{
		{"version", "[string:6]", "[string:6:changed]"},
		{"same_str", "[string:6]", "[string:6]"},
		{"diff_len", "[string:2]", "[string:3]"},
		{"replicas", "[number]", "[number:changed]"},
		{"same_num", "[number]", "[number]"},
		{"enabled", "[bool]", "[bool:changed]"},
		{"same_bool", "[bool]", "[bool]"},
	}

	for _, c := range checks {
		if bMap[c.key] != c.wantBefore || aMap[c.key] != c.wantAfter {
			t.Errorf("key %q: got (%v -> %v), want (%v -> %v)", c.key, bMap[c.key], aMap[c.key], c.wantBefore, c.wantAfter)
		}
	}
}

func TestScrubResourceDrift(t *testing.T) {
	raw := `{
		"format_version": "1.2",
		"resource_changes": [],
		"resource_drift": [
			{
				"address": "aws_db_instance.prod",
				"type": "aws_db_instance",
				"name": "prod",
				"change": {
					"actions": ["update"],
					"before": {
						"password": "old-drift-password",
						"note": "key=AKIAIOSFODNN7EXAMPLE"
					},
					"after": {
						"password": "new-drift-password",
						"note": "key=AKIAIOSFODNN7ROTATED"
					},
					"before_sensitive": {"password": true},
					"after_sensitive": {"password": true}
				}
			}
		]
	}`

	p, _, err := plan.LoadReader(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}

	res := Plan(p, Options{})
	serialized, _ := json.Marshal(res.Plan)
	s := string(serialized)

	for _, secret := range []string{"old-drift-password", "new-drift-password", "AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7ROTATED"} {
		if strings.Contains(s, secret) {
			t.Errorf("drift secret %q leaked: %s", secret, s)
		}
	}

	driftBefore := res.Plan.ResourceDrift[0].Change.Before.(map[string]any)
	driftAfter := res.Plan.ResourceDrift[0].Change.After.(map[string]any)
	if driftBefore["password"] != SensitiveSentinel || driftAfter["password"] != SensitiveChangedSentinel {
		t.Errorf("drift password before=%v after=%v", driftBefore["password"], driftAfter["password"])
	}
	if driftBefore["note"] != "key=[REDACTED:aws-access-key]" || driftAfter["note"] != "key=[REDACTED:aws-access-key:changed]" {
		t.Errorf("drift note before=%v after=%v", driftBefore["note"], driftAfter["note"])
	}
}

func TestShannonEntropyUnicodeRunes(t *testing.T) {
	// 4 distinct multi-byte runes -> exact Shannon entropy is log2(4) = 2.0.
	ent := shannonEntropy("αβγδ")
	if math.Abs(ent-2.0) > 1e-9 {
		t.Errorf("shannonEntropy(αβγδ) = %v, want 2.0", ent)
	}
}
