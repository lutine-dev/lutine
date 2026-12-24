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

func TestScrubUnmarkedStructuredAndDecodedBlobs(t *testing.T) {
	raw := `{
		"format_version": "1.2",
		"resource_changes": [
			{
				"address": "example_app.config",
				"type": "example_app",
				"name": "config",
				"change": {
					"actions": ["update"],
					"before": {
						"nested": {
							"password": "old-map-password",
							"removed_token": "removed-map-tok",
							"unchanged_api_key": "same-api-key",
							"apiToken": "old-camel-token",
							"secret_arn": "arn:aws:secretsmanager:eu-west-1:123456789012:secret:app",
							"password_length": 24,
							"token_ttl": "24h",
							"http_tokens": "required",
							"kms_key_id": "alias/app-kms",
							"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample",
							"pwd": "/srv/app"
						},
						"json_blob": "{\"host\":\"db1.internal\",\"password\":\"old-json-\\\"escaped\\\"-pass\",\"removed_secret\":\"gone-json-secret\",\"same_token\":\"stay-tok\"}",
						"yaml_blob": "database:\n  host: db1.internal\n  password: old-yaml-password\n  url: postgres://app:old-yaml-url-pass@db1.internal:5432/prod\n",
						"env_blob": "API_TOKEN=old-plain-api-token\nDB_PASS=old-short\nDATABASE_URL=postgres://user:old-conn-pass@db.internal:5432/app\nREDIS_URL=redis://:old-redis-pass@redis.internal:6379/0\nODBC=Server=db;Uid=sa;Pwd=old-odbc-pass;\nQUERY=https://api.example.com/v1?api_key=old-query-key&region=eu\nAUTH=Authorization: Bearer old-bearer-tok-99\nSCRIPT=curl -d '{\"password\": \"old-inline-\\\"escaped\\\"-pass\"}'\nESCAPED=echo \"{\\\"password\\\":\\\"old-double-escaped-pass\\\"}\"\nSAFE_URL=http://example.com:8080/foo@bar\nSAFE_SSH=ssh://git@github.com/acme/infra\nSAFE_ENV=API_TOKEN=$API_TOKEN\nSAFE_CMD=API_TOKEN=$(cat /run/secrets/token)\n"
					},
					"after": {
						"nested": {
							"password": "new-map-password",
							"added_secret": "added-map-secret",
							"unchanged_api_key": "same-api-key",
							"apiToken": "new-camel-token",
							"secret_arn": "arn:aws:secretsmanager:eu-west-1:123456789012:secret:app",
							"password_length": 32,
							"token_ttl": "12h",
							"http_tokens": "required",
							"kms_key_id": "alias/app-kms",
							"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample",
							"pwd": "/srv/app-v2"
						},
						"json_blob": "{\"host\":\"db2.internal\",\"password\":\"new-json-\\\"escaped\\\"-pass\",\"added_token\":\"new-json-token\",\"same_token\":\"stay-tok\"}",
						"yaml_blob": "database:\n  host: db2.internal\n  password: new-yaml-password\n  url: postgres://app:new-yaml-url-pass@db2.internal:5432/prod\n",
						"env_blob": "API_TOKEN=new-plain-api-token\nDB_PASS=new-short\nDATABASE_URL=postgres://user:new-conn-pass@db.internal:5432/app\nREDIS_URL=redis://:new-redis-pass@redis.internal:6379/0\nODBC=Server=db;Uid=sa;Pwd=new-odbc-pass;\nQUERY=https://api.example.com/v1?api_key=new-query-key&region=eu\nAUTH=Authorization: Bearer new-bearer-tok-99\nSCRIPT=curl -d '{\"password\": \"new-inline-\\\"escaped\\\"-pass\"}'\nESCAPED=echo \"{\\\"password\\\":\\\"new-double-escaped-pass\\\"}\"\nSAFE_URL=http://example.com:8080/foo@bar\nSAFE_SSH=ssh://git@github.com/acme/infra\nSAFE_ENV=API_TOKEN=$API_TOKEN\nSAFE_CMD=API_TOKEN=$(cat /run/secrets/token)\n"
					},
					"before_sensitive": {},
					"after_sensitive": {}
				}
			}
		],
		"output_changes": {
			"db_password": {
				"actions": ["update"],
				"before": "old-unmarked-output-pass",
				"after": "new-unmarked-output-pass"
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
		t.Fatalf("marshal: %v", err)
	}
	s := string(serialized)

	leaks := []string{
		"old-map-password", "new-map-password",
		"removed-map-tok", "added-map-secret", "same-api-key",
		"old-camel-token", "new-camel-token",
		"old-json-", "new-json-", "gone-json-secret", "new-json-token", "stay-tok",
		"old-yaml-password", "new-yaml-password", "old-yaml-url-pass", "new-yaml-url-pass",
		"old-plain-api-token", "new-plain-api-token",
		"old-short", "new-short",
		"old-conn-pass", "new-conn-pass",
		"old-redis-pass", "new-redis-pass",
		"old-odbc-pass", "new-odbc-pass",
		"old-query-key", "new-query-key",
		"old-bearer-tok-99", "new-bearer-tok-99",
		"old-inline-", "new-inline-",
		"old-double-escaped-pass", "new-double-escaped-pass",
		"old-unmarked-output-pass", "new-unmarked-output-pass",
	}
	for _, secret := range leaks {
		if strings.Contains(s, secret) {
			t.Errorf("unmarked secret %q leaked into scrubbed plan:\n%s", secret, s)
		}
	}

	// Non-secret metadata and placeholders must remain intact.
	preserved := []string{
		"arn:aws:secretsmanager:eu-west-1:123456789012:secret:app",
		"alias/app-kms",
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample",
		"/srv/app-v2",
		"db1.internal",
		"db2.internal",
		"http://example.com:8080/foo@bar",
		"ssh://git@github.com/acme/infra",
		"API_TOKEN=$API_TOKEN",
		"API_TOKEN=$(cat /run/secrets/token)",
		"postgres://user:[REDACTED:connection-string-credential]@db.internal:5432/app",
		"postgres://user:[REDACTED:connection-string-credential:changed]@db.internal:5432/app",
		"redis://:[REDACTED:connection-string-credential]@redis.internal:6379/0",
		"redis://:[REDACTED:connection-string-credential:changed]@redis.internal:6379/0",
	}
	for _, want := range preserved {
		if !strings.Contains(s, want) {
			t.Errorf("expected preserved text %q not found in scrubbed plan:\n%s", want, s)
		}
	}

	bMap := res.Plan.ResourceChanges[0].Change.Before.(map[string]any)
	aMap := res.Plan.ResourceChanges[0].Change.After.(map[string]any)
	bNested := bMap["nested"].(map[string]any)
	aNested := aMap["nested"].(map[string]any)

	// Map rotations, unchanged, additions, removals.
	if bNested["password"] != "[REDACTED:secret-key]" || aNested["password"] != "[REDACTED:secret-key:changed]" {
		t.Errorf("nested.password = (%v -> %v)", bNested["password"], aNested["password"])
	}
	if bNested["unchanged_api_key"] != "[REDACTED:secret-key]" || aNested["unchanged_api_key"] != "[REDACTED:secret-key]" {
		t.Errorf("nested.unchanged_api_key = (%v -> %v)", bNested["unchanged_api_key"], aNested["unchanged_api_key"])
	}
	if bNested["removed_token"] != "[REDACTED:secret-key]" {
		t.Errorf("nested.removed_token = %v, want [REDACTED:secret-key]", bNested["removed_token"])
	}
	if aNested["added_secret"] != "[REDACTED:secret-key]" {
		t.Errorf("nested.added_secret = %v, want [REDACTED:secret-key]", aNested["added_secret"])
	}

	// Decoded JSON blob preserves rotation signal, unchanged, add, remove.
	var bJSON, aJSON map[string]any
	if err := json.Unmarshal([]byte(bMap["json_blob"].(string)), &bJSON); err != nil {
		t.Fatalf("scrubbed before json_blob invalid JSON: %v (%s)", err, bMap["json_blob"])
	}
	if err := json.Unmarshal([]byte(aMap["json_blob"].(string)), &aJSON); err != nil {
		t.Fatalf("scrubbed after json_blob invalid JSON: %v (%s)", err, aMap["json_blob"])
	}
	if bJSON["password"] != "[REDACTED:secret-key]" || aJSON["password"] != "[REDACTED:secret-key:changed]" {
		t.Errorf("json_blob.password = (%v -> %v)", bJSON["password"], aJSON["password"])
	}
	if bJSON["same_token"] != "[REDACTED:secret-key]" || aJSON["same_token"] != "[REDACTED:secret-key]" {
		t.Errorf("json_blob.same_token = (%v -> %v)", bJSON["same_token"], aJSON["same_token"])
	}
	if bJSON["removed_secret"] != "[REDACTED:secret-key]" || aJSON["added_token"] != "[REDACTED:secret-key]" {
		t.Errorf("json_blob add/remove = (removed=%v, added=%v)", bJSON["removed_secret"], aJSON["added_token"])
	}

	// Unmarked root output named db_password gets key-aware redaction + rotation signal.
	outCh := res.Plan.OutputChanges["db_password"]
	if outCh.Before != "[REDACTED:secret-key]" || outCh.After != "[REDACTED:secret-key:changed]" {
		t.Errorf("output.db_password = (%v -> %v)", outCh.Before, outCh.After)
	}
}

func TestScrubUnmarkedCreateAndDeleteAdditionsRemovals(t *testing.T) {
	raw := `{
		"format_version": "1.2",
		"resource_changes": [
			{
				"address": "example_app.created",
				"type": "example_app",
				"name": "created",
				"change": {
					"actions": ["create"],
					"before": null,
					"after": {
						"password": "created-pass-123",
						"config_json": "{\"password\":\"created-json-pass\"}",
						"dsn": "postgres://app:created-dsn-pass@db.internal/app"
					}
				}
			},
			{
				"address": "example_app.deleted",
				"type": "example_app",
				"name": "deleted",
				"change": {
					"actions": ["delete"],
					"before": {
						"api_token": "deleted-tok-456",
						"config_yaml": "auth:\n  client_secret: deleted-yaml-secret\n",
						"env": "API_TOKEN=deleted-env-tok"
					},
					"after": null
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
		"created-pass-123", "created-json-pass", "created-dsn-pass",
		"deleted-tok-456", "deleted-yaml-secret", "deleted-env-tok",
	} {
		if strings.Contains(s, secret) {
			t.Errorf("secret %q leaked on create/delete: %s", secret, s)
		}
	}
	if res.Plan.ResourceChanges[0].Change.Before != nil {
		t.Errorf("create before should stay nil")
	}
	if res.Plan.ResourceChanges[1].Change.After != nil {
		t.Errorf("delete after should stay nil")
	}
}

func TestScrubPreservesFormattingOnlyJSONWithoutSecrets(t *testing.T) {
	raw := `{
		"format_version": "1.2",
		"resource_changes": [
			{
				"address": "grafana_dashboard.overview",
				"type": "grafana_dashboard",
				"name": "overview",
				"change": {
					"actions": ["update"],
					"before": {"config_json": "{\"b\":2,\"a\":1}"},
					"after":  {"config_json": "{\"a\":1,\"b\":2}"}
				}
			}
		]
	}`

	p, _, err := plan.LoadReader(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}
	res := Plan(p, Options{})
	bStr := res.Plan.ResourceChanges[0].Change.Before.(map[string]any)["config_json"].(string)
	aStr := res.Plan.ResourceChanges[0].Change.After.(map[string]any)["config_json"].(string)
	if bStr == aStr {
		t.Fatalf("non-secret JSON was unexpectedly canonicalized, erasing formatting-only diff: %q", bStr)
	}
	if res.Report.SecondaryRedactions != 0 {
		t.Fatalf("expected 0 secondary redactions, got %d", res.Report.SecondaryRedactions)
	}
}

func TestIsSecretKeyClassification(t *testing.T) {
	shouldMatch := []string{
		"password", "PASSWORD", "db_password", "dbPassword", "master_password",
		"passwd", "passphrase", "db_pass", "admin_pass", "pwd", "db_pwd",
		"secret", "client_secret", "clientSecret", "secret_string", "secret_value",
		"token", "api_token", "apiToken", "API_TOKEN", "bearer_token", "refresh_token",
		"api_key", "apikey", "apiKey", "x-api-key", "private_key", "private_key_pem",
		"secret_access_key", "signing_key", "encryption_key", "master_key",
		"credentials", "basic_auth", "authorization", "db.password",
		"PGPASSWORD", "dbpassword", "SECRET_KEY_BASE", "RABBITMQ_DEFAULT_PASS", "MAIL_PASS", "JWT_KEY", "FERNET_KEY",
		"GH_PAT", "PAT", "azureDevOpsPat", "APP_KEY", "DD_APP_KEY", "appKey", "application_key", "REDISCLI_AUTH", "AZURE_STORAGE_KEY",
	}
	for _, k := range shouldMatch {
		if !isSecretKey(k) {
			t.Errorf("isSecretKey(%q) = false, want true", k)
		}
	}

	shouldNotMatch := []string{
		"name", "host", "username", "path", "policy", "jobspec", "config_json",
		"key", "key_name", "key_id", "kms_key_id", "kms_key_arn", "public_key",
		"sort_key", "hash_key", "bucket_key_enabled",
		"secret_arn", "secret_id", "secret_name", "secret_path", "secret_version",
		"password_length", "password_policy", "require_password", "manage_master_user_password",
		"token_ttl", "token_type", "token_policies", "http_tokens", "token_url",
		"api_key_id", "api_key_header", "private_key_algorithm", "credentials_file",
		"bypass", "compass", "passport", "enable_password", "use_token",
		"api_key_base", "nopassword",
		"path", "compat", "patch", "app_key_id", "app_key_name", "storage_key", "auth", "enable_pat",
	}
	for _, k := range shouldNotMatch {
		if isSecretKey(k) {
			t.Errorf("isSecretKey(%q) = true, want false", k)
		}
	}
}

func scrubNote(t *testing.T, key, before, after string) (string, string, Report) {
	t.Helper()
	res := Plan(&plan.Plan{ResourceChanges: []plan.ResourceChange{{
		Address: "example_app.cfg",
		Change: plan.Change{
			Actions: []string{"update"},
			Before:  map[string]any{key: before},
			After:   map[string]any{key: after},
		},
	}}}, Options{})
	ch := res.Plan.ResourceChanges[0].Change
	return ch.Before.(map[string]any)[key].(string), ch.After.(map[string]any)[key].(string), res.Report
}

func TestScrubSecretsThatLookLikePlaceholders(t *testing.T) {
	// secret is the part that must not survive.
	cases := []struct{ value, secret string }{
		{"<s3cr3t!", "s3cr3t"},
		{"<s3cr3t!>", "s3cr3t"},
		{"<token>hunter2", "hunter2"},
		{"[REDACTED:vault-token]hunter2", "hunter2"},
		{"hunter2[REDACTED:vault-token]", "hunter2"},
		{"[REDACTED:hunter2", "hunter2"},
		{"[SENSITIVE]hunter2", "hunter2"},
		{"[SENSITIVEhunter2", "hunter2"},
		{"${hunter2", "hunter2"},
		{"${var.prefix}hunter2", "hunter2"},
		{"$(hunter2", "hunter2"},
		{"$(prefix)hunter2", "hunter2"},
		{"{{hunter2", "hunter2"},
		{"{{.Prefix}}hunter2", "hunter2"},
		{"var.hunter2!x", "hunter2"},
		{"data.hunter2+x/y==", "hunter2"},
		{"vault:hunter2", "hunter2"},
		{"vault:v1:hunter2", "hunter2"},
		{"vault:secret/app hunter2", "hunter2"},
		{"arn:aws:hunter2", "hunter2"},
		{"sm://hunter2!", "hunter2"},
	}
	for _, c := range cases {
		for name, text := range map[string]string{
			"quoted":            `app db_password = "%s" end`,
			"unquoted":          "app db_password=%s end",
			"escaped":           `echo "{\"db_password\":\"%s\"}"`,
			"connection string": "dsn postgres://app:%s@db.internal/app",
			"header":            `curl -H "Authorization: Bearer %s" https://api.internal`,
		} {
			if name == "connection string" && strings.ContainsAny(c.value, "/ ") ||
				name == "header" && strings.Contains(c.value, " ") ||
				name == "unquoted" && strings.Contains(c.value, " ") {
				continue
			}
			in := strings.Replace(text, "%s", c.value, 1)
			if got, _, _ := scrubNote(t, "note", in, in); strings.Contains(got, c.secret) {
				t.Errorf("%s: %q leaked as %q", name, in, got)
			}
		}
		if got, _, _ := scrubNote(t, "db_password", c.value, c.value); got != "[REDACTED:secret-key]" {
			t.Errorf("db_password = %q scrubbed to %q", c.value, got)
		}
	}
}

func TestScrubKeepsPlaceholdersAndReferences(t *testing.T) {
	values := []string{
		"<token>", "<YOUR_API_KEY>", "[REDACTED:vault-token]", "[SENSITIVE]",
		"${var.db_password}", "${user}:${pass}", "${{ secrets.DB_PASSWORD }}",
		"$(cat /run/secrets/db)", "$DB_PASSWORD",
		"{{ .Values.password }}", "{{{ password }}}", `{{ with secret "kv/db" }}{{ .Data.pass }}{{ end }}`,
		"var.db_password", "local.creds[0].password", "module.db.password", "data.vault_generic_secret.db.data",
		"arn:aws:secretsmanager:eu-west-1:123456789012:secret:app/db-AbCdEf", "arn:aws:iam::123456789012:role/app",
		"vault:secret/data/app#password", "vault:v1:" + strings.Repeat("aB3+", 10) + "==",
		"sm://db-password", "sm://acme-prod/db-password",
	}
	for _, v := range values {
		if got, _, _ := scrubNote(t, "db_password", v, v); got != v {
			t.Errorf("db_password = %q scrubbed to %q", v, got)
		}
		for _, text := range []string{`app db_password = "%s" end`, "app db_password=%s end", "app password: %s, end"} {
			in := strings.Replace(text, "%s", v, 1)
			if got, _, rep := scrubNote(t, "note", in, in); got != in || rep.SecondaryRedactions != 0 {
				t.Errorf("%q scrubbed to %q", in, got)
			}
		}
	}
	for _, in := range []string{
		"curl -H \"Authorization: Bearer $(cat /run/token)\"",
		"Authorization: Bearer ${TOKEN}\nAccept: */*",
		"send it (Authorization: Bearer ${TOKEN}) or `Authorization: Bearer {{ .Token }}`",
		"Authorization: Bearer ${{ secrets.TOKEN }}, or Authorization: Bearer {token}",
		"TOKEN=$(curl -s \\\n  https://auth.internal/v1)",
		"<b>Password:</b> <token>, <td>Password:</td>\n<td>{{ .Password }}</td>",
		"<b>Password:</b> {####}",
		"<b>Password:</b>",
		"password = <<EOT\n${var.db_password}\nEOT",
		"password = <<EOT\nEOT",
		"password = [\"${var.a}\", \"$PASSWORD\"]",
	} {
		if got, _, _ := scrubNote(t, "note", in, in); got != in {
			t.Errorf("%q scrubbed to %q", in, got)
		}
	}
}

// Text an earlier rule already redacted in part must keep its context, and a change inside or next to
// that part must stay visible.
func TestScrubPartlyRedactedValues(t *testing.T) {
	tokenA, tokenB := "ghp_"+strings.Repeat("a", 36), "ghp_"+strings.Repeat("b", 36)
	cases := []struct {
		name, before, after   string
		wantBefore, wantAfter string
	}{
		{
			name:       "connection string under a secret key keeps its host",
			before:     "DB_SECRET=postgres://app:one@db1.internal:5432/app",
			after:      "DB_SECRET=postgres://app:two@db2.internal:5432/app",
			wantBefore: "DB_SECRET=postgres://app:[REDACTED:connection-string-credential]@db1.internal:5432/app",
			wantAfter:  "DB_SECRET=postgres://app:[REDACTED:connection-string-credential:changed]@db2.internal:5432/app",
		},
		{
			name:       "token inside a longer secret",
			before:     "v1 db_password=ab-AKIAIOSFODNN7EXAMPLE-cd",
			after:      "v2 db_password=ab-AKIAIOSFODNN7ROTATED-cd",
			wantBefore: "v1 db_password=[REDACTED:inline-secret-assignment]",
			wantAfter:  "v2 db_password=[REDACTED:inline-secret-assignment:changed]",
		},
		{
			name:       "unchanged token inside a longer secret",
			before:     "v1 db_password=ab-AKIAIOSFODNN7EXAMPLE-cd",
			after:      "v2 db_password=ab-AKIAIOSFODNN7EXAMPLE-cd",
			wantBefore: "v1 db_password=[REDACTED:inline-secret-assignment]",
			wantAfter:  "v2 db_password=[REDACTED:inline-secret-assignment]",
		},
		{
			name:       "token inside a connection string password",
			before:     "v1 postgres://app:ab-AKIAIOSFODNN7EXAMPLE-cd@db",
			after:      "v2 postgres://app:ab-AKIAIOSFODNN7ROTATED-cd@db",
			wantBefore: "v1 postgres://app:[REDACTED:connection-string-credential]@db",
			wantAfter:  "v2 postgres://app:[REDACTED:connection-string-credential:changed]@db",
		},
		{
			name:       "token as the user name of a URL",
			before:     "git clone https://" + tokenA + "@github.com/acme/v1",
			after:      "git clone https://" + tokenB + "@github.com/acme/v2",
			wantBefore: "git clone https://[REDACTED:github-token]@github.com/acme/v1",
			wantAfter:  "git clone https://[REDACTED:github-token:changed]@github.com/acme/v2",
		},
		{
			name:       "token as the user name next to a password",
			before:     "https://" + tokenA + ":one@github.com",
			after:      "https://" + tokenA + ":two@github.com",
			wantBefore: "https://[REDACTED:github-token]:[REDACTED:connection-string-credential]@github.com",
			wantAfter:  "https://[REDACTED:github-token]:[REDACTED:connection-string-credential:changed]@github.com",
		},
		{
			name:       "key swallowed by the previous value",
			before:     "password=${password: hunter2",
			after:      "password=${password: hunter3",
			wantBefore: "password=[REDACTED:inline-secret-assignment] [REDACTED:inline-secret-assignment]",
			wantAfter:  "password=[REDACTED:inline-secret-assignment] [REDACTED:inline-secret-assignment:changed]",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before, after, _ := scrubNote(t, "note", c.before, c.after)
			if before != c.wantBefore || after != c.wantAfter {
				t.Errorf("got\n%s\n%s\nwant\n%s\n%s", before, after, c.wantBefore, c.wantAfter)
			}
		})
	}
}

func TestScrubComparesNumbersByExactValue(t *testing.T) {
	raw := `{
		"format_version": "1.2",
		"resource_changes": [{
			"address": "a.b", "type": "a", "name": "b",
			"change": {
				"actions": ["update"],
				"before": {"pin": 9007199254740992, "same_pin": 1.0, "id": 9007199254740992, "same": 1},
				"after": {"pin": 9007199254740993, "same_pin": 1, "id": 9007199254740993, "same": 1e0},
				"before_sensitive": {"pin": true, "same_pin": true},
				"after_sensitive": {"pin": true, "same_pin": true}
			}
		}]
	}`
	p, _, err := plan.LoadReader(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"pin": SensitiveChangedSentinel, "same_pin": SensitiveSentinel, "id": "[number:changed]", "same": "[number]"}
	if got := Plan(p, Options{Paranoid: true}).Plan.ResourceChanges[0].Change.After; !reflect.DeepEqual(got, want) {
		t.Errorf("paranoid after = %v, want %v", got, want)
	}

	res := Plan(p, Options{})
	encoded, err := json.Marshal(NewArtifact("p", "", "", 1, Options{}, res))
	if err != nil {
		t.Fatal(err)
	}
	art, _, err := ParseArtifact(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(art.Plan.ResourceChanges, res.Plan.ResourceChanges) {
		t.Errorf("artifact changed the plan:\n got %v\nwant %v", art.Plan.ResourceChanges, res.Plan.ResourceChanges)
	}
	upgraded := ApplyParanoid(&ScrubbedPlan{Plan: art.Plan, Report: art.Report})
	if got := upgraded.Plan.ResourceChanges[0].Change.After; !reflect.DeepEqual(got, want) {
		t.Errorf("upgraded artifact after = %v, want %v", got, want)
	}
}

func TestScrubKeepsLongNumbersInRedactedYAML(t *testing.T) {
	before, after, _ := scrubNote(t, "values",
		"password: hunter2\nwei: 36893488147419103232\nport: 80\n",
		"password: hunter2\nwei: 36893488147419103233\nport: 80\n")
	if !strings.Contains(before, "36893488147419103232") || !strings.Contains(after, "36893488147419103233") {
		t.Errorf("number was rounded:\n%s\n%s", before, after)
	}
	if !strings.Contains(after, "port: 80\n") {
		t.Errorf("ordinary number changed: %s", after)
	}
}

func scrubValues(before, after map[string]any) (map[string]any, map[string]any) {
	res := Plan(&plan.Plan{ResourceChanges: []plan.ResourceChange{{
		Address: "example_app.cfg",
		Change:  plan.Change{Actions: []string{"update"}, Before: before, After: after},
	}}}, Options{})
	ch := res.Plan.ResourceChanges[0].Change
	return ch.Before.(map[string]any), ch.After.(map[string]any)
}

func TestScrubNumericSecrets(t *testing.T) {
	const redacted, changed = "[REDACTED:secret-key]", "[REDACTED:secret-key:changed]"
	one, two := json.Number("12345678"), json.Number("87654321")
	for _, c := range []struct {
		name                  string
		before, after         any
		wantBefore, wantAfter any
	}{
		{"changed", one, two, redacted, changed},
		{"unchanged", one, one, redacted, redacted},
		{"number to string", one, "hunter2", redacted, changed},
		{"string to number", "hunter2", one, redacted, changed},
		{"number to the same text", one, "12345678", redacted, changed},
		{"number to placeholder", one, "${var.pin}", redacted, "${var.pin}"},
		{"placeholder to number", "${var.pin}", one, "${var.pin}", redacted},
		{"number to boolean", one, true, redacted, true},
		{"null to number", nil, one, nil, redacted},
		{"number to null", one, nil, redacted, nil},
		{"boolean", true, false, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			before, after := scrubValues(
				map[string]any{"password": c.before, "db": map[string]any{"password": c.before}, "port": one, "max_token": one},
				map[string]any{"password": c.after, "db": map[string]any{"password": c.after}, "port": two, "max_token": two})
			want := func(v any, n json.Number) map[string]any {
				return map[string]any{"password": v, "db": map[string]any{"password": v}, "port": n, "max_token": n}
			}
			if !reflect.DeepEqual(before, want(c.wantBefore, one)) || !reflect.DeepEqual(after, want(c.wantAfter, two)) {
				t.Errorf("got\n%v\n%v", before, after)
			}
		})
	}

	for _, c := range []struct{ name, before, after, wantBefore, wantAfter string }{
		{
			"JSON string",
			`{"password":12345678,"port":80}`, `{"password":87654321,"port":81}`,
			`{"password":"` + redacted + `","port":80}`, `{"password":"` + changed + `","port":81}`,
		},
		{
			"JSON string, number to string",
			`{"password":12345678}`, `{"password":"12345678"}`,
			`{"password":"` + redacted + `"}`, `{"password":"` + changed + `"}`,
		},
		{
			"YAML integers",
			"password: 12345678\nport: 80\n", "password: 87654321\nport: 81\n",
			"password: '" + redacted + "'\nport: 80\n", "password: '" + changed + "'\nport: 81\n",
		},
		{
			"YAML decimal and unsigned integer",
			"password: 1234.5\ntoken: 18446744073709551615\n", "password: 1234.6\ntoken: 18446744073709551615\n",
			"password: '" + redacted + "'\ntoken: '" + redacted + "'\n", "password: '" + changed + "'\ntoken: '" + redacted + "'\n",
		},
		{
			"YAML date",
			"password: 1999-12-31\nport: 80\n", "password: 2001-01-01\nport: 80\n",
			"password: '" + redacted + "'\nport: 80\n", "password: '" + changed + "'\nport: 80\n",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			before, after, _ := scrubNote(t, "note", c.before, c.after)
			if before != c.wantBefore || after != c.wantAfter {
				t.Errorf("got\n%s\n%s\nwant\n%s\n%s", before, after, c.wantBefore, c.wantAfter)
			}
		})
	}

	res := Plan(&plan.Plan{OutputChanges: map[string]plan.Change{
		"db_password": {Actions: []string{"update"}, Before: one, After: two},
	}}, Options{})
	if out := res.Plan.OutputChanges["db_password"]; out.Before != redacted || out.After != changed {
		t.Errorf("output = (%v -> %v)", out.Before, out.After)
	}
}

func TestScrubYAMLMapsWithNonStringKeys(t *testing.T) {
	const redacted, changed = "'[REDACTED:secret-key]'", "'[REDACTED:secret-key:changed]'"
	for _, c := range []struct{ name, before, after, wantBefore, wantAfter string }{
		{
			"integer key",
			"db:\n  password: first0\nusers:\n  1:\n    password: hunter2\n",
			"db:\n  password: first0\nusers:\n  1:\n    password: hunter3\n",
			"db:\n  password: " + redacted + "\nusers:\n  1:\n    password: " + redacted + "\n",
			"db:\n  password: " + redacted + "\nusers:\n  1:\n    password: " + changed + "\n",
		},
		{
			"boolean key",
			"db:\n  password: first0\nusers:\n  true:\n    password: hunter2\n",
			"db:\n  password: first0\nusers:\n  true:\n    password: hunter2\n",
			"db:\n  password: " + redacted + "\nusers:\n  true:\n    password: " + redacted + "\n",
			"db:\n  password: " + redacted + "\nusers:\n  true:\n    password: " + redacted + "\n",
		},
		{
			"1 and \"1\" stay two keys", // yaml.v3 rejects them as duplicates unless they are spelled differently
			"users:\n  0x1:\n    password: a\n  \"1\":\n    password: b\n",
			"users:\n  0x1:\n    password: a\n  \"1\":\n    password: c\n",
			"users:\n  1:\n    password: " + redacted + "\n  \"1\":\n    password: " + redacted + "\n",
			"users:\n  1:\n    password: " + redacted + "\n  \"1\":\n    password: " + changed + "\n",
		},
		{
			"key added next to string keys",
			"users:\n  a:\n    password: hunter2\n",
			"users:\n  a:\n    password: hunter3\n  1:\n    password: new\n",
			"users:\n  a:\n    password: " + redacted + "\n",
			"users:\n  1:\n    password: " + redacted + "\n  a:\n    password: " + changed + "\n",
		},
		{
			"map replaced by a string",
			"token: x\nusers:\n  1:\n    password: hunter2\n",
			"token: x\nusers: none\n",
			"token: " + redacted + "\nusers:\n  1:\n    password: " + redacted + "\n",
			"token: " + redacted + "\nusers: none\n",
		},
		{
			"map added",
			"token: x\nusers: null\n",
			"token: x\nusers:\n  1:\n    password: hunter2\n",
			"token: " + redacted + "\nusers: null\n",
			"token: " + redacted + "\nusers:\n  1:\n    password: " + redacted + "\n",
		},
		{
			"map in a list",
			"- 1:\n    password: hunter2\n  2: [80]\n",
			"- 1:\n    password: hunter3\n  2: [81]\n",
			"- 1:\n    password: " + redacted + "\n  2:\n    - 80\n",
			"- 1:\n    password: " + changed + "\n  2:\n    - 81\n",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			before, after, _ := scrubNote(t, "values", c.before, c.after)
			if before != c.wantBefore || after != c.wantAfter {
				t.Errorf("got\n%s\n%s\nwant\n%s\n%s", before, after, c.wantBefore, c.wantAfter)
			}
		})
	}

	_, _, rep := scrubNote(t, "values", "a:\n  2: {token: x}\n  1: {token: y}\n  b: {token: z}\n", "")
	var paths []string
	for _, f := range rep.Findings {
		paths = append(paths, f.Path)
	}
	if want := []string{"values.a.1.token", "values.a.2.token", "values.a.b.token"}; !reflect.DeepEqual(paths, want) {
		t.Errorf("finding paths = %q, want %q", paths, want)
	}
}

func TestScrubEndOfUnquotedValue(t *testing.T) {
	const r = "[REDACTED:inline-secret-assignment]"
	for _, c := range []struct{ in, want string }{
		// The rest of the password.
		{"db_password=s3cr3t<tail99", "db_password=" + r},
		{"db_password=s3cr3t>tail99", "db_password=" + r},
		{"db_password=s3cr3t#tail99", "db_password=" + r},
		{"db_password=s3cr3t&tail99", "db_password=" + r},
		{"db_password=s3cr3t;tail99", "db_password=" + r},
		{"db_password=s3cr3t<tail>99 end", "db_password=" + r + " end"},
		{"db_password=s3cr3t&tail99== end", "db_password=" + r + " end"},
		{"db_password=s3cr3t;tail99=", "db_password=" + r},
		{"db_password=s3cr3t;tail99 and x=1", "db_password=" + r + " and x=1"},
		{"db_password=a&b;c#d<e>f end", "db_password=" + r + " end"},
		{"db_password=#tail99", "db_password=" + r},
		{"db_password=&tail99", "db_password=" + r},
		{"db_password=<s3cr3t</b>tail99", "db_password=" + r},
		{"db_password=<p><b>s3cr3t</b></p> end", "db_password=" + r + " end"},
		{"db_password=<br><br>s3cr3t end", "db_password=" + r + " end"},
		{"db_password=s3cr3t<tail99 db_token=x&y", "db_password=" + r + " db_token=" + r},

		// The text around it.
		{"https://x/?token=abcdefgh&user=1", "https://x/?token=" + r + "&user=1"},
		{"https://x/?token=abcdefgh&amp;user=1", "https://x/?token=" + r + "&amp;user=1"},
		{"https://x/?token=abcdefgh&f[a]=1&b=2", "https://x/?token=" + r + "&f[a]=1&b=2"},
		{"https://x/?token=&user=1", "https://x/?token=&user=1"},
		{"Pwd=abcdefgh;Server=db1", "Pwd=" + r + ";Server=db1"},
		{"Password=abcdefgh;Initial Catalog=app;User ID=sa", "Password=" + r + ";Initial Catalog=app;User ID=sa"},
		{"Pwd=;Server=db1", "Pwd=;Server=db1"},
		{"Pwd=abcdefgh;", "Pwd=" + r + ";"},
		{`cs = "Uid=sa;Pwd=abcdefgh;"`, `cs = "Uid=sa;Pwd=` + r + `;"`},
		{"export PASSWORD=abcdefgh; run", "export PASSWORD=" + r + "; run"},
		{"PASSWORD=abcdefgh & run", "PASSWORD=" + r + " & run"},
		{"<p>password=abcdefgh</p>", "<p>password=" + r + "</p>"},
		{"password=abcdefgh<br>next", "password=" + r + "<br>next"},
		{"password=abcdefgh<BR />next", "password=" + r + "<BR />next"},
		{`password=abcdefgh<span class="x">next`, "password=" + r + `<span class="x">next`},
		{"<x password=abcdefgh>", "<x password=" + r + ">"},
		{"DB_PASSWORD=\n#REGION=eu\n", "DB_PASSWORD=\n#REGION=eu\n"},
		{"DB_PASSWORD=\n  # the region\nREGION=eu", "DB_PASSWORD=\n  # the region\nREGION=eu"},
		{"password=\n;server=db1\n", "password=\n;server=db1\n"},
		{"password: # set in vault", "password: # set in vault"},
	} {
		if got, _, _ := scrubNote(t, "note", c.in, c.in); got != c.want {
			t.Errorf("%q scrubbed to\n%q, want\n%q", c.in, got, c.want)
		}
	}

	for _, sep := range []string{"<", ">", "#", "&", ";"} {
		_, after, _ := scrubNote(t, "note", "db_password=s3cr3t"+sep+"tail98", "db_password=s3cr3t"+sep+"tail99")
		if want := "db_password=[REDACTED:inline-secret-assignment:changed]"; after != want {
			t.Errorf("change after %q: got %q, want %q", sep, after, want)
		}
	}
}

func TestScrubAuthorizationHeaderWithAngleBrackets(t *testing.T) {
	const r = "[REDACTED:http-auth-header]"
	for _, c := range []struct{ in, want string }{
		{"Authorization: Bearer <s3cr3t!tail1", "Authorization: Bearer " + r},
		{"Authorization: Bearer <x>hunter2", "Authorization: Bearer " + r},
		{"Authorization: Bearer s3cr3t<tail99", "Authorization: Bearer " + r},
		{"Authorization: Bearer s3cr3t>tail99", "Authorization: Bearer " + r},
		{"Authorization: Bearer s3cr3t<tail>99\nAccept: */*", "Authorization: Bearer " + r + "\nAccept: */*"},
		{"Authorization: Bearer s3cr3t&tail#99", "Authorization: Bearer " + r},
		{"Authorization: Bearer s3cr3t&tail=99&", "Authorization: Bearer " + r},
		{"Authorization: Bearer <b>s3cr3t</b> next", "Authorization: Bearer " + r + " next"},
		{"Authorization: Bearer <p><b>s3cr3t</b></p>", "Authorization: Bearer " + r},

		{"<p>Authorization: Bearer abcdefgh</p>", "<p>Authorization: Bearer " + r + "</p>"},
		{"Authorization: Bearer abcdefgh<br>next", "Authorization: Bearer " + r + "<br>next"},
		{"<Authorization: Bearer abcdefgh>", "<Authorization: Bearer " + r + ">"},
	} {
		if got, _, _ := scrubNote(t, "note", c.in, c.in); got != c.want {
			t.Errorf("%q scrubbed to\n%q, want\n%q", c.in, got, c.want)
		}
	}
	for _, token := range []string{"<token>", "<x>", "${TOKEN}", "{token}", "{{ .Token }}"} {
		for _, text := range []string{
			"Authorization: Bearer %s", "Authorization: Bearer %s\nAccept: */*", `curl -H "Authorization: Bearer %s" x`,
			"send it (Authorization: Bearer %s).", "`Authorization: Bearer %s`", "**Authorization: Bearer %s**",
			"<code>Authorization: Bearer %s</code> next", "Authorization: Bearer %s<br>next", "Authorization: Bearer %s, or not",
		} {
			in := strings.Replace(text, "%s", token, 1)
			if got, _, rep := scrubNote(t, "note", in, in); got != in || rep.SecondaryRedactions != 0 {
				t.Errorf("%q scrubbed to %q", in, got)
			}
		}
	}
	_, after, _ := scrubNote(t, "note", "Authorization: Bearer s3cr3t<tail98", "Authorization: Bearer s3cr3t<tail99")
	if want := "Authorization: Bearer [REDACTED:http-auth-header:changed]"; after != want {
		t.Errorf("got %q, want %q", after, want)
	}
}

func TestScrubValueAfterTagOrHeredoc(t *testing.T) {
	const r = "[REDACTED:inline-secret-assignment]"
	for _, c := range []struct{ in, want string }{
		{"password = <<EOF\nhunter2\nEOF", "password = <<EOF\n" + r + "\nEOF"},
		{"password = <<EOF\nhunter2\nEOF\nport = 80\n", "password = <<EOF\n" + r + "\nEOF\nport = 80\n"},
		{"password = <<-\"EOF\"\r\n  hunter2 a\r\n  b\r\n  EOF\r\nport = 80", "password = <<-\"EOF\"\r\n" + r + "\r\n  EOF\r\nport = 80"},
		{"password = <<~EOF\nhunter2\nEOF2\nnot EOF\n", "password = <<~EOF\n" + r},
		{"password = <<EOT\nsee wiki\nEOT", "password = <<EOT\n" + r + "\nEOT"},
		{
			"password = <<A\none\nA\ntoken = <<B\ntwo\nB\nnote = <<C\nthree\nC\n",
			"password = <<A\n" + r + "\nA\ntoken = <<B\n" + r + "\nB\nnote = <<C\nthree\nC\n",
		},

		{"<b>Password:</b> hunter2", "<b>Password:</b> " + r},
		{"PASSWORD=</a>hunter2", "PASSWORD=</a>" + r},
		{"<i><b>Password:</b></i>&nbsp;hunter2<br>next", "<i><b>Password:</b></i>&nbsp;" + r + "<br>next"},
		{"<b>Password:</b> \"hunter2 a\" next", "<b>Password:</b> \"" + r + "\" next"},
		{
			"<tr><td>Password:</td>\n<td class=\"x\">hunter2</td></tr>",
			"<tr><td>Password:</td>\n<td class=\"x\">" + r + "</td></tr>",
		},
		{"<b>Password:</b> ask the platform team", "<b>Password:</b> " + r + " the platform team"},
	} {
		if got, _, _ := scrubNote(t, "note", c.in, c.in); got != c.want {
			t.Errorf("%q scrubbed to\n%q, want\n%q", c.in, got, c.want)
		}
	}
	for _, text := range []string{"password = <<EOF\nhunter%s\nEOF", "<b>Password:</b> hunter%s"} {
		_, after, _ := scrubNote(t, "note", strings.Replace(text, "%s", "2", 1), strings.Replace(text, "%s", "3", 1))
		want := strings.Replace(text, "hunter%s", "[REDACTED:inline-secret-assignment:changed]", 1)
		if after != want {
			t.Errorf("got %q, want %q", after, want)
		}
	}
}

// A sensitivity mask counts for one index, so a value marked on one side only must stay hidden when it
// is at another index on the other side.
func TestScrubSensitiveListValueThatMoves(t *testing.T) {
	const s, c = SensitiveSentinel, SensitiveChangedSentinel
	type m = map[string]any
	type l = []any
	env := func(name, value string) m { return m{"name": name, "value": value} }
	for _, tc := range []struct {
		name                  string
		before, after         any
		beforeSens, afterSens any
		wantBefore, wantAfter any
	}{
		{"marked before", l{"a", "hunter2"}, l{"hunter2", "a"}, l{false, true}, false, l{s, s}, l{c, c}},
		{"marked after", l{"hunter2", "a"}, l{"a", "hunter2"}, nil, l{false, true}, l{s, s}, l{c, c}},
		{"marked on both", l{"a", "hunter2"}, l{"hunter2", "a"}, l{false, true}, l{true, false}, l{s, s}, l{c, c}},
		{"new first element", l{"hunter2"}, l{"new", "hunter2"}, l{true}, l{}, l{s}, l{c, c}},
		{"removed first element", l{"old", "hunter2", "b"}, l{"hunter2", "b"}, l{false, true, false}, nil, l{s, s, "b"}, l{c, c}},
		{"number", l{json.Number("1"), json.Number("4711")}, l{json.Number("4711"), json.Number("1")}, l{false, true}, nil, l{s, s}, l{c, c}},
		{"number as a string", l{json.Number("1"), json.Number("4711")}, l{"4711"}, l{false, true}, nil, l{s, c}, l{c}},
		{
			"nested block", l{env("A", "a"), env("DB", "hunter2"), env("B", "b")}, l{env("DB", "hunter2"), env("A", "a"), env("B", "b")},
			l{m{}, m{"value": true}, m{}}, l{m{}, m{}, m{}},
			l{env("A", s), env("DB", s), env("B", "b")}, l{env("DB", c), env("A", c), env("B", "b")},
		},
		{
			"whole block marked", l{env("A", "a"), env("DB", "hunter2")}, l{env("DB", "hunter2")},
			l{false, true}, nil,
			l{env(s, s), c}, l{env(c, c)},
		},
		{
			"list in a list", l{m{"env": l{"x"}}, m{"env": l{"y", "hunter2"}}}, l{m{"env": l{"hunter2", "x"}}},
			l{m{}, m{"env": l{false, true}}}, nil,
			l{m{"env": l{s}}, m{"env": l{"y", c}}}, l{m{"env": l{c, "x"}}},
		},

		// What says nothing about the secret stays.
		{"same index", l{"a", "hunter2"}, l{"b", "hunter2"}, l{false, true}, nil, l{"a", s}, l{"b", s}},
		{"null, boolean and empty", l{nil, true, "", "a"}, l{"a", nil, true, ""}, l{true, true, true, false}, nil, l{nil, c, s, "a"}, l{c, nil, c, ""}},
		{"another field", l{m{"name": "app", "value": "app"}}, l{m{"name": "app", "value": "app"}}, l{m{"value": true}}, nil, l{env("app", s)}, l{env("app", s)}},
	} {
		for _, output := range []bool{false, true} {
			ch := plan.Change{Actions: []string{"update"}, Before: tc.before, After: tc.after, BeforeSensitive: tc.beforeSens, AfterSensitive: tc.afterSens}
			p := &plan.Plan{}
			if output {
				p.OutputChanges = map[string]plan.Change{"list": ch}
			} else {
				ch.Before, ch.After = m{"env": tc.before}, m{"env": tc.after}
				ch.BeforeSensitive, ch.AfterSensitive = m{"env": tc.beforeSens}, m{"env": tc.afterSens}
				p.ResourceChanges = []plan.ResourceChange{{Address: "example_app.a", Change: ch}}
			}
			raw, _ := json.Marshal(p)
			res := Plan(p, Options{})
			got := res.Plan.OutputChanges["list"]
			if !output {
				got = res.Plan.ResourceChanges[0].Change
				got.Before, got.After = got.Before.(m)["env"], got.After.(m)["env"]
			}
			if !reflect.DeepEqual(got.Before, tc.wantBefore) || !reflect.DeepEqual(got.After, tc.wantAfter) {
				t.Errorf("%s (output: %v):\n got %v -> %v\nwant %v -> %v", tc.name, output, got.Before, got.After, tc.wantBefore, tc.wantAfter)
			}
			if again, _ := json.Marshal(p); string(again) != string(raw) {
				t.Errorf("%s: the input was changed to %s", tc.name, again)
			}
			if out, _ := json.Marshal(Plan(p, Options{Paranoid: true, DisableSecondaryScanner: true}).Plan); strings.Contains(string(out), "hunter2") {
				t.Errorf("%s: paranoid mode leaked %s", tc.name, out)
			}
		}
	}
}

func TestScrubSeparatorsAndLabels(t *testing.T) {
	const r = "[REDACTED:inline-secret-assignment]"
	for _, c := range []struct{ in, want string }{
		{"password => 'hunter2'", "password => '" + r + "'"},
		{`"password" => "hunter2 a", "port" => 80`, `"password" => "` + r + `", "port" => 80`},
		{`{\"password\" => \"hunter2\"}`, `{\"password\" => \"` + r + `\"}`},
		{"password => hunter2", "password => " + r},
		{"password=>hunter2", "password=" + r},
		{"password=>'hunter2'", "password=>'" + r + "'"},
		{"password =>\n  'hunter2'", "password =>\n  '" + r + "'"},
		{"PASSWORD := hunter2", "PASSWORD := " + r},
		{"PASSWORD ?= hunter2", "PASSWORD ?= " + r},
		{"PASSWORD += hunter2", "PASSWORD += " + r},
		{`if password == "hunter2" {`, `if password == "` + r + `" {`},
		{`if password !== "hunter2" {`, `if password !== "` + r + `" {`},
		{"password: !!str hunter2", "password: !!str " + r},
		{"password==hunter2", "password=" + r},
		{"export GH_PAT=hunter2 APP_KEY=hunter2", "export GH_PAT=" + r + " APP_KEY=" + r},
		{"AZURE_STORAGE_KEY=hunter2\nREDISCLI_AUTH='hunter2'", "AZURE_STORAGE_KEY=" + r + "\nREDISCLI_AUTH='" + r + "'"},
		{"path=/srv compat=a storage_key=a/b", "path=/srv compat=a storage_key=a/b"},

		{"<b>Password</b>: hunter2", "<b>Password</b>: " + r},
		{"<li><b><i>Password</i></b> : hunter2</li>", "<li><b><i>Password</i></b> : " + r + "</li>"},
		{"<td>Password</td>\n: hunter2", "<td>Password</td>\n: " + r},
		{"**Password**: hunter2", "**Password**: " + r},
		{"**DB Password**: hunter2 next", "**DB Password**: " + r + " next"},
		{"*Password*: hunter2", "*Password*: " + r},
		{"__Password__: hunter2", "__Password__: " + r},
		{"`password`: hunter2", "`password`: " + r},
		{"**Password:** hunter2", "**Password:** " + r},
		{"- **DB Password:** hunter2", "- **DB Password:** " + r},
		{"__Password:__ hunter2", "__Password:__ " + r},
		{"`password:` hunter2", "`password:` " + r},
		{"password: ** hunter2", "password: " + r + " hunter2"},

		{"{ :password => 'hunter2', :port => 80 }", "{ :password => '" + r + "', :port => 80 }"},
		{`ENV["DB_PASSWORD"] = "hunter2"`, `ENV["DB_PASSWORD"] = "` + r + `"`},
		{`sh -c "ENV[\"DB_PASSWORD\"] = hunter2"`, `sh -c "ENV[\"DB_PASSWORD\"] = ` + r + `"`},
		{"config[password]=hunter2", "config[password]=" + r},
		{"[REDACTED:vault-token]: hunter2", "[REDACTED:vault-token]: hunter2"},
		{"config[:password] = 'hunter2'", "config[:password] = '" + r + "'"},

		{"password => $PASSWORD, port => 80", "password => $PASSWORD, port => 80"},
		{"password => nil", "password => nil"},
		{"password => { a => 1 }", "password => { a => 1 }"},
		{"**Password**: <token>", "**Password**: <token>"},
		{"<b>Password</b>: ${TOKEN}", "<b>Password</b>: ${TOKEN}"},
		{"PASSWORD := $(shell pass)", "PASSWORD := $(shell pass)"},
	} {
		if got, _, _ := scrubNote(t, "note", c.in, c.in); got != c.want {
			t.Errorf("%q scrubbed to\n%q, want\n%q", c.in, got, c.want)
		}
	}
	for _, text := range []string{
		"'Authorization' => 'Bearer %s'", "headers[\"Authorization\"] = \"Bearer %s\"", "<b>Authorization</b>: Bearer %s", "**Authorization**: Bearer %s",
	} {
		in, want := strings.Replace(text, "%s", "hunter2", 1), strings.Replace(text, "%s", "[REDACTED:http-auth-header]", 1)
		if got, _, _ := scrubNote(t, "note", in, in); got != want {
			t.Errorf("%q scrubbed to %q, want %q", in, got, want)
		}
	}
	_, after, _ := scrubNote(t, "note", "password => 'hunter2'", "password => 'hunter3'")
	if want := "password => '[REDACTED:inline-secret-assignment:changed]'"; after != want {
		t.Errorf("got %q, want %q", after, want)
	}
}

// YAML that cannot be decoded, such as a Helm template, is scanned as text.
func TestScrubYAMLBlockTextInTemplates(t *testing.T) {
	const r = "[REDACTED:inline-secret-assignment]"
	for _, c := range []struct{ in, want string }{
		{"password: |-\n  hunter2", "password: |-\n  " + r},
		{"password: >-\n  hunter2\n", "password: >-\n  " + r + "\n"},
		{"password: >\n  hunter2\n  hunter3\n\n  hunter4\n\nport: 80", "password: >\n  " + r + "\n\nport: 80"},
		{"password: |2-  # note\r\n    hunter2\r\nport: 80", "password: |2-  # note\r\n    " + r + "\r\nport: 80"},
		{"password: !!binary |\n  aHVudGVyMg==\nport: 80", "password: !!binary |\n  " + r + "\nport: 80"},
		{"password: &pw |\n  hunter2\nport: 80", "password: &pw |\n  " + r + "\nport: 80"},
		{"a:\n  \"password\": |\n    hunter2\n  port: 80", "a:\n  \"password\": |\n    " + r + "\n  port: 80"},
		{"- password: |\n    hunter2\n  port: 80", "- password: |\n    " + r + "\n  port: 80"},
		{"- - password: |\n      hunter2\n    port: 80", "- - password: |\n      " + r + "\n    port: 80"},
		{"password: |\n{{- if .x }}\n  hunter2\n{{- end }}\n  hunter3\nport: 80", "password: |\n{{- if .x }}\n  " + r + "\nport: 80"},
		{"password: |\n  one\ntoken: |\n  two\n", "password: |\n  " + r + "\ntoken: |\n  " + r + "\n"},

		{"password: |\n  {{ .Values.password }}\nport: 80", "password: |\n  {{ .Values.password }}\nport: 80"},
		{"password: |-\n{{ .Values.password | indent 2 }}\nport: 80", "password: |-\n{{ .Values.password | indent 2 }}\nport: 80"},
		{"password: |\nport: 80", "password: |\nport: 80"},
		{"note: |\n  hunter2\nport: 80", "note: |\n  hunter2\nport: 80"},
	} {
		// Neither prefix can be decoded as a YAML map with string keys.
		for _, prefix := range []string{"{{ if x }}\n", "1:\n  a: b\n"} {
			in, want := prefix+c.in, prefix+c.want
			if got, _, _ := scrubNote(t, "note", in, in); got != want {
				t.Errorf("%q scrubbed to\n%q, want\n%q", in, got, want)
			}
		}
	}
	_, after, _ := scrubNote(t, "note", "{{ if x }}\npassword: |\n  hunter2\n", "{{ if x }}\npassword: |\n  hunter3\n")
	if want := "{{ if x }}\npassword: |\n  [REDACTED:inline-secret-assignment:changed]\n"; after != want {
		t.Errorf("got %q, want %q", after, want)
	}
}

func TestScrubPunctuationInUnquotedValues(t *testing.T) {
	// %s is the value of a password or an Authorization header.
	for _, sep := range []string{",", ")", "]", "}", "\"", "'", "&", ";", "),", "',", ",\"", "\",", "}{", "];", ",,"} {
		for _, text := range []string{"db_password=%s", "db_password: %s end", "Authorization: Bearer %s", "Authorization: Bearer %s\nAccept: */*"} {
			rule := "inline-secret-assignment"
			if strings.HasPrefix(text, "Auth") {
				if strings.ContainsAny(sep, "\"'") {
					continue // a quote always ends a header
				}
				rule = "http-auth-header"
			}
			before, after := strings.Replace(text, "%s", "s3cr3t"+sep+"tail98", 1), strings.Replace(text, "%s", "s3cr3t"+sep+"tail99", 1)
			gotBefore, gotAfter, _ := scrubNote(t, "note", before, after)
			wantBefore, wantAfter := strings.Replace(text, "%s", "[REDACTED:"+rule+"]", 1), strings.Replace(text, "%s", "[REDACTED:"+rule+":changed]", 1)
			if gotBefore != wantBefore || gotAfter != wantAfter {
				t.Errorf("%q and %q scrubbed to\n%q and\n%q, want\n%q and\n%q", before, after, gotBefore, gotAfter, wantBefore, wantAfter)
			}
		}
	}

	// A second secret that begins inside the first one.
	const r = "[REDACTED:inline-secret-assignment]"
	for _, c := range []struct{ in, want string }{
		{"password=a'b.token='hunter2 c' next", "password=" + r + "' next"},
		{"password=a;b: hunter2", "password=" + r + " hunter2"},
		{"[REDACTED:vault-token]=password: hunter2", "[REDACTED:vault-token]=password: " + r},
		{"Authorization: Basic abcdefgh,}|password: hunter2", "Authorization: Basic [REDACTED:http-auth-header]password: " + r},
		{"{{ x }}\nDB_PASSWORD:\nAPI_TOKEN: hunter2", "{{ x }}\nDB_PASSWORD:\nAPI_TOKEN: " + r},
		{"DB_PASSWORD =\nAPI_TOKEN = hunter2", "DB_PASSWORD =\nAPI_TOKEN = " + r},
		{"DB_PASSWORD=\nAPI_TOKEN=hunter2", "DB_PASSWORD=\n" + r},
		{"{{ x }}\npassword:\n  length: 16", "{{ x }}\npassword:\n  length: 16"},
		{"{{ x }}\npassword:\n  aHVudGVyMg== next", "{{ x }}\npassword:\n  " + r + " next"},
		{"password: token: hunter2", "password: " + r + " " + r},
		{"Authorization: Basic abcdefgh/token==", "Authorization: Basic [REDACTED:http-auth-header]"},
		{"Authorization: Basic abcdefgh{password: hunter2}", "Authorization: Basic [REDACTED:http-auth-header]{password: " + r + "}"},
	} {
		if got, _, _ := scrubNote(t, "note", c.in, c.in); got != c.want {
			t.Errorf("%q scrubbed to\n%q, want\n%q", c.in, got, c.want)
		}
	}

	// The text around the value stays.
	for _, text := range []string{
		"(password=%s)", "connect(user, password=%s).", "[password=%s] ok", "{password=%s}", "password=%s, then", "password=%s; then",
		`sh -c "PASSWORD=%s"`, `sh -c 'PASSWORD=%s' x`, `["PASSWORD=%s","USER=app"]`, `["PASSWORD=%s", "x"]`, `[["PASSWORD=%s"],["x"]]`,
		`{"args":["--password=%s"],"user":"app"}`, `{"cmd":"x --password=%s","n":1}`, `{"cmd":"x --password=%s"}`, `[{"cmd":"--password=%s"},{"cmd":"y"}]`,
		`sh -c "PASSWORD=%s"\nnext`, "{user=app,password=%s,host=db}", "{password=%s,host='db'}", "{password: %s, host: db}",
		"mount -o username=app,password=%s,uid=1000", "redis:6379,password=%s,ssl=True,abortConnect=False",
		`<a href="?token=%s">click</a>`, `<x y="token=%s"/>`, `f('password=%s','x')`, "?token=%s&user=1", "Pwd=%s;Server=db1", "`run --password=%s,`",
		`{'cmd': 'x --password=%s', 'n': 1}`, "{password:%s,'user':'app'}", "{password:%s,user:'app'}",
		`curl -H "Authorization: Bearer %s" x`, `["-H","Authorization: Bearer %s","x"]`,
		`{"Authorization":"Bearer %s","Accept":"x"}`, `{\"Authorization\":\"Bearer %s\",\"Accept\":\"x\"}`, "Authorization: Bearer %s, or not",
		`{'Authorization': 'Bearer %s'}`, "Authorization: Bearer %s; then", `"Authorization: Bearer %s\r\nAccept: x"`,
	} {
		r := "[REDACTED:inline-secret-assignment]"
		if strings.Contains(text, "Authorization") {
			r = "[REDACTED:http-auth-header]"
		}
		text = "$ " + text // keeps it from being decoded as JSON
		in, want := strings.Replace(text, "%s", "abcdefgh", 1), strings.Replace(text, "%s", r, 1)
		if got, _, _ := scrubNote(t, "note", in, in); got != want {
			t.Errorf("%q scrubbed to\n%q, want\n%q", in, got, want)
		}
		in = strings.Replace(text, "%s", "${TOKEN}", 1)
		if got, _, _ := scrubNote(t, "note", in, in); got != in {
			t.Errorf("%q scrubbed to\n%q", in, got)
		}
	}
}

func TestScrubValuesInBrackets(t *testing.T) {
	const r = "[REDACTED:inline-secret-assignment]"
	for _, c := range []struct{ in, want string }{
		{"password={hunter2", "password=" + r},
		{"password=[hunter2", "password=" + r},
		{"password=[hunter2 next", "password=" + r + " next"},
		{"password={hunter2;x} next", "password={" + r + "} next"},
		{"password=[hunter2] next", "password=[" + r + "] next"},
		{"password={x}hunter2 next", "password=" + r + " next"},
		{"password=[]hunter2", "password=" + r},
		{"password=[hunter2]x,y", "password=" + r},
		{"password={hunter2=x", "password=" + r},
		{"password: [hunter2, hunter3]", "password: [" + r + "]"},
		{"password: [ hunter2 ]", "password: [" + r + "]"},
		{"password: [${A}, hunter2]", "password: [" + r + "]"},

		{"Pwd={hunter2;x};Server=db", "Pwd={" + r + "};Server=db"},
		{"Pwd={hunter2};Server=db", "Pwd={" + r + "};Server=db"},
		{"Server=db;Pwd={hunter2}", "Server=db;Pwd={" + r + "}"},
		{"Server=db; Pwd={a}};b c}", "Server=db; Pwd={" + r + "}"},
		{"Server=db;Pwd={hunter2;x", "Server=db;Pwd=" + r},

		{"password = {}", "password = {}"},
		{"password = []", "password = []"},
		{"password = {token}", "password = {token}"},
		{"password = {token}, next", "password = {token}, next"},
		{"Server=db;Pwd={${PASSWORD}};x=1", "Server=db;Pwd={${PASSWORD}};x=1"},
		{"password = [var.a, ${B}]", "password = [var.a, ${B}]"},
		{"password = { length = 16 }", "password = { length = 16 }"},
		{"password: {type: string}", "password: {type: string}"},
		{"password: {type: string, minLength: 8}", "password: {type: string, minLength: 8}"},
		{"credentials={user=\"app\"}", "credentials={user=\"app\"}"},
		{"password = {\n  length = 16\n}", "password = {\n  length = 16\n}"},
		{"password = [\n  \"${var.a}\"\n]", "password = [\n  \"${var.a}\"\n]"},
		{"password = [for s in var.s : s.id]", "password = [for s in var.s : s.id]"},
		{"password = [{\"a\": 1}]", "password = [{\"a\": 1}]"},
		{"password: {% if x %}a{% endif %}", "password: {% if x %}a{% endif %}"},
	} {
		if got, _, _ := scrubNote(t, "note", c.in, c.in); got != c.want {
			t.Errorf("%q scrubbed to\n%q, want\n%q", c.in, got, c.want)
		}
	}
	for _, text := range []string{"Pwd={hunter%s;x};Server=db", "password=[hunter%s"} {
		_, after, _ := scrubNote(t, "note", strings.Replace(text, "%s", "2", 1), strings.Replace(text, "%s", "3", 1))
		if !strings.Contains(after, ":changed]") {
			t.Errorf("%q: the change is hidden in %q", text, after)
		}
	}
}

func TestScrubHeredocInCommand(t *testing.T) {
	const r = "[REDACTED:inline-secret-assignment]"
	for _, c := range []struct{ in, want string }{
		{"password=$(cat <<EOF\nhunter2\nEOF\n)", "password=$(cat <<EOF\n" + r + "\nEOF\n)"},
		{"password=\"$(cat <<'EOF'\nhunter2\nEOF\n)\"\nport=80", "password=\"$(cat <<'EOF'\n" + r + "\nEOF\n)\"\nport=80"},
		{"password=$(cat <<-EOF | base64\r\n\thunter2\r\n\tEOF\r\n)", "password=$(cat <<-EOF | base64\r\n" + r + "\r\n\tEOF\r\n)"},
		{"password=$(base64 -d << \\EOF\nhunter2\nEOF)\nport=80", "password=$(base64 -d << \\EOF\n" + r + "\nEOF)\nport=80"},
		{"password=`cat <<EOF\nhunter2\nEOF\n`", "password=`cat <<EOF\n" + r + "\nEOF\n`"},
		{"password=$(a $(b) <<EOF\nhunter2\nEOF\n)", "password=$(a $(b) <<EOF\n" + r + "\nEOF\n)"},
		{"password=$(cat <<EOF\nhunter2", "password=$(cat <<EOF\n" + r},
		{"password=$(cat <<EOF\na\nEOF\n)hunter2 next", "password=" + r + " next"},
		{"password=a,token=<<EOF\nhunter2\nEOF\nport=80", "password=" + r + ",token=<<EOF\n" + r + "\nEOF\nport=80"},
		{"{{ x }}\npassword: |\n  a token=<<EOF\nhunter2\nEOF\nport=80", "{{ x }}\npassword: |\n  " + r + "\n" + r + "\nEOF\nport=80"},

		{"password=$(cat <<EOF\n${PASSWORD}\nEOF\n)", "password=$(cat <<EOF\n${PASSWORD}\nEOF\n)"},
		{"password=$(get) && cat <<EOF\nport=80\nEOF", "password=$(get) && cat <<EOF\nport=80\nEOF"},
		{"password=$(cat /run/x)\ncat <<EOF\nport=80\nEOF", "password=$(cat /run/x)\ncat <<EOF\nport=80\nEOF"},
		{"password=$(tr a b <<< $X)\nport=80", "password=$(tr a b <<< $X)\nport=80"},
	} {
		if got, _, _ := scrubNote(t, "note", c.in, c.in); got != c.want {
			t.Errorf("%q scrubbed to\n%q, want\n%q", c.in, got, c.want)
		}
	}
	_, after, _ := scrubNote(t, "note", "password=$(cat <<EOF\nhunter2\nEOF\n)", "password=$(cat <<EOF\nhunter3\nEOF\n)")
	if want := "password=$(cat <<EOF\n[REDACTED:inline-secret-assignment:changed]\nEOF\n)"; after != want {
		t.Errorf("got %q, want %q", after, want)
	}
}
