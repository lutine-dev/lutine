package scrub

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/plan"
)

func TestArtifactRoundTripAndRawPlanDetection(t *testing.T) {
	rawPlan := `{
		"format_version": "1.2",
		"terraform_version": "1.9.0",
		"resource_changes": [
			{
				"address": "vault_generic_secret.api",
				"type": "vault_generic_secret",
				"name": "api",
				"change": {
					"actions": ["update"],
					"before": {"path": "secret/a", "data_json": "old-secret"},
					"after":  {"path": "secret/b", "data_json": "new-secret"},
					"before_sensitive": {"data_json": true},
					"after_sensitive":  {"data_json": true}
				}
			}
		]
	}`

	// Raw plan JSON must not be misclassified as a scrubbed artifact.
	art, ok, err := ParseArtifact([]byte(rawPlan))
	if err != nil || ok || art != nil {
		t.Fatalf("ParseArtifact(rawPlan) = (%v, %v, %v), want (nil, false, nil)", art, ok, err)
	}

	p, rawBytes, err := plan.LoadReader(strings.NewReader(rawPlan))
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}
	res := Plan(p, Options{})
	wrapped := NewArtifact("prod-eu-west-1", "eu-west-1", "production", rawBytes, Options{}, res)
	wrapped.PlanDigest = "hmac-sha256:" + strings.Repeat("a", 64)

	encoded, err := json.Marshal(wrapped)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if strings.Contains(string(encoded), "old-secret") || strings.Contains(string(encoded), "new-secret") {
		t.Fatalf("secret leaked into artifact: %s", string(encoded))
	}

	parsed, ok, err := ParseArtifact(encoded)
	if err != nil || !ok || parsed == nil {
		t.Fatalf("ParseArtifact(encoded) = (%v, %v, %v), want valid artifact", parsed, ok, err)
	}
	if parsed.SchemaVersion != ArtifactSchemaVersion {
		t.Errorf("schema_version = %q, want %q", parsed.SchemaVersion, ArtifactSchemaVersion)
	}
	if parsed.Project != "prod-eu-west-1" || parsed.Region != "eu-west-1" || parsed.Environment != "production" {
		t.Errorf("identity = (%q, %q, %q)", parsed.Project, parsed.Region, parsed.Environment)
	}
	if parsed.RawBytes != rawBytes {
		t.Errorf("raw_bytes = %d, want %d", parsed.RawBytes, rawBytes)
	}
	if parsed.PlanDigest != wrapped.PlanDigest {
		t.Errorf("plan_digest = %q, want %q", parsed.PlanDigest, wrapped.PlanDigest)
	}
	if !reflect.DeepEqual(parsed.Report, res.Report) {
		t.Errorf("report mismatch:\ngot:  %+v\nwant: %+v", parsed.Report, res.Report)
	}
}

func TestParseArtifactRejectsInvalidAndUnsupported(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "unsupported schema version",
			raw:  `{"schema_version":"scrubbed-plan.v99","plan":{"format_version":"1.2"}}`,
			want: "unsupported scrubbed plan artifact",
		},
		{
			name: "missing plan payload",
			raw:  `{"schema_version":"scrubbed-plan.v1","project":"prod-eu-west-1"}`,
			want: "missing plan payload",
		},
		{
			name: "empty plan payload",
			raw:  `{"schema_version":"scrubbed-plan.v1","plan":{}}`,
			want: "empty plan payload",
		},
		{
			name: "negative raw_bytes",
			raw:  `{"schema_version":"scrubbed-plan.v1","raw_bytes":-5,"plan":{"format_version":"1.2"}}`,
			want: "raw_bytes must be >= 0",
		},
		{
			name: "invalid plan_digest",
			raw:  `{"schema_version":"scrubbed-plan.v1","plan_digest":"not-a-digest","plan":{"format_version":"1.2"}}`,
			want: "invalid plan_digest",
		},
		{
			name: "uppercase hmac-sha256 plan_digest",
			raw:  `{"schema_version":"scrubbed-plan.v1","plan_digest":"hmac-sha256:` + strings.Repeat("A", 64) + `","plan":{"format_version":"1.2"}}`,
			want: "invalid plan_digest",
		},
		{
			name: "short hmac-sha256 plan_digest",
			raw:  `{"schema_version":"scrubbed-plan.v1","plan_digest":"hmac-sha256:` + strings.Repeat("a", 63) + `","plan":{"format_version":"1.2"}}`,
			want: "invalid plan_digest",
		},
		{
			name: "unknown prefix plan_digest",
			raw:  `{"schema_version":"scrubbed-plan.v1","plan_digest":"sha512:` + strings.Repeat("a", 64) + `","plan":{"format_version":"1.2"}}`,
			want: "invalid plan_digest",
		},
		{
			name: "unsupported plan format_version",
			raw:  `{"schema_version":"scrubbed-plan.v1","plan":{"format_version":"2.0","resource_changes":[]}}`,
			want: "unsupported Terraform/OpenTofu plan format_version",
		},
		{
			name: "errored plan inside artifact",
			raw:  `{"schema_version":"scrubbed-plan.v1","plan":{"format_version":"1.2","errored":true,"resource_changes":[]}}`,
			want: "errored",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, ok, err := ParseArtifact([]byte(tc.raw))
			if !ok || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ParseArtifact = (ok=%v, err=%v), want ok=true and err containing %q", ok, err, tc.want)
			}
		})
	}
}

func TestIsValidPlanDigestAndArtifactCompatibility(t *testing.T) {
	hex64 := strings.Repeat("0123456789abcdef", 4)
	validCases := []struct {
		name      string
		digest    string
		wantSHA   bool
		wantPlanD bool
	}{
		{name: "keyed hmac-sha256", digest: "hmac-sha256:" + hex64, wantSHA: false, wantPlanD: true},
		{name: "legacy sha256", digest: "sha256:" + hex64, wantSHA: true, wantPlanD: true},
		{name: "empty", digest: "", wantSHA: false, wantPlanD: false},
		{name: "uppercase hmac-sha256", digest: "hmac-sha256:" + strings.ToUpper(hex64), wantSHA: false, wantPlanD: false},
		{name: "uppercase sha256", digest: "sha256:" + strings.ToUpper(hex64), wantSHA: false, wantPlanD: false},
		{name: "too short", digest: "hmac-sha256:" + hex64[:63], wantSHA: false, wantPlanD: false},
		{name: "too long", digest: "hmac-sha256:" + hex64 + "0", wantSHA: false, wantPlanD: false},
		{name: "non-hex char", digest: "hmac-sha256:" + hex64[:63] + "g", wantSHA: false, wantPlanD: false},
		{name: "unknown algorithm", digest: "hmac-sha512:" + hex64, wantSHA: false, wantPlanD: false},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsValidSHA256Digest(tc.digest); got != tc.wantSHA {
				t.Errorf("IsValidSHA256Digest(%q) = %v, want %v", tc.digest, got, tc.wantSHA)
			}
			if got := IsValidPlanDigest(tc.digest); got != tc.wantPlanD {
				t.Errorf("IsValidPlanDigest(%q) = %v, want %v", tc.digest, got, tc.wantPlanD)
			}
		})
	}

	// ParseArtifact accepts omitted, hmac-sha256, and legacy sha256 plan_digest values.
	for _, digest := range []string{"", "hmac-sha256:" + hex64, "sha256:" + hex64} {
		raw := `{"schema_version":"scrubbed-plan.v1","plan_digest":"` + digest + `","plan":{"format_version":"1.2"}}`
		art, ok, err := ParseArtifact([]byte(raw))
		if err != nil || !ok || art.PlanDigest != digest {
			t.Fatalf("ParseArtifact(digest=%q) = (art=%v, ok=%v, err=%v), want valid", digest, art, ok, err)
		}
	}
}

func TestApplyParanoidPreservesSentinelsAndReportCounts(t *testing.T) {
	rawPlan := `{
		"format_version": "1.2",
		"resource_changes": [
			{
				"address": "example_app.svc",
				"type": "example_app",
				"name": "svc",
				"change": {
					"actions": ["update"],
					"before": {
						"version": "v1.0.0",
						"secret_field": "old-tf-secret",
						"db_password": "old-unmarked",
						"replicas": 2
					},
					"after": {
						"version": "v2.0.0",
						"secret_field": "new-tf-secret",
						"db_password": "new-unmarked",
						"replicas": 4
					},
					"before_sensitive": {"secret_field": true},
					"after_sensitive":  {"secret_field": true}
				}
			}
		]
	}`

	p, _, err := plan.LoadReader(strings.NewReader(rawPlan))
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}
	base := Plan(p, Options{})
	upgraded := ApplyParanoid(base)

	if !reflect.DeepEqual(upgraded.Report, base.Report) {
		t.Fatalf("ApplyParanoid mutated report counts: got %+v, want %+v", upgraded.Report, base.Report)
	}

	bMap := upgraded.Plan.ResourceChanges[0].Change.Before.(map[string]any)
	aMap := upgraded.Plan.ResourceChanges[0].Change.After.(map[string]any)

	if bMap["version"] != "[string:6]" || aMap["version"] != "[string:6:changed]" {
		t.Errorf("version = (%v -> %v)", bMap["version"], aMap["version"])
	}
	if bMap["replicas"] != "[number]" || aMap["replicas"] != "[number:changed]" {
		t.Errorf("replicas = (%v -> %v)", bMap["replicas"], aMap["replicas"])
	}
	if bMap["secret_field"] != SensitiveSentinel || aMap["secret_field"] != SensitiveChangedSentinel {
		t.Errorf("secret_field = (%v -> %v), expected preserved Terraform sensitive sentinels", bMap["secret_field"], aMap["secret_field"])
	}
	if bMap["db_password"] != "[REDACTED:secret-key]" || aMap["db_password"] != "[REDACTED:secret-key:changed]" {
		t.Errorf("db_password = (%v -> %v), expected preserved REDACTED sentinels", bMap["db_password"], aMap["db_password"])
	}
}

func TestApplyParanoidReplacesTextThatOnlyResemblesAMarker(t *testing.T) {
	sp := &ScrubbedPlan{Plan: &plan.Plan{ResourceChanges: []plan.ResourceChange{{
		Address: "example_app.svc",
		Change: plan.Change{After: map[string]any{
			"marker": "[REDACTED:secret-key:changed]",
			"text":   "[REDACTED: see internal wiki]",
		}},
	}}}}
	got := ApplyParanoid(sp).Plan.ResourceChanges[0].Change.After
	want := map[string]any{"marker": "[REDACTED:secret-key:changed]", "text": "[string:29]"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
