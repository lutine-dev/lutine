package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseValidYAML(t *testing.T) {
	raw := []byte(`
environments:
  - name: production
    match: ["prd", "live"]
  - name: qa
    match: ["qa", "uat"]
regions:
  patterns:
    - '(?i)\bdc-[a-z]{2}\d+\b'
  overrides:
    core-billing:
      region: eu-central-1
      environment: production
risk:
  stateful_resources:
    - custom_ledger_db
  security_resources:
    - custom_acl_rule
  workload_resources:
    - custom_worker_pool
  overrides:
    - resource_type: aws_s3_*
      actions: ["delete", "replace"]
      risk: critical
      reason: "S3 bucket removal requires storage sign-off"
    - resource_type: aws_db_instance
      actions: ["update"]
      risk: LOW
      reason: "Routine tag updates"
defaults:
  fail_on: high
  max_bytes: 50000
`)

	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse valid YAML failed: %v", err)
	}
	if len(cfg.Environments) != 2 || cfg.Environments[0].Name != "production" {
		t.Fatalf("unexpected environments: %+v", cfg.Environments)
	}
	if len(cfg.Regions.Patterns) != 1 {
		t.Fatalf("expected 1 region pattern, got %d", len(cfg.Regions.Patterns))
	}
	ov, ok := cfg.Regions.Overrides["core-billing"]
	if !ok || ov.Region != "eu-central-1" || ov.Environment != "production" {
		t.Fatalf("unexpected region override: %+v", ov)
	}
	if len(cfg.Risk.StatefulResources) != 1 || cfg.Risk.StatefulResources[0] != "custom_ledger_db" {
		t.Fatalf("unexpected stateful resources: %+v", cfg.Risk.StatefulResources)
	}
	if len(cfg.Risk.SecurityResources) != 1 || cfg.Risk.SecurityResources[0] != "custom_acl_rule" {
		t.Fatalf("unexpected security resources: %+v", cfg.Risk.SecurityResources)
	}
	if len(cfg.Risk.WorkloadResources) != 1 || cfg.Risk.WorkloadResources[0] != "custom_worker_pool" {
		t.Fatalf("unexpected workload resources: %+v", cfg.Risk.WorkloadResources)
	}
	if len(cfg.Risk.Overrides) != 2 || cfg.Risk.Overrides[0].ResourceType != "aws_s3_*" {
		t.Fatalf("unexpected risk overrides: %+v", cfg.Risk.Overrides)
	}
	if cfg.Defaults.FailOn != "high" || cfg.Defaults.MaxBytes != 50000 {
		t.Fatalf("unexpected defaults: %+v", cfg.Defaults)
	}
}

func TestLoadFileAndLoadOptional(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "custom.yaml")
	content := []byte("defaults:\n  fail_on: medium\n  max_bytes: 12345\n")
	if err := os.WriteFile(cfgPath, content, 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	cfg, err := LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadFile valid: %v", err)
	}
	if cfg.Defaults.FailOn != "medium" || cfg.Defaults.MaxBytes != 12345 {
		t.Fatalf("unexpected loaded config: %+v", cfg.Defaults)
	}

	if _, err := LoadFile(filepath.Join(tmp, "missing.yaml")); err == nil {
		t.Fatalf("expected error from LoadFile for missing path")
	}

	// LoadOptional with explicit missing path must fail.
	if _, err := LoadOptional(filepath.Join(tmp, "explicit-missing.yaml")); err == nil {
		t.Fatalf("expected error from LoadOptional with explicit missing path")
	}

	// LoadOptional with explicit valid path succeeds.
	cfg2, err := LoadOptional(cfgPath)
	if err != nil || cfg2 == nil || cfg2.Defaults.FailOn != "medium" {
		t.Fatalf("LoadOptional explicit valid failed: cfg=%+v err=%v", cfg2, err)
	}

	// LoadOptional with empty path in a directory without DefaultConfigFile returns (nil, nil).
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	if err := os.Chdir(tmp); err != nil {
		t.Fatalf("Chdir: %v", err)
	}

	cfgNone, err := LoadOptional("")
	if err != nil || cfgNone != nil {
		t.Fatalf("expected (nil, nil) when %s missing, got (%+v, %v)", DefaultConfigFile, cfgNone, err)
	}

	// Creating DefaultConfigFile causes LoadOptional("") to auto-discover and load it.
	if err := os.WriteFile(filepath.Join(tmp, DefaultConfigFile), []byte("defaults:\n  fail_on: critical\n"), 0o600); err != nil {
		t.Fatalf("write default config: %v", err)
	}
	cfgAuto, err := LoadOptional("")
	if err != nil || cfgAuto == nil || cfgAuto.Defaults.FailOn != "critical" {
		t.Fatalf("expected auto-discovered default config, got (%+v, %v)", cfgAuto, err)
	}
}

func TestParseValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		wantSub string
	}{
		{
			name:    "invalid yaml",
			yaml:    "defaults: [unterminated",
			wantSub: "parse config YAML",
		},
		{
			name:    "empty environment name",
			yaml:    "environments:\n  - name: \"  \"\n    match: [prod]\n",
			wantSub: "name is required",
		},
		{
			name:    "empty environment match pattern",
			yaml:    "environments:\n  - name: prod\n    match: [\"  \"]\n",
			wantSub: "invalid match pattern",
		},
		{
			name:    "bad environment regex",
			yaml:    "environments:\n  - name: prod\n    match: ['[unclosed']\n",
			wantSub: "invalid match pattern",
		},
		{
			name:    "bad region regex",
			yaml:    "regions:\n  patterns:\n    - '[unclosed'\n",
			wantSub: "invalid region pattern",
		},
		{
			name:    "empty resource_type in override",
			yaml:    "risk:\n  overrides:\n    - resource_type: \"   \"\n      risk: high\n",
			wantSub: "resource_type is required",
		},
		{
			name:    "invalid risk level in override",
			yaml:    "risk:\n  overrides:\n    - resource_type: aws_s3_bucket\n      risk: extreme\n",
			wantSub: "invalid risk level",
		},
		{
			name:    "invalid defaults.fail_on",
			yaml:    "defaults:\n  fail_on: severe\n",
			wantSub: "defaults.fail_on: invalid risk level",
		},
		{
			name:    "negative defaults.max_bytes",
			yaml:    "defaults:\n  max_bytes: -1\n",
			wantSub: "defaults.max_bytes must be >= 0",
		},
		{
			name:    "unknown key defaults.fail-on",
			yaml:    "defaults:\n  fail-on: low\n",
			wantSub: "field fail-on not found",
		},
		{
			name:    "unknown top-level default block",
			yaml:    "default:\n  fail_on: low\n",
			wantSub: "field default not found",
		},
		{
			name:    "unknown key risk.override",
			yaml:    "risk:\n  override:\n    - resource_type: aws_s3_bucket\n      risk: low\n",
			wantSub: "field override not found",
		},
		{
			name:    "multiple YAML documents rejected",
			yaml:    "defaults:\n  fail_on: high\n---\ndefaults:\n  fail_on: low\n",
			wantSub: "multiple YAML documents",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected validation error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %q", tc.wantSub, err.Error())
			}
		})
	}

	// Empty / comment-only YAML and explicit off/none fail_on values are valid.
	for _, valid := range []string{"", "# comments only\n", "defaults:\n  fail_on: none\n", "defaults:\n  fail_on: OFF\n"} {
		if _, err := Parse([]byte(valid)); err != nil {
			t.Fatalf("Parse(%q) unexpected error: %v", valid, err)
		}
	}

	var nilCfg *Config
	if err := nilCfg.Validate(); err != nil {
		t.Fatalf("nil Config.Validate() should return nil, got %v", err)
	}
}

func TestIsProductionEnvironmentAndExampleConfig(t *testing.T) {
	var nilCfg *Config
	if !nilCfg.IsProductionEnvironment("production") || !nilCfg.IsProductionEnvironment("PRODUCTION") {
		t.Errorf("nil config should treat 'production' as production")
	}
	if nilCfg.IsProductionEnvironment("prod") || nilCfg.IsProductionEnvironment("staging") {
		t.Errorf("nil config should not treat 'prod' or 'staging' as production")
	}

	raw := []byte(`
environments:
  - name: prod
    production: true
    match: ["prod", "^prd-.*"]
  - name: production
    production: false
    match: ["production"]
  - name: staging
    match: ["preprod", "staging"]
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if !cfg.IsProductionEnvironment("prod") {
		t.Errorf("expected custom env 'prod' with production:true to be production")
	}
	if cfg.IsProductionEnvironment("production") {
		t.Errorf("expected explicit production:false to disable production classification")
	}
	if cfg.IsProductionEnvironment("staging") {
		t.Errorf("expected staging not to be production")
	}

	// Ensure examples/.lutine.yaml parses cleanly and marks production.
	exPath := filepath.Join("..", "..", "examples", ".lutine.yaml")
	exCfg, err := LoadFile(exPath)
	if err != nil {
		t.Fatalf("LoadFile(examples/.lutine.yaml) failed: %v", err)
	}
	if !exCfg.IsProductionEnvironment("production") {
		t.Errorf("expected examples/.lutine.yaml to treat 'production' as production")
	}
}
