package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// DefaultConfigFile is the default config filename auto-discovered in the working directory.
const DefaultConfigFile = ".lutine.yaml"

// Config controls custom environment/region matching, risk rules, and CLI defaults.
type Config struct {
	Environments []EnvironmentRule `yaml:"environments"`
	Regions      RegionConfig      `yaml:"regions"`
	Risk         RiskConfig        `yaml:"risk"`
	Defaults     DefaultsConfig    `yaml:"defaults"`
}

// EnvironmentRule maps project/workspace name tokens or Go regular expressions
// to an environment name. Set Production to mark custom environment names
// (such as "prod" or "live") as production for multi-region risk rules.
type EnvironmentRule struct {
	Name       string   `yaml:"name"`
	Match      []string `yaml:"match"`
	Production *bool    `yaml:"production,omitempty"`
}

// IsProductionEnvironment reports whether env counts as a production environment
// for PR-level rules such as multi-region-prod-change.
// When an EnvironmentRule matches env by name (case-insensitive) and sets Production,
// that boolean is used; otherwise "production" defaults to true.
func (c *Config) IsProductionEnvironment(env string) bool {
	e := strings.TrimSpace(env)
	if e == "" {
		return false
	}
	if c != nil {
		for _, rule := range c.Environments {
			if strings.EqualFold(strings.TrimSpace(rule.Name), e) {
				if rule.Production != nil {
					return *rule.Production
				}
				return strings.EqualFold(e, "production")
			}
		}
	}
	return strings.EqualFold(e, "production")
}

// CompileEnvironmentMatcher compiles an environment match entry into a regular expression.
// Entries containing Go regex metacharacters (such as "^prd-.*") are compiled as Go regexes.
// Plain tokens (such as "prod", "preprod", or "pre-prod") match case-insensitively on
// non-alphanumeric token boundaries so "prod" never matches "preprod" or "nonprod".
func CompileEnvironmentMatcher(pattern string) (*regexp.Regexp, error) {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return nil, fmt.Errorf("empty match pattern")
	}
	if regexp.QuoteMeta(p) != p {
		return regexp.Compile(p)
	}
	return regexp.Compile(`(?i)(?:^|[^a-z0-9])` + regexp.QuoteMeta(p) + `(?:$|[^a-z0-9])`)
}

// RegionConfig customizes region detection and explicit per-project metadata overrides.
type RegionConfig struct {
	Patterns  []string                   `yaml:"patterns"`
	Overrides map[string]ProjectOverride `yaml:"overrides"`
}

// ProjectOverride assigns explicit region and/or environment metadata to a named project.
type ProjectOverride struct {
	Region      string `yaml:"region"`
	Environment string `yaml:"environment"`
}

// RiskConfig extends built-in risk classifications and supports per-resource overrides.
type RiskConfig struct {
	StatefulResources []string       `yaml:"stateful_resources"`
	SecurityResources []string       `yaml:"security_resources"`
	WorkloadResources []string       `yaml:"workload_resources"`
	Overrides         []RiskOverride `yaml:"overrides"`
}

// RiskOverride overrides the evaluated risk level for matching resource types and actions.
type RiskOverride struct {
	ResourceType string   `yaml:"resource_type"`
	Actions      []string `yaml:"actions"` // empty matches all actions
	Risk         string   `yaml:"risk"`    // low, medium, high, critical
	Reason       string   `yaml:"reason"`
}

// DefaultsConfig supplies optional CLI default values.
type DefaultsConfig struct {
	FailOn   string `yaml:"fail_on"`
	MaxBytes int    `yaml:"max_bytes"`
}

// LoadFile reads and validates a YAML config file.
func LoadFile(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	return Parse(raw)
}

// LoadOptional loads path if explicitly provided, or auto-discovers DefaultConfigFile
// if present in the current directory. Returns (nil, nil) if no config file exists.
func LoadOptional(path string) (*Config, error) {
	if path != "" {
		return LoadFile(path)
	}
	if _, err := os.Stat(DefaultConfigFile); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat %s: %w", DefaultConfigFile, err)
	}
	return LoadFile(DefaultConfigFile)
}

// Parse unmarshals and validates YAML configuration bytes.
// Unknown YAML fields are rejected strictly so typos cannot silently disable gates.
func Parse(raw []byte) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("parse config YAML: %w", err)
		}
	} else {
		var extra any
		if err := dec.Decode(&extra); err == nil {
			return nil, fmt.Errorf("parse config YAML: multiple YAML documents are not supported")
		} else if !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("parse config YAML: %w", err)
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks regex patterns and risk level strings in the config.
func (c *Config) Validate() error {
	if c == nil {
		return nil
	}
	for i, env := range c.Environments {
		if strings.TrimSpace(env.Name) == "" {
			return fmt.Errorf("environments[%d]: name is required", i)
		}
		for _, pat := range env.Match {
			if _, err := CompileEnvironmentMatcher(pat); err != nil {
				return fmt.Errorf("environments[%d]: invalid match pattern %q: %w", i, pat, err)
			}
		}
	}
	for _, pat := range c.Regions.Patterns {
		if _, err := regexp.Compile(pat); err != nil {
			return fmt.Errorf("invalid region pattern %q: %w", pat, err)
		}
	}
	for i, ov := range c.Risk.Overrides {
		if strings.TrimSpace(ov.ResourceType) == "" {
			return fmt.Errorf("risk.overrides[%d]: resource_type is required", i)
		}
		if !isValidRiskLevel(strings.ToLower(ov.Risk)) {
			return fmt.Errorf("risk.overrides[%d]: invalid risk level %q (use low, medium, high, or critical)", i, ov.Risk)
		}
	}
	if failOn := strings.ToLower(strings.TrimSpace(c.Defaults.FailOn)); failOn != "" && !isValidFailOn(failOn) {
		return fmt.Errorf("defaults.fail_on: invalid risk level %q (use low, medium, high, critical, none, or off)", c.Defaults.FailOn)
	}
	if c.Defaults.MaxBytes < 0 {
		return fmt.Errorf("defaults.max_bytes must be >= 0")
	}
	return nil
}

func isValidFailOn(level string) bool {
	return isValidRiskLevel(level) || level == "none" || level == "off"
}

func isValidRiskLevel(level string) bool {
	switch level {
	case "low", "medium", "high", "critical":
		return true
	default:
		return false
	}
}
