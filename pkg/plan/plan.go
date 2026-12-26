package plan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Plan represents the relevant review surface of an OpenTofu/Terraform JSON plan
// produced by `tofu show -json <planfile>` or `terraform show -json <planfile>`.
// Variables, prior_state, planned_values, and configuration are intentionally omitted
// so raw state/inputs are never carried forward into review bundles.
type Plan struct {
	FormatVersion     string             `json:"format_version"`
	TerraformVersion  string             `json:"terraform_version"`
	Errored           bool               `json:"errored,omitempty"`
	Complete          *bool              `json:"complete,omitempty"`
	DeferredChanges   []DeferredChange   `json:"deferred_changes,omitempty"`
	ActionInvocations []ActionInvocation `json:"action_invocations,omitempty"`
	ResourceChanges   []ResourceChange   `json:"resource_changes"`
	OutputChanges     map[string]Change  `json:"output_changes"`
	ResourceDrift     []ResourceChange   `json:"resource_drift"`
}

// ActionInvocation captures identifying metadata for a planned provider action invocation
// (Terraform 1.14+ action_invocations). Raw config_values are intentionally omitted.
type ActionInvocation struct {
	Address      string `json:"address,omitempty"`
	Type         string `json:"type,omitempty"`
	Name         string `json:"name,omitempty"`
	ProviderName string `json:"provider_name,omitempty"`
}

// HasActionInvocations reports whether the plan contains provider action invocations.
func (p *Plan) HasActionInvocations() bool {
	return p != nil && len(p.ActionInvocations) > 0
}

// DeferredChange captures a deferred resource action reported by Terraform/OpenTofu.
// Only resource metadata and deferral reason are retained; raw change payloads are omitted.
type DeferredChange struct {
	Reason         string               `json:"reason,omitempty"`
	ResourceChange DeferredResourceMeta `json:"resource_change,omitempty"`
}

// DeferredResourceMeta holds identifying metadata for a deferred resource change.
type DeferredResourceMeta struct {
	Address       string `json:"address,omitempty"`
	ModuleAddress string `json:"module_address,omitempty"`
	Mode          string `json:"mode,omitempty"`
	Type          string `json:"type,omitempty"`
	Name          string `json:"name,omitempty"`
	ProviderName  string `json:"provider_name,omitempty"`
}

// IsIncomplete reports whether the plan indicates deferred, partial, or unsupported action work
// (deferred_changes is non-empty, complete is explicitly false, or action_invocations is non-empty).
func (p *Plan) IsIncomplete() bool {
	if p == nil {
		return false
	}
	if len(p.DeferredChanges) > 0 || len(p.ActionInvocations) > 0 {
		return true
	}
	return p.Complete != nil && !*p.Complete
}

// Importing records a planned state import block on a resource change.
type Importing struct {
	ID      string `json:"id,omitempty"`
	Unknown bool   `json:"unknown,omitempty"`
}

// ResourceChange captures a single planned change to a managed or data resource.
type ResourceChange struct {
	Address         string `json:"address"`
	PreviousAddress string `json:"previous_address,omitempty"`
	ModuleAddress   string `json:"module_address,omitempty"`
	Mode            string `json:"mode,omitempty"`
	Type            string `json:"type"`
	Name            string `json:"name"`
	Index           any    `json:"index,omitempty"`
	ProviderName    string `json:"provider_name,omitempty"`
	ActionReason    string `json:"action_reason,omitempty"`
	Change          Change `json:"change"`
}

// HasStateOperation reports whether rc carries an explicit state-only operation
// (importing an existing resource or moving an address via previous_address).
func (rc ResourceChange) HasStateOperation() bool {
	return strings.TrimSpace(rc.PreviousAddress) != "" || rc.Change.Importing != nil
}

// IsEffectiveChange reports whether rc performs a mutating, unsupported, or state operation.
func (rc ResourceChange) IsEffectiveChange() bool {
	act := ActionKind(rc.Change.Actions)
	return IsMutating(act) || act == ActionUnsupported || rc.HasStateOperation()
}

// Change captures the before/after values and sensitivity metadata for a resource or output.
type Change struct {
	Actions         []string   `json:"actions"`
	Before          any        `json:"before"`
	After           any        `json:"after"`
	AfterUnknown    any        `json:"after_unknown,omitempty"`
	BeforeSensitive any        `json:"before_sensitive,omitempty"`
	AfterSensitive  any        `json:"after_sensitive,omitempty"`
	ReplacePaths    [][]any    `json:"replace_paths,omitempty"`
	Importing       *Importing `json:"importing,omitempty"`
}

// UnmarshalJSON decodes a change with its numbers kept exact. A float64 cannot hold every integer
// a plan may contain, and two values that round to the same float64 would look unchanged.
func (c *Change) UnmarshalJSON(raw []byte) error {
	type plain Change
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode((*plain)(c)); err != nil {
		return err
	}
	c.Before = CanonicalNumbers(c.Before)
	c.After = CanonicalNumbers(c.After)
	for i, path := range c.ReplacePaths {
		c.ReplacePaths[i], _ = CanonicalNumbers(path).([]any)
	}
	return nil
}

// ActionUnsupported is the canonical action kind returned for unrecognized
// Terraform/OpenTofu action sequences.
const ActionUnsupported = "unsupported"

// ActionKind normalizes Terraform/OpenTofu action slices into a canonical action label.
// Unrecognized action sequences return ActionUnsupported rather than falling back to actions[0].
func ActionKind(actions []string) string {
	switch {
	case len(actions) == 0:
		return "no-op"
	case IsReplaceActions(actions):
		return "replace"
	case slices.Equal(actions, []string{"create"}):
		return "create"
	case slices.Equal(actions, []string{"update"}):
		return "update"
	case slices.Equal(actions, []string{"delete"}):
		return "delete"
	case slices.Equal(actions, []string{"no-op"}):
		return "no-op"
	case slices.Equal(actions, []string{"read"}):
		return "read"
	case slices.Equal(actions, []string{"forget"}):
		return "forget"
	default:
		return ActionUnsupported
	}
}

// IsReplaceActions reports whether actions is one of the four Terraform/OpenTofu
// replacement sequences: ["delete","create"], ["create","delete"],
// ["forget","create"], or ["create","forget"].
func IsReplaceActions(actions []string) bool {
	if len(actions) != 2 {
		return false
	}
	return (actions[0] == "delete" && actions[1] == "create") ||
		(actions[0] == "create" && actions[1] == "delete") ||
		(actions[0] == "forget" && actions[1] == "create") ||
		(actions[0] == "create" && actions[1] == "forget")
}

// IsForgetReplaceActions reports whether actions represents a state-removal replacement
// (["forget","create"] or ["create","forget"]) rather than a destroy-based replacement.
func IsForgetReplaceActions(actions []string) bool {
	if len(actions) != 2 {
		return false
	}
	return (actions[0] == "forget" && actions[1] == "create") ||
		(actions[0] == "create" && actions[1] == "forget")
}

// IsSupportedActions reports whether actions is a recognized Terraform/OpenTofu action sequence.
func IsSupportedActions(actions []string) bool {
	return ActionKind(actions) != ActionUnsupported
}

// IsMutating returns true if the action changes real infrastructure.
func IsMutating(action string) bool {
	switch action {
	case "create", "update", "delete", "replace", "forget":
		return true
	default:
		return false
	}
}

// FormatReplacePaths converts Terraform/OpenTofu change.replace_paths
// (e.g. [["ebs_block_device", 0, "volume_size"], ["availability_zone"]])
// into sorted, unique canonical path strings.
func FormatReplacePaths(paths [][]any) []string {
	if len(paths) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(paths))
	out := make([]string, 0, len(paths))
	for _, segs := range paths {
		var b strings.Builder
		for _, seg := range segs {
			switch v := seg.(type) {
			case nil:
				continue
			case string:
				if v == "" {
					continue
				}
				if b.Len() > 0 {
					b.WriteByte('.')
				}
				b.WriteString(v)
			case float64:
				b.WriteByte('[')
				if math.Trunc(v) == v && !math.IsInf(v, 0) && !math.IsNaN(v) {
					b.WriteString(strconv.FormatInt(int64(v), 10))
				} else {
					b.WriteString(strconv.FormatFloat(v, 'g', -1, 64))
				}
				b.WriteByte(']')
			case int:
				b.WriteByte('[')
				b.WriteString(strconv.Itoa(v))
				b.WriteByte(']')
			case int64:
				b.WriteByte('[')
				b.WriteString(strconv.FormatInt(v, 10))
				b.WriteByte(']')
			case int32:
				b.WriteByte('[')
				b.WriteString(strconv.FormatInt(int64(v), 10))
				b.WriteByte(']')
			case uint:
				b.WriteByte('[')
				b.WriteString(strconv.FormatUint(uint64(v), 10))
				b.WriteByte(']')
			case uint64:
				b.WriteByte('[')
				b.WriteString(strconv.FormatUint(v, 10))
				b.WriteByte(']')
			case uint32:
				b.WriteByte('[')
				b.WriteString(strconv.FormatUint(uint64(v), 10))
				b.WriteByte(']')
			case json.Number:
				if s := v.String(); s != "" {
					b.WriteByte('[')
					b.WriteString(s)
					b.WriteByte(']')
				}
			default:
				s := fmt.Sprint(v)
				if s == "" {
					continue
				}
				if b.Len() > 0 {
					b.WriteByte('.')
				}
				b.WriteString(s)
			}
		}
		if b.Len() == 0 {
			continue
		}
		formatted := b.String()
		if _, exists := seen[formatted]; !exists {
			seen[formatted] = struct{}{}
			out = append(out, formatted)
		}
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

// LoadFile reads and parses a Terraform/OpenTofu JSON plan file.
func LoadFile(path string) (*Plan, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, fmt.Errorf("open plan %s: %w", path, err)
	}
	defer f.Close()
	return LoadReader(f)
}

// ValidateFormatVersion checks that format_version is a supported Terraform/OpenTofu
// JSON plan version ("MAJOR.MINOR" with major version 0 or 1).
func ValidateFormatVersion(v string) error {
	v = strings.TrimSpace(v)
	if v == "" {
		return fmt.Errorf("input does not look like a Terraform/OpenTofu JSON plan (missing format_version)")
	}
	majorStr, minorStr, ok := strings.Cut(v, ".")
	if !ok || majorStr == "" || minorStr == "" || strings.Contains(minorStr, ".") {
		return fmt.Errorf("invalid Terraform/OpenTofu plan format_version %q (expected MAJOR.MINOR)", v)
	}
	if !isAllASCIIDigits(majorStr) || !isAllASCIIDigits(minorStr) {
		return fmt.Errorf("invalid Terraform/OpenTofu plan format_version %q (expected numeric MAJOR.MINOR)", v)
	}
	major, err := strconv.Atoi(majorStr)
	if err != nil {
		return fmt.Errorf("invalid Terraform/OpenTofu plan format_version %q: %w", v, err)
	}
	if major != 0 && major != 1 {
		return fmt.Errorf("unsupported Terraform/OpenTofu plan format_version %q (supported major versions: 0.x, 1.x)", v)
	}
	return nil
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Validate verifies plan format_version compatibility and rejects errored plans.
func Validate(p *Plan) error {
	if p == nil {
		return fmt.Errorf("nil plan")
	}
	if err := ValidateFormatVersion(p.FormatVersion); err != nil {
		return err
	}
	if p.Errored {
		return fmt.Errorf("plan is marked errored (errored: true); refusing to produce a clean review")
	}
	return nil
}

var planIndicatorKeys = []string{
	"resource_changes",
	"output_changes",
	"resource_drift",
	"planned_values",
	"configuration",
	"prior_state",
	"deferred_changes",
	"action_invocations",
	"applyable",
	"complete",
	"errored",
	"relevant_attributes",
	"checks",
	"variables",
}

func isJSONNull(raw json.RawMessage) bool {
	return strings.TrimSpace(string(raw)) == "null"
}

// LoadReader reads and parses a Terraform/OpenTofu JSON plan from an io.Reader.
func LoadReader(r io.Reader) (*Plan, int, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, 0, fmt.Errorf("read plan: %w", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, len(raw), fmt.Errorf("parse plan JSON: %w", err)
	}
	if top == nil {
		return nil, len(raw), fmt.Errorf("input does not look like a Terraform/OpenTofu JSON plan (expected JSON object)")
	}
	if rawVals, hasValues := top["values"]; hasValues && !isJSONNull(rawVals) {
		return nil, len(raw), fmt.Errorf("input is a Terraform/OpenTofu state snapshot (contains top-level \"values\"), not a plan")
	}

	var p Plan
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, len(raw), fmt.Errorf("parse plan JSON: %w", err)
	}
	if err := Validate(&p); err != nil {
		return nil, len(raw), err
	}

	hasPlanSection := false
	for _, k := range planIndicatorKeys {
		if _, ok := top[k]; ok {
			hasPlanSection = true
			break
		}
	}
	if !hasPlanSection {
		return nil, len(raw), fmt.Errorf("input does not look like a Terraform/OpenTofu JSON plan (missing plan sections)")
	}
	return &p, len(raw), nil
}
