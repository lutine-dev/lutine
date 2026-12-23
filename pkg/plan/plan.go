package plan

import (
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
	FormatVersion    string            `json:"format_version"`
	TerraformVersion string            `json:"terraform_version"`
	ResourceChanges  []ResourceChange  `json:"resource_changes"`
	OutputChanges    map[string]Change `json:"output_changes"`
	ResourceDrift    []ResourceChange  `json:"resource_drift"`
}

// ResourceChange captures a single planned change to a managed or data resource.
type ResourceChange struct {
	Address       string `json:"address"`
	ModuleAddress string `json:"module_address,omitempty"`
	Mode          string `json:"mode,omitempty"`
	Type          string `json:"type"`
	Name          string `json:"name"`
	Index         any    `json:"index,omitempty"`
	ProviderName  string `json:"provider_name,omitempty"`
	ActionReason  string `json:"action_reason,omitempty"`
	Change        Change `json:"change"`
}

// Change captures the before/after values and sensitivity metadata for a resource or output.
type Change struct {
	Actions         []string `json:"actions"`
	Before          any      `json:"before"`
	After           any      `json:"after"`
	AfterUnknown    any      `json:"after_unknown,omitempty"`
	BeforeSensitive any      `json:"before_sensitive,omitempty"`
	AfterSensitive  any      `json:"after_sensitive,omitempty"`
	ReplacePaths    [][]any  `json:"replace_paths,omitempty"`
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

// LoadReader reads and parses a Terraform/OpenTofu JSON plan from an io.Reader.
func LoadReader(r io.Reader) (*Plan, int, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, 0, fmt.Errorf("read plan: %w", err)
	}
	var p Plan
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, len(raw), fmt.Errorf("parse plan JSON: %w", err)
	}
	if p.FormatVersion == "" && len(p.ResourceChanges) == 0 && len(p.OutputChanges) == 0 {
		return nil, len(raw), fmt.Errorf("input does not look like a Terraform/OpenTofu JSON plan (missing format_version)")
	}
	return &p, len(raw), nil
}
