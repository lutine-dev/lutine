package plan

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLoadReaderAndLoadFile(t *testing.T) {
	validJSON := `{
		"format_version": "1.2",
		"terraform_version": "1.9.0",
		"resource_changes": [
			{
				"address": "aws_instance.web",
				"type": "aws_instance",
				"name": "web",
				"change": {
					"actions": ["delete", "create"],
					"before": {"availability_zone": "us-east-1a"},
					"after": {"availability_zone": "us-east-1b"},
					"replace_paths": [
						["ebs_block_device", 0, "volume_size"],
						["availability_zone"]
					]
				}
			}
		],
		"output_changes": {
			"ip": {
				"actions": ["create"],
				"before": null,
				"after": "1.2.3.4"
			}
		}
	}`

	t.Run("valid LoadReader", func(t *testing.T) {
		p, n, err := LoadReader(strings.NewReader(validJSON))
		if err != nil {
			t.Fatalf("LoadReader failed: %v", err)
		}
		if n != len(validJSON) {
			t.Errorf("expected %d bytes, got %d", len(validJSON), n)
		}
		if p.FormatVersion != "1.2" {
			t.Errorf("expected format_version 1.2, got %q", p.FormatVersion)
		}
		if len(p.ResourceChanges) != 1 {
			t.Fatalf("expected 1 resource change, got %d", len(p.ResourceChanges))
		}
		gotPaths := FormatReplacePaths(p.ResourceChanges[0].Change.ReplacePaths)
		wantPaths := []string{"availability_zone", "ebs_block_device[0].volume_size"}
		if !slices.Equal(gotPaths, wantPaths) {
			t.Errorf("FormatReplacePaths = %v, want %v", gotPaths, wantPaths)
		}
	})

	t.Run("valid LoadFile", func(t *testing.T) {
		dir := t.TempDir()
		fp := filepath.Join(dir, "plan.json")
		if err := os.WriteFile(fp, []byte(validJSON), 0o600); err != nil {
			t.Fatalf("write temp plan: %v", err)
		}
		p, n, err := LoadFile(fp)
		if err != nil {
			t.Fatalf("LoadFile failed: %v", err)
		}
		if n != len(validJSON) {
			t.Errorf("expected %d bytes, got %d", len(validJSON), n)
		}
		if p.TerraformVersion != "1.9.0" {
			t.Errorf("expected terraform_version 1.9.0, got %q", p.TerraformVersion)
		}
	})

	t.Run("invalid JSON", func(t *testing.T) {
		_, _, err := LoadReader(strings.NewReader(`{"format_version":`))
		if err == nil {
			t.Fatal("expected error for invalid JSON, got nil")
		}
	})

	t.Run("non-plan JSON missing format_version and changes", func(t *testing.T) {
		_, _, err := LoadReader(strings.NewReader(`{"hello": "world"}`))
		if err == nil {
			t.Fatal("expected error for non-plan JSON, got nil")
		}
	})

	t.Run("missing file", func(t *testing.T) {
		_, _, err := LoadFile(filepath.Join(t.TempDir(), "does-not-exist.json"))
		if err == nil {
			t.Fatal("expected error for missing file, got nil")
		}
	})
}

func TestLoadReaderValidationAndIncompletePlans(t *testing.T) {
	t.Run("rejects state snapshot", func(t *testing.T) {
		stateJSON := `{
			"format_version": "1.0",
			"terraform_version": "1.9.0",
			"values": {
				"root_module": {
					"resources": []
				}
			}
		}`
		_, _, err := LoadReader(strings.NewReader(stateJSON))
		if err == nil || !strings.Contains(err.Error(), "state snapshot") {
			t.Fatalf("expected state snapshot rejection, got %v", err)
		}
	})

	t.Run("rejects unsupported format_version major versions", func(t *testing.T) {
		for _, ver := range []string{"2.0", "2.1", "3.0", "1", "v1.2", "", "1.2.3"} {
			doc := `{"format_version":"` + ver + `","resource_changes":[]}`
			if _, _, err := LoadReader(strings.NewReader(doc)); err == nil {
				t.Errorf("expected error for format_version %q, got nil", ver)
			}
		}
	})

	t.Run("accepts supported format_version 0.x and 1.x", func(t *testing.T) {
		for _, ver := range []string{"0.1", "0.2", "1.0", "1.1", "1.2"} {
			doc := `{"format_version":"` + ver + `","resource_changes":[]}`
			p, _, err := LoadReader(strings.NewReader(doc))
			if err != nil {
				t.Errorf("unexpected error for format_version %q: %v", ver, err)
			} else if p.FormatVersion != ver {
				t.Errorf("FormatVersion = %q, want %q", p.FormatVersion, ver)
			}
		}
	})

	t.Run("rejects errored plan", func(t *testing.T) {
		erroredJSON := `{
			"format_version": "1.2",
			"terraform_version": "1.9.0",
			"errored": true,
			"resource_changes": []
		}`
		_, _, err := LoadReader(strings.NewReader(erroredJSON))
		if err == nil || !strings.Contains(err.Error(), "errored") {
			t.Fatalf("expected errored plan rejection, got %v", err)
		}
	})

	t.Run("rejects bare object with only format_version and no plan sections", func(t *testing.T) {
		_, _, err := LoadReader(strings.NewReader(`{"format_version":"1.2","terraform_version":"1.9.0"}`))
		if err == nil || !strings.Contains(err.Error(), "missing plan sections") {
			t.Fatalf("expected missing plan sections error, got %v", err)
		}
	})

	t.Run("preserves legitimate no-op, output-only, and drift-only plans", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
		}{
			{
				name: "no-op with applyable false and complete true",
				raw:  `{"format_version":"1.2","terraform_version":"1.9.0","applyable":false,"complete":true,"errored":false,"planned_values":{},"resource_changes":[]}`,
			},
			{
				name: "output-only plan",
				raw:  `{"format_version":"1.2","output_changes":{"url":{"actions":["create"],"before":null,"after":"https://example.com"}}}`,
			},
			{
				name: "drift-only plan",
				raw:  `{"format_version":"1.2","resource_drift":[{"address":"aws_instance.web","type":"aws_instance","name":"web","change":{"actions":["update"],"before":{"a":"1"},"after":{"a":"2"}}}]}`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p, _, err := LoadReader(strings.NewReader(tc.raw))
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if p.IsIncomplete() {
					t.Fatalf("expected IsIncomplete() = false for %s", tc.name)
				}
			})
		}
	})

	t.Run("identifies deferred and incomplete plans without retaining raw change payloads", func(t *testing.T) {
		deferredJSON := `{
			"format_version": "1.2",
			"terraform_version": "1.9.0",
			"complete": false,
			"resource_changes": [],
			"deferred_changes": [
				{
					"reason": "resource_config_unknown",
					"resource_change": {
						"address": "aws_eks_cluster.main",
						"type": "aws_eks_cluster",
						"name": "main",
						"change": {
							"actions": ["create"],
							"after": {"token": "SUPER_SECRET_DEFERRED_VALUE"}
						}
					}
				}
			]
		}`
		p, _, err := LoadReader(strings.NewReader(deferredJSON))
		if err != nil {
			t.Fatalf("LoadReader(deferred) failed: %v", err)
		}
		if !p.IsIncomplete() {
			t.Fatalf("expected IsIncomplete() = true")
		}
		if len(p.DeferredChanges) != 1 || p.DeferredChanges[0].Reason != "resource_config_unknown" || p.DeferredChanges[0].ResourceChange.Address != "aws_eks_cluster.main" {
			t.Fatalf("unexpected DeferredChanges: %+v", p.DeferredChanges)
		}

		// complete: false alone also marks incomplete
		completeFalseJSON := `{"format_version":"1.2","complete":false,"resource_changes":[]}`
		p2, _, err := LoadReader(strings.NewReader(completeFalseJSON))
		if err != nil {
			t.Fatalf("LoadReader(complete=false) failed: %v", err)
		}
		if !p2.IsIncomplete() {
			t.Fatalf("expected IsIncomplete() = true for complete:false")
		}
	})
}

func TestActionKind(t *testing.T) {
	tests := []struct {
		name           string
		actions        []string
		want           string
		wantReplace    bool
		wantForgetRepl bool
		wantSupported  bool
	}{
		{name: "create", actions: []string{"create"}, want: "create", wantSupported: true},
		{name: "update", actions: []string{"update"}, want: "update", wantSupported: true},
		{name: "delete", actions: []string{"delete"}, want: "delete", wantSupported: true},
		{name: "delete-create replace", actions: []string{"delete", "create"}, want: "replace", wantReplace: true, wantSupported: true},
		{name: "create-delete replace", actions: []string{"create", "delete"}, want: "replace", wantReplace: true, wantSupported: true},
		{name: "forget-create replace", actions: []string{"forget", "create"}, want: "replace", wantReplace: true, wantForgetRepl: true, wantSupported: true},
		{name: "create-forget replace", actions: []string{"create", "forget"}, want: "replace", wantReplace: true, wantForgetRepl: true, wantSupported: true},
		{name: "no-op", actions: []string{"no-op"}, want: "no-op", wantSupported: true},
		{name: "read", actions: []string{"read"}, want: "read", wantSupported: true},
		{name: "forget", actions: []string{"forget"}, want: "forget", wantSupported: true},
		{name: "empty slice", actions: []string{}, want: "no-op", wantSupported: true},
		{name: "nil slice", actions: nil, want: "no-op", wantSupported: true},
		{name: "unknown action", actions: []string{"import"}, want: ActionUnsupported, wantSupported: false},
		{name: "unknown multi action", actions: []string{"refresh", "update"}, want: ActionUnsupported, wantSupported: false},
		{name: "duplicate create action", actions: []string{"create", "create"}, want: ActionUnsupported, wantSupported: false},
		{name: "delete-forget action", actions: []string{"delete", "forget"}, want: ActionUnsupported, wantSupported: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ActionKind(tc.actions); got != tc.want {
				t.Errorf("ActionKind(%v) = %q, want %q", tc.actions, got, tc.want)
			}
			if got := IsReplaceActions(tc.actions); got != tc.wantReplace {
				t.Errorf("IsReplaceActions(%v) = %v, want %v", tc.actions, got, tc.wantReplace)
			}
			if got := IsForgetReplaceActions(tc.actions); got != tc.wantForgetRepl {
				t.Errorf("IsForgetReplaceActions(%v) = %v, want %v", tc.actions, got, tc.wantForgetRepl)
			}
			if got := IsSupportedActions(tc.actions); got != tc.wantSupported {
				t.Errorf("IsSupportedActions(%v) = %v, want %v", tc.actions, got, tc.wantSupported)
			}
		})
	}
}

func TestIsMutating(t *testing.T) {
	tests := []struct {
		action string
		want   bool
	}{
		{"create", true},
		{"update", true},
		{"delete", true},
		{"replace", true},
		{"forget", true},
		{"no-op", false},
		{"read", false},
		{"", false},
		{"unknown", false},
	}

	for _, tc := range tests {
		if got := IsMutating(tc.action); got != tc.want {
			t.Errorf("IsMutating(%q) = %v, want %v", tc.action, got, tc.want)
		}
	}
}

func TestFormatReplacePaths(t *testing.T) {
	tests := []struct {
		name  string
		paths [][]any
		want  []string
	}{
		{
			name:  "nil input",
			paths: nil,
			want:  nil,
		},
		{
			name:  "empty input",
			paths: [][]any{},
			want:  nil,
		},
		{
			name: "nested keys and float64/int indices sorted and deduplicated",
			paths: [][]any{
				{"ebs_block_device", float64(0), "volume_size"},
				{"availability_zone"},
				{"ebs_block_device", 0, "volume_size"},
				{"network_interface", int64(2), "subnet_id"},
				{"tags", "env"},
			},
			want: []string{
				"availability_zone",
				"ebs_block_device[0].volume_size",
				"network_interface[2].subnet_id",
				"tags.env",
			},
		},
		{
			name: "leading numeric index",
			paths: [][]any{
				{0, "name"},
				{float64(1), float64(2), "id"},
			},
			want: []string{
				"[0].name",
				"[1][2].id",
			},
		},
		{
			name: "empty paths and empty segments handled cleanly",
			paths: [][]any{
				{},
				{""},
				{nil, ""},
				{"a", "", "b"},
				{"", "c", nil, float64(3)},
			},
			want: []string{
				"a.b",
				"c[3]",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := FormatReplacePaths(tc.paths)
			if !slices.Equal(got, tc.want) {
				t.Errorf("FormatReplacePaths(%v) = %v, want %v", tc.paths, got, tc.want)
			}
		})
	}
}
