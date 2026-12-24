package semantic

import (
	"regexp"
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/plan"
	"github.com/lutine-dev/lutine/pkg/scrub"
)

func findDiffByPath(t *testing.T, diffs []AttrDiff, path string) AttrDiff {
	t.Helper()
	for _, d := range diffs {
		if d.Path == path {
			return d
		}
	}
	t.Fatalf("expected diff at path %q; got paths: %v", path, diffPaths(diffs))
	return AttrDiff{}
}

func diffPaths(diffs []AttrDiff) []string {
	out := make([]string, len(diffs))
	for i, d := range diffs {
		out[i] = d.Path
	}
	return out
}

func TestDiffBlobJSONKeyOrderNoise(t *testing.T) {
	before := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::bucket/*"}]}`
	// Reordered keys, identical semantics
	afterSame := `{"Statement":[{"Resource":"arn:aws:s3:::bucket/*","Action":["s3:GetObject"],"Effect":"Allow"}],"Version":"2012-10-17"}`

	dSame := DiffBlob(before, afterSame)
	if dSame.Format != "json" {
		t.Fatalf("expected json format, got %s", dSame.Format)
	}
	if !dSame.FormattingOnly {
		t.Fatalf("expected FormattingOnly=true for reordered JSON keys, got diff:\n%s", dSame.UnifiedDiff)
	}

	// Now change one action
	afterChanged := `{"Statement":[{"Resource":"arn:aws:s3:::bucket/*","Action":["s3:GetObject","s3:PutObject"],"Effect":"Allow"}],"Version":"2012-10-17"}`
	dChanged := DiffBlob(before, afterChanged)
	if dChanged.FormattingOnly {
		t.Fatalf("expected real diff, got FormattingOnly")
	}
	if !strings.Contains(dChanged.UnifiedDiff, `"s3:PutObject"`) {
		t.Fatalf("expected added permission in diff:\n%s", dChanged.UnifiedDiff)
	}
}

func TestDiffBlobHCLNomadJobspecContext(t *testing.T) {
	before := `job "rpc-proxy" {
  datacenters = ["eu-west-1"]
  type        = "service"

  group "proxy" {
    count = 3

    network {
      port "http" {
        to = 8080
      }
    }

    task "server" {
      driver = "docker"
      config {
        image = "ghcr.io/example/rpc-proxy:v1.10.0"
        ports = ["http"]
      }
      resources {
        cpu    = 1000
        memory = 2048
      }
    }
  }
}
`
	after := strings.Replace(before, "v1.10.0", "v1.11.0", 1)
	d := DiffBlob(before, after)
	if d.Format != "hcl" {
		t.Fatalf("expected hcl format, got %s", d.Format)
	}
	if d.AddedLines != 1 || d.RemovedLines != 1 {
		t.Fatalf("expected 1 added and 1 removed line, got +%d -%d:\n%s", d.AddedLines, d.RemovedLines, d.UnifiedDiff)
	}

	wantHeaderRe := regexp.MustCompile(`(?m)^@@ -\d+,\d+ \+\d+,\d+ @@ job "rpc-proxy" > group "proxy" > task "server" > config$`)
	if !wantHeaderRe.MatchString(d.UnifiedDiff) {
		t.Fatalf("expected hunk header with ,count and exact inner block scope, got:\n%s", d.UnifiedDiff)
	}
}

func TestDiffBlobHCLMultiLineObjectAndDeletions(t *testing.T) {
	before := `job "rpc-proxy" {
  datacenters = ["eu-west-1"]

  group "proxy" {
    count = 3

    task "server" {
      driver = "docker"
      # comment with stray braces } { that must be ignored
      env = {
        A = "1"
        B = "2"
      }
      meta { team = "platform" }
      config {
        image = "ghcr.io/example/rpc-proxy:v1.10.0"
        ports = ["http"]
      }
      resources {
        cpu    = 1000
        memory = 2048
      }
    }
  }
}
`
	// 1. Update inside config block AFTER multi-line env = { ... } and single-line meta block.
	afterUpdate := strings.Replace(before, "v1.10.0", "v1.11.0", 1)
	dUpdate := DiffBlob(before, afterUpdate)
	if dUpdate.Format != "hcl" {
		t.Fatalf("expected hcl format, got %s", dUpdate.Format)
	}
	wantConfigRe := regexp.MustCompile(`(?m)^@@ -\d+,\d+ \+\d+,\d+ @@ job "rpc-proxy" > group "proxy" > task "server" > config$`)
	if !wantConfigRe.MatchString(dUpdate.UnifiedDiff) {
		t.Fatalf("expected exact config scope after multi-line object literal, got:\n%s", dUpdate.UnifiedDiff)
	}

	// 2. Pure deletion inside resources block (tracks before-line scope map).
	afterDelAttr := strings.Replace(before, "        memory = 2048\n", "", 1)
	dDelAttr := DiffBlob(before, afterDelAttr)
	if dDelAttr.Format != "hcl" {
		t.Fatalf("expected hcl format, got %s", dDelAttr.Format)
	}
	wantResRe := regexp.MustCompile(`(?m)^@@ -\d+,\d+ \+\d+,\d+ @@ job "rpc-proxy" > group "proxy" > task "server" > resources$`)
	if !wantResRe.MatchString(dDelAttr.UnifiedDiff) {
		t.Fatalf("expected resources scope on pure deletion, got:\n%s", dDelAttr.UnifiedDiff)
	}

	// 3. Pure deletion of an entire block.
	afterDelBlock := strings.Replace(before, "      resources {\n        cpu    = 1000\n        memory = 2048\n      }\n", "", 1)
	dDelBlock := DiffBlob(before, afterDelBlock)
	if !wantResRe.MatchString(dDelBlock.UnifiedDiff) {
		t.Fatalf("expected deleted block scope on full block deletion, got:\n%s", dDelBlock.UnifiedDiff)
	}

	// 4. Formatting-only HCL change (extra alignment spaces).
	reformatted := strings.Replace(before, `cpu    = 1000`, `cpu = 1000`, 1)
	dFmt := DiffBlob(before, reformatted)
	if dFmt.Format != "hcl" || !dFmt.FormattingOnly {
		t.Fatalf("expected FormattingOnly HCL diff, got format=%s formattingOnly=%v diff:\n%s", dFmt.Format, dFmt.FormattingOnly, dFmt.UnifiedDiff)
	}
}

func TestDiffBlobYAMLHelmValues(t *testing.T) {
	before := "replicaCount: 2\nimage:\n  repository: nginx\n  tag: \"1.25\"\nresources:\n  limits:\n    cpu: 500m\n"
	after := "resources:\n  limits:\n    cpu: 500m\nreplicaCount: 4\nimage:\n  tag: \"1.25\"\n  repository: nginx\n"

	d := DiffBlob(before, after)
	if d.Format != "yaml" {
		t.Fatalf("expected yaml format, got %s", d.Format)
	}
	if d.AddedLines != 1 || d.RemovedLines != 1 {
		t.Fatalf("expected only replicaCount diff (+1/-1), got +%d -%d:\n%s", d.AddedLines, d.RemovedLines, d.UnifiedDiff)
	}
	if !strings.Contains(d.UnifiedDiff, "-replicaCount: 2") || !strings.Contains(d.UnifiedDiff, "+replicaCount: 4") {
		t.Fatalf("unexpected yaml diff:\n%s", d.UnifiedDiff)
	}
}

func TestDiffBlobMultiDocumentYAML(t *testing.T) {
	before := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: prod
spec:
  replicas: 3
---
apiVersion: v1
kind: Service
metadata:
  name: web
  namespace: prod
spec:
  ports:
    - port: 80
      targetPort: 8080
`
	// Reordered keys across both documents + leading --- separator -> semantically identical.
	afterSame := `---
kind: Deployment
apiVersion: apps/v1
spec:
  replicas: 3
metadata:
  namespace: prod
  name: web
---
kind: Service
metadata:
  namespace: prod
  name: web
apiVersion: v1
spec:
  ports:
    - targetPort: 8080
      port: 80
`
	dSame := DiffBlob(before, afterSame)
	if dSame.Format != "yaml" {
		t.Fatalf("expected yaml format, got %s", dSame.Format)
	}
	if !dSame.FormattingOnly {
		t.Fatalf("expected FormattingOnly=true for reordered multi-doc YAML, got:\n%s", dSame.UnifiedDiff)
	}

	// Real change in doc 2 only (port 80 -> 443), with doc 1 keys still reordered.
	afterChanged := strings.Replace(afterSame, "port: 80", "port: 443", 1)
	dChanged := DiffBlob(before, afterChanged)
	if dChanged.Format != "yaml" {
		t.Fatalf("expected yaml format, got %s", dChanged.Format)
	}
	if dChanged.FormattingOnly {
		t.Fatalf("expected real diff for port change in doc 2")
	}
	if dChanged.AddedLines != 1 || dChanged.RemovedLines != 1 {
		t.Fatalf("expected +1/-1 diff lines for doc 2 port change, got +%d/-%d:\n%s", dChanged.AddedLines, dChanged.RemovedLines, dChanged.UnifiedDiff)
	}
	if !strings.Contains(dChanged.UnifiedDiff, "-    - port: 80") || !strings.Contains(dChanged.UnifiedDiff, "+    - port: 443") {
		t.Fatalf("unexpected multi-doc yaml diff:\n%s", dChanged.UnifiedDiff)
	}

	// Prose / bare scalar in one document must not be misclassified as YAML.
	proseBefore := "hello:world\n---\njust plain text"
	proseAfter := "hello:world\n---\nchanged plain text"
	dProse := DiffBlob(proseBefore, proseAfter)
	if dProse.Format != "text" {
		t.Fatalf("expected text format for scalar/prose multi-doc, got %s", dProse.Format)
	}
}

func TestDiffChangeSlicesCreateUpdateDelete(t *testing.T) {
	policyV1 := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"]}]}`
	policyV2 := `{"Statement":[{"Action":["s3:GetObject","s3:ListBucket"],"Effect":"Allow"}],"Version":"2012-10-17"}`

	t.Run("create", func(t *testing.T) {
		ch := plan.Change{
			Actions: []string{"create"},
			Before:  nil,
			After: map[string]any{
				"cidrs": []any{"10.0.0.0/16", "10.1.0.0/16"},
				"ingress": []any{
					map[string]any{
						"port":   float64(80),
						"policy": policyV1,
					},
				},
			},
		}
		diffs := DiffChange(ch)
		if len(diffs) != 4 {
			t.Fatalf("expected 4 diffs on create, got %d: %v", len(diffs), diffPaths(diffs))
		}
		d0 := findDiffByPath(t, diffs, "cidrs[0]")
		if d0.Action != "add" || d0.After != "10.0.0.0/16" {
			t.Fatalf("unexpected cidrs[0] diff: %+v", d0)
		}
		d1 := findDiffByPath(t, diffs, "cidrs[1]")
		if d1.Action != "add" || d1.After != "10.1.0.0/16" {
			t.Fatalf("unexpected cidrs[1] diff: %+v", d1)
		}
		dPort := findDiffByPath(t, diffs, "ingress[0].port")
		if dPort.Action != "add" || dPort.After != "80" {
			t.Fatalf("unexpected ingress[0].port diff: %+v", dPort)
		}
		dPolicy := findDiffByPath(t, diffs, "ingress[0].policy")
		if dPolicy.Action != "add" || dPolicy.Format != "json" || !strings.Contains(dPolicy.UnifiedDiff, `"s3:GetObject"`) {
			t.Fatalf("unexpected ingress[0].policy diff: %+v", dPolicy)
		}
	})

	t.Run("update", func(t *testing.T) {
		ch := plan.Change{
			Actions: []string{"update"},
			Before: map[string]any{
				"ingress": []any{
					map[string]any{
						"port":   float64(80),
						"policy": policyV1,
					},
				},
			},
			After: map[string]any{
				"ingress": []any{
					map[string]any{
						"port":   float64(80),
						"policy": policyV2,
					},
					map[string]any{
						"port": float64(443),
					},
				},
			},
		}
		diffs := DiffChange(ch)
		if len(diffs) != 2 {
			t.Fatalf("expected 2 diffs on update, got %d: %v", len(diffs), diffPaths(diffs))
		}
		dPolicy := findDiffByPath(t, diffs, "ingress[0].policy")
		if dPolicy.Action != "update" || dPolicy.Format != "json" || !strings.Contains(dPolicy.UnifiedDiff, `"s3:ListBucket"`) {
			t.Fatalf("unexpected ingress[0].policy update diff: %+v", dPolicy)
		}
		dRule := findDiffByPath(t, diffs, "ingress[1]")
		if dRule.Action != "add" || dRule.Format != "json" || !strings.Contains(dRule.UnifiedDiff, `+  "port": 443`) {
			t.Fatalf("unexpected ingress[1] diff: %+v", dRule)
		}
	})

	t.Run("delete", func(t *testing.T) {
		ch := plan.Change{
			Actions: []string{"delete"},
			Before: map[string]any{
				"cidrs": []any{"10.0.0.0/16"},
				"ingress": []any{
					map[string]any{
						"port":   float64(80),
						"policy": policyV1,
					},
				},
			},
			After: nil,
		}
		diffs := DiffChange(ch)
		if len(diffs) != 3 {
			t.Fatalf("expected 3 diffs on delete, got %d: %v", len(diffs), diffPaths(diffs))
		}
		dCidr := findDiffByPath(t, diffs, "cidrs[0]")
		if dCidr.Action != "remove" || dCidr.Before != "10.0.0.0/16" {
			t.Fatalf("unexpected cidrs[0] delete diff: %+v", dCidr)
		}
		dPort := findDiffByPath(t, diffs, "ingress[0].port")
		if dPort.Action != "remove" || dPort.Before != "80" {
			t.Fatalf("unexpected ingress[0].port delete diff: %+v", dPort)
		}
		dPolicy := findDiffByPath(t, diffs, "ingress[0].policy")
		if dPolicy.Action != "remove" || dPolicy.Format != "json" || !strings.Contains(dPolicy.UnifiedDiff, `"s3:GetObject"`) {
			t.Fatalf("unexpected ingress[0].policy delete diff: %+v", dPolicy)
		}
	})
}

func TestDiffChangeComputedAfterUnknown(t *testing.T) {
	ch := plan.Change{
		Actions: []string{"update"},
		Before: map[string]any{
			"name": "svc",
			"etag": "etag-v1",
			"metadata": map[string]any{
				"label": "stable",
			},
			"endpoints": []any{
				map[string]any{"host": "a.internal"},
			},
		},
		After: map[string]any{
			"name": "svc",
			"etag": nil,
			"metadata": map[string]any{
				"label": "stable",
			},
			"endpoints": []any{
				map[string]any{"host": "a.internal"},
			},
		},
		AfterUnknown: map[string]any{
			"id":        true,  // computed-only top-level key absent from before/after
			"unchanged": false, // false must not emit a diff
			"etag":      true,  // existing scalar becoming unknown on update
			"metadata": map[string]any{
				"uid":   true, // computed-only nested inside unchanged map
				"label": false,
			},
			"computed_only_block": map[string]any{
				"arn":     true, // both before and after are nil here
				"ignored": false,
			},
			"endpoints": []any{
				map[string]any{"ip": true},
				map[string]any{"ip": true}, // extra unknown element beyond len(before/after)
			},
			"generated_ids": []any{true}, // slice only present in after_unknown
		},
	}

	diffs := DiffChange(ch)
	wantPaths := []string{
		"computed_only_block.arn",
		"endpoints[0].ip",
		"endpoints[1]",
		"etag",
		"generated_ids[0]",
		"id",
		"metadata.uid",
	}
	gotPaths := diffPaths(diffs)
	if strings.Join(gotPaths, ",") != strings.Join(wantPaths, ",") {
		t.Fatalf("unexpected diff paths:\n got: %v\nwant: %v", gotPaths, wantPaths)
	}

	dID := findDiffByPath(t, diffs, "id")
	if dID.Action != "add" || dID.After != "(known after apply)" {
		t.Fatalf("unexpected id diff: %+v", dID)
	}
	dEtag := findDiffByPath(t, diffs, "etag")
	if dEtag.Action != "update" || dEtag.Before != "etag-v1" || dEtag.After != "(known after apply)" {
		t.Fatalf("unexpected etag diff: %+v", dEtag)
	}
	dUID := findDiffByPath(t, diffs, "metadata.uid")
	if dUID.Action != "add" || dUID.After != "(known after apply)" {
		t.Fatalf("unexpected metadata.uid diff: %+v", dUID)
	}
	dArn := findDiffByPath(t, diffs, "computed_only_block.arn")
	if dArn.Action != "add" || dArn.After != "(known after apply)" {
		t.Fatalf("unexpected computed_only_block.arn diff: %+v", dArn)
	}
	dEP1 := findDiffByPath(t, diffs, "endpoints[1]")
	if dEP1.Action != "add" || !strings.Contains(dEP1.UnifiedDiff, `+  "ip": "(known after apply)"`) {
		t.Fatalf("unexpected endpoints[1] diff: %+v", dEP1)
	}
	dGen := findDiffByPath(t, diffs, "generated_ids[0]")
	if dGen.Action != "add" || dGen.After != "(known after apply)" {
		t.Fatalf("unexpected generated_ids[0] diff: %+v", dGen)
	}
}

func TestDiffChangeReplacePaths(t *testing.T) {
	ch := plan.Change{
		Actions: []string{"delete", "create"},
		Before: map[string]any{
			"ami":                "ami-111",
			"ami_name":           "old-name",
			"availability_zones": []any{"us-east-1a"},
			"ebs_block_device": []any{
				map[string]any{"volume_size": float64(50), "encrypted": true},
				map[string]any{"volume_size": float64(100)},
			},
			"network_interface": []any{
				map[string]any{"subnet_id": "subnet-1"},
			},
			"tags": map[string]any{
				"Cluster": "alpha",
				"Owner":   "team-a",
			},
		},
		After: map[string]any{
			"ami":                "ami-222",
			"ami_name":           "new-name",
			"availability_zones": []any{"us-east-1b"},
			"ebs_block_device": []any{
				map[string]any{"volume_size": float64(80), "encrypted": false},
				map[string]any{"volume_size": float64(200)},
			},
			"network_interface": []any{
				map[string]any{"subnet_id": "subnet-2"},
			},
			"tags": map[string]any{
				"Cluster": "beta",
				"Owner":   "team-b",
			},
		},
		ReplacePaths: [][]any{
			{"ami"},
			{"availability_zones"},
			{"ebs_block_device", float64(0), "volume_size"},
			{"network_interface", 0},
			{"tags", "Cluster"},
		},
	}

	diffs := DiffChange(ch)

	wantForces := map[string]bool{
		"ami":                             true,
		"ami_name":                        false, // prefix boundary must not match "ami"
		"availability_zones[0]":           true,  // nested under slice replace path
		"ebs_block_device[0].volume_size": true,  // exact match with float64 index
		"ebs_block_device[0].encrypted":   false,
		"ebs_block_device[1].volume_size": false,
		"network_interface[0].subnet_id":  true, // nested under indexed block replace path
		"tags.Cluster":                    true, // exact map key match
		"tags.Owner":                      false,
	}

	for path, want := range wantForces {
		d := findDiffByPath(t, diffs, path)
		if d.ForcesReplacement != want {
			t.Errorf("path %q: ForcesReplacement = %v, want %v", path, d.ForcesReplacement, want)
		}
	}
}

func TestDiffChangeSensitiveAndRedactedSentinels(t *testing.T) {
	ch := plan.Change{
		Actions: []string{"update"},
		Before: map[string]any{
			"password":         scrub.SensitiveSentinel,
			"unchanged_secret": scrub.SensitiveSentinel,
			"removed_secret":   scrub.SensitiveChangedSentinel,
			"inline_scalar":    "user=alice password=[REDACTED:inline-secret-assignment]",
			"config_json":      `{"api_key":"[REDACTED:aws-access-key]","region":"us-east-1"}`,
		},
		After: map[string]any{
			"password":         scrub.SensitiveChangedSentinel,
			"unchanged_secret": scrub.SensitiveSentinel,
			"added_secret":     scrub.SensitiveChangedSentinel,
			"aws_key":          "[REDACTED:aws-access-key]",
			"inline_scalar":    "user=bob password=[REDACTED:inline-secret-assignment]",
			"config_json":      `{"region":"us-west-2","api_key":"[REDACTED:aws-access-key]"}`,
		},
	}

	diffs := DiffChange(ch)

	// unchanged_secret must not appear.
	for _, d := range diffs {
		if d.Path == "unchanged_secret" {
			t.Fatalf("expected unchanged sensitive attribute to be omitted, got %+v", d)
		}
	}

	dPwd := findDiffByPath(t, diffs, "password")
	if !dPwd.Sensitive || dPwd.Action != "update" || dPwd.Format != "scalar" ||
		dPwd.Before != scrub.SensitiveSentinel || dPwd.After != scrub.SensitiveChangedSentinel {
		t.Fatalf("unexpected password diff: %+v", dPwd)
	}

	dAdded := findDiffByPath(t, diffs, "added_secret")
	if !dAdded.Sensitive || dAdded.Action != "add" || dAdded.After != scrub.SensitiveChangedSentinel {
		t.Fatalf("unexpected added_secret diff: %+v", dAdded)
	}

	dRemoved := findDiffByPath(t, diffs, "removed_secret")
	if !dRemoved.Sensitive || dRemoved.Action != "remove" || dRemoved.Before != scrub.SensitiveChangedSentinel {
		t.Fatalf("unexpected removed_secret diff: %+v", dRemoved)
	}

	// Bare [REDACTED:...] sentinel must be treated as sensitive scalar, not parsed as YAML list.
	dAwsKey := findDiffByPath(t, diffs, "aws_key")
	if !dAwsKey.Sensitive || dAwsKey.Format != "scalar" || dAwsKey.Action != "add" || dAwsKey.After != "[REDACTED:aws-access-key]" {
		t.Fatalf("unexpected bare redacted sentinel diff: %+v", dAwsKey)
	}

	// Inline redacted sentinel in a scalar string stays intact.
	dInline := findDiffByPath(t, diffs, "inline_scalar")
	if dInline.Format != "scalar" || !strings.Contains(dInline.Before, "[REDACTED:inline-secret-assignment]") || !strings.Contains(dInline.After, "[REDACTED:inline-secret-assignment]") {
		t.Fatalf("unexpected inline redacted scalar diff: %+v", dInline)
	}

	// Inline redacted sentinel inside a JSON blob preserves semantic JSON diffing.
	dJSON := findDiffByPath(t, diffs, "config_json")
	if dJSON.Format != "json" || dJSON.AddedLines != 1 || dJSON.RemovedLines != 1 {
		t.Fatalf("unexpected config_json diff: %+v", dJSON)
	}
	if !strings.Contains(dJSON.UnifiedDiff, `[REDACTED:aws-access-key]`) ||
		!strings.Contains(dJSON.UnifiedDiff, `-"region": "us-east-1"`) && !strings.Contains(dJSON.UnifiedDiff, `-  "region": "us-east-1"`) {
		t.Fatalf("unexpected config_json unified diff:\n%s", dJSON.UnifiedDiff)
	}
}

// diffPlan runs a change through the same steps as the CLI: decode, scrub, diff.
func diffPlan(t *testing.T, opts scrub.Options, change string) []AttrDiff {
	t.Helper()
	p, _, err := plan.LoadReader(strings.NewReader(
		`{"format_version":"1.2","resource_changes":[{"address":"a.b","type":"a","name":"b","change":` + change + `}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return DiffChange(scrub.Plan(p, opts).Plan.ResourceChanges[0].Change)
}

func TestDiffChangeSensitiveBecomingUnknown(t *testing.T) {
	diffs := diffPlan(t, scrub.Options{}, `{
		"actions": ["update"],
		"before": {
			"password": "old", "flagged_after": "old", "api_token": "unmarked-token", "plain": "x",
			"note": "user=app password=hunter2", "block": {"secret": "old", "size": 1}
		},
		"after": {"plain": null},
		"after_unknown": {
			"password": true, "flagged_after": true, "api_token": true, "plain": true, "note": true, "block": true, "created": true
		},
		"before_sensitive": {"password": true, "block": {"secret": true}},
		"after_sensitive": {"flagged_after": true, "created": true}
	}`)
	want := map[string]bool{
		"password": true, "flagged_after": true, "api_token": true, "note": true, "block": true, "created": true, "plain": false,
	}
	if len(diffs) != len(want) {
		t.Fatalf("got paths %v", diffPaths(diffs))
	}
	for path, sensitive := range want {
		d := findDiffByPath(t, diffs, path)
		if d.Sensitive != sensitive || d.After != "(known after apply)" {
			t.Errorf("%s: got %+v, want Sensitive=%v", path, d, sensitive)
		}
	}
}

func TestDiffChangeMaskedBlockWithUnknownPart(t *testing.T) {
	diffs := diffPlan(t, scrub.Options{}, `{
		"actions": ["update"],
		"before": {"conf": {"size": 1}},
		"after": {"conf": {"size": 1}},
		"after_unknown": {"conf": {"id": true}},
		"before_sensitive": {"conf": true},
		"after_sensitive": {"conf": true}
	}`)
	if len(diffs) != 1 || diffs[0].Path != "conf" || !diffs[0].Sensitive || diffs[0].After != "(known after apply)" {
		t.Fatalf("got %+v", diffs)
	}
}

func TestDiffChangeNumberPrecision(t *testing.T) {
	diffs := diffPlan(t, scrub.Options{}, `{
		"actions": ["update"],
		"before": {
			"id": 9007199254740992, "same": 1, "ratio": 1.5, "big": 1e3,
			"json": "{\"id\":9007199254740992,\"n\":1.0}",
			"json_same": "{\"n\":1.0,\"m\":1e0}",
			"yaml": "wei: 36893488147419103232\nport: 80\n",
			"huge_same": "{\"n\":1e999999999}"
		},
		"after": {
			"id": 9007199254740993, "same": 1.0, "ratio": 2.50, "big": 2e3,
			"json": "{\"id\":9007199254740993,\"n\":1}",
			"json_same": "{\"n\":1,\"m\":1}",
			"yaml": "wei: 36893488147419103233\nport: 80\n",
			"huge_same": "{\"n\":10e999999998}"
		}
	}`)
	for path, want := range map[string][2]string{
		"id": {"9007199254740992", "9007199254740993"}, "ratio": {"1.5", "2.5"}, "big": {"1000", "2000"},
	} {
		if d := findDiffByPath(t, diffs, path); d.Before != want[0] || d.After != want[1] {
			t.Errorf("%s: %s -> %s, want %v", path, d.Before, d.After, want)
		}
	}
	for path, want := range map[string]string{"json": `"id": 9007199254740993`, "yaml": "36893488147419103233"} {
		if d := findDiffByPath(t, diffs, path); d.FormattingOnly || !strings.Contains(d.UnifiedDiff, want) || d.AddedLines != 1 {
			t.Errorf("%s: change not shown: %+v", path, d)
		}
	}
	for _, path := range []string{"json_same", "huge_same"} {
		if d := findDiffByPath(t, diffs, path); !d.FormattingOnly {
			t.Errorf("%s: equal numbers reported as a change: %+v", path, d)
		}
	}
	if len(diffs) != 7 {
		t.Errorf("got paths %v", diffPaths(diffs))
	}
}

func TestDiffChangeDoesNotEscapeHTML(t *testing.T) {
	diffs := diffPlan(t, scrub.Options{}, `{
		"actions": ["update"],
		"before": {"query": "{\"expr\":\"a > 1\"}", "mixed": "x", "rules": []},
		"after": {"query": "{\"expr\":\"a > 1 && b < 2\"}", "mixed": ["a && b"], "rules": [{"expr": "a > 1"}]}
	}`)
	if d := findDiffByPath(t, diffs, "query"); !strings.Contains(d.UnifiedDiff, `+  "expr": "a > 1 && b < 2"`) {
		t.Errorf("query: %s", d.UnifiedDiff)
	}
	if d := findDiffByPath(t, diffs, "mixed"); d.After != `["a && b"]` {
		t.Errorf("mixed: %s", d.After)
	}
	if d := findDiffByPath(t, diffs, "rules[0]"); !strings.Contains(d.UnifiedDiff, `"a > 1"`) {
		t.Errorf("rules[0]: %s", d.UnifiedDiff)
	}
}

// TestDiffChangeDeepNesting checks that deeply nested text does not exhaust the stack or the memory.
func TestDiffChangeDeepNesting(t *testing.T) {
	for name, text := range map[string]string{
		"lists in HCL":  "a = " + strings.Repeat("[", 200_000),
		"blocks in HCL": strings.Repeat("a {\n", 20_000) + strings.Repeat("}\n", 20_000),
		"maps in YAML":  "a: " + strings.Repeat("{a: ", 9000) + "1" + strings.Repeat("}", 9000) + "\n",
	} {
		before, after := map[string]any{"text": text}, map[string]any{"text": text + "\n# changed"}
		diffs := DiffChange(plan.Change{Actions: []string{"update"}, Before: before, After: after})
		if d := findDiffByPath(t, diffs, "text"); d.Format != "text" {
			t.Errorf("%s: compared as %s", name, d.Format)
		}
	}
}
