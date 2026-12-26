package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"

	"github.com/lutine-dev/lutine/pkg/scrub"
)

// ProjectSnapshot captures the deterministic per-project change identity derived
// from a Bundle (excluding drift so unrelated drift never invalidates an approval).
// Both the CLI (`lutine verify`) and Lutine Server call ComputeProjectSnapshots so
// their bundle-derived hashes cannot diverge.
type ProjectSnapshot struct {
	Project          string `json:"project"`
	ChangesHash      string `json:"changes_hash"`
	HashVersion      int    `json:"hash_version,omitempty"`
	PlanDigest       string `json:"plan_digest,omitempty"`
	TerraformVersion string `json:"terraform_version,omitempty"`
	CommitSHA        string `json:"commit_sha,omitempty"`
	HasChanges       bool   `json:"has_changes"`
	Incomplete       bool   `json:"incomplete,omitempty"`
}

// ComputeProjectSnapshots derives sorted per-project snapshots directly from b.
// Drift is excluded so unrelated drift never invalidates a project's approval.
func ComputeProjectSnapshots(b *Bundle) []ProjectSnapshot {
	if b == nil || len(b.Projects) == 0 {
		return nil
	}
	type projGroup struct {
		ResourceType string   `json:"resource_type"`
		Action       string   `json:"action"`
		Actions      []string `json:"actions,omitempty"`
		ReplacePaths []string `json:"replace_paths,omitempty"`
		AttrDiffs    any      `json:"attr_diffs,omitempty"`
		Addresses    []string `json:"addresses"`
	}
	type projPayload struct {
		HashVersion       int            `json:"hash_version"`
		Name              string         `json:"name"`
		Region            string         `json:"region,omitempty"`
		Environment       string         `json:"environment,omitempty"`
		TerraformVersion  string         `json:"terraform_version,omitempty"`
		Paranoid          bool           `json:"paranoid,omitempty"`
		Add               int            `json:"add"`
		Change            int            `json:"change"`
		Destroy           int            `json:"destroy"`
		Replace           int            `json:"replace"`
		Forget            int            `json:"forget,omitempty"`
		Import            int            `json:"import,omitempty"`
		Move              int            `json:"move,omitempty"`
		OutputsChanged    int            `json:"outputs_changed,omitempty"`
		Incomplete        bool           `json:"incomplete,omitempty"`
		DeferredChanges   int            `json:"deferred_changes,omitempty"`
		ActionInvocations int            `json:"action_invocations,omitempty"`
		Groups            []projGroup    `json:"groups,omitempty"`
		Outputs           []OutputChange `json:"outputs,omitempty"`
	}

	groupsByProj := map[string][]projGroup{}
	mutatingByProj := map[string]bool{}
	for _, g := range b.DiffGroups {
		byProj := map[string][]string{}
		for _, m := range g.Members {
			byProj[m.Project] = append(byProj[m.Project], m.Address)
		}
		for proj, addrs := range byProj {
			sort.Strings(addrs)
			groupsByProj[proj] = append(groupsByProj[proj], projGroup{
				ResourceType: g.ResourceType,
				Action:       g.Action,
				Actions:      g.Actions,
				ReplacePaths: g.ReplacePaths,
				AttrDiffs:    g.AttrDiffs,
				Addresses:    addrs,
			})
			mutatingByProj[proj] = true
		}
	}
	outputsByProj := map[string][]OutputChange{}
	for _, oc := range b.OutputChanges {
		outputsByProj[oc.Project] = append(outputsByProj[oc.Project], oc)
		mutatingByProj[oc.Project] = true
	}

	snaps := make([]ProjectSnapshot, 0, len(b.Projects))
	for _, p := range b.Projects {
		gs := groupsByProj[p.Name]
		sort.SliceStable(gs, func(i, j int) bool {
			if gs[i].ResourceType != gs[j].ResourceType {
				return gs[i].ResourceType < gs[j].ResourceType
			}
			if gs[i].Action != gs[j].Action {
				return gs[i].Action < gs[j].Action
			}
			return slices.Compare(gs[i].Addresses, gs[j].Addresses) < 0
		})
		outs := outputsByProj[p.Name]
		sort.SliceStable(outs, func(i, j int) bool { return outs[i].Name < outs[j].Name })

		raw, _ := json.Marshal(projPayload{
			HashVersion:       scrub.PlanHashVersion,
			Name:              p.Name,
			Region:            p.Region,
			Environment:       p.Environment,
			TerraformVersion:  p.TerraformVersion,
			Paranoid:          b.Paranoid,
			Add:               p.Add,
			Change:            p.Change,
			Destroy:           p.Destroy,
			Replace:           p.Replace,
			Forget:            p.Forget,
			Import:            p.Import,
			Move:              p.Move,
			OutputsChanged:    p.OutputsChanged,
			Incomplete:        p.Incomplete,
			DeferredChanges:   p.DeferredChanges,
			ActionInvocations: p.ActionInvocations,
			Groups:            gs,
			Outputs:           outs,
		})
		sum := sha256.Sum256(raw)
		hasChanges := mutatingByProj[p.Name] ||
			p.Add > 0 || p.Change > 0 || p.Destroy > 0 || p.Replace > 0 ||
			p.Forget > 0 || p.Import > 0 || p.Move > 0 ||
			p.OutputsChanged > 0 || p.ActionInvocations > 0
		snaps = append(snaps, ProjectSnapshot{
			Project:          p.Name,
			ChangesHash:      "sha256:" + hex.EncodeToString(sum[:]),
			HashVersion:      scrub.PlanHashVersion,
			PlanDigest:       p.PlanDigest,
			TerraformVersion: p.TerraformVersion,
			CommitSHA:        b.Context.CommitSHA,
			HasChanges:       hasChanges,
			Incomplete:       p.Incomplete,
		})
	}
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].Project < snaps[j].Project })
	return snaps
}
