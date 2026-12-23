# Lutine

Runner-agnostic OpenTofu/Terraform **Plan Review & Risk Platform** (Phase 1 CLI).

Turns multi-megabyte Terraform/OpenTofu plans into scrubbed, semantically diffed, cross-project deduplicated PR reviews—working with **Atlantis, GitHub Actions, Spacelift, Stategraph, or HCP Terraform** with zero runner migration.

The name comes from the Lutine bell at Lloyd's of London, rung in the underwriting room when news arrived of an overdue ship.

## What Phase 1 Does

1. **Local Secret Firewall (`pkg/scrub`)**:
   - Fail-closed recursive masking across the union of `before_sensitive` and `after_sensitive`.
   - Computes whether a sensitive value rotated in memory *before* wiping it (no secret bytes or hashes leave the runner).
   - Secondary regex + entropy scanner for hardcoded credentials inside non-sensitive blobs (`jobspec`, `user_data`, KV).
   - Optional `--paranoid` mode replacing all leaf values with `<type:len>` placeholders.
2. **Semantic Embedded-Blob Differ (`pkg/semantic`)**:
   - Auto-detects **JSON** (IAM, Grafana, Tailscale), **HCL** (Nomad jobspecs, with enclosing block path headers), and **YAML** (Helm, K8s, cloud-init).
   - Canonicalizes key order/formatting before diffing—eliminating formatting-only noise.
3. **Cross-Project / Multi-Region Deduplication (`pkg/dedup`)**:
   - Normalizes region/project tokens and collapses identical changes across N workspaces into one reviewable `DiffGroup`.
4. **Deterministic Risk Classification (`pkg/risk`)**:
   - Flags stateful destroys/replaces, IAM/Vault/firewall boundary edits, in-place workload restarts, and simultaneous multi-region production rollouts.
   - Emits a deterministic `plan_hash` inside `bundle.v1.json` for approval/compliance audit binding.
5. **Renderers (`pkg/render`)**:
   - Budget-capped (`<55 KB`) Markdown for guaranteed single-comment GitHub PRs (with `--atlantis-markers`).
   - Zero-dependency interactive single-file HTML preview (`--format html`).

## Quick Start

```bash
go test ./...

# Render Markdown PR review across multiple regional plans
go run ./cmd/lutine render --repo acme/infra --pr 42 testdata/prod-eu-west-1.json testdata/prod-us-east-1.json

# Post/update a single sticky GitHub PR comment and fail CI on high/critical risk
go run ./cmd/lutine render --github-comment --repo acme/infra --pr 42 --fail-on high testdata/*.json

# Generate self-contained interactive HTML preview
go run ./cmd/lutine render --format html --out preview.html --repo acme/infra --pr 42 testdata/prod-eu-west-1.json testdata/prod-us-east-1.json

# Emit scrubbed bundle.v1.json (or push directly to a Phase 2 ELv2 review server)
go run ./cmd/lutine render --format json testdata/prod-eu-west-1.json testdata/prod-us-east-1.json
go run ./cmd/lutine push --server https://review.example.com --oidc --repo acme/infra --pr 42 testdata/*.json
```

## Integrations & Configuration

- **Custom Rules**: Copy [examples/.lutine.yaml](examples/.lutine.yaml) to `.lutine.yaml` (auto-discovered or passed via `--config`) to customize environment/region matchers and resource risk overrides.
- **GitHub Actions**: Use the composite [action.yml](action.yml) or see [examples/github-actions/terraform-plan-review.yml](examples/github-actions/terraform-plan-review.yml).
- **Atlantis (Zero Fork)**: See [examples/atlantis/repos.yaml](examples/atlantis/repos.yaml) and [examples/atlantis/README.md](examples/atlantis/README.md).

## Documentation

- [Architecture](docs/architecture.md) — Zero-secret-egress pipeline, `bundle.v1.json` contract, and runner integrations.
- [Security & Trust Model](docs/security-model.md) — Fail-closed sensitive masking, inline secret scanning, paranoid mode, and `plan_hash`.

## Planned Licensing Split

- **CLI / Scrubber / Diff Engine (`pkg/*`, `cmd/*`)**: Apache-2.0 (permissive OSS for trust & viral adoption inside CI/Atlantis).
- **Review Server / Hosted SaaS & BYOC UI (Phase 2)**: ELv2 (free to self-host internally, no competing managed SaaS).
