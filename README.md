# Lutine

Runner-agnostic OpenTofu and Terraform **plan review & risk CLI** *(early beta, `v0.x`)*.

Lutine turns multi-megabyte Terraform/OpenTofu plans into scrubbed, semantically diffed, cross-project deduplicated pull-request reviews — working alongside **Atlantis, GitHub Actions, Spacelift, Stategraph, or HCP Terraform** with zero runner migration.

The name comes from the Lutine bell at Lloyd's of London, rung in the underwriting room when news arrived of an overdue ship.

## What It Does

1. **Local Secret Firewall (`pkg/scrub`)**:
   - Fail-closed recursive masking across the union of `before_sensitive` and `after_sensitive`.
   - Detects sensitive value rotation in memory *before* wiping values (no secret bytes or hashes leave the runner).
   - Secondary regex + entropy scanner for hardcoded credentials inside non-sensitive blobs (`jobspec`, `user_data`, KV).
   - Optional `--paranoid` mode replacing all remaining leaf values with type/length placeholders.
2. **Semantic Embedded-Blob Differ (`pkg/semantic`)**:
   - Auto-detects **JSON** (IAM, Grafana, Tailscale), **HCL** (Nomad jobspecs, with enclosing block path headers), and **YAML** (Helm, Kubernetes, cloud-init).
   - Canonicalizes key order and formatting before diffing so formatting-only churn disappears.
3. **Cross-Project / Multi-Region Deduplication (`pkg/dedup`)**:
   - Normalizes region/project tokens and collapses identical changes across N workspaces into one reviewable `DiffGroup`.
4. **Deterministic Risk Classification (`pkg/risk`)**:
   - Flags stateful destroys/replaces, IAM/Vault/firewall boundary edits, in-place workload restarts, and simultaneous multi-region production rollouts.
   - Supports CI exit gating via `--fail-on <low|medium|high|critical>` and emits a deterministic `plan_hash` inside `bundle.v1.json`.
5. **Renderers (`pkg/render`)**:
   - Budget-capped (`<55 KB`) Markdown for single-comment GitHub PRs (with `--atlantis-markers`).
   - Zero-dependency interactive single-file HTML preview (`--format html`).

## Quick Start

```bash
go test -race ./...

# Render Markdown PR review across multiple regional plans
go run ./cmd/lutine render --repo acme/infra --pr 42 testdata/prod-eu-west-1.json testdata/prod-us-east-1.json

# Post/update a single sticky GitHub PR comment and fail CI on high/critical risk
go run ./cmd/lutine render --github-comment --repo acme/infra --pr 42 --fail-on high testdata/*.json

# Generate self-contained interactive HTML preview
go run ./cmd/lutine render --format html --out preview.html --repo acme/infra --pr 42 testdata/prod-eu-west-1.json testdata/prod-us-east-1.json

# Emit scrubbed bundle.v1.json (or push directly to a companion Lutine review server)
go run ./cmd/lutine render --format json testdata/prod-eu-west-1.json testdata/prod-us-east-1.json
go run ./cmd/lutine push --server https://review.example.com --oidc --repo acme/infra --pr 42 testdata/*.json
```

## Integrations & Configuration

- **Custom Rules**: Copy [examples/.lutine.yaml](examples/.lutine.yaml) to `.lutine.yaml` (auto-discovered or passed via `--config`) to customize environment/region matchers and resource risk overrides.
- **GitHub Actions**: Use the composite [action.yml](action.yml) or see [examples/github-actions/terraform-plan-review.yml](examples/github-actions/terraform-plan-review.yml).
- **Atlantis (Zero Fork)**: See [examples/atlantis/repos.yaml](examples/atlantis/repos.yaml) and [examples/atlantis/README.md](examples/atlantis/README.md).

### Pinning and verifying

Lutine runs next to your raw plan JSON, so pin it to something that cannot move:

- **GitHub Action:** use the full commit SHA, `uses: lutine-dev/lutine@<sha> # vX.Y.Z`. Pinned this way, the action builds `lutine` from that exact commit. If you also set `version:`, it downloads that release instead and checks it against the release's own `checksums.txt`.
- **Release archives and container image:** releases after `v0.1.0` carry signed build provenance. Verify it with `gh attestation verify <archive> --repo lutine-dev/lutine`, or `gh attestation verify oci://ghcr.io/lutine-dev/lutine:<version> --repo lutine-dev/lutine`.

## Documentation & Community

- [Architecture](docs/architecture.md) — Zero-secret-egress pipeline, `bundle.v1.json` contract, and runner integrations.
- [Security & Trust Model](docs/security-model.md) — Fail-closed sensitive masking, inline secret scanning, paranoid mode, and `plan_hash`.
- [Security Policy](SECURITY.md) — How to report vulnerabilities privately.
- [Contributing](CONTRIBUTING.md) — Local development, testing, and DCO sign-off.

## License

This CLI (`lutine-dev/lutine`) is licensed under the [Apache License 2.0](LICENSE).

The companion review server (`lutine-dev/server`, in development) is distributed separately under Elastic License 2.0 (source-available, free to self-host internally).
