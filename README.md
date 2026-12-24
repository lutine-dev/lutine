# Lutine

Runner-agnostic OpenTofu and Terraform **plan review & risk CLI** *(early beta, `v0.x`)*.

Lutine turns multi-megabyte Terraform/OpenTofu plans into scrubbed, semantically diffed, cross-project deduplicated pull-request reviews — working alongside **Atlantis, GitHub Actions, Spacelift, Stategraph, or HCP Terraform** with zero runner migration.

The name comes from the Lutine bell at Lloyd's of London, rung in the underwriting room when news arrived of an overdue ship.

## What It Does

1. **Local Secret Firewall (`pkg/scrub`)**:
   - Fail-closed recursive masking across the union of `before_sensitive` and `after_sensitive`.
   - Detects sensitive value rotation in memory *before* wiping values (no secret bytes or hashes leave the runner).
   - Scanner for credentials that Terraform does not mark, in attributes and inside blobs (`jobspec`, `user_data`, Helm values, KV): by name, format, look, encoding and repetition. It is a heuristic; see [what it can't find](docs/security-model.md#limits-of-unmarked-secret-detection).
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
go run ./cmd/lutine render --format json --out bundle.v1.json --repo acme/infra --pr 42 testdata/prod-eu-west-1.json testdata/prod-us-east-1.json
go run ./cmd/lutine push --server https://review.example.com --oidc --repo acme/infra --pr 42 testdata/*.json

# Validate that bundle and render it again without the plans
go run ./cmd/lutine render --bundle bundle.v1.json --format html --out preview.html
```

`render --bundle` takes the repository, pull request, commit and author from the bundle, including for `--github-comment`. The flags that describe raw plans (`--plan`, `--project`, `--repo`, `--pr`, `--commit`, `--author`, `--runner`, `--paranoid`) are rejected. From `--config` it uses only `defaults`, because the risk rules were applied when the bundle was built.

## Integrations & Configuration

- **Custom Rules**: Copy [examples/.lutine.yaml](examples/.lutine.yaml) to `.lutine.yaml` (auto-discovered or passed via `--config`) to customize environment/region matchers and resource risk overrides.
- **GitHub Actions**: Use the composite [action.yml](action.yml) or see [examples/github-actions/terraform-plan-review.yml](examples/github-actions/terraform-plan-review.yml).
- **Atlantis (Zero Fork)**: See [examples/atlantis/README.md](examples/atlantis/README.md), which installs [repos.yaml](examples/atlantis/repos.yaml) and a [comment template](examples/atlantis/lutine.tmpl). This flow renders one project per run, so cross-project grouping and the multi-region rule cannot fire in it.

### GitHub Action inputs

[action.yml](action.yml) describes every input. Two need more explanation. The runner needs `jq` or `python3`.

**`plans`** takes one entry per line:

```yaml
plans: |
  plans/*.json
  eu=eu/plan.json
  us=us/plan.json
  my plans/shared network.json
```

- An entry is a path, a glob, or `name=path`. Use `name=path` when two files would get the same project name, as `eu/plan.json` and `us/plan.json` do. The path in `name=path` may be a glob if it matches exactly one file.
- Spaces in a line belong to the path. A single line that matches no file as a whole is split on spaces, so `plans: "eu.json us.json"` works too.
- An entry that matches nothing fails the step.
- If an entry such as `env=prod/plan.json` exists as a path, it is read as a path. If `prod/plan.json` exists as well, the step fails as ambiguous. Write `./env=prod/plan.json` for the path.

**`github-comment`** decides whether the action posts its sticky comment on the pull request:

| Value | Comment |
| --- | --- |
| `auto` (default) | Posted, unless this run pushed to a review server (`push-url`) that posts its own comment for the review |
| `true` | Always posted, so with such a server the pull request has two comments |
| `false` | Never posted |

Any other value fails the step. The log says why a comment was skipped. A comment that the action posted earlier stays on the pull request and is no longer updated, so delete it once the server has taken over.

### Pinning and verifying

Lutine runs next to your raw plan JSON, so pin it to something that cannot move:

- **GitHub Action:** use the full commit SHA, `uses: lutine-dev/lutine@<sha> # vX.Y.Z`. Pinned this way, the action builds `lutine` from that exact commit. If you also set `version:`, it downloads that release instead and checks it against the release's own `checksums.txt`. That release must be at least as new as the pinned action.
- **Release archives and container image:** releases after `v0.1.0` carry signed build provenance. Verify it with `gh attestation verify <archive> --repo lutine-dev/lutine`, or `gh attestation verify oci://ghcr.io/lutine-dev/lutine:<version> --repo lutine-dev/lutine`.

## Documentation & Community

- [Architecture](docs/architecture.md) — Zero-secret-egress pipeline, `bundle.v1.json` contract, and runner integrations.
- [Security & Trust Model](docs/security-model.md) — Fail-closed sensitive masking, inline secret scanning, paranoid mode, and `plan_hash`.
- [Security Policy](SECURITY.md) — How to report vulnerabilities privately.
- [Contributing](CONTRIBUTING.md) — Local development, testing, and DCO sign-off.

## License

This CLI (`lutine-dev/lutine`) is licensed under the [Apache License 2.0](LICENSE).

The companion review server (`lutine-dev/server`, in development) is distributed separately under Elastic License 2.0 (source-available, free to self-host internally).
