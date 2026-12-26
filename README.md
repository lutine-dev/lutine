# Lutine

Runner-agnostic OpenTofu and Terraform **plan review & risk CLI** *(early beta, `v0.x`)*.

Lutine turns multi-megabyte Terraform/OpenTofu plans into scrubbed, semantically diffed, cross-project deduplicated pull-request reviews — working alongside **Atlantis, GitHub Actions, Spacelift, Stategraph, or HCP Terraform** with zero runner migration.

The name comes from the Lutine bell at Lloyd's of London, rung in the underwriting room when news arrived of an overdue ship.

## Example

A pull request raises a connection pool limit, adds an IAM permission and rotates a webhook token, in three production regions. The names and secrets are made up, but both outputs are real.

**Before:** `terraform plan` prints about 70 lines per region. They include the whole config file, with the database password in plain text.

<details>
<summary>Show the plan for one of the three regions</summary>

```text
  # aws_iam_policy.reader will be updated in-place
  ~ resource "aws_iam_policy" "reader" {
        id               = "arn:aws:iam::123456789012:policy/eu-west-1-reader"
        name             = "eu-west-1-reader"
      ~ policy           = jsonencode(
          ~ {
              ~ Statement = [
                  ~ {
                      ~ Action   = [
                            "s3:GetObject",
                          + "s3:ListBucket",
                        ]
                        # (2 unchanged attributes hidden)
                    },
                ]
                # (1 unchanged attribute hidden)
            }
        )
        tags             = {}
        # (7 unchanged attributes hidden)
    }

  # consul_key_prefix.checkout will be updated in-place
  ~ resource "consul_key_prefix" "checkout" {
        id          = "eu-west-1/checkout/"
      ~ subkeys     = {
          ~ "config.yaml" = <<-EOT
                server:
                  port: 8080
                  region: eu-west-1
                  read_timeout: 15s
                  write_timeout: 15s
                  shutdown_grace: 30s
                logging:
                  level: info
                  format: json
                cache:
                  host: redis.eu-west-1.acme.internal
                  port: 6379
                  ttl: 300s
                queue:
                  url: https://sqs.eu-west-1.amazonaws.com/123456789012/checkout
                  batch_size: 10
                  visibility_timeout: 60s
                database:
                  host: checkout-db.eu-west-1.acme.internal
                  port: 5432
                  user: checkout
                  password: vK7mQ2xTr9LpZ4wd
              -   pool_size: 20
              +   pool_size: 80
                  ssl_mode: verify-full
                features:
                  express_checkout: true
                  gift_cards: true
                  saved_carts: false
                tracing:
                  endpoint: http://otel.eu-west-1.acme.internal:4317
                  sample_rate: 0.05
            EOT
        }
        # (2 unchanged attributes hidden)
    }

  # vault_generic_secret.webhook will be updated in-place
  ~ resource "vault_generic_secret" "webhook" {
      ~ data_json           = (sensitive value)
        id                  = "secret/eu-west-1/webhook"
        # (4 unchanged attributes hidden)
    }

Plan: 0 to add, 3 to change, 0 to destroy.
```

</details>

**After:** Lutine writes one review for all three regions. Open the last change to see the line that changed, with the password redacted.

> ### 🟠 Plan Review — `HIGH` risk
>
> | Projects Changed | Add | Change | Replace | Destroy | Sensitive Changes | Redactions |
> |---:|---:|---:|---:|---:|---:|---:|
> | 3 / 3 | +0 | ~9 | ±0 | -0 | 3 | 6 |
>
> Plan hash: `02b0d4b454e8` · Compressed 32.2 KB → 6.0 KB (81% smaller)
>
> #### Risk Findings
> - 🟠 **`multi-region-prod-change`**: Modifies `aws_iam_policy` across 3 production regions simultaneously (`ap-southeast-1`, `eu-west-1`, `us-east-1`)
> - 🟠 **`multi-region-prod-change`**: Modifies `consul_key_prefix` across 3 production regions simultaneously (`ap-southeast-1`, `eu-west-1`, `us-east-1`)
> - 🟠 **`multi-region-prod-change`**: Modifies `vault_generic_secret` across 3 production regions simultaneously (`ap-southeast-1`, `eu-west-1`, `us-east-1`)
> - 🟠 **`security-boundary-change`**: 3 IAM/policy/network boundary resource(s) modified
>
> #### Grouped Changes (3 unique diff group(s))
>
> <details open>
> <summary>🟠 <b>1. <code>aws_iam_policy</code> (update)</b> — 3 resource(s)</summary>
>
> Risk: security/access boundary change on `aws_iam_policy`
>
> **Affected targets:** `prod-ap-southeast-1:aws_iam_policy.reader`, `prod-eu-west-1:aws_iam_policy.reader`, `prod-us-east-1:aws_iam_policy.reader`
>
> `policy` _(json: +2/-1 of 1 lines)_
> ```diff
> @@ -2,7 +2,8 @@
>    "Statement": [
>      {
>        "Action": [
> -        "s3:GetObject"
> +        "s3:GetObject",
> +        "s3:ListBucket"
>        ],
>        "Effect": "Allow",
>        "Resource": "arn:aws:s3:::acme-artifacts/*"
> ```
>
> </details>
>
> <details>
> <summary>🟡 <b>2. <code>vault_generic_secret</code> (update)</b> — 3 resource(s)</summary>
>
> Risk: sensitive attribute changed
>
> **Affected targets:** `prod-ap-southeast-1:vault_generic_secret.webhook`, `prod-eu-west-1:vault_generic_secret.webhook`, `prod-us-east-1:vault_generic_secret.webhook`
>
> - `data_json`: `[SENSITIVE]` → `[SENSITIVE:changed]`
>
> </details>
>
> <details>
> <summary>🟢 <b>3. <code>consul_key_prefix</code> (update)</b> — 3 resource(s) <i>(parameterized)</i></summary>
>
> **Affected targets:** `prod-ap-southeast-1:consul_key_prefix.checkout`, `prod-eu-west-1:consul_key_prefix.checkout`, `prod-us-east-1:consul_key_prefix.checkout`
>
> `subkeys.config.yaml` _(yaml: +1/-1 of 31 lines)_
> ```diff
> @@ -5,7 +5,7 @@
>  database:
>    host: checkout-db.<REGION>.acme.internal
>    password: '[REDACTED:secret-key]'
> -  pool_size: 20
> +  pool_size: 80
>    port: 5432
>    ssl_mode: verify-full
>    user: checkout
> ```
>
> </details>

### Try it on your own plan

```bash
terraform show -json plan.tfplan | docker run --rm -i --network=none ghcr.io/lutine-dev/lutine render --format html > review.html
```

Then open `review.html` in a browser. `--network=none` cuts the container off from the network, so nothing in your plan can leave your machine. With OpenTofu, use `tofu show`.

To install the CLI locally on macOS or Linux via Homebrew:

```bash
brew install lutine-dev/tap/lutine
```

You can also download a binary from [Releases](https://github.com/lutine-dev/lutine/releases).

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
   - Computed attributes such as versions and IDs do not keep changes apart: if the old value of a `(known after apply)` attribute (or a provider-generated ID/metadata attribute on delete/forget) is not the same everywhere, the group shows `(differs by target)`.
   - Leaves out drift that only turns `null` into an empty map or list.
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

- **Custom Rules & Region Mapping**: Copy [examples/.lutine.yaml](examples/.lutine.yaml) to `.lutine.yaml` (auto-discovered or passed via `--config`) to customize environment/region matchers and resource risk overrides. If your project names use Azure regions (such as `eastus` / `westeurope`) or custom naming, pass `--region` / `--env` or configure `regions.overrides` and `environments` in `.lutine.yaml` so multi-region production rollout checks fire accurately.
- **Risk Gates (`--fail-on` vs. Server Check Runs)**: `--fail-on <level>` evaluates only the plan(s) passed to that single CLI invocation. With `lutine push --aggregate`, each upload only scores one project, so two locally `medium` projects can combine into a `critical` multi-region PR review on the server. On GitHub, the server's `Lutine plan review` Check Run finishes `neutral` (non-blocking) for `high`, `critical`, or incomplete reviews; use `Lutine plan approval` and `lutine verify` to gate merges and applies.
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
| `auto` (default) | Posted, unless this run pushed to a review server (`push-url`) that confirms `reports_to_github: true` |
| `true` | Always posted, so with such a server the pull request has two comments |
| `false` | Never posted (recommended with `push-url` when you want only the review server to post comments, even if the server's GitHub check times out) |

Any other value fails the step. The log says why a comment was skipped. Note that the Action still writes Markdown output to `$GITHUB_STEP_SUMMARY` and stdout unless `format` is changed. A comment that the action posted earlier stays on the pull request and is no longer updated, so delete it once the server has taken over.

### Pinning and verifying

Lutine runs next to your raw plan JSON, so pin it to something that cannot move:

- **GitHub Action:** use the full commit SHA, `uses: lutine-dev/lutine@<sha> # vX.Y.Z`. Pinned this way, the action builds `lutine` from that exact commit and ignores any preinstalled `lutine` binary on `PATH`. If you also set `version:` (or pin a semver tag `@vX.Y.Z`), it downloads that release instead and verifies it against the release's `checksums.txt` (reusing a preinstalled `lutine` on `PATH` only if its version matches exactly). That release must be at least as new as the pinned action.
- **Release archives and container image:** releases after `v0.1.0` carry signed build provenance. Verify it with `gh attestation verify <archive> --repo lutine-dev/lutine`, or `gh attestation verify oci://ghcr.io/lutine-dev/lutine:<version> --repo lutine-dev/lutine`.

## Documentation & Community

- [Architecture](docs/architecture.md) — Zero-secret-egress pipeline, `bundle.v1.json` contract, and runner integrations.
- [Security & Trust Model](docs/security-model.md) — Fail-closed sensitive masking, inline secret scanning, paranoid mode, and `plan_hash`.
- [Security Policy](SECURITY.md) — How to report vulnerabilities privately.
- [Contributing](CONTRIBUTING.md) — Local development, testing, and DCO sign-off.

## License

This CLI (`lutine-dev/lutine`) is licensed under the [Apache License 2.0](LICENSE).

The companion review server (`lutine-dev/server`) is distributed separately under a commercial license for self-hosted (BYOC) deployments (free for up to 3 active human PR authors, with a 30-day evaluation for larger teams; a hosted version is planned).
