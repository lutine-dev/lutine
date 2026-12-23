# Security & Trust Model

## Core Premise

Terraform and OpenTofu JSON plans (`show -json`) frequently contain **plaintext secrets**—both in attributes marked sensitive and accidentally embedded inside non-sensitive multi-line blobs (job specs, `user_data`, Helm values, KV configs).

Any hosted or shared review UI therefore faces an immediate adoption blocker unless scrubbing happens **locally, deterministically, and verifiably** before any bytes leave the execution environment.

## Trust Boundary

| Boundary | Runs Where | Sees Raw Plan JSON? | Sees Cloud Credentials? |
|---|---|---|---|
| **CLI (`Apache-2.0`)** | User's existing CI / runner | Yes (in memory only) | No (only reads plan file/stdin) |
| **Review Server (`ELv2`)** | Self-hosted BYOC or Hosted SaaS | **Never** | **Never** |

## Scrubbing Invariants (`pkg/scrub`)

1. **Drop high-risk non-diff sections at parse time (`pkg/plan`):**
   - `variables`, `configuration`, `prior_state`, and `planned_values` are not retained in memory for bundle generation. Only `resource_changes`, `output_changes`, and `resource_drift` are processed.
2. **Union sensitivity masking (`before_sensitive ∪ after_sensitive`):**
   - If an attribute or element is marked sensitive on *either* the `before` side or the `after` side, **both** sides are masked. This prevents leaks during provider upgrades or schema migrations where sensitivity flips on or off.
3. **Fail-closed on container shape mismatches:**
   - Terraform's sensitivity metadata can be a bare boolean, a nested map, or a list. If a sensitivity mask has an unexpected type or a slice mask is shorter than the value slice, the scrubber **fails closed** and redacts the affected node rather than passing it through.
4. **Pre-redaction rotation detection (no exported hashes):**
   - Before wiping a sensitive subtree, the scrubber computes `changed = !deepEqual(before, after)` in memory.
   - It emits only `[SENSITIVE]` (unchanged) or `[SENSITIVE:changed]` (rotated).
   - We deliberately **never export unsalted hashes** of sensitive values, preventing offline dictionary/rainbow attacks on short passwords or tokens.
5. **Secondary inline secret scanner:**
   - Scans surviving non-sensitive string attributes for common secret formats (PEM private keys, AWS keys, GitHub tokens, Vault tokens, GCP API keys, Slack tokens, JWTs, and high-entropy `*_PASSWORD` / `*_SECRET` / `*_TOKEN` / `*_API_KEY` assignments).
   - Preserves obvious template references (`${...}`, `{{...}}`, `var.*`, `local.*`) to avoid noisy false positives.
   - Replaces matches inline with `[REDACTED:<rule-id>]` so surrounding diff context remains reviewable.
6. **Paranoid mode (`--paranoid`):**
   - For ultra-regulated environments, replaces every remaining non-sensitive scalar leaf with `[string:<len>]`, `[number]`, or `[bool]`. Zero raw configuration values leave the runner while structural keys, resource actions, and risk findings remain intact.

## Plan Integrity (`plan_hash`)

- Each `bundle.v1.json` carries a deterministic SHA-256 `plan_hash` over its canonical scrubbed diffs, risk findings, and project summaries.
- In Phase 2, PR approvals and compliance audit records bind to `plan_hash`, ensuring the exact diff reviewed by a human matches what was approved (catching plan drift or re-plans between review and apply).

## Non-Goals (Security Scope)

- This tool does **not** isolate `terraform plan` execution credentials from `terraform apply` credentials inside third-party runners. Teams needing runner-level plan/apply IAM isolation must configure separate plan/apply roles in their runner (e.g., GitHub Actions OIDC, Spacelift, Stategraph, or Scalr).
