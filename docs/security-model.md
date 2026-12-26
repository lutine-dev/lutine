# Security & Trust Model

## Core Premise

Terraform and OpenTofu JSON plans (`show -json`) frequently contain **plaintext secrets**—both in attributes marked sensitive and accidentally embedded inside non-sensitive multi-line blobs (job specs, `user_data`, Helm values, KV configs).

Any hosted or shared review UI therefore faces an immediate adoption blocker unless scrubbing happens **locally, deterministically, and verifiably** before any bytes leave the execution environment.

## Trust Boundary

| Boundary | Runs Where | Sees Raw Plan JSON? | Sees Cloud Credentials? |
|---|---|---|---|
| **CLI (`Apache-2.0`)** | User's existing CI / runner | Yes (in memory only) | No (only reads plan file/stdin) |
| **Review Server (Commercial)** | Self-hosted BYOC or Hosted SaaS | **Never** | **Never** |

## Scrubbing Invariants (`pkg/scrub`)

1. **Drop high-risk non-diff sections at parse time (`pkg/plan`):**
   - `variables`, `configuration`, `prior_state`, and `planned_values` are not retained in memory for bundle generation. Only `resource_changes`, `output_changes`, and `resource_drift` are processed.
2. **Union sensitivity masking (`before_sensitive ∪ after_sensitive`):**
   - If an attribute or element is marked sensitive on *either* the `before` side or the `after` side, **both** sides are masked. This prevents leaks during provider upgrades or schema migrations where sensitivity flips on or off.
   - Terraform marks list elements by index. An element that holds the same value as a sensitive one at another index of the same list is masked too, so a secret that moves within a list stays hidden when only one side marks it.
   - The same goes for map keys. A value that changed, and that equals a sensitive one on the other side at the same nesting depth, is masked too, so a secret whose key was renamed (`{a = s}` → `{b = s}`) stays hidden when only one side marks it.
3. **Fail-closed on container shape mismatches:**
   - Terraform's sensitivity metadata can be a bare boolean, a nested map, or a list. If a sensitivity mask has an unexpected type or a slice mask is shorter than the value slice, the scrubber **fails closed** and redacts the affected node rather than passing it through.
4. **Pre-redaction rotation detection (no exported hashes):**
   - Before wiping a sensitive subtree, the scrubber computes `changed = !deepEqual(before, after)` in memory.
   - It emits only `[SENSITIVE]` (unchanged) or `[SENSITIVE:changed]` (rotated).
   - List elements are compared with the element at the same index. The diff therefore never matches an element containing a marker or paranoid placeholder with one at another index, even if they look identical: removing an earlier element of such a list is shown as a change to each later index rather than risk hiding a rotated secret.
   - A sensitive value that becomes `(known after apply)` cannot be compared and is reported as a sensitive change.
   - We deliberately **never export unsalted hashes** of sensitive values, preventing offline dictionary/rainbow attacks on short passwords or tokens.
5. **Scanner for secrets that Terraform does not mark:**
   - Works in layers, so that a secret whose format is not known can still be found by another one: names, the formats of text and commands, what a value looks like, its encoding, and whether it is a secret elsewhere in the plan.
   - By look, whatever the text around it is: tokens with the prefix of a vendor (about 40 of them), webhook addresses, signed URLs, tokens used as the user of a URL, password hashes, and strings that look random, from 20 characters, or from 16 if a name such as `key` or `auth` stands before them. Randomness is measured with a table of how often pairs of letters follow each other in names and code. Hashes of files and commits, IDs, ARNs, UUIDs, public keys and certificates stay.
   - By encoding: base64 (also over several lines), gzip and percent-encoded `data:` URLs are decoded, up to three levels, and redacted whole if there is a secret inside.
   - By repetition: a secret that was found or marked in one place is redacted in all of the plan, also when it is escaped, URL-encoded or in base64. Values that are too common to tell apart, such as `postgres`, are left out.
   - By distance: a word with the mix of characters of a password is redacted if its line names a secret and gives it no harmless name of its own.
   - These also cover text that is no value: the keys of maps, `for_each` keys in addresses, module addresses, output names and the paths in the scrub report. A secret there gets a number (`[REDACTED:github-token-1]`), so that two keys stay two keys.
   - Applies key-aware redaction to structured attributes (nested maps, root outputs) and decoded JSON/YAML string blobs when keys match common credential names (`password`, `passwd`, `passphrase`, `*_secret`, `*_token`, `api_key`, `private_key`, `credentials`, etc.), whether the value is a string or a number. The name may also stand in a field next to the value (`{ name = "DB_PASSWORD", value = "..." }`, `ParameterKey`/`ParameterValue`) or belong to the object around it (`"adminPassword": {"value": "..."}`), also in templates, HCL and scripts. The scanner avoids common non-secret metadata suffixes (`*_arn`, `*_id`, `*_name`, `*_ttl`, `*_length`, `*_policy`, `public_key`).
   - Scans surviving non-sensitive string attributes for common secret formats (PEM private keys, AWS keys, GitHub tokens, Vault tokens, GCP API keys, Slack tokens, JWTs), connection-string credentials (`scheme://user:password@host`), HTTP `Authorization` headers, and quoted/escaped/unquoted inline secret assignments (`API_TOKEN=...`, `"password": "..."`, `password => '...'`, `**Password**: ...`, `Pwd=...;`).
   - If only the `before` or only the `after` side of such a field is named like a secret, as when a list element moves to another index, the other side is redacted only if it holds the same value.
   - Redacts every element of a list with such a name (`password = ["..."]`), including plural names (`db_passwords`, `api_keys`, `client_secrets`) and lists in HCL, templates and scripts. A list called `secrets` or `image_pull_secrets` stays, because it mostly holds the names of secrets.
   - Redacts every value of a map with a plural name (`passwords = { admin = "..." }`, `secrets = { ... }`), except for fields that describe the secrets, such as `type` and `ttl`. Maps inside a map of passwords are redacted as well (`passwords = { prod = { admin = "..." } }`), unless they have a field for the secret. The fields of objects in other such maps are scanned by their own names. In a Kubernetes manifest of kind `Secret` it redacts all of `data` and `stringData`.
   - Redacts secrets in the arguments of commands, in scripts as well as in lists such as `["--password", "..."]`: the value after an option with the name of a secret (`--password ...`, `--api-key ...`, `--requirepass ...`), and after the short options of common commands (`curl -u user:...`, `sshpass -p ...`, `mysql -p...`, `docker login -p ...`, `redis-cli -a ...`, `mongosh -p ...`, `ldapsearch -w ...`). Other short options stay, because `-p` is a port or a path for most commands.
   - Puts a command together if its parts stand in several fields, as in a container or a Nomad task (`command: ["curl"]`, `args: ["-u", "user:..."]`, or `entryPoint` and `command`). Without a command, it is taken from the name of the image (`image: curlimages/curl`). For other images, `args` are only scanned for options with the name of a secret.
   - Finds secrets by their place where no `=` or `:` stands before them: `echo ... | docker login --password-stdin`, `chpasswd`, `htpasswd -b`, `--name /db/password --value ...`, XML elements, `IDENTIFIED BY '...'`, `requirepass ...`, tables in Markdown and CSV, defaults in templates and code (`getenv("DB_PASSWORD", "...")`), and similar.
   - Takes the name of a resource for the name of its value: `random_string.db_password` has its `result` redacted, and `terraform_data.db_password` its `input` and `output`.
   - Redacts the whole body of YAML block text (`password: |`) in files that cannot be decoded as YAML, such as Helm templates.
   - Looks for the value behind closing HTML tags (`<b>Password:</b> ...`) and in the whole body of a heredoc (`password = <<EOF`, `password=$(cat <<EOF`) and in brackets (`Pwd={...}`). Prose in those places is redacted too, as it is after a plain `Password:`.
   - Treats punctuation inside an unquoted value or `Authorization` header as part of it, so `password=s3cr3t#tail` and `password=s3cr3t,tail` are redacted whole. The value ends early only where the text around it clearly continues: closing punctuation before a space, `&`, `;` or `,` before another `name=value` pair, the next element of a list, and `<` before an HTML tag.
   - Preserves obvious template references (`${...}`, `{{...}}`, `var.*`, `local.*`, `$ENV_VAR`, `$(...)`), `<token>`-style placeholders and addresses of secrets stored elsewhere (AWS ARNs, `vault:path/to/secret#key`, `sm://`, `op://`, `ref+...`, Azure Key Vault, `/run/secrets/...`), names of secrets (`existingSecret`, `secret_key_ref`, `!Ref DBPassword`) and code that reads one (`os.environ[...]`, `random_password.db.result`) to avoid noisy false positives, but only when they make up the whole value: `${var.prefix}hunter2`, `<s3cr3t!` and `vault:hunter2` are redacted.
   - Replaces matches inline with `[REDACTED:<rule-id>]` (and `[REDACTED:<rule-id>:changed]` on rotation) so surrounding diff context remains reviewable. In a decoded JSON or YAML string, a secret that moved within a list is compared with the old value under the same name. If that name had several values, it counts as changed. In other text, secrets are compared by the name before them.
   - Changes only the secrets in a YAML string. Its comments, tags, number formats and line endings stay, so that a change next to a secret still shows.
6. **Paranoid mode (`--paranoid`):**
   - For ultra-regulated environments, replaces every remaining non-sensitive scalar leaf with `[string:<len>]`, `[number]`, or `[bool]`. Zero raw configuration values leave the runner while structural keys, resource actions, and risk findings remain intact.

## Limits of Unmarked Secret Detection

What Terraform or OpenTofu marks as sensitive is always masked, and `--paranoid` replaces every remaining value. The scanner for everything else is a **heuristic**. It finds most secrets, but no list of rules finds all of them, and it can't replace the marks.

It is tested against about 600 cases (`pkg/scrub/testdata/cases.jsonl`). On 125 of them, which were written separately and not looked at until the scanner was done, it got 110 right at first. Nearly all of the misses were passwords in the notation of one particular tool. These stay hard or impossible to find:

- A password without a name, in words or in lower case (`note = "correct horse"`, `description = "it is summer2024"`). Nothing tells it from other text.
- A short password in the notation of a tool that the scanner does not know, if nothing on the line names a secret.
- A secret under a misleading name (`build_id = "hunter2"`), or a random hexadecimal string without a name. Most of those are hashes.
- A secret that is split into parts, encrypted, or encoded in another way than base64, gzip and URL encoding.

The other side of this is that some harmless values are redacted, such as the first word after `Password:` in a sentence, or the ID of a service token. The change still shows.

- **Recommendations:**
  1. Mark secret variables, outputs, and provider attributes `sensitive = true` in Terraform/OpenTofu so union sensitivity masking applies deterministically.
  2. Keep external publishing (`--github-comment`, `lutine push`, workflow artifact uploads) explicitly opt-in and review local output before enabling it on sensitive repos.
  3. Use `--paranoid` whenever raw non-sensitive configuration values cannot leave the runner boundary.

## Matrix CI & Artifact Upload Boundary (`scrubbed-plan.v1`)

In multi-region or multi-workspace CI pipelines (such as GitHub Actions matrix jobs), **never upload raw `tofu show -json` / `terraform show -json` output as a workflow artifact** — raw plan JSON contains `prior_state`, `variables`, and plaintext sensitive values, and repository readers can download workflow artifacts.

Instead, choose one of two safe patterns:
1. **Scrubbed-intermediate fan-in (recommended for matrix jobs):** Pipe `tofu show -json plan.tfplan` directly into `lutine scrub --project <name> --out <name>.scrubbed.json` on each worker (adding `--paranoid` where zero raw values may leave the worker), remove `plan.tfplan`, upload only the `scrubbed-plan.v1` artifact, and combine all `*.scrubbed.json` files in the central review job (`lutine render` / `lutine push`). Combining `scrubbed-plan.v1` artifacts preserves rotation signals, scrub counts/findings, raw byte metrics, project identity, `plan_hash`, and multi-region risk findings.
2. **Single-runner review:** Run planning and `lutine render` on the same runner with no intermediate artifact upload.

## Configuration Trust Boundary (`.lutine.yaml`)

When `--config` is omitted, Lutine auto-discovers `.lutine.yaml` from the current working directory. In pull-request CI pipelines, the working directory usually contains the untrusted PR head checkout, which means a pull request could edit `.lutine.yaml` to weaken `defaults.fail_on`, add permissive `risk.overrides`, or alter `environments` so `multi-region-prod-change` no longer fires.

To protect the risk gate against self-weakening pull requests:

1. **Load config from a trusted ref:** In CI, read `.lutine.yaml` from the base/default branch (for example `git show "origin/${GITHUB_BASE_REF}:.lutine.yaml" > "${RUNNER_TEMP}/lutine.yaml"` and pass `--config "${RUNNER_TEMP}/lutine.yaml"`) or from a separate central policy repository rather than from the PR head tree.
2. **Require code-owner review:** Add `.lutine.yaml` and `.github/workflows/**` to `CODEOWNERS` and enforce required code-owner approvals on the protected default branch.
3. **Pin `--fail-on` in the workflow:** Pass an explicit `--fail-on <level>` (or `fail-on:` input in `action.yml`) in the protected CI workflow so changes to `defaults.fail_on` cannot relax the exit gate. Pass `--fail-on none` or `--fail-on off` only when intentionally disabling the gate for a specific non-gating command.
4. **Fail-closed schema decoding:** Lutine decodes `.lutine.yaml` strictly (`KnownFields(true)`), rejecting misspelled or unknown keys (such as `defaults.fail-on`, `default:`, or `risk.override:`) with exit code `1` rather than silently ignoring them.

## Plan Integrity (`plan_hash` vs. `plan_digest`) & Prebuilt Bundles

- **`plan_hash` (canonical scrubbed review identifier):** Each `bundle.v1.json` carries a deterministic SHA-256 `plan_hash` over its canonical scrubbed diffs, drift, output changes, risk findings, paranoid mode flag, and canonical project summaries—excluding transport metrics (`raw_bytes`, `compact_bytes`, `plan_digest`), timestamps, and VCS context. Formatting/whitespace changes to the raw JSON input do not alter `plan_hash`.
- **`plan_digest` (opt-in keyed per-project raw input identity):** `plan_digest` is **omitted by default** from both `scrubbed-plan.v1` artifacts and `bundle.v1.json`. Publishing an unsalted SHA-256 of the raw plan JSON would allow anyone who knows the rest of a plan to confirm a guess at a short secret offline. Teams that want to bind approval to exact raw plan bytes can opt in to a keyed HMAC-SHA256 digest (`hmac-sha256:...`) by providing a secret key of at least 16 bytes (128 bits) via `--plan-digest-key-file <path>` (a single trailing `\r\n` or `\n` is stripped) or the `LUTINE_PLAN_DIGEST_KEY` environment variable (empty string treated as unset; never pass keys as raw CLI flags). Keep this key strictly on the CI runner (never send it to the review server or PR comments). When `lutine scrub` emits a keyed `plan_digest`, `lutine render` / `lutine push` preserve it through `scrubbed-plan.v1` fan-in without needing the key on the combining job. Validation accepts both `hmac-sha256:<64 hex>` and legacy `sha256:<64 hex>` for backward compatibility with older artifacts.
- **Prebuilt bundle uploads (`lutine push --bundle`):** Before uploading a prebuilt `bundle.v1.json`, Lutine validates `schema_version`, recomputes and checks `plan_hash`, verifies summary counts against both the projects and the members of `diff_groups` and `drift_groups`, checks `plan_digest` formatting (`hmac-sha256:...` or legacy `sha256:...`), confirms that `summary.max_risk` matches the highest severity across `diff_groups` and `risk_findings`, and rejects incompatible raw-plan flags (`--plan`, `--project`, `--repo`, `--pr`, `--commit`, `--author`, `--runner`, `--paranoid`, `--plan-digest-key-file`, or positional plan files). Because a prebuilt bundle bypasses the local scrubber, **only pass trusted bundles produced by a local `lutine render` run in the same pipeline**—never pass an untrusted PR-supplied `bundle.v1.json`.

## Non-Goals (Security Scope)

- This tool does **not** isolate `terraform plan` execution credentials from `terraform apply` credentials inside third-party runners. Teams needing runner-level plan/apply IAM isolation must configure separate plan/apply roles in their runner (e.g., GitHub Actions OIDC, Spacelift, Stategraph, or Scalr).
