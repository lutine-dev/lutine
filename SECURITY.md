# Security Policy

## Scope & Trust Boundary

Lutine is designed around a local trust boundary: raw OpenTofu and Terraform plan JSON is processed and scrubbed inside your CI runner before anything is printed or uploaded.

Because secret redaction is a core guarantee of this project, we treat the following as high-priority security issues:

- Sensitive attributes (`before_sensitive` / `after_sensitive`) leaking into Markdown, HTML, JSON bundle, or `scrub` output.
- Bypasses of `--paranoid` leaf redaction.
- Bypasses of `--fail-on` risk gating or unintended acceptance of invalid/errored plan inputs.
- Injection issues in rendered Markdown comments, HTML previews, or GitHub Actions workflow outputs.
- Mishandling of OIDC or GitHub tokens in `lutine push` or `--github-comment`.

For details on what the local scrubber guarantees and its current limitations on unmarked secrets, see [docs/security-model.md](docs/security-model.md).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Use GitHub's **Private Vulnerability Reporting** on this repository (`Security` -> `Advisories` -> `Report a vulnerability`).

Include, where possible:
- A minimal, sanitized reproduction plan JSON (use synthetic secrets, never real credentials).
- The exact `lutine` command, flags, `.lutine.yaml` config, and version (`lutine version`).
- Expected vs. actual output.

## Response

- We aim to acknowledge reports within 48 hours and provide an initial assessment within 5 business days.
- Once a fix is verified, we will coordinate disclosure and credit the reporter (unless anonymity is requested).

## Supported Versions

Lutine is currently in early beta (`v0.x`). Security fixes are applied to `main` and the latest release tag.
