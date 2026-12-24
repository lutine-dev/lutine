# Contributing to Lutine

Thanks for your interest in contributing to Lutine.

## License & Developer Certificate of Origin (DCO)

`lutine-dev/lutine` is licensed under the [Apache License 2.0](LICENSE). There is no Contributor License Agreement (CLA).

Instead, every commit must include a **Developer Certificate of Origin (DCO)** `Signed-off-by` line certifying that you have the right to submit the work under Apache-2.0:

```bash
git commit -s -m "fix(scrub): handle quoted password keys"
```

See <https://developercertificate.org/> for the full text of the DCO.

## Development Setup

Requirements: Go 1.26+. The tests for `action.yml` also use Bash, `jq` and `python3`, and skip what is not installed.

```bash
# Run formatting check
gofmt -l .

# Static analysis
go vet ./...

# Unit tests with race detector
go test -race ./...

# Build binary
go build -o ./bin/lutine ./cmd/lutine
```

## Pull Request Guidelines

- Keep PRs focused on a single bug fix or feature.
- Add or update unit tests for every behavioral change — especially for `pkg/scrub`, `pkg/semantic`, `pkg/dedup`, and `pkg/risk`.
- Never commit real Terraform plans, state files, or real credentials in tests or fixtures; use minimal synthetic JSON fixtures.
- Format Go files with `gofmt` before opening a PR.

## Reporting Security Issues

Do not open public issues or pull requests for undisclosed security bugs. See [SECURITY.md](SECURITY.md).
