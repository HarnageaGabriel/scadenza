# Contributing

Thank you for improving scadenza. Contributions must follow [CONVENTIONS.md](CONVENTIONS.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).

## Developer Certificate of Origin

Every commit must include a Developer Certificate of Origin sign-off. Create one with `git commit -s`; the `Signed-off-by` line certifies the contribution under [Developer Certificate of Origin 1.1](https://developercertificate.org/).

Pull requests are checked for a matching sign-off on every commit. If commits
were rewritten, use `git rebase --signoff` before pushing.

## Development

Install the Go version declared by `go.mod`, `golangci-lint`, and `govulncheck`, then run:

```sh
make fmt
make test
make lint
make vuln
make docs-check
make cover-floors
```

`make build` writes the CLI to `bin/scadenza`. Do not include secrets or private/customer data in source, fixtures, logs, or diagnostics.

### End-to-end pins

`.github/workflows/e2e.yml` pins `CERT_MANAGER_VERSION` and `KIND_VERSION`, and the
kind download is verified against the release's `kind-linux-amd64.sha256sum`
asset. To bump them, check the current supported versions on the
[cert-manager releases page](https://cert-manager.io/docs/releases/) and the
[kind quick start](https://kind.sigs.k8s.io/docs/user/quick-start/), update the
version variables and the checked date in their comments, and confirm the kind
release still publishes the `kind-linux-amd64.sha256sum` asset.

## Pull requests

`main` is protected: every change lands through a pull request that is squash
merged, and the required checks must pass on a branch that is up to date with
`main`. The required status checks are:

- `Test (ubuntu-latest)`
- `Test (macos-latest)`
- `Lint and generated files`
- `Vulnerability scan`
- `GoReleaser configuration`
- `Analyze Go` (CodeQL)
- `signoff` (DCO)

The end-to-end job on kind runs on every pull request too; it is not required
because it downloads external artifacts, but a failure must be explained in the
pull request.

Open a draft pull request early. Keep changes focused, link the issue and
describe what you tested.

Work is split into small independent issues called microtasks, each with its
own brief, file list and acceptance commands. Pick an issue labelled
`status:ready`, and see [docs/workflow.md](docs/workflow.md) for the method,
including how pull requests close their issue and how they are merged in order.

## Security

Do not report vulnerabilities in public issues or pull requests. Use private
vulnerability reporting as described in [SECURITY.md](SECURITY.md). Read the
[threat model](docs/threat-model.md) before changing code that handles
credentials, Secrets, TLS probing or network scope. Changes there need extra
care and a test that proves the guarantee still holds.

## Provenance

Do not copy private, employer-owned or customer-owned code, fixtures or
documentation. Build from public documentation and original tests. Claims about
external behavior (CA/Browser Forum rules, certificate authorities,
cert-manager, cloud APIs) cite a public source or are marked `VERIFY:`. Test
fixtures captured from real services must contain no private data.

