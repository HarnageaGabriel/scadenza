# Install and verify scadenza

Install from source with Go, at the 0.3.1 tag or the newest published release:

```sh
go install github.com/HarnageaGabriel/scadenza/cmd/scadenza@v0.3.1
go install github.com/HarnageaGabriel/scadenza/cmd/scadenza@latest
```

`go install` builds from source with your own toolchain and verifies modules
against the Go checksum database. Pin a version such as `@v0.3.1` or a commit
in anything you automate.

## Release archives (from 0.1.0)

Each release contains an archive per platform, `checksums.txt`, its signature
bundle `checksums.txt.bundle`, an SBOM per archive, and a build provenance
attestation. Releases start as drafts and are published only after review
([runbook](release.md)).

The example uses version `v0.3.1` on Linux amd64. Change both variables for
another release or platform.

```bash
set -euo pipefail

version=v0.3.1
archive=scadenza_0.3.1_linux_amd64.tar.gz
base=https://github.com/HarnageaGabriel/scadenza/releases/download/$version
curl -fLO "$base/$archive"
curl -fLO "$base/checksums.txt"
curl -fLO "$base/checksums.txt.bundle"

# 1. The checksums file was signed by this repository's release workflow.
cosign verify-blob \
  --bundle checksums.txt.bundle \
  --certificate-identity "https://github.com/HarnageaGabriel/scadenza/.github/workflows/release.yml@refs/tags/$version" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt

# 2. The archive matches the signed checksums.
sha256sum --check --ignore-missing checksums.txt

# 3. The archive was built by GitHub Actions from this repository.
gh attestation verify "$archive" --repo HarnageaGabriel/scadenza
```

### One-command verification

`scripts/verify-release.sh` runs every check above in one command:

```bash
scripts/verify-release.sh v0.3.1
```

It downloads the assets, verifies the cosign bundle, the checksum, the SBOM and
the build provenance, and runs [`scadenza version`](cli/version.md) when the
archive matches this machine. Draft releases are not reachable over plain
HTTPS, so verify one with `gh` before publishing it:

```bash
scripts/verify-release.sh v0.3.1 --gh-download
```

The script needs `curl`, `sha256sum` (or `shasum -a 256`), `cosign`, `jq` and
`gh`, and prints `PASS` or `FAIL` for each step. Run
`scripts/verify-release.sh self-test` to check its argument handling without
network access.

The exact file names, the certificate identity and the bundle format were
confirmed against a real release run on 2026-10-20, which used a test tag.
Re-check them against each draft release before you publish it.

## Windows (Scoop)

Scoop installs a release without a bucket repository, because the manifest ships
as a release asset:

```powershell
scoop install https://github.com/HarnageaGabriel/scadenza/releases/download/v0.3.1/scadenza.json
```

For the newest published release use
`https://github.com/HarnageaGabriel/scadenza/releases/latest/download/scadenza.json`.
The manifest is not listed in `checksums.txt`; it pins the SHA-256 of the zip it
installs.

Never run a binary whose signature or checksum does not verify.
