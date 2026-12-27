# GitHub Actions

The composite action at the repository root (`action.yml`) runs
`scadenza scan` and exits with scadenza's exit code, so selected findings fail
the job. It needs a **Linux runner** (the build and scan steps use bash) and is
not published to the GitHub Marketplace.

The action builds scadenza from its own checkout with the Go toolchain pinned in
`go.mod`, so `HarnageaGabriel/scadenza@v0.3.0` runs the tagged 0.3.0 source.
Pin by full commit SHA in real workflows, because a tag can move and a branch
always does:

```yaml
name: certificate-scan
on:
  schedule:
    - cron: "17 2 * * 1"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: HarnageaGabriel/scadenza@<commit-sha>
        with:
          domains: |
            example.com
          config: scadenza.yaml
          output: scadenza.json
        env:
          SCADENZA_CERTSPOTTER_KEY: ${{ secrets.SCADENZA_CERTSPOTTER_KEY }}  # optional
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        if: always()
        with: {name: scadenza-results, path: scadenza.json, if-no-files-found: ignore}
```

Replace the commit with the `main` commit you want to trust, and move it
forward deliberately. The checkout is yours: the action builds from its own
checkout, but `config` paths are relative to your workspace. The Cert Spotter
key is optional; without it the unauthenticated quota applies.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `domains` | empty | Newline-separated domains to query in CT and probe. |
| `hosts` | empty | Newline-separated explicit hosts (`host[:port]`) to probe. |
| `config` | empty | Path to a [scadenza YAML file](../configuration.md); its `renewal:` map declares hand-renewed certificates. |
| `fail-on` | see below | Comma-separated finding kinds that fail the job (exit 3), or `none` alone. |
| `min-coverage` | empty | Minimum probe coverage percentage (0-100); exit 5 below it. |
| `output` | `scadenza.json` | File path for the JSON report. |

At least one of `domains`, `hosts`, or `config` is required; otherwise the
action fails with a clear error (exit 2). A hosts-only scan never contacts
Certificate Transparency, so it has no CT rate-limit dependency.

The `fail-on` default is the CLI default plus `manual-renewal-after-limit`:

```text
live_only,not-compliant-at-issuance,renew-before-exceeds-lifetime,renewal-degraded,manual-renewal-after-limit
```

The accepted kinds and their meanings are in [`scadenza scan`](../cli/scan.md).

## Failing on hand-renewed certificates

Certificate Transparency history never yields `manual`: a certificate seen
only in CT or a live handshake is `unknown`, not `manual`
([renewal](../renewal.md)). `manual` requires positive evidence — today an
explicit declaration in the configuration file, or an Azure Key Vault policy
with lifetime actions but no `AutoRenew` action:

```yaml
version: 1
renewal:
  legacy.example.com: manual
```

An automatic mechanism still wins over a declaration. With that evidence in
place, `manual-renewal-after-limit` fails the job when a manual certificate's
`notAfter` falls after the next CA/Browser Forum lifetime step. Without the
evidence the action cannot fail on hand-renewed certificates; the mode stays
`unknown`.

## Report, summary, and exit codes

- The JSON report (`scadenza.scan/v1`) is written to `output` when the scan
  fails on findings or coverage, but not when the run stops on invalid inputs
  or configuration; the `if: always()` artifact step above preserves it.
- The step exits with scadenza's exit code; only 0 is a pass.
- A findings and renewal-mode summary is appended to the job's step summary
  when `jq` is available (preinstalled on GitHub-hosted Ubuntu runners).

| Exit code | Meaning |
| ---: | --- |
| 0 | Clean result; see [exit codes](../exit-codes.md#exit-codes). |
| 1 | Internal error; see [exit codes](../exit-codes.md#exit-codes). |
| 2 | Invalid input; see [exit codes](../exit-codes.md#exit-codes). |
| 3 | Selected finding; see [exit codes](../exit-codes.md#exit-codes). |
| 4 | All requested sources unavailable; see [exit codes](../exit-codes.md#exit-codes). |
| 5 | Incomplete scan; see [exit codes](../exit-codes.md#exit-codes). |

## Input handling

Inputs are untrusted. They reach the scan step through environment variables
only, never interpolated into the shell script; list inputs are split on
newlines into arrays, every expansion is quoted, and nothing is evaluated.