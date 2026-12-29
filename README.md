<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/scadenza-logo-dark.svg">
    <img src="docs/assets/scadenza-logo.svg" alt="scadenza" width="420">
  </picture>
</p>

<h3 align="center">Which of your public TLS certificates will not survive 100-day lifetimes?<br>
An open-source CLI that finds every certificate, where it lives and who renews it.</h3>

<p align="center">
  <a href="https://github.com/HarnageaGabriel/scadenza/actions/workflows/ci.yml">
    <img src="https://github.com/HarnageaGabriel/scadenza/actions/workflows/ci.yml/badge.svg?branch=main"
      alt="CI"></a>
  <a href="go.mod">
    <img src="https://img.shields.io/github/go-mod/go-version/HarnageaGabriel/scadenza"
      alt="Go version"></a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/HarnageaGabriel/scadenza">
    <img src="https://api.securityscorecards.dev/projects/github.com/HarnageaGabriel/scadenza/badge"
      alt="OpenSSF Scorecard"></a>
  <img src="https://img.shields.io/badge/status-0.x-orange.svg" alt="Status: 0.x">
</p>

<p align="center">
  <a href="#try-it-in-60-seconds">Try it in 60 seconds</a> ·
  <a href="#why-now">Why now</a> ·
  <a href="#design-goals">Design goals</a> ·
  <a href="#status">Status</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#getting-started">Getting started</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="#security">Security</a> ·
  <a href="#contributing">Contributing</a> ·
  <a href="#professional-services">Professional services</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme-hero-dark.svg">
    <img src="docs/assets/readme-hero-light.svg" width="880"
      alt="Maximum lifetime of a public TLS certificate: 398 days until 2026-03-14, 200 days from 2026-03-15, 100 days from 2027-03-15, 47 days from 2029-03-15">
  </picture>
</p>

**scadenza** (Italian for "expiry" or "deadline") inventories the public TLS
certificates of an organization. For each certificate it tells you **where it
is**, **who owns it** and **whether its renewal is automatic**, so you can fix
the manual ones before renewals have to happen four times a year.

It merges sources that existing open-source scanners look at one at a time:
Certificate Transparency logs (what was issued), live TLS handshakes (what is
served), Kubernetes with cert-manager (what is managed) and Azure Key Vault
(what the vault holds). Certificates are correlated by fingerprint: one
certificate, every place it appears. scadenza is not another expiry monitor:
expiry dates are the easy part, and what separates it is the evidence of
**who renews each certificate and whether that renewal is automatic**.
scadenza is free software under Apache-2.0 and will stay free.

See [how scadenza compares](docs/comparison.md) with other kinds of tools.

> [!WARNING]
> scadenza is **0.x, early software**. Version 0.1.0 is the first tagged
> release. JSON output follows [ADR 0007](docs/adr/0007-json-compatibility.md):
> fields are not removed or renamed within a `schema_version`, and new enum
> values are recorded in [CHANGELOG.md](CHANGELOG.md).

## Try it in 60 seconds

No configuration and no account needed:

<img src="docs/assets/demo.gif" alt="Animated terminal: scadenza ct go.dev lists go.dev certificates from Certificate Transparency with lifetimes and issuers, then scadenza scan --domain go.dev summarizes renewal classification and source coverage">

Rendered from output captured on 2026-12-13 by `tools/branding/demo.py`.

```sh
go install github.com/HarnageaGabriel/scadenza/cmd/scadenza@v0.3.1
scadenza scan --domain github.com
```

Other ways to install are in [Getting started](#getting-started).

Captured on 2026-12-13 from `main`. The output is trimmed to four columns;
the full table also shows fingerprint, serial, health, public, observations,
issuer and owners:

```text
DAYS  100D     MODE       NAMES
89    ok       automatic  garage.github.com, gist.github.com, github.com +1 more
89    ok       automatic  classroom.github.com
89    ok       automatic  *.pkg.github.com, pkg.github.com
89    ok       unknown    github.com, www.github.com
89    ok       unknown    benchmarks.github.com
183   exceeds  unknown    dev.gtm.github.com
197   exceeds  unknown    gsnlink.github.com

RENEWAL certificates=76 automatic=48 manual=0 unknown=28
COVERAGE requested=42 probed=37 failed=5 not_checked=27 ratio=88.10% sources=azure-keyvault:not_requested,certspotter:ok,crtsh:not_requested,kube:not_requested,tls:partial
```

That run found 76 certificates: 48 automatic and 28 unknown. Results change
over time. `DAYS` is the issued lifetime of the certificate, and `exceeds`
means longer than 100 days. `automatic` from CT alone is an inference from
the issuance history ([renewal classification](docs/renewal.md)); `unknown`
means there is no evidence, never a guess. Exit code 3 means a failing
finding is present: at least one finding of a kind selected by `--fail-on`
([exit codes](docs/exit-codes.md)). The public Certificate Transparency APIs
are rate limited.

`scadenza ct github.com` lists only what was issued, from Certificate
Transparency logs. Add `--format json` or `--format csv` for machines.

## Why now

The CA/Browser Forum ([ballot SC-081v3](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/))
is shortening the maximum lifetime of public TLS certificates:

| From | Maximum lifetime | Domain validation reuse | Renewals per year |
|---|---|---|---|
| 2026-03-15 | 200 days | 200 days | about 2 |
| **2027-03-15** | **100 days** | **100 days** | **about 4** |
| 2029-03-15 | 47 days | 10 days | about 8 |

Let's Encrypt has also announced a shorter ladder of its own, reaching 64-day
certificates on 2027-02-10 (announced 2025-12-02, confirmed 2026-10-20). A renewal done by hand
once a year becomes a recurring job. The rules apply to publicly trusted
certificates only; private PKI is out of scope for the calendar. The first
scadenza release, 0.1.0, shipped in December 2026, ahead of both steps.

## Design goals

What scadenza is being built to do; the [status table](#status) shows what
exists today.

- **Answer one question.** Will this certificate's renewal keep up with the new
  pace? Not a generic scanner, not a renewal tool: cert-manager and certbot
  already renew, scadenza tells you what is missing.
- **Many sources, one inventory.** Certificate Transparency, TLS handshakes,
  Kubernetes, cert-manager and one cloud at a time, correlated by fingerprint.
- **Never guess.** Owners come only from labels, annotations, namespaces or a
  mapping file you write. What scadenza cannot determine is reported as
  unknown, never inferred.
- **Read-only and scoped.** Only the domains and hosts you name are scanned;
  no IP ranges. Cluster and cloud access uses `list` and `get` only. Private
  keys are never decoded, logged or kept.
- **Deterministic.** The same input gives the same output. No AI in the main
  path.
- **Local and private.** One Go binary, no container runtime, no telemetry, no
  mandatory external service.
- **Built for CI.** Human tables, stable versioned JSON, CSV, and
  [documented exit codes](docs/exit-codes.md). Every problem has a stable
  [`SCD-` diagnostic code](docs/diagnostics/README.md) with its own page.

## Status

| Component | Status | Milestone |
|---|---|---|
| Foundations: CLI, diagnostics registry, clock, HTTP client with rate limiting, CI | Done | M0 |
| `scadenza ct`: Cert Spotter and crt.sh, table / JSON / CSV | Done | M1 |
| `scadenza scan`: TLS handshakes with SNI, fingerprint correlation, `ct_only` / `live_only` | Done | M2 |
| Kubernetes TLS Secrets and cert-manager `Certificate` resources, ownership mapping | Done | M3 |
| Reliable results: coverage, `--strict`, `--fail-on`, dated time rules, JSON contract tests | Done | M4a |
| Renewal classification with evidence: mode (automatic, manual, unknown) and health | Done | M4b |
| Kubernetes without reading Secrets by default; Azure Key Vault | Done | M5 |
| Release machinery: GoReleaser, checksums, keyless signing, provenance, nightly fuzzing, DCO | Done | M6 |
| 0.1.0 tag and GitHub Release | Done | M6 / 0.1.0 |
| Homebrew tap | Planned | ADR 0009 |

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme-flow-dark.svg">
    <img src="docs/assets/readme-flow-light.svg" width="880"
      alt="Certificate Transparency, TLS handshakes, Kubernetes and Azure Key Vault are correlated by fingerprint, renewal is classified, and a report is produced">
  </picture>
</p>

1. **Collect.** Certificate Transparency says what was issued for your
   domains. TLS handshakes, with SNI, say what each host actually serves.
   Kubernetes Secrets and cert-manager resources say what is managed, by whom
   and with which issuer.
2. **Correlate.** Certificates are matched by SHA-256 fingerprint, so one
   certificate shows every place it appears.
3. **Compare.** Issued but not served is `ct_only`; served but not issued
   under your domains is `live_only`. A name scadenza did not actually check
   (a wildcard, a host over the limit, a failed probe) is `not_checked`, never
   a finding.
4. **Report.** Table, JSON or CSV, with an exit code you can gate CI on.

Design decisions are recorded as [ADRs](docs/adr/).

## Getting started

Requires Go 1.26.12 or later to build with `go install`. Prebuilt archives and
how to verify them are in [Install and verify](docs/install.md).

```sh
go install github.com/HarnageaGabriel/scadenza/cmd/scadenza@v0.3.1
```

Common commands:

```sh
# Certificates issued for a domain
scadenza ct example.com --format json

# Issued versus served, for the domain and the hosts found in CT logs
scadenza scan --domain example.com --host api.example.com:8443

# Add a Kubernetes cluster (read-only) and an ownership file
scadenza scan --domain example.com --kube --kube-context prod --ownership-file owners.yaml

# Fail CI on an incomplete scan, or only on selected findings
scadenza scan --domain example.com --strict --min-coverage 90 --fail-on live_only

# Read everything from an explicit configuration file
scadenza scan --config scadenza.yaml

# Compare two scan documents and fail on a regression
scadenza diff old.json new.json --fail-on-regression

# Show the Certificate Transparency renewal history of a domain
scadenza history example.com
```

Reference: [`ct`](docs/cli/ct.md), [`scan`](docs/cli/scan.md),
[`history`](docs/cli/history.md), [configuration](docs/configuration.md),
[ownership](docs/ownership.md), [exit codes](docs/exit-codes.md), the
[network behavior](docs/network.md), [`version`](docs/cli/version.md), the
[CI guides](docs/ci/README.md), [troubleshooting](docs/troubleshooting.md), and the minimal
[read-only RBAC](deploy/rbac/scadenza-readonly.yaml) for clusters.

Cert Spotter answers a limited number of requests without an account. For
regular use, set an API key in `SCADENZA_CERTSPOTTER_KEY`; it is never
accepted as a flag and never logged.

## Roadmap

The plan to 0.1.0 is recorded in [ADR 0006](docs/adr/0006-roadmap-to-0.1.0.md).
The work after 0.1.0 is recorded in [ADR 0010](docs/adr/0010-roadmap-after-0.1.0.md).

- **M4a, reliable results.** A partial scan must never look like a clean one:
  coverage is reported, `--strict` and `--min-coverage` fail incomplete scans,
  and `--fail-on` chooses which findings fail CI.
- **M4b, renewal classification.** Every certificate reports how it is renewed
  (automatic, manual or unknown) and whether that renewal is healthy, with the
  evidence for each answer. Automatic renewal configured in a way that breaks
  under short lifetimes is a finding.
- **M5, Kubernetes and cloud.** Kubernetes is read without Secret data by
  default, and Azure Key Vault certificates are read with read-only
  credentials.
- **M6, 0.1.0.** The release machinery is in place: draft GitHub Releases
  with GoReleaser binaries for Linux, macOS and Windows, `checksums.txt`,
  keyless signatures and build provenance, nightly fuzzing and DCO
  enforcement. 0.1.0 was released on 2026-12-26; each release starts as a draft
  and is published after review.
  The Homebrew tap is still pending [ADR 0009](docs/adr/0009-distribution.md).

Out of scope: renewing certificates, passive network capture, a web dashboard
and expiry calendars for private PKI.

## Security

scadenza reads clusters and cloud accounts, so the guarantees are written down:
see the [threat model](docs/threat-model.md), how to [verify releases](docs/install.md)
and how to [report a vulnerability](SECURITY.md) privately. Third-party licenses are
listed in [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES/).

## Contributing

Contributions are welcome. Looking for a place to start? See the [good first issues](https://github.com/HarnageaGabriel/scadenza/labels/good%20first%20issue) and the [help wanted](https://github.com/HarnageaGabriel/scadenza/labels/help%20wanted) ones. Read [CONTRIBUTING.md](CONTRIBUTING.md) (commits
need a DCO sign-off) and [CONVENTIONS.md](CONVENTIONS.md). Report security
issues privately as described in [SECURITY.md](SECURITY.md). This project
follows the [Code of Conduct](CODE_OF_CONDUCT.md).

scadenza belongs to a family of tools that help organizations get through a
migration forced by an external deadline, alongside
[trasloco](https://github.com/HarnageaGabriel/trasloco) and
[varco](https://github.com/HarnageaGabriel/varco).

## Professional services

scadenza is and will remain free. If you want help getting ready for the
100-day certificate era, the maintainer offers help on a fixed-scope basis:
a 100-day readiness assessment, a plan to clean up certificate ownership, a
review of the renewal automation, and periodic renewal reports. Contact runs
through [GitHub issues](https://github.com/HarnageaGabriel/scadenza/issues)
or [Discussions](https://github.com/HarnageaGabriel/scadenza/discussions).

## License

[Apache-2.0](LICENSE). Free forever: no paid edition and no locked features.
The "scadenza" name and logo are covered by the [trademark policy](TRADEMARKS.md).
