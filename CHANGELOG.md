# Changelog

All notable changes are listed here. Format: Keep a Changelog.

## Unreleased

### Details

- Correlate crt.sh records with live TLS observations by issuer and serial across quoted or escaped issuer values and zero-padded serial numbers.

## 0.4.0 - 2026-12-29

### Highlights

- **Large estates.** Correlating 10,000 certificates takes under 0.2 s instead of 30 s.
- **IP certificates.** IP subject alternative names are reported by every source.
- **No more hangs.** A stuck Kubernetes credential plugin no longer blocks an interrupt or `--max-duration`, and an endless pagination is cut off.

### Details

- Report the historical domain validation reuse limit as 825 days, not 398, for certificates issued before 2021-10-01.
- Add a troubleshooting page, check the CI guides against the vendors' documentation and drop `pki.goog`, which is a CAA identity, from the public ACME directory hosts.
- Report the real `lifetime_days` and limit verdict for certificates valid longer than about 292 years instead of a saturated value.
- Report DNS and IP subject alternative names from TLS probes, Kubernetes, and Azure Key Vault, including IP SANs as canonical addresses, and fall back to the subject common name only when the certificate has no SAN extension. cert-manager `ipAddresses` are compared in canonical form, and IP names are ignored when the renewal cadence is compared with Certificate Transparency.
- Make inventory correlation and renewal classification scale linearly: 10,000 certificates take under 0.2 s instead of 30 s in the correlation benchmark, with no change in output.
- Append `(HTTP <status>)` or `(timeout)` to the `SCD-0002` stderr line when a Certificate Transparency source is unavailable, leaving JSON output and exit codes unchanged.
- Document in the `SCD-0002` diagnostic page that the stderr suffix is an HTTP status or timeout, including 403 from Cert Spotter on public suffixes and 502 from crt.sh on very large domains.
- Stop waiting for the Kubernetes scan on interrupt or `--max-duration`, so a hung kubeconfig exec credential plugin no longer blocks exit; the child plugin process is not killed.
- Bound source pagination: Kubernetes lists fail on a repeated continue token or excessive page count, and Azure Key Vault vault lists are capped and marked unavailable instead of looping.

## 0.3.1 - 2026-12-27

### Highlights

- **crt.sh fallback.** When the full-history crt.sh query fails with a server
  error or timeout and `--expired` is not set, scadenza retries once with
  `exclude=expired`; if that succeeds the result holds unexpired certificates
  only, the source is reported as partial, and `SCD-0037` is written.
- **No CT cache.** ADR 0015 documents why Certificate Transparency responses
  are not cached.

### Details

- Retry a failed crt.sh full-history query once with `exclude=expired` on HTTP
  5xx or timeout, report the source as partial with `SCD-0037` when the
  unexpired-only fallback succeeds, and leave existing output unchanged.
- Record in ADR 0015 why Certificate Transparency responses are not cached,
  and link it from `docs/cli/ct.md`.

## 0.3.0 - 2026-12-27

### Highlights

- **History.** `scadenza history DOMAIN` shows a domain's renewal history per
  exact SAN set from Certificate Transparency. It is evidence only: nothing is
  stored, and it never states a renewal mode (ADR 0014, `scadenza.history/v1`).

### Details

- Add the renewal history foundation (ADR 0014, Part A): the
  `docs/schema/history-v1.schema.json` contract for `scadenza.history/v1` and the
  pure `internal/history` package, which groups Certificate Transparency records
  by exact SAN set and reports de-duplicated issuances, intervals, median, and
  the ADR 0011 `regular` cadence evidence.
- Add `scadenza history <domain>` (ADR 0014): read-only, stateless renewal
  history per exact SAN set, with `--source` (certspotter, crtsh, same fallback
  as `ct`), `--expired`, `--format table|json`, `--max-duration`, a source
  depth that marks unexpired-only sources, and the `scadenza.history/v1` JSON
  schema; the history is evidence and never states a renewal mode.

## 0.2.0 - 2026-12-27

### Highlights

- **Diff.** `scadenza diff OLD.json NEW.json` compares two `scadenza.scan/v1`
  documents and reports regressions, with `--fail-on-regression` for CI
  (ADR 0012, `scadenza.diff/v1`).
- **Dependency updates.** Azure SDK `azcertificates` 1.6.0, `golang.org/x/net`
  0.65.0, the Kubernetes client 0.37.4, and the CodeQL action 4.39.6.
- **No SARIF.** ADR 0013 records that scadenza does not emit SARIF.

### Details

- Add the `scadenza diff` foundation (ADR 0012, Part A): the
  `docs/schema/diff-v1.schema.json` contract for `scadenza.diff/v1` and the pure
  `internal/diff` package, which compares two `scadenza.scan/v1` documents by
  certificate fingerprint and finding key, reports coverage changes, and
  derives the closed regression list (`new-finding`, `renewal-mode`,
  `renewal-health`, `manual-certificate-added`); add the `scadenza diff
  OLD.json NEW.json` command that renders the diff as table or JSON and
  supports `--format` and `--fail-on-regression`, documented in
  `docs/cli/diff.md`.

## 0.1.0 - 2026-12-26

### Highlights for 0.1.0

- **Inventory sources.** Certificate Transparency through Cert Spotter, with
  crt.sh as fallback; live TLS probes of named hosts; Kubernetes with
  cert-manager; and Azure Key Vault.
- **Correlation.** Certificates are matched by SHA-256 fingerprint, and each
  result states the correlation strength: `sha256`, `issuer_serial`,
  `names_and_expiry`, or `unresolved`.
- **Renewal classification.** Every certificate reports a mode (automatic,
  manual, unknown), health, the evidence behind it, the risks that break under
  shorter lifetimes, and the manual workload per owner at 200, 100, and 47 days.
  A strong CT issuance cadence infers `automatic` when no other mechanism
  classified the certificate (ADR 0011).
- **Readable scans.** A one-line `RENEWAL` summary closes the `scan` table,
  identifier columns are abbreviated for normal terminals (JSON and CSV keep
  full values), and expired CT-only certificates are no longer listed.
- **Reliable results.** A `coverage` section, `--strict`, `--min-coverage`, and
  `--fail-on` keep an incomplete scan from looking clean; a dated CA/Browser
  Forum policy table and `--now` make results reproducible.
- **Safety defaults.** Kubernetes Secret data is read only with `--kube-secrets`,
  Key Vault certificates are read as public CER only, and diagnostics never carry
  credentials or raw API errors.
- **Distribution.** Linux, macOS (darwin), and Windows archives for amd64 and
  arm64, with checksums, a keyless cosign signature, an SBOM per archive, build
  provenance, and draft releases; a Scoop manifest release asset installs on
  Windows with no bucket, and a composite GitHub Action (`action.yml`) builds
  scadenza and runs scheduled scans on Linux runners.

### Details

- Show one `not_checked` row per reason in the `scan` table, with the number of certificates affected; JSON and CSV still list each one.
- Print a hint on a Cert Spotter rate limit: set `SCADENZA_CERTSPOTTER_KEY` or retry later, and the fallback source can be less complete.
- Add a composite GitHub Action (`action.yml`, Linux runners) that builds scadenza from its own checkout and runs a scheduled scan: newline-list `domains`/`hosts` inputs, an optional `config` file whose `renewal:` declarations are the manual-renewal evidence, `fail-on` defaulting to the CLI default plus `manual-renewal-after-limit`, optional `min-coverage`, and a JSON report written even when the scan fails; inputs reach the scan only through environment variables, never shell interpolation, and the e2e workflow exercises the action against a local TLS server.
- End the `scan` table with a one-line `RENEWAL certificates=N automatic=A manual=M unknown=U` summary immediately before the coverage line, in every grouping mode, counting each certificate once, so a first-time user sees the renewal result without reading every row; JSON and CSV are unchanged.
- Drop expired certificates known only from Certificate Transparency from `scan` results: they are no longer listed and raise no findings (crt.sh returns long-expired records that Cert Spotter hides), while certificates observed live, in Kubernetes, or in Key Vault are still listed when expired; the dropped records remain issuance history for the CT cadence inference, so a current certificate renewed regularly still classifies `automatic`.
- Abbreviate the `scan` table's fingerprint and serial columns to 12 characters plus an ellipsis and show the issuer's common name instead of the full distinguished name, so the table fits a normal terminal; JSON and CSV keep the full values.
- Abbreviate the `ct` table's fingerprint and serial columns to 12 characters plus an ellipsis and show the issuer's common name, matching the `scan` table; JSON and CSV keep the full values.
- Infer `automatic` renewal from a strong Certificate Transparency cadence (ADR 0011, superseding the ADR 0006 decision 5 clause that cadence is never a classification): when no other mechanism and no Key Vault policy classified the certificate, at least four collapsed issuances with exactly the certificate's name set in the fixed 365-day window, every interval at most 85% of the issued lifetime, the largest interval at most 1.5 times the smallest, and the most recent issuance at most 85% of the lifetime before the evaluation instant classify it `automatic` with the evidence facts `ct-cadence-issuances`, `ct-cadence-median-interval-days`, `ct-cadence-lifetime-days`, and `ct-cadence-inferred`; health stays `unknown`, CT never infers `manual`, there is no CA allowlist, and a stale history that stopped does not classify. When the issued lifetime is at most 100 days, two or three collapsed issuances are enough when every interval is between 50% and 75% of the lifetime (inclusive), because CT sources such as Cert Spotter return only unexpired certificates, so a 90-day certificate renewed every ~60 days shows only two issuances; this is a weaker inference, still labelled by `ct-cadence-inferred`.
- Ship a Scoop manifest as a release asset: GoReleaser writes `scadenza.json` with `skip_upload` and attaches it to the release, so Windows users run `scoop install https://github.com/HarnageaGabriel/scadenza/releases/latest/download/scadenza.json` with no bucket repository or token.
- Pad table columns by terminal display width instead of rune count, so CJK, fullwidth, and emoji cells no longer shift the columns after them; ASCII table output is byte-identical.
- Cap the TLS prober's kept chain at 16 certificates (`maxChainCertificates`) so a hostile server cannot force unbounded work or memory; the leaf is always kept, the kept certificates are verified as before (a chain that needs an intermediate beyond the 16th is reported untrusted), and the truncation is noted in `verify_error`.
- Pin Go 1.26.12 in `go.mod` and `golang.org/x/net` 0.64.0: they fix GO-2026-7049, GO-2026-7051 and GO-2026-7052.
- Pin Go 1.26.11 in `go.mod`: Go 1.26.10 carries GO-2026-6859 in `net/http`, fixed in 1.26.11; 1.26.10 fixed GO-2026-6809 in `crypto/x509`.
- Handle interrupt signals: `SIGINT` and `SIGTERM` stop the run with exit 130 and no document, the last line on stderr is `interrupted` and the diagnostics printed before the interrupt stay; a second signal ends the process at once; a run interrupted before the command body starts writes nothing at all, not even the version text; and a signal that arrives after the document or the version text was written keeps the exit code the results decide.
- Harden metadata-only Kubernetes mode: build the metadata client with only the `PartialObjectMetadataList` media types, reject any other successful JSON response without echoing its body so a server that ignores the request cannot return full Secret objects, and emit `SCD-0029` whenever Secret data reads are requested even when the Kubernetes client cannot be built.
- Add a release rehearsal workflow that runs GoReleaser in snapshot mode and checks the checksums, the six archives, one valid SPDX SBOM per archive, and the version reported by the Linux binary without publishing; fix the SBOM arguments so syft receives the `${artifact}` and `${document}` placeholders instead of unexpanded GoReleaser templates.
- Pin Go 1.26.9 in `go.mod` and run the vulnerability scan with the same toolchain the releases are built with, so `govulncheck` evaluates the shipped Go version.
- Isolate Azure Key Vault failures per vault: continue reading other vaults and report partial coverage when at least one succeeds, with `SCD-0030` for a rejected request (401), `SCD-0031` for a partial or list-time 403, `SCD-0032` for an unavailable vault, and `SCD-0033` for a skipped certificate.
- Fix the nightly fuzz workflow so its YAML is valid and it runs again, keeping target discovery and a two-minute run per discovered target.
- Add a read-only Azure Key Vault certificate source backed by the official Azure SDK `azcertificates` v1.5.0, with SHA-256 correlation, ownership tags, renewal evidence, safe diagnostics, and refreshed `scripts/third-party-licenses.sh` output for the new dependencies.
- Fix the M4b adversarial review: add the five renewal risk kinds and the new `renewal-config-invalid` to the published `findings.kind` enum and exercise every kind in the schema contract test; enforce cert-manager's own spec constraints (`spec.duration` greater than `spec.renewBefore` with equal rejected, a 1h `spec.duration` minimum, a 5m effective `spec.renewBefore` minimum, and `spec.renewBeforePercentage` computed from the actual issued lifetime) as the new `renewal-config-invalid` finding (`SCD-0028`, reported only, never on by default); apply the documented 90-day default when `spec.duration` is absent and record the evidence fact `duration-source=default`; pick the current and next CA/B step for renewal risks from `--now` instead of the policy computed from `notBefore`; bound the CT cadence window to a fixed `365*24h` ending at `--now` and ignore records issued after it; deduplicate CT records by stable issuance identity before computing cadence, so a precertificate and its final certificate and overlapping domain queries count once; normalize `renewal` configuration keys with the shared domain normalizer (lowercase, no leading wildcard, no trailing dot) and reject malformed keys; read `spec.renewBeforePercentage`; and label the announced Let's Encrypt lifetime steps as unconfirmed in risk details.
- Fix the M4a/M4b adversarial review: report unqueried fallback sources as `not requested`, track per-source partial failures, propagate `--now` into TLS and Kubernetes verification, add dated pre-2026 BR validity history, skip blocking non-compliance findings for already-expired certificates, reject empty `--fail-on`, resolve config-relative paths, preserve `SCD-0020` under higher exit precedence, strengthen `--min-coverage`, remove the dead backdate branch, key capped targets by host and port, and populate non-empty coverage details.
- Prepare 0.1.0 release machinery: draft GitHub Releases with checksums, keyless signing, provenance, nightly fuzzing, and DCO enforcement.
- Make Kubernetes Secret data access opt-in (ADR 0006 decision 8): `scan --kube` now uses `PartialObjectMetadata` for TLS Secret names, namespaces, labels, and annotations and builds fingerprintless observations from cert-manager Certificate status; `--kube-secrets` / `kube.secrets: true` enables `tls.crt` parsing and emits `SCD-0029`; unique exact name-set plus `notAfter` matches may correlate as `names_and_expiry`; the default RBAC manifest has no Secrets rule, with a separate opt-in manifest for cluster-wide or per-namespace Secret access.
- Add M4b renewal classification to `scadenza scan` (ADR 0006 decisions 5 and 6): every certificate carries `renewal` `{mode, health, evidence, risks}`, where `mode` is `automatic`, `manual`, or `unknown` and `health` is `healthy`, `degraded`, `configured`, or `unknown`, each with the evidence it is based on and `unknown` whenever evidence is missing; cert-manager `Certificate` resources (any managed issuer type, with health capped at `configured` for `external`/`unknown` issuers) and `cert-manager.io/certificate-name`-annotated TLS Secrets are `automatic`, CT/TLS-only certificates and unmanaged TLS Secrets are `unknown` (never `manual`), and `manual` requires an explicit `renewal: {"example.com": manual}` declaration in `scadenza.yaml`; Certificate Transparency cadence (`ct-issuances-365d`, `ct-median-interval-days`) is evidence only. New findings for configurations that break under shorter lifetimes: `renew-before-exceeds-lifetime`, `renew-before-loop-at-next-limit`, `duration-exceeds-next-limit`, `renewal-degraded`, and `manual-renewal-after-limit` (`SCD-0023`-`SCD-0027`), with `renew-before-exceeds-lifetime` and `renewal-degraded` on by default in `--fail-on`; a top-level `owners` summary of certificates, automatic/manual/unknown/degraded counts, and manual renewals per year at 200/100/47 days (`ceil(365/max_validity)`, unowned grouped as `(unowned)`); `--group-by owner|names|none` for table output only; `MODE`/`HEALTH` table columns and a `RISKS` summary; the new pure `internal/renewal` package (85 percent coverage floor); and additive `scadenza.scan/v1` schema fields. Adds `docs/renewal.md`.
- Add M4a reliable results to `scadenza scan` (ADR 0006): a `coverage` object (`targets_requested`, `targets_probed`, `targets_failed`, `names_not_checked`, per-source `sources` with `ok`/`partial`/`failed`/`not_requested`, and `ratio`) so a partial scan never looks clean, plus a one-line coverage summary in the table; `--strict` and `--min-coverage <0-100>` exit 5 (`SCD-0020`) for an incomplete scan; `--fail-on` selects which finding kinds cause exit 3, defaulting to `live_only,not-compliant-at-issuance` so `ct_only` (noisy on CDNs) and `exceeds-100d` (a readiness signal) are reported but do not fail by default; a dated `internal/policy` table (398 days before 2026-03-15, then 200/100/47 from 2026-03-15/2027-03-15/2029-03-15, SC-081v3) exposed per certificate as `policy` with `compliant_at_issuance`, `next_limit_days`, `next_limit_effective`, and `fits_next_limit`; `--now RFC3339` on `ct` and `scan` fixing the evaluation instant and `generated_at`; per-certificate `correlation_method` (`sha256`, `issuer_serial`, or `unresolved`, the weakest evidence); a strict `scadenza.yaml` via explicit `--config` (flags win, `SCD-0022`/`SCD-0021` on bad input); `not-compliant-at-issuance` findings; new diagnostics `SCD-0020`-`SCD-0022`; and JSON contract tests validating every scenario against `docs/schema/*.json`. Adds `docs/configuration.md`, `docs/adr/0007-json-compatibility.md`, and the documented exit precedence `2 > 4 > 3 > 5 > 0`.
- Fix M3 review findings: never copy raw Kubernetes client/API error text into diagnostics or `Problem.Detail` (emit HTTP status, `StatusReason`, resource kind, and namespace only) and scrub `tls.key` from any non-nil list before checking the list error; treat `401 Unauthorized` as an unavailable Kubernetes source and keep `SCD-0015` for partial `403` reads, tracking successful list operations per resource kind so an empty successful list still counts as a read; stop a nil `public` from forcing `not_applicable` and report `public: true` when any observation proved trust; restore `namespace-annotation` provenance in `owner.Source`, its schema enum, and rendering; always render JSON arrays as `[]` rather than `null` in `scadenza ct` and `scadenza scan`; restrict `SCD-0018` to cert-manager discovery failures and reject colliding normalized ownership keys; accept only `Issuer`/`ClusterIssuer` with exactly one recognized map-valued issuer spec key; check cancellation while paging; and run the Kubernetes e2e under the read-only ServiceAccount token, asserting denied write verbs and scanning stderr for leaked key material.
- Fix M2 review findings on `scadenza scan`: verify IP-literal probes against the probed IP so a chain for an unrelated public name is no longer reported trusted (ADR 0004); keep explicitly named targets when `--max-hosts` trims CT-derived hosts only; return exit 4 only when every selected external source failed and always render the document first; dial the addresses already resolved instead of resolving a second time; probe CT-derived hosts on the configured `--port`; require a `ct_only` name to have been probed and observed live as served by that host; strip control characters from table cells and reject them in the endpoint parser; surface `SystemCertPool` errors in `verify_error`; classify refused connections with `errors.Is` and add a `canceled` probe-error class; strip a UTF-8 BOM from hosts files and a trailing dot from names; emit the `SCD-0007` fallback diagnostic only after the fallback source succeeded.
- Add a read-only Kubernetes source to `scadenza scan` (`--kube`): read `kubernetes.io/tls` Secrets (only `tls.crt`, key never touched) and cert-manager `Certificate` resources with client-go and a dynamic client, merge them by SHA-256 fingerprint into the existing inventory, report issuer type and renewal facts, and resolve owners only from labels, annotations, namespaces, or an optional mapping file. Additive `scadenza.scan/v1` fields (`owners`, `kubernetes`, `sources_used: kube`, `verdict_100d: not_applicable`, `kube_only`), diagnostics `SCD-0014`-`SCD-0019`, a minimal ClusterRole in `deploy/rbac/`, ADR 0005, and a kind + cert-manager CI workflow.
- Add `scadenza scan`: correlate Certificate Transparency issuances with live TLS handshakes by SHA-256 fingerprint, report expected-versus-observed differences, probe explicitly named hosts only (wildcards listed as unresolved, `--max-hosts` cap), and emit table/JSON/CSV following `scadenza.scan/v1`.
- Fix M1 review findings: redirect and Authorization hardening, strict Cert Spotter pagination and limits, exact 100-day verdict, CSV formula-injection guard, bounded Retry-After handling (delta-seconds and HTTP-date), total sort order, internal-error exit code, inverted-validity rejection, typed diagnostic schema, and scorecard SARIF upload.
- Add `scadenza ct <domain>` with Cert Spotter and crt.sh fallback, deterministic table/JSON/CSV output, bounded HTTP behavior, diagnostics, schemas, and offline fixtures.
- Repository bootstrap and study notes.
