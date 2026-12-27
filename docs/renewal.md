# Renewal classification

`scadenza scan` answers two questions about every certificate it finds: **how is
it renewed** (`renewal.mode`) and **is that renewal working**
(`renewal.health`). Both always carry the evidence they are based on, and
configurations that will break under shorter lifetimes are reported as
findings. This is ADR 0006, decisions 5 and 6.

Missing evidence is `unknown`, never a guess. scadenza never infers renewal from
a certificate name or issuer unless a documented, explicit fact says so.

## The two fields

`renewal.mode` is one of:

- `automatic` - a managing controller renews the certificate.
- `manual` - an operator declared that they renew it by hand.
- `unknown` - no renewal mechanism could be established.

`renewal.health` is one of:

- `healthy` - a controller reports `Ready=True` and both `status.renewalTime`
  and `status.notAfter` are in the future.
- `degraded` - `Ready=False`, `status.renewalTime` passed more than one hour
  before the evaluation instant, or `status.notAfter` has passed.
- `configured` - an automatic mechanism is present but no operational signal
  confirms it works.
- `unknown` - there is no automatic mechanism, or no evidence at all.

Health describes an automatic mechanism. A manual renewal has no mechanism
scadenza can observe, so its health is `unknown`; the risk
`manual-renewal-after-limit` reports the workload instead.

## Rules, with their sources

### Automatic

- A cert-manager `Certificate` whose `spec.issuerRef` resolves to an `acme`,
  `ca`, `selfSigned`, `vault`, or `venafi` issuer is `automatic`. The
  `Certificate` resource is the renewal mechanism itself, so cert-manager drives
  renewal: <https://cert-manager.io/docs/usage/certificate/>.
- A `Certificate` whose `issuerRef` points at a foreign API group (`external`)
  or cannot be resolved (`unknown`) is still `automatic`, because cert-manager
  still owns the renewal loop. Its health is capped at `configured`, because
  nothing operational can be confirmed.
- A `kubernetes.io/tls` Secret carrying the
  `cert-manager.io/certificate-name` annotation is `automatic` and `configured`
  even when the `Certificate` resource was not read (for example a missing CRD).
  The annotation is available from `PartialObjectMetadata`; renewal reuses it
  without requiring `--kube-secrets` or reading Secret data.
- A Certificate Transparency history that meets every guardrail of the
  [cadence inference](#inferring-automatic-from-a-strong-cadence-adr-0011) is
  `automatic` (ADR 0011), with health `unknown`.

### Unknown

- A certificate seen only in Certificate Transparency or a live TLS handshake,
  or a `kubernetes.io/tls` Secret with no `cert-manager.io/certificate-name`
  annotation and no `Certificate` referencing it, is `unknown`, **not**
  `manual`, unless its CT history meets the cadence inference guardrails. The
  evidence carries the fact `no-managing-controller-found`.

### Manual

`manual` requires positive evidence. Today the only source is an explicit
declaration in `scadenza.yaml`:

```yaml
version: 1
renewal:
  example.com: manual
```

The declaration is recorded as evidence with source `config`. An automatic
mechanism still wins: a `manual` declaration for a certificate that a
cert-manager `Certificate` manages does not change the mode, and the
declaration stays visible as evidence. An Azure Key Vault policy with lifetime
actions but no `AutoRenew` action is the second positive source. `AutoRenew`
with an integrated public CA or issuer
`Self` is `automatic` and `configured`; `Self` remains private. `Unknown` with
no actions stays `unknown` and records `no-lifetime-actions`.

## Health, from the injected clock

The evaluation instant comes from `--now` (or the current time). A cert-manager
`Certificate` is `healthy` when `Ready=True` and both `status.renewalTime` and
`status.notAfter` are in the future. It is `degraded` when `Ready=False` (the
`reason` is recorded), when `status.renewalTime` passed more than one hour
before the instant, or when `status.notAfter` has passed. When the status
carries no signal at all it is `configured`.

## Certificate Transparency cadence

For each certificate's name set, scadenza computes from the Certificate
Transparency records it already fetched:

- `ct-issuances-365d` - the number of issuances in the last 365 days.
- `ct-median-interval-days` - the median interval in days between consecutive
  issuances (rounded to the nearest whole day), when there are at least two.

These facts explain the observed cadence. On their own they decide nothing; a
history that meets every guardrail below additionally classifies the
certificate as `automatic` (ADR 0011). They never decide `renewal.health`.

The window is a fixed `365 * 24h` ending at the evaluation instant, so a leap
year cannot stretch it to 366 days, and a record whose `notBefore` is after the
evaluation instant is ignored. Records are deduplicated by stable issuance
identity before the cadence is computed: a record that carries a serial is
identified by its issuer and serial, and a record without one (Cert Spotter
carries no serial) by its name set, its `notBefore`, and its issuer, so the
precertificate and the final certificate of one issuance count once and the
duplicate records that overlapping domain queries return count once too; two
issuances less than an hour apart are one renewal, because a certificate is not
renewed twice within an hour.

### Inferring automatic from a strong cadence (ADR 0011)

When no other mechanism classified the certificate and no Key Vault policy
exists for it, a regular and current renewal history is enough to call it
`automatic`. Every guardrail must hold:

- The issuances carry exactly the certificate's name set: no missing name and
  no extra name.
- At least four collapsed issuances fall in the fixed 365-day window (three
  intervals), every interval is at most 85% of the issued lifetime (each
  renewal happened before expiry), and the intervals are regular: the largest
  is at most 1.5 times the smallest.
- Alternatively, when the issued lifetime is at most 100 days, two or three
  collapsed issuances in the window are enough when every interval is between
  50% and 75% of the lifetime (inclusive). CT sources such as Cert Spotter
  return only unexpired certificates, so a 90-day certificate renewed every
  ~60 days shows only two issuances. This is a weaker inference, labelled the
  same way.
- The history is still current: the most recent issuance is at most 85% of the
  lifetime before the evaluation instant, so a history that stopped does not
  classify.

For the inference, issuances of the same name set less than 24 hours apart
count as one round: different CAs can issue for the same names hours apart
within a single renewal. The cadence evidence above keeps its one-hour
collapse.

The inference records four evidence facts with source `ct`:
`ct-cadence-issuances`, `ct-cadence-median-interval-days`,
`ct-cadence-lifetime-days`, and `ct-cadence-inferred=automatic`.

There is no CA allowlist: repetition itself is the evidence, so a CA below a
reseller (for example Cloudflare through SSL.com) is not excluded. CT never
infers `manual`, and the inference never upgrades `renewal.health`: without an
operational signal it stays `unknown`. A declared `manual`, a cert-manager
`Certificate`, an annotated Secret, or a Key Vault policy keeps precedence, and
a history that fails any guardrail stays `unknown` with
`no-managing-controller-found`. This supersedes the clause of ADR 0006
decision 5 that cadence is never a classification; see
[ADR 0011](adr/0011-ct-inferred-renewal-mode.md).

## Risks: configurations that break under shorter lifetimes

Each risk kind is a finding kind: it is reported in the `findings` array of the
scan document, with the risk detail as the finding's `detail`. The
[diagnostic reference](diagnostics/README.md) describes what each of these
kinds means, but the command prints no `SCD-` line for a risk: a risk is a
finding, not a diagnostic.

- `renew-before-exceeds-lifetime` - a fixed `spec.renewBefore` is at or beyond
  the actual issued lifetime, so cert-manager renews in a loop now.
- `renew-before-loop-at-next-limit` - a fixed `spec.renewBefore` reaches the
  next CA/B maximum validity, or, for an ACME issuer on
  `acme-v02.api.letsencrypt.org`, the next announced Let's Encrypt lifetime. The
  `effective` date is recorded. `spec.renewBeforePercentage` is recommended
  because it follows the actual issued duration.
- `duration-exceeds-next-limit` - a requested `spec.duration` exceeds the CA/B
  maximum validity that governs the next issuance for an ACME issuer on a known
  public CA. When `spec.duration` is absent, cert-manager's documented 90-day
  default is used and recorded as the evidence fact `duration-source=default`.
  The known ACME directory hosts are Let's Encrypt
  (`acme-v02.api.letsencrypt.org`), ZeroSSL (`acme.zerossl.com`), Google Trust
  Services (`dv.acme-v02.api.pki.goog`), and Buypass
  (`api.buypass.com`). An unknown ACME server produces no finding, only evidence.
- `renewal-degraded` - `renewal.health` is `degraded`.
- `manual-renewal-after-limit` - a manual certificate's `notAfter` falls after
  the next CA/B step, so the manual workload grows.
- `renewal-config-invalid` - `spec.duration`, `spec.renewBefore`, or
  `spec.renewBeforePercentage` holds a value cert-manager's own validation
  rejects: `spec.duration` must be at least 1h, the effective `spec.renewBefore`
  must be at least 5m, `spec.duration` must be greater than `spec.renewBefore`
  (equal is invalid), and `spec.renewBeforePercentage` must be an integer
  percentage between 1 and 99 of the actual issued lifetime. Source:
  <https://cert-manager.io/docs/usage/certificate/>.
- `keyvault-validity-exceeds-next-limit` - the Key Vault policy validity uses a
  conservative upper bound of 31 days per month and exceeds the next CA/B
  maximum.
- `keyvault-renew-trigger-exceeds-lifetime` - a Key Vault `AutoRenew` trigger
  is at or beyond the policy lifetime's conservative lower bound of 28 days per
  month.

The CA/B step these risks compare against is chosen at the evaluation instant
(`--now`), not from the certificate's `notBefore`: the next scheduled step, or,
when no further step remains, the step already in force. A step that already
took effect is therefore never reported with a stale effective date.

`renew-before-exceeds-lifetime` and `renewal-degraded` are on by default in
`--fail-on`; the others are reported but do not fail the run.

## Per-owner workload

The scan document carries a top-level `owners` summary. Each entry reports the
certificate count per owner, how many are `automatic`, `manual`, `unknown`, or
`degraded`, and the manual renewal workload per year at the 200, 100, and 47-day
CA/B maximum validity. Manual renewals per year are `ceil(365 / max_validity)`
per manual certificate: 2 at 200 days, 4 at 100 days, and 8 at 47 days.
Certificates with no declared owner are grouped under `(unowned)`. The summary
is sorted deterministically.

`--group-by owner|names|none` (default `none`) only groups the table rows; JSON
is unchanged.

## Time rules and sources

The dated validity limits come from `internal/policy` (CA/Browser Forum
Baseline Requirements). Renewal-specific facts come from:

- cert-manager, `spec.duration`, `spec.renewBefore`, `spec.renewBeforePercentage`,
  `status.renewalTime`, and the `Ready` condition:
  <https://cert-manager.io/docs/usage/certificate/>.
  Default `spec.duration` is 90 days, the default renewal is at 2/3 of the
  actual issued duration, `spec.duration` must be greater than
  `spec.renewBefore`, and `spec.renewBeforePercentage` is a percentage of the
  actual issued lifetime.
- CA/Browser Forum Baseline Requirements, version 2.3.1 (4 October 2026),
  sections 6.3.2, 4.2.1 and 1.2.2, confirmed on 2026-10-20. Section 6.3.2
  caps the validity of a Subscriber Certificate at 398 days before
  2026-03-15, 200 days from 2026-03-15, 100 days from 2027-03-15 and 47
  days from 2029-03-15, and that cap applies by issuance date. Section 4.2.1
  allows domain name and IP address validation to be reused for 398 days
  before 2026-03-15, 200 days from 2026-03-15, 100 days from 2027-03-15 and
  10 days from 2029-03-15, and allows subject identity information to be
  reused for 398 days from 2026-03-15. The 825-day validity step from
  2018-03-01 is confirmed by the BR relevant-dates table in section 1.2.2.
- Let's Encrypt, `https://letsencrypt.org/2025/12/02/from-90-to-45`: the default
  profile is 90 days, 64 days from 2027-02-10, and 45 days from 2028-02-16,
  and the `tlsserver` profile issues 45-day certificates from 2026-05-13. Let's
  Encrypt recommends renewing at about two-thirds of the lifetime or with ARI,
  not at a fixed interval. The step dates were confirmed against that post on
  2026-10-20; they are announced dates and Let's Encrypt may still change
  them, so a risk detail names the announcement they come from.

The 1186-day (39 months) figure and the 2020-09-01 start of the 398-day limit
were checked on 2026-12-27 against BR 2.0.8 (section 1.2.2 and section 6.3.2);
see the comment in `internal/policy/policy.go`. Dates before 2015-04-01 are not
modeled. The public ACME directory hosts were checked against each CA's own
documentation (see `internal/renewal/renewal.go`).

scadenza reads only fields it already reads from the cluster: `spec.duration`,
`spec.renewBefore`, `spec.renewBeforePercentage`, `spec.dnsNames`,
`status.notBefore`, `status.notAfter`, `status.renewalTime`, the `Ready`
condition, the issuer type and ACME server, and the Secret annotation from
metadata. An explicit `spec.renewBefore` is treated as fixed;
`spec.renewBeforePercentage` is computed from the actual issued lifetime.
