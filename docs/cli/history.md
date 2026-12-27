# `scadenza history`

`scadenza history <domain>` shows the renewal history of a DNS domain: every
group of certificates with the same exact SAN set that a Certificate
Transparency source returns at query time, with its issuance cadence. It is
read-only and stateless — nothing is stored — and requires no configuration.
It uses the same CT source selection and fallback as [`scadenza ct`](ct.md).

```sh
scadenza history go.dev
scadenza history go.dev --format json
scadenza history go.dev --source crtsh --expired
```

Options:

- `--source certspotter,crtsh` selects and orders sources, with the same
  fallback behavior as `scadenza ct`.
- `--expired` includes expired certificates. The `--expired` meaning is the
  same as in `scadenza ct`.
- `--format table|json` selects the table (default) or versioned JSON.
- `--max-duration 10m` limits the whole run; `0`, the default, means no limit.

The DOMAIN argument is a DNS domain; subdomains are always included, so
`history go.dev` also covers `pkg.go.dev`. An invalid domain or flag exits 2.

## What a group is

Records are grouped by exact SAN set, case-insensitive and sorted: every
certificate issued with exactly the same set of names forms one group. Groups
are sorted by last issuance date, descending, then names. Each group reports
de-duplicated issuances: a precertificate and its final certificate, and
duplicate records, collapse exactly as the CT cadence inference does (ADR 0011,
with the 24h collapse window), so the counts are not inflated.

## Columns

- `NAMES` — the names of the group; the table shows three names then `+N more`.
- `ISSUANCES` — the number of de-duplicated issuances after the 24h collapse.
- `FIRST ISSUED` / `LAST ISSUED` — the first and last `notBefore` dates.
- `LIFETIME` — the lifetime in days of the latest issuance.
- `MEDIAN DAYS` — the median interval in days between consecutive issuances.
- `REGULAR` — `yes` when the ADR 0011 path A or B cadence rule accepts the
  group's cadence (the same logic as the renewal classification, not duplicated
  thresholds), `no` otherwise, and `-` when there are fewer than two issuances.
- `ISSUERS` — the issuer common names seen in the group.

## The history is evidence only

The history never states a renewal mode: it is evidence. How a mode is
classified from CT cadence is described in [renewal classification](../renewal.md).

Because a source returns only what it holds at query time, the history is only
as deep as that. Cert Spotter returns only unexpired certificates, so the
table prints `depth=unexpired-only` and, when the source is unexpired-only,
this note:

```text
NOTE older renewals are not visible with this source; use --source crtsh --expired to include expired certificates
```

Use `--source crtsh --expired` when you need renewals older than the
certificates still in validity. The output marks the depth (`unexpired-only`
or `includes-expired`) so a short history is never mistaken for a complete one.

Real example (`go.dev`, trimmed; Cert Spotter returns only the certificates
still valid at query time):

```text
HISTORY domain=go.dev sources=certspotter depth=unexpired-only
NAMES              ISSUANCES  FIRST ISSUED  LAST ISSUED  LIFETIME  MEDIAN DAYS  REGULAR  ISSUERS
dev-worker.go.dev  6          2026-10-05    2026-12-24   45        10           no       WR3 (Google Trust Services)
pkg.go.dev         2          2026-10-21    2026-12-14   90        54           yes      WR3 (Google Trust Services)
go.dev             1          2026-12-09    2026-12-09   45        0            -        WR3 (Google Trust Services)
NOTE older renewals are not visible with this source; use --source crtsh --expired to include expired certificates
```

## Nothing is stored

scadenza keeps no database. Each run recomputes the history from the
Certificate Transparency records the source returns now. If you want a longer
record, save [`scan`](scan.md) JSON and compare it over time with
[`scadenza diff`](diff.md).

## Exit codes and JSON

`scadenza history` shares the exit codes of `scadenza ct`: `0` on success, `2`
on a usage or input error, `4` when every selected source failed, and `130`
when the run was interrupted; see [exit codes](../exit-codes.md). A domain for
which the sources return no certificates exits `0` with a `SCD-0005` warning.

JSON follows [`scadenza.history/v1`](../schema/history-v1.schema.json), with
`schema_version`, `generated_at`, `domain`, `source_depth`, `sources_used`,
`groups`, `truncated` (from the source entry cap, also reported as `SCD-0034`)
and `diagnostics`, additive-only per [ADR 0007](../adr/0007-json-compatibility.md).
See also [`scadenza ct`](ct.md).
