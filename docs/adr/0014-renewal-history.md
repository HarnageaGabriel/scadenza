# ADR 0014: Renewal history

## Context

ADR 0010 leaves renewal history as the last item after 0.1.0. The renewal
classification answers how a certificate is renewed now; an operator also wants
to see the issuance cadence behind it, per name set, without scadenza keeping a
database or touching anything the operator owns. Certificate Transparency is
the only record of past issuances, and a source returns what it holds at query
time, so the history is evidence only.

## Decision

Part A adds this ADR, the output contract, and the pure grouping package; the
`scadenza history` command is a later part.

1. **Stateless and read-only.** The history is computed from the Certificate
   Transparency records a source returns now; nothing is stored. scadenza keeps
   no database. This is the answer to "renewal history": a user who wants a
   longer record saves `scan` JSON and uses `scadenza diff` (ADR 0012).
2. **Same query as `scadenza ct`.** `scadenza history DOMAIN` uses the same CT
   source selection and fallback and the same `--expired` meaning as `scadenza
   ct`. Records are grouped by exact SAN set, case-insensitive and sorted.
3. **Per group.** Each group reports its names, the issuer names seen, the
   number of renewals (de-duplicated issuances: a precertificate and its final
   certificate and duplicate records collapse exactly as the cadence inference
   does, with the 24h collapse window), the first and last `notBefore`, the
   current lifetime in days of the latest issuance, the intervals in days
   between consecutive renewals, the median interval in days, and `regular`.
   `regular` is true when the ADR 0011 path A or B cadence rule accepts the
   group's cadence (the same logic, not duplicated thresholds), false otherwise,
   and omitted when there are fewer than two renewals. The history never states
   a renewal mode: it is evidence only.
4. **Source depth.** When the source returns only unexpired certificates (Cert
   Spotter), the history says so instead of presenting the depth as unknown:
   `source_depth` is `unexpired-only` when the source or the flag only covers
   unexpired certificates, and `includes-expired` otherwise.
5. **Document `scadenza.history/v1`.** Fields: `schema_version`, `generated_at`
   (injected clock), `domain`, `source_depth`, `sources_used`, `groups`,
   `truncated` (from the source entry cap), and `diagnostics` passed through
   like `ct`. ADR 0007 additive-only rules apply.
6. **Deterministic.** Groups are sorted by `last_not_before` descending, then
   names; names, issuers, and intervals are deterministic. No secrets and no
   extra network access beyond the CT query. The JSON Schema is
   `docs/schema/history-v1.schema.json`.

## Consequences

The history contract and grouping can be published and tested before the CLI
exists. Consumers get stable ordering and evidence that never claims a renewal
mode, and a short history from an unexpired-only source is visibly marked as
such. The grouping shares the deduplication, collapse, and cadence rule of
`internal/renewal`, so the two cannot drift.
