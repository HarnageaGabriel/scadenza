# ADR 0012: Snapshot diff

## Context

ADR 0010 puts snapshot diff after 0.1.0. An operator who keeps a
`scadenza.scan/v1` report from yesterday and one from today needs to know what
changed, without a second scan or a guess: a certificate that disappeared, a
renewal mode that fell to manual, or a finding that is new. The comparison must
be reproducible from the two documents alone and must not mistake a partial
scan for an improvement.

## Decision

Part A adds the contract and the pure comparison package; the CLI command is a
later part.

1. **Input.** Two `scadenza.scan/v1` documents, decoded with the same exported
   types the scan contract uses, ignoring unknown fields. Another
   `schema_version` is rejected with a clear error (exit 2 in the CLI). Missing
   or null `certificates`, `findings`, or `coverage`, null array elements, a
   certificate without `fingerprint_sha256`, and duplicate `fingerprint_sha256`
   values in one document are likewise rejected instead of being read as an
   empty inventory.
2. **Certificates match by `fingerprint_sha256`.** `added` holds only new
   fingerprints, `removed` only old ones, and `changed` holds fingerprints
   present in both whose `renewal.mode`, `renewal.health`, `public`, `owners`,
   or `correlation_method` differ.
3. **Findings are a set keyed by `(kind, fingerprint, detail)`.** A set still
   in NEW and not OLD is `findings_added`; the reverse is `findings_resolved`.
4. **Regressions are a closed list derived from those lists.** A regression
   has `kind`, `fingerprint`, `names`, and `detail`. The kinds are:
   - `new-finding` - a finding in `findings_added` whose kind is in
     `config.DefaultFailOn()`;
   - `renewal-mode` - a changed certificate whose mode went `automatic` to
     `manual` or `unknown`;
   - `renewal-health` - a changed certificate whose health moved to a worse
     level, ordered by the `internal/renewal` health declaration: `healthy`,
     `degraded`, `configured`, `unknown`, where a later level is worse;
   - `manual-certificate-added` - a certificate in `added` with renewal mode
     `manual`.

   Everything else is informational. A change the evidence cannot settle,
   including an unrecognized health value, is not a regression.
5. **Coverage is reported, never a regression by itself.** The document records
   `old_ratio`, `new_ratio`, the sources whose status changed (`name`, `old`,
   `new`; absent is the empty string), and `coverage_decreased`, true when the
   new ratio is lower than the old ratio, so a smaller inventory is not mistaken
   for improvement.
6. **Document `scadenza.diff/v1`.** Fields: `schema_version`, `generated_at`
   (injected clock), `old_generated_at`, `new_generated_at`, `summary` counts,
   `added`, `removed`, `changed`, `findings_added`, `findings_resolved`,
   `regressions`, and `coverage`. ADR 0007 additive-only rules apply.
7. **Pure and deterministic.** No network, no file reads, no secrets, and no
   clock inside the comparison. Every list is sorted by fingerprint, then kind
   (then detail where both exist); coverage sources are sorted by name. Empty
   lists marshal as `[]`. The JSON Schema is
   `docs/schema/diff-v1.schema.json`.

## Consequences

The diff contract can be published and tested before the CLI exists. Consumers
can trust the list order and the closed regression kinds, and a coverage drop
is visible without failing the run. Adding a new regression kind follows the
ADR 0007 rules for closed enums.
