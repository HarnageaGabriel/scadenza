# `scadenza diff`

`scadenza diff OLD.json NEW.json` compares two `scadenza.scan/v1` snapshots and reports what changed: certificates added, removed, or changed, findings added or resolved, regressions, and a coverage drop. It is read-only and needs no network, configuration, or second scan; the comparison uses only the two documents.

```sh
scadenza scan --domain example.com --format json > old.json
scadenza scan --domain example.com --format json > new.json
scadenza diff old.json new.json
scadenza diff old.json new.json --format json
scadenza diff old.json new.json --fail-on-regression
```

The first argument is the older snapshot and the second is the newer one. Both must be readable `scadenza.scan/v1` JSON files, for example outputs of `scadenza scan --format json`. `-` is not accepted as a path (`SCD-0001`). A file that cannot be read, does not decode as a scan document, has another `schema_version`, or is missing or null `certificates`, `findings`, or `coverage` reports [`SCD-0036`](../diagnostics/SCD-0036.md) and exits 2 without a diff, as do null array elements, a certificate without `fingerprint_sha256`, and duplicate `fingerprint_sha256` values.

Options:

- `--format table|json` selects table (default) or versioned JSON.
- `--fail-on-regression` exits 3 when the diff reports at least one regression. Without it, regressions are still reported and the command exits 0.

Certificates match by `fingerprint_sha256`. `added` holds only new fingerprints, `removed` only old ones, and `changed` holds fingerprints present in both whose `renewal.mode`, `renewal.health`, `public`, `owners`, or `correlation_method` differ. Findings are a set keyed by `(kind, fingerprint, detail)`: a set still in the new snapshot and not the old is `findings_added`, the reverse is `findings_resolved`.

Regressions are a closed list derived from those lists. Each has `kind`, `fingerprint`, `names`, and `detail`:

- `new-finding` - a finding in `findings_added` whose kind is in the default `--fail-on` set;
- `renewal-mode` - a changed certificate whose mode went `automatic` to `manual` or `unknown`;
- `renewal-health` - a changed certificate whose health moved to a worse level, ordered by the `internal/renewal` health declaration: `healthy`, `degraded`, `configured`, `unknown`, where a later level is worse;
- `manual-certificate-added` - a certificate in `added` with renewal mode `manual`.

Everything else is informational. A change the evidence cannot settle, including an unrecognized health value, is not a regression.

Coverage is reported, never a regression by itself. The document records `old_ratio`, `new_ratio`, the sources whose status changed (`name`, `old`, `new`; absent is the empty string), and `coverage_decreased`, true when the new ratio is lower than the old ratio, so a smaller inventory is not mistaken for improvement.

The table starts with `DIFF old_generated_at=... new_generated_at=...` and then prints only the sections that have content:

- `ADDED` and `REMOVED` list certificates with columns `FINGERPRINT`, `NAMES`, `MODE`, `HEALTH`, `PUBLIC`, `OWNERS`.
- `CHANGED` lists one row per differing field with columns `FINGERPRINT`, `NAMES`, `FIELD`, `OLD`, `NEW`.
- `FINDINGS ADDED` and `FINDINGS RESOLVED` list findings with columns `KIND`, `FINGERPRINT`, `NAMES`, `DETAIL`.
- `REGRESSIONS` lists regressions with columns `KIND`, `FINGERPRINT`, `NAMES`, `DETAIL`.
- `COVERAGE` appears only when `coverage_decreased` is true, with the old and new ratios and the changed sources.
- `SUMMARY` ends the output with `added`, `removed`, `changed`, and `regressions` counts.

Table fingerprints are abbreviated to 12 characters plus an ellipsis; `--format json` keeps the full values. JSON follows [`scadenza.diff/v1`](../schema/diff-v1.schema.json) and is deterministic: every list is sorted by fingerprint, then kind (then detail where both exist), and coverage sources by name, with empty lists written as `[]`. The comparison performs no network access, reads no clock, and reports no secrets; only `generated_at` uses the current clock.

Example output:

```text
DIFF old_generated_at=2026-12-26T23:26:43Z new_generated_at=2026-12-26T23:26:44Z
CHANGED
FINGERPRINT    NAMES                       FIELD         OLD        NEW
7dc4d85cf1e3…  github.com, www.github.com  renewal.mode  automatic  unknown
REGRESSIONS
KIND          FINGERPRINT    NAMES                       DETAIL
renewal-mode  7dc4d85cf1e3…  github.com, www.github.com  renewal mode changed from automatic to unknown
SUMMARY added=0 removed=0 changed=1 regressions=1
```

This run exits 0; with `--fail-on-regression` it exits 3.

Exit codes: 0 on success (`--fail-on-regression` and no regression), 2 on a usage or input error (`SCD-0001`, [`SCD-0036`](../diagnostics/SCD-0036.md)), 3 with `--fail-on-regression` when at least one regression is reported, and 130 when interrupted. See [exit codes](../exit-codes.md).

See also [`scadenza scan`](scan.md), [`scadenza ct`](ct.md), and [`scadenza version`](version.md).
