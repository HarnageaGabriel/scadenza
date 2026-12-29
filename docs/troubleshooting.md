# Troubleshooting

This page explains what each exit code and the most common diagnostics mean,
and what to do. The full rules live in the linked pages; nothing here changes
them.

## Which exit code wins

When several conditions hold, the highest-priority code is the exit code:
**130 > 2 > 4 > 3 > 5 > 0** ([exit codes, precedence](exit-codes.md#precedence)).

Work down this list to find your code:

1. **130**: the run was interrupted (Ctrl-C or `SIGTERM`). No report was
   written. Rerun it; see [interrupts in CI](#interrupts-and-maximum-duration-in-ci).
2. **2**: the command line, a flag value, `--config`, or a `scadenza diff`
   input was invalid. Fix the invocation; no scan work was done.
3. **4**: every requested external source was unavailable. Fix the source
   (network, credentials, RBAC), not the findings.
4. **3**: a finding of a kind selected by `--fail-on` is present. This is a
   verdict about the certificates; read the findings.
5. **5**: the scan was incomplete under `--strict` or `--min-coverage`. Read the
   coverage summary and [partial coverage](#partial-coverage).
6. **0**: success, and nothing selected by `--fail-on` is present. With
   `--strict` or `--min-coverage`, 0 also means the scan checked what it was
   asked to check.

Two pairs matter most in practice:

- **4 before 3.** An exit 4 means every requested source failed, so any finding
  would be an artifact of missing data. Exit 3 is only trustworthy when at
  least one source answered.
- **5 before 0.** An otherwise clean scan that did not check everything still
  exits non-zero, but only when `--strict` or `--min-coverage` is set.

## Exit 130: interrupted

- Meaning: Ctrl-C or `SIGTERM` stopped the run before it wrote its document.
  The last line on stderr is `interrupted`; diagnostics printed earlier stay
  ([exit codes, 130](exit-codes.md)).
- Fix: rerun. A run that already wrote its document keeps the exit code the
  results decide, so a signal that arrives after the write does not produce 130.

## Exit 2: usage or input error

- Meaning: an invalid flag value (`--fail-on`, `--min-coverage`, `--now`,
  `--config`), a negative `--max-duration` (`SCD-0001`), a bad configuration
  file (`SCD-0022`), an invalid `--fail-on` kind (`SCD-0021`), or a
  `scadenza diff` input that cannot be used (`SCD-0036`)
  ([exit codes, 2](exit-codes.md); [scan options](cli/scan.md#options)).
- Fix:
  - `SCD-0001`: the generic usage diagnostic. Read the message: fix the flag it
    names (for example a negative `--max-duration`), or, for a domain argument,
    pass it without scheme, port, path or wildcard; see
    [SCD-0001](diagnostics/SCD-0001.md).
  - `SCD-0021`: use only the documented kinds; `none` alone disables exit 3
    ([SCD-0021](diagnostics/SCD-0021.md)).
  - `SCD-0022`: fix the file to match [configuration](configuration.md)
    ([SCD-0022](diagnostics/SCD-0022.md)).
  - `SCD-0036`: pass two readable `scadenza.scan/v1` files, such as outputs of
    `scadenza scan --format json` ([SCD-0036](diagnostics/SCD-0036.md)).

## Exit 4: every requested source unavailable

- Meaning: at least one external source (Certificate Transparency, Kubernetes,
  or Azure Key Vault) was requested and every requested one failed. A failed
  TLS probe never causes exit 4; it is a `probe_errors` entry
  ([exit codes, scan](exit-codes.md); [scan exit codes](cli/scan.md#exit-codes)).
- Common causes and fixes:
  - Certificate Transparency unreachable, rate limited or failing:
    [SCD-0002](diagnostics/SCD-0002.md) (retry later or select another source),
    [SCD-0003](diagnostics/SCD-0003.md) (wait, or set
    `SCADENZA_CERTSPOTTER_KEY`; see [CT limits](cli/scan.md#certificate-transparency-limits)).
  - Kubernetes: [SCD-0014](diagnostics/SCD-0014.md) (401, unreachable API, or no
    requested list succeeded; check kubeconfig, `--kube-context` and RBAC).
  - Azure Key Vault: [SCD-0030](diagnostics/SCD-0030.md) (401; run `az login` or
    configure the default credential, then verify the vault URI) and
    [SCD-0032](diagnostics/SCD-0032.md) (no vault could be read at all).
- Exit 4 is also what a run returns when `--max-duration` ends with no data
  ([exit codes, maximum duration](exit-codes.md#maximum-duration)).

## Exit 3: blocking finding

- Meaning: a finding whose kind is in `--fail-on` exists. The default set is
  `live_only,not-compliant-at-issuance,renew-before-exceeds-lifetime,renewal-degraded`
  ([exit codes, failure policy](exit-codes.md#failure-policy)).
- Fix: read the finding. Per the failure policy, `ct_only` is excluded by
  default because it is noisy on CDNs. `live_only` means a live certificate is
  absent from CT (it may be private or untrusted; see
  [SCD-0011](diagnostics/SCD-0011.md) and [SCD-0013](diagnostics/SCD-0013.md)).
  Decide whether that certificate is expected. If it is, change the scope or
  `--fail-on` for that pipeline. Every finding is still printed.
- `scadenza ct` never exits 3, and `scadenza diff` exits 3 only with
  `--fail-on-regression` ([exit codes, diff](exit-codes.md#scadenza-diff)).

## Exit 5: incomplete scan

- Meaning: `--strict` found a partial or failed source, a failed probe, or an
  unchecked name, or `--min-coverage` was not met. Diagnostic:
  [SCD-0020](diagnostics/SCD-0020.md).
- Fix: see [partial coverage](#partial-coverage) below for the causes, then
  fix the cause, raise `--max-hosts`, or lower `--min-coverage` once the gap is
  understood ([SCD-0020 remediation](diagnostics/SCD-0020.md)).

## Exit 0: success

- Meaning: the command completed, and no finding of a kind selected by
  `--fail-on` is present. For `scadenza diff`, no regression is present when
  `--fail-on-regression` is set ([exit codes, 0](exit-codes.md)).
- Caution: 0 does not mean every host was checked unless you also pass
  `--strict` or `--min-coverage`. Without them, partial sources and warnings
  still exit 0. Check `coverage` in the JSON output.

## Partial coverage

A scan is partial when a source answered only part of what it was asked for.
Partial is not clean: `coverage` in the output says which source, which
targets, and why ([scan, coverage](cli/scan.md#coverage)).

Causes and where they come from:

- **Certificate Transparency limits**: the query stopped at the 50000-entry cap
  (`SCD-0034`, [SCD-0034](diagnostics/SCD-0034.md)), or the crt.sh full history
  failed with a 5xx or timeout and was retried with unexpired certificates only
  (`SCD-0037`, [SCD-0037](diagnostics/SCD-0037.md)).
- **Kubernetes RBAC**: a 403 on one requested list, while another list
  succeeded ([SCD-0015](diagnostics/SCD-0015.md)). Grant the read-only
  ClusterRole in [`deploy/rbac/`](../deploy/rbac/scadenza-readonly.yaml).
- **Azure Key Vault RBAC**: a 403 on a certificate or policy read skips that
  certificate ([SCD-0031](diagnostics/SCD-0031.md)); a 403 while listing a vault
  skips that vault. Grant the Key Vault Reader role at vault scope, as described
  in [Azure Key Vault](azure.md).
- **Host cap**: derived CT hosts beyond `--max-hosts` (default 200) are not
  probed ([SCD-0009](diagnostics/SCD-0009.md)). Explicit `--host` and `--domain`
  targets are never trimmed.
- **Unchecked names**: wildcard names are never probed
  ([SCD-0008](diagnostics/SCD-0008.md)); a name that fails host validation is
  listed as `invalid-name`
  ([scan, what gets probed](cli/scan.md#what-gets-probed)).
- **Probe failures**: a TLS probe that fails is a `probe_errors` entry and
  counts as a failed target ([SCD-0010](diagnostics/SCD-0010.md)).
- **Maximum duration**: a source that did not finish is partial, or failed if it
  produced nothing ([SCD-0035](diagnostics/SCD-0035.md)).

Not partial: a fallback source that an earlier source made unnecessary is
`not_requested`, not partial or failed
([scan, coverage](cli/scan.md#coverage)).

## Common diagnostics

| Code | Meaning | What to do |
| --- | --- | --- |
| [SCD-0002](diagnostics/SCD-0002.md) | CT source unavailable | Retry later or choose another source. |
| [SCD-0003](diagnostics/SCD-0003.md) | CT rate limit reached | Wait, or set `SCADENZA_CERTSPOTTER_KEY`. |
| [SCD-0007](diagnostics/SCD-0007.md) | CT fallback source used | Renewal mode may show `unknown`; set the key or retry later. |
| [SCD-0008](diagnostics/SCD-0008.md) | Wildcard name not probed | Pass a concrete host with `--host`. |
| [SCD-0010](diagnostics/SCD-0010.md) | TLS probe failed | Check the host name, reachability and port. |
| [SCD-0011](diagnostics/SCD-0011.md) | Presented certificate not trusted | Check chain and name, or treat it as private. |
| [SCD-0014](diagnostics/SCD-0014.md) | Kubernetes source unavailable | Check kubeconfig, `--kube-context`, connectivity and RBAC. |
| [SCD-0015](diagnostics/SCD-0015.md) | Kubernetes read forbidden | Grant the read-only ClusterRole. |
| [SCD-0020](diagnostics/SCD-0020.md) | Scan did not check everything | Fix the cause in [partial coverage](#partial-coverage). |
| [SCD-0030](diagnostics/SCD-0030.md) | Key Vault rejected the request (401) | `az login` or the default credential; verify the vault URI. |
| [SCD-0031](diagnostics/SCD-0031.md) | Key Vault read forbidden (403) | Key Vault Reader at vault scope, or certificate get and list. |
| [SCD-0032](diagnostics/SCD-0032.md) | Key Vault unavailable | Check network, DNS, vault URI and credentials. |
| [SCD-0035](diagnostics/SCD-0035.md) | Run reached `--max-duration` | Raise the limit or narrow the scope. |
| [SCD-0037](diagnostics/SCD-0037.md) | crt.sh history limited to unexpired | Narrow the scope, retry later, or use another source. |

The complete list is in the [diagnostic reference](diagnostics/README.md).

## Interrupts and maximum duration in CI

- `--max-duration` adds no exit code. A run that reaches the limit still writes
  its document with what it collected, and it exits with the code the run would
  have had: 5 under `--strict` or `--min-coverage` when not met, 3 when a
  blocking finding is present, 0 otherwise; 4 comes first when every requested
  external source produced no data. One `SCD-0035` warning goes to
  stderr ([exit codes, maximum duration](exit-codes.md#maximum-duration);
  [scan, maximum duration](cli/scan.md#maximum-duration)).
- An interrupt still wins over the limit: an interrupted run writes no document
  and exits 130, even when a limit is configured.
- In a CI script, a 130 writes no document. A shell redirect such as
  `> scadenza.json` still creates the file, so an empty artifact can appear;
  do not read it as a result. Treat 130 as a failed job and rerun. The CI guides show the
  `case` pattern used for each code: [GitLab CI](ci/gitlab-ci.md#exit-codes) and
  [Azure Pipelines](ci/azure-pipelines.md#exit-codes).
- A maximum duration is a time budget, not a pass. Use `--strict` with it if a
  cut-short run must fail the job (exit 5).
</content>
