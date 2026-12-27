# ADR 0013: SARIF output

Status: accepted (2026-12-27)

## Context

ADR 0010 decision 5 lists "SARIF if a sensible mapping exists"
([0010](0010-roadmap-after-0.1.0.md)). A mapping does not exist that is worth
shipping.

GitHub code scanning annotates a result through its `locations`, which refer to
a file of the repository or a generated build file; its documentation
recommends `artifactLocation.uri` relative to the repository root, and only
SARIF 2.1.0 is supported; uploads are capped at 10 MB gzip per file
(https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning).
scadenza findings describe certificates, hosts, Key Vault objects and Kubernetes
secrets, not lines of a source file. The only honest anchor would be the
scadenza configuration file or a workflow file, which would put findings on
lines that did not cause them and would mix certificate findings with code
alerts. Code scanning is also limited to repositories with the relevant GitHub
features enabled.

## Decision

scadenza does not emit SARIF for now: there is no `--format sarif`.

Alternatives:

- SARIF with logical locations only: the cited page documents only file
  locations, so code scanning has nothing to annotate; this was not tested.
- Anchoring findings to the scadenza configuration file or a workflow file: the
  location would be misleading.
- Keep JSON: it already carries every finding, and the composite Action writes
  a step summary and the JSON artifact
  ([github-actions.md](../ci/github-actions.md)).

The decision is reopened when a user needs SARIF for a specific consumer that
accepts logical locations, with a mapping from finding kind to rule id (the
kinds in `internal/inventory`) and the default `--fail-on` kinds mapped to level
`error`.

## Consequences

No SARIF option or schema is maintained, and CI integrations keep consuming the
JSON report. The renewal history item of ADR 0010 is next.
