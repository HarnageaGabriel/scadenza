# When to use scadenza, and when not to

scadenza inventories the public TLS certificates of an organization and
reports where each one lives and whether its renewal is automatic. It is a
read-only CLI built for CI, not a monitoring service. This page compares it
by category of tool, so you can pick the right one for the job.

## Categories

| Category | What it sees | What it misses |
|---|---|---|
| Single-domain web checkers | The certificate one domain serves right now, and its expiry date | Other hosts and subdomains, where the certificate lives, who renews it |
| Certificate Transparency search tools (crt.sh, Cert Spotter) | What was publicly issued for a domain | What is actually served, renewal ownership, anything not publicly logged |
| Host/port TLS scanners | What the hosts and ports you name serve right now | Issuance history, cluster and vault inventories, renewal evidence |
| In-cluster certificate controllers (cert-manager) | Certificates they issue and renew inside their cluster | Certificates outside their issuers; the issued-versus-served picture across sources |
| Key vault built-in expiry alerts | Expiry events for certificates stored in that vault | Certificates outside the vault, and who renews them elsewhere |
| Commercial discovery/management platforms | Broad discovery, dashboards, alerting and workflow, depending on the product | Varies by product; verify it reports renewal evidence, not just expiry dates |
| Generic expiry monitors | Dates and alerts for the endpoints you configure | Certificates you did not configure; where they live and who renews them |

scadenza merges several of these views: Certificate Transparency logs, live
TLS handshakes, Kubernetes with cert-manager and a cloud key vault,
correlated by SHA-256 fingerprint. For each certificate it reports renewal
mode (automatic, manual or unknown) with the evidence behind the answer.

## Choose something else if

- You need a quick answer for one domain. A web checker is faster: no
  install, no configuration.
- You only want issuance history. Query Certificate Transparency directly
  with crt.sh or Cert Spotter; `scadenza ct` wraps the same sources.
- You need continuous alerting or a dashboard. An expiry monitor or a
  management platform does that; scadenza produces reports you gate CI on.
- You need certificates renewed. cert-manager and other renewal automation
  do the renewing; scadenza only reports what is missing.
- You need an expiry calendar for private PKI. That is out of scope for
  scadenza; use a monitor or platform that covers private certificates.

## scadenza's limits

- Early 0.x software: JSON output follows
  [ADR 0007](adr/0007-json-compatibility.md), which allows only additive changes
  within a `schema_version`.
- It does not renew anything. Cluster and cloud access is read-only.
- No passive network capture: only the domains and hosts you name are
  scanned.
- No web dashboard: output is table, JSON or CSV with documented exit
  codes.
- No private PKI expiry calendar: the lifetime rules it applies are for
  publicly trusted certificates.
- Cert Spotter, the default Certificate Transparency source, returns only
  unexpired certificates, so the issuance history it offers is short.
- Renewal mode can be `unknown`. Missing evidence is reported as unknown,
  never guessed.
- Azure Key Vault is the only cloud certificate store it reads today.

See the [README](../README.md) for the full picture, [`ct`](cli/ct.md) and
[`scan`](cli/scan.md) for the commands, and [renewal](renewal.md) for how
renewal evidence works.