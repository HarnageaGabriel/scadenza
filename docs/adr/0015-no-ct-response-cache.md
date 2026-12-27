# ADR 0015: No Certificate Transparency response cache

Status: accepted (2026-12-27)

## Context

Cert Spotter's anonymous quota is exhausted after a few scans in a row
(observed 2026-12-27: three consecutive scans of different domains all hit
SCD-0003), and the crt.sh fallback can be slow or answer 502 for large domains
(see the SCD-0037 fallback). A local cache of CT responses would let repeated
interactive runs avoid new requests.

## Decision

scadenza does not cache CT responses. Reasons:

- The main use is CI and scheduled jobs on ephemeral runners, where a cache is
  empty.
- scadenza is read-only and writes nothing outside the files the user names,
  and a cache would be state (location, permissions, TTL, invalidation,
  corruption, stale results hiding a new certificate or a revocation) that has
  to be secured and documented.
- The rate limit already has a remedy: `SCADENZA_CERTSPOTTER_KEY`, the
  once-per-run hint, and the crt.sh fallback.
- Results that must be kept can be saved as `scan` JSON and compared with
  `scadenza diff`.

Alternatives:

- Opt-in `--cache-dir` with TTL: adds the state and the staleness risk for a
  gain only in interactive repeat runs.
- A shared HTTP cache proxy: outside the tool.
- Longer Retry-After waits: blocks CI for unbounded time.

Reopen when: users report repeated interactive runs being blocked even with an
API key, or a CT source offers conditional requests (ETag/If-Modified-Since)
that make a cache safe without staleness.

## Consequences

First runs on shared networks can still hit the anonymous limit; the hint and
docs say how to fix it.
