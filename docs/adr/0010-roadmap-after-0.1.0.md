# ADR 0010: Roadmap after 0.1.0

## Context

From 2027-03-15 the maximum lifetime of publicly trusted TLS certificates
drops to 100 days (CA/Browser Forum ballot SC-081v3), and in 2029 to 47 days.
Teams that renew by hand need to find those certificates before the first
step, so scadenza has to be usable early in 2027.

ADR 0006 brings scadenza to 0.1.0. M4a, M4b and M5 are done on main, including
the renewal classification with the manual-renewal workload at 200, 100 and
47 days, and Azure Key Vault.

## Decision

1. **0.1.0 by mid-January 2027, earlier if it is ready.** It ships
   Certificate Transparency, scan with TLS probes, Kubernetes with
   cert-manager, and Azure Key Vault. The JSON output schema is frozen at
   0.1.0 under the rules of ADR 0007.
2. **Small, frequent releases after 0.1.0,** about every one to two weeks,
   with the same release checks as 0.1.0: checksums, signatures, provenance
   and release notes.
3. **Make the renewal classification more reliable.** Deciding whether a
   certificate is renewed by hand or automatically is the main value of
   scadenza, so its evidence and its rate of `unknown` results get work
   first.
4. **A GitHub Action for scheduled checks** that fails when certificates are
   renewed by hand.
5. The items ADR 0006 already lists after 0.1.0 follow in this order unless
   user feedback says otherwise: snapshot diff, SARIF if a sensible mapping
   exists, and renewal history. SARIF is settled by
   [ADR 0013](0013-sarif-output.md): scadenza does not emit it for now.

No feature is held back to wait for adoption: core work lands as soon as it
is ready.

## Consequences

Frequent releases mean each one is small and the first run must keep working
from one release to the next. The JSON schema is frozen at 0.1.0, so later
output changes follow ADR 0007.
