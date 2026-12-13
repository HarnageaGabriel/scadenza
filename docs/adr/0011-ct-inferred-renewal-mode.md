# ADR 0011: CT-inferred automatic renewal mode

## Context

ADR 0006 decision 5 made Certificate Transparency cadence evidence only: "The
issuance cadence observed in Certificate Transparency is shown as evidence,
never as the classification." A certificate seen only in CT was therefore
`unknown`. ADR 0010 decision 3 puts the rate of `unknown` results first, and
most publicly trusted certificates renewed by a controller are visible only
through CT when scadenza cannot read the cluster. A long, regular, current
issuance history is exactly the trace an automatic renewal loop leaves, and it
is observed evidence, not a guess from a name or an issuer.

## Decision

A CT history classifies a certificate as `automatic` when no other branch
found a mechanism and no Key Vault policy exists for it, and every guardrail
holds:

1. The issuances carry exactly the certificate's name set: no missing name and
   no extra name.
2. At least four collapsed issuances fall in the fixed 365-day window (three
   intervals).
3. Every interval is at most 85% of the issued lifetime: each renewal happened
   before expiry.
4. The intervals are regular: the largest is at most 1.5 times the smallest.
5. The history is still current: the most recent issuance is at most 85% of the
   lifetime before the evaluation instant, so a history that stopped does not
   classify.

For this inference, issuances of the same name set less than 24 hours apart
collapse into one round: different CAs can issue for the same names hours apart
within a single renewal. The cadence evidence (`ct-issuances-365d`,
`ct-median-interval-days`) keeps its one-hour collapse.

CT sources such as Cert Spotter return only unexpired certificates, so a
90-day certificate renewed every ~60 days shows only two issuances and the
four-issuance rule never fires for it. Therefore, when the issued lifetime is
at most 100 days, two or three collapsed issuances in the window are enough
when every interval is between 50% and 75% of the lifetime (inclusive). This
is a weaker inference — one or two intervals are less evidence than three —
but it keeps every other guardrail, including the currency check, and is still
labelled by `ct-cadence-inferred`.

The verdict records four evidence facts with source `ct`:
`ct-cadence-issuances`, `ct-cadence-median-interval-days`,
`ct-cadence-lifetime-days`, and `ct-cadence-inferred=automatic`.

There is no CA allowlist: repetition itself is the evidence, so a CA below a
reseller (for example Cloudflare through SSL.com) is not excluded. CT never
infers `manual`. Health is not upgraded: without an operational signal it
stays `unknown`. A declared `manual`, a cert-manager `Certificate`, an
annotated Secret, or a Key Vault policy keeps precedence.

This supersedes the clause of ADR 0006 decision 5 quoted above; the rest of
decision 5 stands, and missing evidence is still `unknown`, never a guess.

## Consequences

Fewer publicly renewed certificates are `unknown`, and every inferred mode is
explainable from the recorded facts. The thresholds are conservative: an
irregular, expired, or stale history stays `unknown`. An automation that
stopped recently keeps the `automatic` label until the history goes stale, and
health stays `unknown`, so scadenza claims no operational confirmation. The
JSON schema is unchanged: `automatic` and free-string evidence facts were
already allowed by `scadenza.scan/v1`.