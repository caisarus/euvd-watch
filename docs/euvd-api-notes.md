# EUVD API notes (beta)

ENISA's European Union Vulnerability Database exposes a public API. It is in beta,
so treat everything here as subject to change and verify against the live service.

- Base: `https://euvdservices.enisa.europa.eu/api`
- Search endpoint supports text queries, paging, an `exploited` filter (actively-exploited
  view), and EPSS scores.
- Front-end: `https://euvd.enisa.europa.eu`

## Implications for euvd-watch
- The `exploited` flag is the primary signal for the CRA Article 14 24h reporting trigger (M4).
- Metadata completeness varies → matching (M2) must be multi-strategy with confidence scoring.
- Expect rate limits / occasional instability → cache locally, sync incrementally, degrade gracefully.
- Keep a source-abstraction layer so OSV / CISA KEV can supplement EUVD.

> Confirm exact parameter names and response shape against the live API before relying on them.
