# Architecture

`euvd-watch` is a small pipeline of independent modules. Each maps to one project milestone, so the grant deliverables and the codebase share the same boundaries.

## Modules

| Module | Milestone | Responsibility |
|---|---|---|
| `euvd_watch.sbom` | M1 | Parse CycloneDX/SPDX into a normalized `Component` model; reconcile PURL/CPE identifiers. |
| `euvd_watch.euvd` | M2 | Client for ENISA's EUVD API + multi-strategy matching engine with confidence scoring. |
| `euvd_watch.vex` | M3 | Generate OpenVEX statements with explainable applicability justifications. |
| `euvd_watch.cra` | M4 | Reporting trigger + CRA Article 14 notification drafting, 24h clock, tamper-evident audit log. |
| `euvd_watch.integrations` | M5 | GitHub Actions / GitLab CI templates + packaging. |
| `euvd_watch.web` | M5 | Self-hostable, WCAG-compliant dashboard. |
| `euvd_watch.cli` | all | Thin CLI that wires the stages together. |

## Data flow

1. **Ingest (M1).** An SBOM is parsed into `Sbom(components=[Component(...)])`. Identifiers are normalized.
2. **Match (M2).** Each component is queried against the EUVD. Matching tries PURL → CPE → vendor/product heuristics, attaches a confidence score, and records the EUVD `exploited` flag and EPSS score.
3. **VEX (M3).** For matched vulnerabilities, applicability heuristics emit OpenVEX. Uncertain cases stay `under_investigation`.
4. **Trigger + report (M4).** If a component is affected by an *actively-exploited* vulnerability above the configured threshold, a CRA Article 14 notification draft is produced and a 24h clock + audit entry are created. Nothing is submitted automatically.
5. **Run (M5).** The whole thing runs in CI or on a schedule; results surface in the CLI and the dashboard.

## Key design decisions

- **Source abstraction.** EUVD is primary, but the matching layer is source-agnostic so OSV/KEV can supplement it — important while EUVD is beta.
- **Beta-API resilience.** Local caching, incremental sync, short timeouts, graceful degradation.
- **Defensible "exploited" definition.** A single configurable trigger combining EUVD flag, CISA KEV overlap and EPSS threshold.
- **No silent suppression.** Conservative VEX defaults; everything logged and explainable.
