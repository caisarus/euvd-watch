# euvd-watch

**EUVD-native software supply-chain vulnerability watch + EU Cyber Resilience Act reporting toolkit.**

> ⚠️ **Status: pre-alpha / work in progress.** APIs and structure will change. Built in the open while applying for an [NGI Zero Commons Fund](https://nlnet.nl/commonsfund/) grant.

`euvd-watch` connects software supply-chain transparency to **Europe's own vulnerability infrastructure** and to the concrete reporting duties of the **EU Cyber Resilience Act (CRA)**.

It ingests your **SBOM**, continuously matches every component against the **European Union Vulnerability Database (EUVD)** operated by ENISA — including its *actively-exploited* flag and EPSS scores — automatically produces machine-readable **VEX** statements to cut false-positive noise, and, when a component is hit by an actively-exploited vulnerability, **drafts the CRA Article 14 notification and starts the 24-hour clock** with a tamper-evident audit trail.

## Why this exists

SBOM generation (Syft, cdxgen) and scanning against US sources (NVD, OSV) are mature. But:

- **Nothing open is built around the EUVD** — Europe's own vulnerability database (operated by ENISA, live since 2025, still beta).
- **Nothing connects "exploited" status to the CRA's actual reporting workflow** (the 24-hour notification to ENISA).
- **VEX generation is still manual**, so teams drown in non-applicable findings.

`euvd-watch` fills that gap as a **self-hostable building block** that runs in CI/CD and on a schedule. It does **not** reinvent SBOM generators or scanners — it reuses them.

## Pipeline

```mermaid
flowchart LR
    A[SBOM<br/>CycloneDX / SPDX] -->|M1 ingest| B[Normalized<br/>components]
    B -->|M2 match| C[EUVD<br/>exploited + EPSS]
    C -->|M3| D[OpenVEX<br/>statements]
    C -->|M4 trigger| E[CRA Article 14<br/>draft + 24h clock + audit log]
    B -.->|M5| F[CI/CD · CLI · dashboard]
```

## Quickstart (WIP)

```bash
pip install euvd-watch          # not published yet
euvd-watch version
euvd-watch scan path/to/sbom.cdx.json     # M1 (stub)
euvd-watch match path/to/sbom.cdx.json --exploited-only   # M2 (stub)
```

## Roadmap

See [ROADMAP.md](ROADMAP.md). Six milestones, M1 → M6, from SBOM ingestion to a WCAG-compliant self-hostable dashboard.

## Design principles

- **Reuse, don't reinvent** — wrap Syft/cdxgen, OpenVEX, OSV; build only the missing glue.
- **EUVD-first**, with other sources (OSV, CISA KEV) as supplements.
- **Conservative VEX** — never auto-suppress something that might be real risk.
- **Human-in-the-loop reporting** — `euvd-watch` drafts; a human confirms before anything is filed.
- **Auditable** — every decision is explainable and logged.

## Contributing

Early contributors very welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Issues and discussions are open.

## License

[EUPL-1.2](LICENSE) (subject to confirmation). Documentation provided in English and Romanian.

## Funding

Applying to the NGI Zero Commons Fund (NLnet) as part of the [Next Generation Internet](https://ngi.eu) initiative. Core stays free and open; an optional managed/hosted offering will fund maintenance.
