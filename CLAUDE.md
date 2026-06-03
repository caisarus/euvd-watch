# euvd-watch — CLAUDE.md

## Project Identity

`euvd-watch` is an **EUVD-native software supply-chain vulnerability watch + EU Cyber Resilience Act (CRA) reporting toolkit**. It ingests an SBOM, matches every component against ENISA's **European Union Vulnerability Database (EUVD)** (including the *actively-exploited* flag and EPSS scores), produces machine-readable **OpenVEX** statements to cut false-positive noise, and — when a component is hit by an actively-exploited vulnerability — **drafts the CRA Article 14 notification, starts the 24-hour clock, and writes a tamper-evident audit trail**.

Status: **pre-alpha / WIP**, built in the open while applying for an NGI Zero Commons Fund (NLnet) grant. License: **EUPL-1.2**.

Design principles: reuse don't reinvent (wrap Syft/cdxgen, OpenVEX, OSV); EUVD-first with OSV/CISA KEV as supplements; conservative VEX (never auto-suppress real risk); human-in-the-loop reporting (draft, never auto-file); everything auditable and explainable.

---

## Tech Stack

- **Language:** Python ≥ 3.10 (`src/` layout, package `euvd_watch`)
- **CLI:** [Typer](https://typer.tiangolo.com/) — entry point `euvd_watch.cli:app` (`euvd-watch` console script)
- **HTTP:** httpx (EUVD API client; beta-API resilience — caching, short timeouts, graceful degradation)
- **Models/config:** pydantic v2 + pydantic-settings
- **Build:** hatchling (`pyproject.toml`, packages `src/euvd_watch`)
- **Tests:** pytest (`testpaths = ["tests"]`, `pythonpath = ["src"]`)
- **Lint/format:** ruff (line-length 100, target py310)
- **Types:** mypy
- **CI:** GitHub Actions (`.github/workflows/ci.yml`) — `pip install -e ".[dev]"`, `ruff check .`, `pytest -q`

---

## Module / Milestone Map

| Module | Milestone | Responsibility |
|---|---|---|
| `euvd_watch.sbom` | M1 | Parse CycloneDX/SPDX into a normalized `Component` model; reconcile PURL/CPE. |
| `euvd_watch.euvd` | M2 | EUVD API client + multi-strategy matching engine with confidence scoring. |
| `euvd_watch.vex` | M3 | Generate OpenVEX statements with explainable applicability justifications. |
| `euvd_watch.cra` | M4 | Reporting trigger + CRA Article 14 drafting, 24h clock, tamper-evident audit log. |
| `euvd_watch.integrations` | M5 | GitHub Actions / GitLab CI templates + packaging. |
| `euvd_watch.web` | M5 | Self-hostable, WCAG-compliant dashboard. |
| `euvd_watch.cli` | all | Thin CLI that wires the stages together. |

See `ARCHITECTURE.md` for the data flow and `plans/` for the milestone breakdown (`01-foundations.md` → `06-m6-release.md`).

---

## Key Files

| File | Purpose |
|---|---|
| `src/euvd_watch/cli.py` | Typer CLI; commands mirror pipeline stages (`scan`, `match`, `vex`, `report`, `watch`). |
| `src/euvd_watch/config.py` | pydantic-settings configuration. |
| `pyproject.toml` | Build, deps, ruff/pytest config, console script. |
| `.github/workflows/ci.yml` | CI: install, ruff check, pytest. |
| `examples/sample-sbom.cdx.json` | Sample CycloneDX SBOM for local testing. |
| `docs/euvd-api-notes.md` | Notes on ENISA's EUVD (beta) API. |

---

## Development

### Setup (editable install with dev deps)

```bash
pip install -e ".[dev]"
```

### Run the CLI

```bash
euvd-watch version
euvd-watch scan examples/sample-sbom.cdx.json
euvd-watch match examples/sample-sbom.cdx.json --exploited-only
# or, without installing the console script:
python -m euvd_watch version
```

### Test, Lint, Type-check (run before marking work done)

```bash
pytest -q                       # tests (use the /test skill for coverage)
ruff check .                    # lint (matches CI); ruff format . to format
mypy src                        # type-check
```

Prefer the `/test` and `/lint` skills — they run these and report results consistently with CI.

---

## Code Conventions

- **Python:** PEP 8, snake_case; `from __future__ import annotations` at the top of modules. Keep to ruff line-length 100.
- **Typer:** keep CLI command bodies thin — wire stages together, push real logic into the module packages (`sbom`, `euvd`, `vex`, `cra`).
- **Types:** annotate public functions; mypy must pass on `src`.
- **Models:** use pydantic v2 models for structured data (`Component`, `Sbom`, VEX/CRA payloads); config via pydantic-settings, never hardcode secrets or API base URLs.
- **EUVD client:** treat the API as beta — short timeouts, local caching, incremental sync, graceful degradation. Never let a flaky upstream crash the pipeline.
- **VEX:** conservative defaults. Uncertain applicability stays `under_investigation`; never silently suppress a finding.
- **CRA reporting:** drafting only. Nothing is submitted to ENISA automatically — a human confirms before anything is filed. Every decision is logged in the audit trail.

---

## Workflow Orchestration

### 1. Plan Mode Default

- Enter plan mode for ANY non-trivial task (3+ steps or architectural decisions)
- If something goes sideways, STOP and re-plan immediately
- Use plan mode for verification steps, not just building
- Write detailed specs upfront to reduce ambiguity

### 2. Subagent Strategy

- Use subagents liberally to keep main context window clean
- Offload research, exploration, and parallel analysis to subagents
- For complex problems, throw more compute at it via subagents
- One task per subagent for focused execution

### 3. Self-Improvement Loop

- After ANY correction from the user: update `tasks/lessons.md` with the pattern
- Write rules for yourself that prevent the same mistake
- Ruthlessly iterate on these lessons until mistake rate drops
- Review lessons at session start for relevant project

### 4. Verification Before Done

- Never mark a task complete without proving it works
- Run `pytest -q`, `ruff check .`, and `mypy src` and show the output — match CI before declaring done
- Ask yourself: "Would a staff engineer approve this?"
- For a feature touching the pipeline, exercise it end to end against `examples/sample-sbom.cdx.json`

### 5. Demand Elegance (Balanced)

- For non-trivial changes: pause and ask "is there a more elegant way?"
- If a fix feels hacky: "Knowing everything I know now, implement the elegant solution"
- Skip this for simple, obvious fixes — don't over-engineer
- Challenge your own work before presenting it

### 6. Autonomous Bug Fixing

- When given a bug report: just fix it. Don't ask for hand-holding
- Point at logs, errors, failing tests -- then resolve them
- Zero context switching required from the user

---

## Task Management

- **Plan First:** Write plan to `tasks/todo.md` with checkable items
- **Verify Plan:** Check in before starting implementation
- **Track Progress:** Mark items complete as you go
- **Explain Changes:** High-level summary at each step
- **Document Results:** Add review section to `tasks/todo.md`
- **Capture Lessons:** Update `tasks/lessons.md` after corrections

---

## Core Principles

- **Simplicity First:** Make every change as simple as possible. Impact minimal code.
- **No Laziness:** Find root causes. No temporary fixes. Senior developer standards.
- **Minimal Impact:** Only touch what's necessary. No side effects with new bugs.

---

## Security Notes

- This is a security tool — correctness of vulnerability matching and VEX/CRA output is paramount. A false "not affected" is worse than a false positive.
- **Never auto-suppress or auto-file.** VEX defaults conservative; CRA notifications are drafts a human must confirm.
- **No secrets in the repo.** API tokens / config via environment / pydantic-settings, never hardcoded or committed.
- Keep the EUVD `exploited` trigger definition defensible and configurable (EUVD flag + CISA KEV overlap + EPSS threshold).

---

## Git Workflow

- After each full request is complete and verified, run `git add`, `git commit`, and `git push`
- Do not commit mid-task or after individual file changes — wait until the entire request is done and working
- Commit messages must be descriptive and follow this format:

  ```
  <type>(<scope>): <short summary>

  - What was requested and what changed
  - Which files were affected
  - Any side effects or notable decisions
  ```

- Valid types: `feat`, `fix`, `refactor`, `chore`, `docs`, `test`
- Example: `feat(euvd): add PURL-first matching with confidence scoring`
- Push immediately after committing — never leave committed changes un-pushed
- If a push fails, resolve the conflict before moving on to any other task

### On Every Git Push

After every `git push`, perform these two updates before moving on:

1. **Update memory files** — Review what changed in the push and update the relevant memory files under `~/.claude/projects/-mnt-c-Users-cezar-Desktop-workspace-euvd-watch/memory/` (and its `MEMORY.md` index). Add new memories or update existing ones to reflect any new project context, user preferences, feedback, or references learned during the work.

2. **Update `plans/research.md`** — Append or revise entries in `plans/research.md` to reflect what was built, decisions made, problems encountered, and any open questions. This file is the living research log for the project.
