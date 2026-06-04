# Todo

Working task list for euvd-watch. Per `CLAUDE.md`: plan first here with checkable items, track progress as you go, and add a review section when a request is complete.

## Active

- [ ] (no active task)

## Review

### 2026-06-04 — Finish Pas 1 (Foundations)

F1 (config) was already in the tree and green; this request completed **F2 (errors + structured logging)**.

**Added**
- `src/euvd_watch/errors.py` — `EuvdWatchError` base with `SbomError` → `UnknownSbomFormat`, `EuvdApiError`, `MatchError`, `ReportError`.
- `src/euvd_watch/logging.py` — `get_logger()` namespaced under `euvd_watch`, single stderr handler, `StructuredFormatter` emitting `key=value` lines; context via `extra={"context": {...}}`. Doc note: never log secrets / full SBOM.
- `tests/test_errors.py`, `tests/test_logging.py`.

**Changed**
- `src/euvd_watch/sbom/ingest.py` — re-export `SbomError`/`UnknownSbomFormat` from `errors` (back-compat surface).
- `src/euvd_watch/euvd/client.py` — `params` typed `dict[str, str | int]` (was `dict[str, object]`); pre-existing mypy error surfaced by the gate.

**Deviation from spec:** `plans/01-foundations.md` F2 assumed M1 was built (delete a local `UnknownSbomFormat`, test `ingest.parse({...})`). M1 is still a stub (`load()` raises `NotImplementedError`, no `parse()`), so we added the forward-compat re-export and deferred the `parse()` applicability test to M1. Corrected the false "M1 ✅" in `plans/plan.md`.

**Verified:** `pytest -q` → 12 passed · `ruff check .` → clean · `mypy src` → no issues (19 files). End-to-end smoke confirmed config defaults, error hierarchy + re-export, and a real structured log line to stderr.
