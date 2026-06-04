# euvd-watch — research log

Living log of what was built, decisions made, problems hit, and open questions.
Newest entries on top. Append/revise after every push (see `CLAUDE.md`).

---

## 2026-06-04 — Pas 1 Foundations completed (config + errors + logging)

**Built**
- `errors.py`: single base `EuvdWatchError` with stage-specific subclasses
  (`SbomError` → `UnknownSbomFormat`, `EuvdApiError`, `MatchError`, `ReportError`).
  Callers can catch the whole family with one clause.
- `logging.py`: `get_logger()` namespaced under `euvd_watch`; one stderr handler attached
  once to the root logger (children propagate up — no duplicate handlers). `StructuredFormatter`
  emits `key=value` lines; structured fields go through `extra={"context": {...}}`. Documented
  rule: never log secrets or full SBOM contents.
- `config.py` (was already in tree from F1): pydantic-settings `Settings` + cached `get_settings()`.

**Decisions**
- `ingest.py` re-exports `SbomError`/`UnknownSbomFormat` from `errors` (forward/back-compat surface)
  rather than defining them locally — keeps the canonical hierarchy in one place.
- Structured log values are quoted via `json.dumps` only when ambiguous (whitespace / `=` / `"` /
  empty), so simple values stay clean (`components=42`) and messages with spaces stay parseable
  (`msg="ingested sbom"`).

**Problems / corrections**
- `plans/01-foundations.md` F2 assumed M1 was already implemented (it told us to delete a local
  `UnknownSbomFormat` from `ingest.py` and to test `ingest.parse({...})`). Reality: M1 is a stub —
  `sbom.load()` raises `NotImplementedError`, there is no `parse()`, and every CLI command prints
  "not implemented yet". Adapted: added the re-export, deferred the `parse()` applicability test to M1.
- `plans/plan.md` falsely marked **M1 ✅**. Corrected to "M1 (schelet)" and fixed the "current state"
  prose; ticked **Pas 1 — Foundations**.
- Gate run surfaced a pre-existing mypy error in `euvd/client.py` (`params: dict[str, object]` doesn't
  satisfy httpx's `params` type). Fixed to `dict[str, str | int]`.

**Verification:** `pytest -q` → 12 passed · `ruff check .` → clean · `mypy src` → no issues (19 files).
End-to-end smoke: config defaults load, error hierarchy + `ingest` re-export resolve, structured log
line writes to stderr.

**Open questions**
- M1 (SBOM ingest/normalize) is the next real work, not M2 as the arch table's milestone numbering might
  suggest — `scan` and `sbom.load()`/`normalize` are unimplemented. Decide whether to build M1 properly
  before M2 (EUVD client + matching), since matching needs normalized components.
- EUVD beta API parameter names (`text`, `exploited`, `page`, `size`) are assumed in `client.py` and
  flagged as possibly-changing; confirm against live API during M2.
- Logging: no log-level env knob yet (defaults to INFO). Add `EUVD_WATCH_LOG_LEVEL` if/when needed.
