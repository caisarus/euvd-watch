# plans/01 — Foundations (config, errors, logging)

> **RO:** Acesta e PRIMUL pas. Execută-l integral, rulează gate-ul, apoi fă commit-urile indicate.
> Nu atinge alte module. Nu trece la `plans/02` până aici nu e totul verde.
> Context: scheletul + M1 (ingestie SBOM + `scan`) există deja.

## Obiectiv

Adaugă stratul de fundație de care depinde tot M2–M6: configurare centrală, ierarhie de erori,
logging structurat. Mic, self-contained, testabil.

## Preconditii

- Repo-ul are deja `src/euvd_watch/` cu M1 implementat și testele M1 verzi.
- `pyproject.toml` are deja `pydantic>=2.7`.

---

## Task F1 — Config

**Fișier NOU:** `src/euvd_watch/config.py`

- Implementează `Settings(BaseSettings)` din `pydantic-settings`, citită din env cu prefix `EUVD_WATCH_`,
  `env_file=".env"`, `extra="ignore"`. Câmpuri și default-uri:
  - `euvd_api_base: str = "https://euvdservices.enisa.europa.eu/api"`
  - `cache_dir: Path = Path(".euvd-watch/cache")`
  - `cache_ttl_seconds: int = 6*3600`
  - `http_timeout: float = 15.0`
  - `max_retries: int = 5`
  - `min_confidence: float = 0.7`  (matches sub acest prag → `needs_review`)
  - `epss_threshold: float = 0.5`  (folosit de trigger-ul CRA în M4)
  - `use_kev: bool = True`
- `get_settings() -> Settings` cache-uit cu `functools.lru_cache`.

**Editare:** în `pyproject.toml`, la `[project].dependencies`, adaugă `"pydantic-settings>=2.0"`
imediat după `"pydantic>=2.7"`.

**Teste NOI:** `tests/test_config.py`
- `Settings()` are default-uri sănătoase (`euvd_api_base` începe cu `https://`, `0 < min_confidence <= 1`, `max_retries >= 1`).
- override din env: `EUVD_WATCH_MIN_CONFIDENCE=0.9` și `EUVD_WATCH_USE_KEV=false` se aplică (folosește `monkeypatch.setenv`).
- `get_settings() is get_settings()` (cache).

**Acceptare F1:** testele de mai sus trec; `from euvd_watch.config import get_settings` funcționează.

**Commit:** `foundations: settings/config module`

---

## Task F2 — Errors + logging

**Fișier NOU:** `src/euvd_watch/errors.py` — ierarhie:
```
EuvdWatchError (base)
├── SbomError
│   └── UnknownSbomFormat
├── EuvdApiError
├── MatchError
└── ReportError
```

**Fișier NOU:** `src/euvd_watch/logging.py`
- `get_logger(name: str) -> logging.Logger`: logger sub namespace-ul `euvd_watch`, handler pe `stderr`,
  formatter structurat `key=value`. Câmpuri structurate pasate prin `extra={"context": {...}}`.
- **Nu loga niciodată secrete sau conținutul complet al SBOM-ului.**
- Atenție: fișierul se numește `logging.py` dar `import logging` în interior referă stdlib (import absolut în py3) — e ok.

**Editare:** `src/euvd_watch/sbom/ingest.py`
- Adaugă, după `from pathlib import Path`:
  `from euvd_watch.errors import SbomError, UnknownSbomFormat  # noqa: F401  (re-exported)`
- Șterge definiția locală:
  ```python
  class UnknownSbomFormat(ValueError):
      """Raised when the input is neither CycloneDX nor SPDX JSON."""
  ```
- Back-compat: `ingest.UnknownSbomFormat` trebuie să rămână importabil (acum vine din `errors.py`).

**Teste NOI:** `tests/test_errors.py`
- ierarhia: `issubclass(SbomError, EuvdWatchError)`, `issubclass(UnknownSbomFormat, SbomError)`, `issubclass(EuvdApiError, EuvdWatchError)`.
- back-compat: `ingest.UnknownSbomFormat is errors.UnknownSbomFormat`.
- `ingest.parse({"nope": True})` ridică `errors.UnknownSbomFormat`.

**Acceptare F2:** testele trec; testele M1 existente rămân verzi (compatibilitate înapoi).

**Commit:** `foundations: error hierarchy + structured logging`

---

## Gate final al pasului (obligatoriu)

```bash
pip install -e ".[dev]" "pydantic-settings>=2.0"
pytest -q          # toate testele (M1 + foundations) verzi
ruff check .       # curat
```

Când ambele sunt verzi și commit-urile sunt făcute, bifează „Pas 1 — Foundations" în `PLAN.md`
și treci la `plans/02-m2-euvd-matching.md`.