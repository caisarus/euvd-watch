# plans/02 — M2: EUVD client + matching engine

> **RO:** Pasul 2. Execută integral, gate verde, commit-uri indicate. Nu trece la `plans/03` până nu e gata.
> Preconditie: `plans/01-foundations.md` terminat (`config`, `errors`, `logging` există).

## Obiectiv

Conectează SBOM-ul (M1) la EUVD: model de date pentru vulnerabilități, client robust (retry+cache+degradare
grațioasă), o abstracțiune de sursă (ca să adăugăm OSV/KEV ulterior) și un motor de matching multi-strategie
cu scor de încredere. La final, comanda `match` funcționează.

## Preconditii

- `config.get_settings()`, `errors.EuvdApiError/MatchError`, `logging.get_logger` disponibile.
- Adaugă `"respx>=0.21"` la `[project.optional-dependencies].dev` în `pyproject.toml` (mock HTTP în teste).

---

## Task M2.1 — Model EUVD

**Fișier NOU:** `src/euvd_watch/euvd/models.py`
```python
class EuvdVulnerability(BaseModel):
    id: str                      # ex. "EUVD-2025-1234"
    aliases: list[str] = []      # CVE etc.
    description: str | None = None
    epss: float | None = None    # 0..1
    exploited: bool = False      # flag "actively exploited" din EUVD
    cvss_score: float | None = None
    severity: str | None = None
    references: list[str] = []
    raw: dict = {}               # payload original (audit/debug)

    @classmethod
    def from_api(cls, payload: dict) -> "EuvdVulnerability": ...
```
- `from_api` mapează **defensiv** (toate câmpurile opționale; EUVD e beta cu metadate inegale). Numele
  câmpurilor din API se confirmă la rulare — pune fallback-uri și nu presupune chei.

**Teste NOI:** `tests/test_euvd_models.py` — `from_api` pe un payload complet și pe unul sărac (doar `id`).

**Acceptare:** parsează ambele fără excepție; câmpurile lipsă devin default-uri.

**Commit:** `M2: EUVD vulnerability model`

---

## Task M2.2 — Sursă abstractă + client robust

**Fișier NOU:** `src/euvd_watch/euvd/source.py`
```python
class VulnerabilitySource(Protocol):
    def search(self, text: str | None = None, exploited: bool | None = None,
               page: int = 0, size: int = 20, use_cache: bool = True) -> list[EuvdVulnerability]: ...
    def get_vulnerability(self, vuln_id: str) -> EuvdVulnerability: ...
```

**Editare:** `src/euvd_watch/euvd/client.py` (există ca schelet). Extinde `EuvdClient` să conformeze `VulnerabilitySource`:
- `search(...)` întoarce `list[EuvdVulnerability]` (parsează cu `from_api`); trimite `exploited` ca `"true"/"false"`.
- `get_vulnerability(vuln_id)` nou.
- **Retry/backoff:** exponențial cu jitter pe `429`/`5xx`/erori de conexiune, max `settings.max_retries`,
  respectă `Retry-After`. La epuizare ridică `errors.EuvdApiError`.
- **Cache pe disc:** JSON sub `settings.cache_dir`, cheie `sha256(endpoint+params)`, TTL `settings.cache_ttl_seconds`.
- **Degradare grațioasă:** dacă rețeaua pică DAR există cache expirat, întoarce-l cu un warning logat; nu pica pipeline-ul.
- Folosește `get_settings()` pentru base URL, timeout, retries, cache.

**Teste NOI:** `tests/test_euvd_client.py` (mock cu `respx`, fără rețea reală):
- param `exploited=True` ajunge ca `true` în query.
- backoff: 2× `503` apoi `200` → succes; 6× `503` → `EuvdApiError`.
- cache: al doilea `search` identic NU face al doilea apel HTTP.
- degradare: eroare de rețea + cache stale → întoarce cache-ul.

**Acceptare:** toate testele trec offline.

**Commit:** `M2: EUVD client with retry/backoff, caching, graceful degradation`

---

## Task M2.3 — Motor de matching

**Fișier NOU/Editare:** `src/euvd_watch/euvd/match.py`
```python
@dataclass
class MatchResult:
    component: Component
    vulnerability: EuvdVulnerability
    confidence: float        # 0..1
    strategy: str            # "purl" | "cpe" | "heuristic"
    needs_review: bool

class MatchEngine:
    def __init__(self, source: VulnerabilitySource, settings: Settings): ...
    def match_component(self, c: Component) -> list[MatchResult]: ...
    def match_sbom(self, sbom: Sbom) -> list[MatchResult]: ...
```
- Ordinea strategiilor + încrederea de bază: **PURL** = 1.0 → **CPE** = 0.9 → **heuristic** (din namespace/name + versiune din purl) = 0.5.
- `needs_review = confidence < settings.min_confidence`.
- Dedupe pe `vulnerability.id`, păstrează încrederea cea mai mare.

**Teste NOI:** `tests/test_match.py` (sursă mock):
- match pe purl → `confidence == 1.0`, `needs_review is False`.
- doar heuristic → `needs_review is True`.
- dedupe păstrează cel mai mare scor.

**Acceptare:** testele trec; nicio strategie nu crapă pe componente fără purl/cpe.

**Commit:** `M2: multi-strategy matching engine with confidence scoring`

---

## Task M2.4 — Wire CLI `match`

**Editare:** `src/euvd_watch/cli.py` — implementează `match`:
- load SBOM (M1) → `normalize.enrich` → `MatchEngine.match_sbom` → tabel sau `--json`.
- Flags: `--exploited-only`, `--min-confidence FLOAT`, `--json`.

**Test NOU:** `tests/test_integration_euvd.py` marcat `@pytest.mark.network` (lovește API-ul real, sărit implicit).
Adaugă în `pyproject.toml` `[tool.pytest.ini_options] markers = ["network: hits the real EUVD API"]`.

**Acceptare:** `euvd-watch match examples/sample-sbom.cdx.json --json` rulează offline (sursă goală/mock) fără să crape;
cu rețea, întoarce match-uri reale.

**Commit:** `M2: wire match command (exploited filter, min-confidence, json)`

---

## Gate final
```bash
pip install -e ".[dev]" respx
pytest -q          # offline, toate verzi
ruff check .
```
Bifează „Pas 2" în `PLAN.md`, treci la `plans/03-m3-vex.md`.
