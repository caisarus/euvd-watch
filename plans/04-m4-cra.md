# plans/04 — M4: CRA Article 14 reporting workflow

> **RO:** Pasul 4 — cel mai sensibil. Execută integral, gate verde, commit-uri indicate.
> Preconditie: `plans/02` (matching) terminat. **Regula de aur: NIMIC nu se trimite automat — doar draft-uri pentru revizuire umană.**

## Termene CRA (verificate — Regulament (UE) 2024/2847, Art. 14)

Obligații din **11 sep 2026** pentru o vulnerabilitate **exploatată activ**, de la momentul conștientizării:
1. **early warning ≤ 24h** (indicând statele membre unde produsul e disponibilizat),
2. **notificare ≤ 72h**,
3. **raport final ≤ 14 zile** după ce o măsură corectivă/de mitigare e disponibilă.
Depunere o singură dată prin **ENISA Single Reporting Platform (SRP)** → CSIRT coordonator + ENISA.

## Obiectiv

Decide când o componentă trece pragul de raportare, calculează termenele, redactează draft-ul de early-warning
și ține un jurnal de audit inviolabil. La final, comanda `report` funcționează — fără submit automat.

---

## Task M4.1 — Trigger de raportare

**Editare:** `src/euvd_watch/cra/trigger.py`
```python
@dataclass
class ReportingPolicy:
    require_exploited: bool = True
    epss_threshold: float = 0.5
    use_kev: bool = True

def should_report(match: MatchResult, policy: ReportingPolicy) -> tuple[bool, str]: ...
```
- Raportează dacă `vulnerability.exploited` (flag EUVD) SAU (`use_kev` și overlap KEV) SAU (`epss >= epss_threshold` și nu `require_exploited`).
- Întoarce și **motivul** (explicabil), pentru log și audit.

**Teste NOI:** `tests/test_cra_trigger.py` — tabel de adevăr peste exploited / epss / kev / policy.

**Commit:** `M4: CRA reporting trigger`

---

## Task M4.2 — Ceas de termene

**Fișier NOU:** `src/euvd_watch/cra/clock.py`
```python
@dataclass
class ReportClock:
    awareness_time: datetime                 # UTC, tz-aware
    def early_warning_due(self) -> datetime   # +24h
    def notification_due(self) -> datetime    # +72h
    def final_report_due(self, measure_available_at: datetime) -> datetime  # +14d
    def status(self, now: datetime) -> dict   # pending / due / overdue pe fiecare etapă
```
- Toate timpii **UTC tz-aware**; respinge `datetime` naiv (ridică `ValueError`).

**Teste NOI:** `tests/test_cra_clock.py` — matematica 24h/72h/14z; detecție overdue; respinge naive datetime.

**Commit:** `M4: Article 14 deadline clock`

---

## Task M4.3 — Draft early-warning

**Editare:** `src/euvd_watch/cra/report.py`
```python
def draft_early_warning(match: MatchResult, clock: ReportClock, manufacturer: str,
                        member_states: list[str], contact: dict) -> str: ...   # Markdown
```
Câmpuri (mapate pe conținutul early-warning ENISA SRP): producător; dată/oră raport (UTC); tip = vulnerabilitate
exploatată activ; produs(e) nume/versiuni/categorie; id vulnerabilitate (EUVD + alias CVE) + sumar 2–3 fraze;
status exploatare (confirmat/suspectat) + dovezi; severitate inițială (bază CVSS/EPSS); scop impact (state membre,
nr. estimat utilizatori, date la risc = placeholder); status curent; contact de follow-up; footer „notificare 72h urmează".
- **Banner vizibil:** `DRAFT — review before submitting via the ENISA Single Reporting Platform`.
- **Nu trimite nimic.** Doar fișier draft.

**Teste NOI:** `tests/test_cra_report.py` — draft-ul conține toate etichetele de câmp cerute, id EUVD + alias CVE, și banner-ul DRAFT.

**Commit:** `M4: CRA early-warning draft generator`

---

## Task M4.4 — Audit log inviolabil

**Fișier NOU:** `src/euvd_watch/cra/audit.py`
- JSONL append-only la `.euvd-watch/audit.log`. Fiecare intrare: `{ts, event, data, prev_hash, hash}`,
  unde `hash = sha256(prev_hash + canonical_json(ts, event, data))`.
- `append(event: str, data: dict) -> None` și `verify() -> bool` (reparcurge lanțul).

**Teste NOI:** `tests/test_cra_audit.py` — lanțul se verifică; modificarea oricărei intrări sparge `verify()`.

**Commit:** `M4: tamper-evident hash-chained audit log`

---

## Task M4.5 — Wire CLI `report`

**Editare:** `src/euvd_watch/cli.py` — `report`:
- `euvd-watch report <sbom> [--awareness-time ISO] [--manufacturer TEXT] [--member-states CSV] [--out DIR]`
- M1 → M2 → `should_report` → pentru fiecare match raportabil: scrie draft early-warning + status ceas + adaugă intrări audit.
- Afișează sumar cu termenele și nota explicită „nothing was submitted".

**Acceptare:** rulează offline (sursă mock), produce draft-uri + intrări audit, niciun apel de submit.

**Commit:** `M4: wire report command (drafts + clock + audit)`

---

## Gate final
```bash
pytest -q
ruff check .
```
Bifează „Pas 4" în `PLAN.md`, treci la `plans/05-m5-ci-dashboard.md`.
