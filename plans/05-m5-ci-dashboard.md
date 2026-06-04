# plans/05 — M5: CI integrations + `watch` + accessible dashboard

> **RO:** Pasul 5. Execută integral, gate verde, commit-uri indicate. Preconditie: `plans/02–04` terminate
> (matching, vex, cra). Atenție specială la accesibilitate — e cerință de grant.

## Obiectiv

Leagă tot într-o comandă `watch`, produ un dashboard HTML static accesibil (WCAG 2.1 AA) și oferă
template-uri CI gata de folosit.

---

## Task M5.1 — Pipeline complet `watch`

**Editare:** `src/euvd_watch/cli.py` — `watch <sbom> [--out DIR]`:
- rulează M1 → M2 → M3 → M4 și scrie în `--out`: `report.html`, `result.json`, `vex.json`, și `early-warning-*.md`.
- **cod de ieșire non-zero** dacă există vreun match raportabil (exploatat) → permite gating în CI.

**Teste NOI:** `tests/test_watch.py` (sursă mock) — produce fișierele așteptate; exit code reflectă prezența unui match exploatat.

**Commit:** `M5: full-pipeline watch command with CI-friendly exit codes`

---

## Task M5.2 — Dashboard HTML accesibil (WCAG 2.1 AA)

**Fișier NOU:** `src/euvd_watch/web/report.py`
```python
def render_report(result: dict) -> str: ...   # HTML static, self-contained (fără server)
```
**Cerințe WCAG 2.1 AA (cerință NLnet — nu sări peste):**
- landmark-uri semantice (`<main>`, `<nav>`), heading-uri în ordine;
- `<table>` cu `<caption>` și `<th scope>`;
- contrast ≥ 4.5:1;
- **niciun status doar prin culoare** — adaugă etichetă text/icon pe lângă culoare;
- focus vizibil la tastatură; atribut `lang`; `<title>` descriptiv; toate controalele etichetate.
- (Folosește skill-ul `frontend-design` pentru tokenii de stil dacă lucrezi în Claude Code.)

**Teste NOI:** `tests/test_web.py` — output-ul conține landmark-uri, `<th scope>`, atribut `lang`, și o etichetă de status ne-bazată pe culoare per rând.

**Commit:** `M5: accessible (WCAG 2.1 AA) static HTML dashboard`

---

## Task M5.3 — Template-uri CI (dogfood)

**Fișiere NOI:**
- `examples/github-workflow.yml` — generează un SBOM (Syft/cdxgen), rulează `euvd-watch watch`, urcă `report.html` ca artifact, pică pe match exploatat.
- `examples/gitlab-ci.yml` — echivalent pentru GitLab.
- `action.yml` — composite GitHub Action care împachetează CLI-ul.

**Acceptare:** workflow-urile sunt YAML valid și end-to-end (includ pasul de generare SBOM).

**Commit:** `M5: GitHub/GitLab CI templates + composite action`

---

## Gate final
```bash
pytest -q
ruff check .
```
Bifează „Pas 5" în `PLAN.md`, treci la `plans/06-m6-release.md`.
