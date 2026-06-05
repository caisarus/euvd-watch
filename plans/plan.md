# euvd-watch — MASTER PLAN

> **RO:** Acesta e planul complet al proiectului. Fiecare pas are un fișier separat în `plans/NN-*.md`
> cu specificația executabilă. Regula de lucru: **un pas pe rând**, de sus în jos. `claude-plan` scrie
> planul, `claude-exec` îl execută din `plans/`. Nu treci la pasul următor până gate-ul nu e verde.

---

## 1. Ce și de ce

`euvd-watch` este un toolkit open-source care leagă transparența lanțului de aprovizionare software
de infrastructura europeană de vulnerabilități și de obligațiile de raportare ale **EU Cyber Resilience
Act (CRA)**. Ingeră un **SBOM**, îl confruntă continuu cu **EUVD** (baza de date europeană de
vulnerabilități a ENISA, inclusiv flag-ul *actively exploited* și scorurile EPSS), generează automat
declarații **VEX**, iar când o componentă e lovită de o vulnerabilitate exploatată activ, **redactează
notificarea CRA Articolul 14 și pornește ceasul de 24h**, cu un jurnal de audit inviolabil.

Golul pe care îl umple: SBOM-generation și scanning (Syft, Trivy, OSV) sunt mature, dar **nimic open
nu e construit pe EUVD** și nimic nu leagă statusul „exploatat" de workflow-ul real de raportare CRA.

**Stare curentă:** schelet + Foundations (config + erori + logging) gata. M1 (ingestie SBOM + `scan`)
e încă schelet — `sbom.load()` ridică `NotImplementedError`, comenzile CLI printează „not implemented yet".

---

## 2. Arhitectură (modul → milestone)

| Modul | Milestone | Responsabilitate |
|---|---|---|
| `euvd_watch.config` / `errors` / `logging` | Foundations ✅ | Configurare, ierarhie de erori, logging structurat |
| `euvd_watch.sbom` | M1 (schelet) | Parsare CycloneDX/SPDX → model comun; normalizare PURL/CPE |
| `euvd_watch.euvd` | M2 | Client EUVD (retry+cache) + motor de matching multi-strategie |
| `euvd_watch.vex` | M3 | Generare automată OpenVEX (conservatoare) |
| `euvd_watch.cra` | M4 | Trigger + draft notificare Art. 14 + ceas 24/72h/14z + audit log |
| `euvd_watch.integrations` / `web` | M5 | Template-uri CI + `watch` + dashboard accesibil (WCAG) |
| `euvd_watch.cli` | toate | CLI care leagă etapele |

Reguli de graniță: nimic din `cra/` nu importă `web/`; sursele de date trec printr-un `VulnerabilitySource`
abstract (ca să poată fi adăugate OSV/KEV lângă EUVD).

---

## 3. Working Agreement (reguli pentru orice pas)

- **Test-first.** Fiecare task adaugă/actualizează teste. Unit tests **fără rețea** (mock `httpx` cu `respx`).
  Testele reale împotriva EUVD sunt marcate `@pytest.mark.network` și sărite implicit.
- **Gate înainte de commit:** `pytest -q` și `ruff check .` — ambele verzi.
- **Conservator + human-in-the-loop:** niciodată submit automat de raportări; `not_affected` doar cu justificare explicită.
- **Reuse, don't reinvent:** wrap librării existente; scrie doar glue-ul lipsă.
- **Python ≥ 3.10, line length 100**, type hints peste tot.
- **Definition of Done / pas:** cod + teste verzi + ruff curat + commit cu mesajul indicat + bifă în acest fișier.

---

## 4. Pașii (ordine de execuție)

Fiecare pas are un fișier `plans/NN-*.md` cu detaliul executabil. Bifează aici pe măsură ce termini.

- [x] **Pas 1 — Foundations** → `plans/01-foundations.md`
  `config.py`, `errors.py`, `logging.py` (+ teste). Prerechizita pentru tot ce urmează.
- [ ] **Pas 1.5 — M1: SBOM ingest + normalize** → `plans/01b-m1-sbom.md`
  Parsare CycloneDX/SPDX JSON → model pydantic; gate hibrid „both must agree"; normalizare PURL/CPE; wire `scan`.
- [ ] **Pas 2 — M2: EUVD client + matching** → `plans/02-m2-euvd-matching.md`
  Model `EuvdVulnerability`; client cu retry/backoff + cache pe disc + degradare grațioasă; `VulnerabilitySource`
  abstract; motor de matching PURL→CPE→heuristic cu scor de încredere; wire `match` în CLI. Test de integrare `@network`.
- [ ] **Pas 3 — M3: OpenVEX** → `plans/03-m3-vex.md`
  Modele OpenVEX v0.2.0; generator conservator (exploatat→`affected`, altfel→`under_investigation`;
  `not_affected` doar cu justificare explicită validă); wire `vex` în CLI.
- [ ] **Pas 4 — M4: raportare CRA Art. 14** → `plans/04-m4-cra.md`
  Trigger (exploatat / KEV / prag EPSS); ceas de termene (24h / 72h / 14 zile, UTC); draft early-warning
  cu câmpurile cerute de ENISA SRP; audit log JSONL cu hash-chain inviolabil; wire `report`. **Fără submit automat.**
- [ ] **Pas 5 — M5: CI + watch + dashboard** → `plans/05-m5-ci-dashboard.md`
  `watch` (pipeline complet, cod de ieșire non-zero pe „exploatat" pentru gating în CI); dashboard HTML
  static **WCAG 2.1 AA**; template-uri GitHub Actions + GitLab CI + `action.yml`.
- [ ] **Pas 6 — M6: docs, packaging, hardening, self-host** → `plans/06-m6-release.md`
  Hardening intrări; text complet EUPL-1.2 în `LICENSE`; docs EN/RO; `Dockerfile` + `docker-compose.yml`;
  `CHANGELOG.md`; publicare PyPI; audit accesibilitate (axe/pa11y) pe dashboard.

---

## 5. Termene CRA verificate (pentru M4)

Regulamentul (UE) 2024/2847, Art. 14 — obligații din **11 sep 2026** pentru vulnerabilități exploatate activ:
1. **early warning ≤ 24h** de la conștientizare (cu statele membre unde produsul e disponibilizat),
2. **notificare ≤ 72h**,
3. **raport final ≤ 14 zile** după ce o măsură corectivă/de mitigare e disponibilă.
Depunere o singură dată prin **ENISA Single Reporting Platform (SRP)** → CSIRT coordonator + ENISA.
Amenzi până la **15M € sau 2,5% din cifra de afaceri globală** (Art. 64); fără amenzi administrative pentru open-source stewards.

---

## 6. Aliniere cu grantul (NGI Zero)

- [ ] Fiecare milestone = commit-uri publice + teste + demo rulabil (verificabil independent — așa plătește NLnet).
- [ ] Dashboard **conform WCAG 2.1 AA** (M5) — cerință NLnet.
- [ ] Licență **FOSS** consistentă (EUPL-1.2 recomandat pentru dimensiunea europeană).
- [ ] Documentație **EN + RO** (M6).
- [ ] Feedback trimis la ENISA pe API-ul EUVD (beta) — întărește povestea „infrastructură europeană".
- [ ] Human-in-the-loop păstrat peste tot (de-riscă unghiul de reglementare).

---

## 7. Comenzi

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

# gate per pas (obligatoriu înainte de commit)
pytest -q
ruff check .

# pipeline
euvd-watch scan   examples/sample-sbom.cdx.json
euvd-watch match  examples/sample-sbom.cdx.json --exploited-only --json
euvd-watch vex    examples/sample-sbom.cdx.json --author "you@example.com"
euvd-watch report examples/sample-sbom.cdx.json --manufacturer "EpicCards SRL"
euvd-watch watch  examples/sample-sbom.cdx.json --out ./out

# teste de integrare reale (opt-in)
pytest -m network
```