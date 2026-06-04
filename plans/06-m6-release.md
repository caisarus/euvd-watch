# plans/06 — M6: docs, packaging, hardening, self-host, release

> **RO:** Pasul final. Execută integral, gate verde, commit-uri indicate. Preconditie: `plans/02–05` terminate.
> Acesta e pasul care face proiectul „prezentabil" pentru grant și pentru utilizatori.

## Obiectiv

Întărește, documentează (EN/RO), împachetează și publică. Asigură cerințele de grant (WCAG, FOSS, docs bilingve).

---

## Task M6.1 — Hardening

- Validează intrările SBOM: respinge documente absurd de mari / prea adânc imbricate (limite configurabile).
- Plafonează concurența către EUVD; respectă rate-limit.
- Asigură-te că **nu se loghează secrete sau conținutul complet al SBOM-ului**.
- Pinează/lock-uiește dependențele.

**Teste NOI:** `tests/test_hardening.py` — SBOM peste limită → eroare clară; log-urile nu conțin payload brut.

**Commit:** `M6: input hardening + safe logging`

---

## Task M6.2 — Licență + docs (EN/RO)

- Pune textul complet **EUPL-1.2** în `LICENSE` (sau Apache-2.0 dacă schimbi — păstrează `pyproject.toml` consistent).
- `docs/usage.md` — ghid de utilizare complet.
- `docs/cra-mapping.md` — cum se mapează fiecare etapă a pipeline-ului pe Art. 14.
- Actualizează `docs/euvd-api-notes.md` (notează și feedback-ul trimis la ENISA pe API beta).
- Versiuni **românești** în `docs/ro/`.
- Actualizează `README.md` cu referința completă de comenzi.

**Commit:** `M6: EUPL-1.2 license + EN/RO documentation`

---

## Task M6.3 — Self-host (Docker)

**Fișiere NOI:** `Dockerfile` + `docker-compose.yml` pentru rulare cu o comandă.
- Documentează: `docker compose run euvd-watch watch examples/sample-sbom.cdx.json --out ./out`.

**Acceptare:** imaginea se construiește; `watch` rulează în container.

**Commit:** `M6: one-command Docker self-host`

---

## Task M6.4 — Packaging + release

- `CHANGELOG.md` (Keep a Changelog).
- Construiește wheel-ul; publică pe **PyPI**.
- Tag `v0.1.0`.

**Commit:** `M6: packaging, CHANGELOG, v0.1.0`

---

## Task M6.5 — Audit accesibilitate

- Rulează un check automat (axe-core / pa11y) pe `report.html`.
- Notează rezultatul în `docs/accessibility.md`. Remediază orice problemă AA.

**Commit:** `M6: WCAG accessibility audit report`

---

## Gate final al proiectului
```bash
pytest -q
ruff check .
# build + accesibilitate
python -m build
pa11y ./out/report.html || true   # 0 erori AA țintă
```

## Checklist final de grant (NGI Zero)
- [ ] Fiecare milestone = commit-uri publice + teste + demo verificabil.
- [ ] Dashboard WCAG 2.1 AA confirmat de audit.
- [ ] Licență FOSS consistentă (EUPL-1.2).
- [ ] Docs EN + RO.
- [ ] Feedback EUVD trimis la ENISA și notat.
- [ ] Human-in-the-loop păstrat (zero submit automat).

Bifează „Pas 6" în `PLAN.md`. Proiectul e gata de aplicat și de arătat.
