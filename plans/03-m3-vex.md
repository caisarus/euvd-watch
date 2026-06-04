# plans/03 — M3: automated OpenVEX generation

> **RO:** Pasul 3. Execută integral, gate verde, commit-uri indicate. Preconditie: `plans/02` terminat
> (`MatchEngine`, `MatchResult`, `EuvdVulnerability` există).

## Obiectiv

Din rezultatele de matching, generează automat declarații **OpenVEX v0.2.0**, conservator: nu suprima
niciodată o vulnerabilitate fără justificare explicită. La final, comanda `vex` funcționează.

## Preconditii

- `euvd.match.MatchResult` și `euvd.models.EuvdVulnerability` disponibile.

---

## Task M3.1 — Modele OpenVEX

**Fișier NOU:** `src/euvd_watch/vex/models.py` — structuri OpenVEX **v0.2.0**:
- Document: `@context = "https://openvex.dev/ns/v0.2.0"`, `@id`, `author`, `timestamp` (RFC3339), `version: int`, `statements: list`.
- Statement: `vulnerability {name}`, `products: [purl]`, `status`, opțional `justification`, `action_statement`, `timestamp`.
- Statusuri valide: `not_affected | affected | fixed | under_investigation`.
- Justificări valide (doar pentru `not_affected`): `component_not_present`, `vulnerable_code_not_present`,
  `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist`.

**Teste NOI:** `tests/test_vex_models.py` — validitate structurală + `timestamp` RFC3339.

**Acceptare:** un document minimal valid se construiește și serializează la JSON.

**Commit:** `M3: OpenVEX v0.2.0 models`

---

## Task M3.2 — Generator conservator

**Editare/Implementare:** `src/euvd_watch/vex/generate.py`
```python
def generate_vex(matches: list[MatchResult], author: str,
                 justifications: dict[str, str] | None = None) -> dict: ...
```
**Reguli de status (conservatoare):**
- match **și** `exploited` → `affected`.
- match, ne-exploatat → `under_investigation`.
- `not_affected` se emite **doar** când `justifications[vuln_id]` e furnizat explicit de utilizator și e o justificare validă din enum. **Nu genera niciodată `not_affected` automat.**
- Grupează produsele pe vulnerabilitate într-o singură declarație.
- `timestamp` UTC RFC3339; `@id` derivat determinist (ex. hash din conținut) pentru reproductibilitate.

**Teste NOI:** `tests/test_vex.py`
- exploatat → `affected`.
- ne-exploatat → `under_investigation`.
- `not_affected` doar cu justificare explicită; justificare invalidă → eroare (`errors.EuvdWatchError`/`ValueError`).

**Acceptare:** testele trec; output validabil ca OpenVEX 0.2.0.

**Commit:** `M3: conservative OpenVEX generation`

---

## Task M3.3 — Wire CLI `vex`

**Editare:** `src/euvd_watch/cli.py` — `vex`:
- `euvd-watch vex <sbom> [--author TEXT] [--out FILE] [--justifications FILE]`
- rulează M1 → M2 → `generate_vex` → scrie/afișează JSON OpenVEX.
- `--justifications` = fișier JSON `{vuln_id: justification_enum}`.

**Acceptare:** `euvd-watch vex examples/sample-sbom.cdx.json --author "you@example.com"` produce OpenVEX valid (offline cu sursă mock în teste).

**Commit:** `M3: wire vex command`

---

## Gate final
```bash
pytest -q
ruff check .
```
Bifează „Pas 3" în `PLAN.md`, treci la `plans/04-m4-cra.md`.
