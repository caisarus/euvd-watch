# plans/01b — M1: SBOM ingest + normalize (CycloneDX/SPDX JSON)

> **EN/RO:** This step is written in English for executable precision (the other plan files are in
> Romanian — that's fine, the technical terms are identical). Execute it **top to bottom, one task at a
> time**. After each task, run the gate (`pytest -q` + `ruff check .` + `mypy src`) and keep it green
> before moving on. Do **not** start M2 (`plans/02-m2-euvd-matching.md`) until the final gate here is green.
> Prerequisite: **Pas 1 — Foundations** is done (`config.py`, `errors.py`, `logging.py` exist and are green).

## Objective

Implement M1: parse a **CycloneDX JSON** or **SPDX JSON** SBOM into a normalized pydantic `Sbom`
model, with a **strict hybrid "both must agree" gate** (a hand-rolled parser and the official
validation library both parse the file and their component sets must match), then **normalize
identifiers** (canonical PURL + parsed CPE 2.3). Wire it into the `scan` CLI command.

### Design decisions (already agreed — do not relitigate)

- **Hybrid, both run and must agree.** For each format, a hand-rolled JSON parser **and** the official
  library parse the file. Their component sets are compared as a multiset of normalized identity keys.
  **Any disagreement is a hard error** (`SbomMismatchError`) — never proceed. The **hand-rolled result
  is the authoritative emitted model**; the library is the validator/gate.
- **Formats:** CycloneDX JSON + SPDX JSON only. No XML, no SPDX tag-value (out of scope for M1).
- **Models:** pydantic v2 (replaces the current dataclass stubs in `ingest.py`).
- **Conservative / fail-loud.** Unknown file format → `UnknownSbomFormat`; malformed/invalid →
  `SbomParseError`; parser disagreement → `SbomMismatchError`. **Never silently drop a component**
  (an unscanned component is a false negative — the worst outcome per `CLAUDE.md` Security Notes).
- **Core deps (mandatory, because the gate always runs them):** `cyclonedx-python-lib[validation]`,
  `spdx-tools`, `packageurl-python`. CPE 2.3 parsing is hand-rolled (no extra dep).

### Key correctness traps (read before coding)

1. **Match the library's component scope exactly, or the gate produces false mismatches:**
   - CycloneDX: parse only `components[]` (recursively into each component's nested `components[]`).
     Do **not** include `metadata.component` (the subject of the SBOM) — `cyclonedx-python-lib`'s
     `bom.components` excludes it. **Both sides must flatten nested components the same way.**
   - SPDX: parse `packages[]`. Both sides read the same list.
2. **Canonicalize PURLs on *both* sides before comparing**, so cosmetic differences (PURL casing,
   qualifier order) don't trigger spurious mismatches. The comparison key comes from the canonical PURL
   when present (see `Component.identity_key()`).
3. **Verify the exact library APIs against the installed versions** (`cyclonedx-python-lib` and
   `spdx-tools` APIs have shifted across releases). The calls below are guidance; confirm them with a
   quick `python -c` probe before writing the parser, and adjust if the installed version differs.

---

## Task M1.0 — Dependencies + mypy config

**Edit:** `pyproject.toml`

- In `[project].dependencies`, add (after `pydantic-settings>=2.0`):
  ```toml
  "cyclonedx-python-lib[validation]>=7",
  "spdx-tools>=0.8",
  "packageurl-python>=0.13",
  ```
  (Use whatever current floors install cleanly on Python ≥3.10; bump if needed.)
- Add a mypy section so the untyped third-party libs don't break `mypy src`:
  ```toml
  [tool.mypy]
  python_version = "3.10"

  [[tool.mypy.overrides]]
  module = ["cyclonedx", "cyclonedx.*", "spdx_tools", "spdx_tools.*", "packageurl", "packageurl.*"]
  ignore_missing_imports = true
  ```

**Install + probe:**
```bash
pip install -e ".[dev]"
python -c "import cyclonedx, spdx_tools, packageurl; print('deps OK')"
```
Then probe the two library APIs you'll use and note the working entrypoints, e.g.:
```bash
python -c "from cyclonedx.model.bom import Bom; print([m for m in dir(Bom) if 'json' in m.lower()])"
python -c "from cyclonedx.validation.json import JsonStrictValidator; print('cdx validator OK')"
python -c "from spdx_tools.spdx.parser.parse_anything import parse_file; print('spdx parser OK')"
```

**Acceptance M1.0:** deps install; the probes print without error; `pytest -q`/`ruff`/`mypy src` still green
(no new code yet, so nothing should break).

---

## Task M1.1 — Models

**New file:** `src/euvd_watch/sbom/models.py` — pydantic v2 models.

```python
from __future__ import annotations
from typing import Literal
from pydantic import BaseModel, Field


class PackageIdentity(BaseModel):
    """A parsed, canonicalized PURL."""
    type: str
    namespace: str | None = None
    name: str
    version: str | None = None
    qualifiers: dict[str, str] = Field(default_factory=dict)
    subpath: str | None = None
    canonical: str  # canonical purl string (PackageURL.to_string())


class CpeIdentity(BaseModel):
    """A parsed CPE 2.3 identifier."""
    cpe: str          # original string
    part: str         # "a" | "o" | "h"
    vendor: str
    product: str
    version: str | None = None


class Component(BaseModel):
    name: str
    version: str | None = None
    purl: str | None = None          # raw, as found in the SBOM
    cpe: str | None = None           # raw, as found in the SBOM
    bom_ref: str | None = None       # CycloneDX bom-ref / SPDX SPDXID
    type: str | None = None          # library, application, ... (CycloneDX); None for SPDX
    package_identity: PackageIdentity | None = None  # filled by normalize
    cpe_identity: CpeIdentity | None = None          # filled by normalize

    def identity_key(self) -> str:
        """Stable key for reconciliation + matching. Prefers canonical PURL."""
        if self.package_identity is not None:
            return f"purl:{self.package_identity.canonical}"
        if self.purl:
            return f"purl-raw:{self.purl.strip().lower()}"
        if self.name and self.version:
            return f"nv:{self.name.strip().lower()}@{self.version.strip().lower()}"
        if self.bom_ref:
            return f"ref:{self.bom_ref}"
        return f"name:{self.name.strip().lower()}"


class Sbom(BaseModel):
    format: Literal["cyclonedx", "spdx"]
    spec_version: str | None = None
    source_path: str | None = None
    components: list[Component] = Field(default_factory=list)
```

**New tests:** `tests/test_sbom_models.py`
- `identity_key()` precedence: with a `package_identity` set → `purl:<canonical>`; with only a raw
  `purl` → `purl-raw:...` (lowercased); with only name+version → `nv:name@version`; with only
  `bom_ref` → `ref:...`; with only name → `name:...`.
- A `Component`/`Sbom` round-trips through `model_dump_json()` / `model_validate_json()`.

**Acceptance M1.1:** new tests pass; `from euvd_watch.sbom.models import Component, Sbom` works.

---

## Task M1.2 — Errors

**Edit:** `src/euvd_watch/errors.py` — add two `SbomError` subclasses (keep the existing hierarchy):

```python
class SbomParseError(SbomError):
    """An SBOM in a recognized format could not be parsed or failed schema validation."""


class SbomMismatchError(SbomError):
    """The hand-rolled parser and the validation library disagree on the component set."""

    def __init__(
        self,
        only_handrolled: list[str],
        only_library: list[str],
        count_diffs: dict[str, tuple[int, int]],
    ) -> None:
        self.only_handrolled = only_handrolled
        self.only_library = only_library
        self.count_diffs = count_diffs  # key -> (handrolled_count, library_count)
        super().__init__(self._render())

    def _render(self) -> str:
        parts = []
        if self.only_handrolled:
            parts.append(f"only in hand-rolled parser: {sorted(self.only_handrolled)}")
        if self.only_library:
            parts.append(f"only in library: {sorted(self.only_library)}")
        if self.count_diffs:
            parts.append(f"count differences: {self.count_diffs}")
        return "SBOM parsers disagree (" + "; ".join(parts) + ")"
```

**Edit:** `src/euvd_watch/sbom/ingest.py` — extend the existing back-compat re-export line so the new
errors are importable from `ingest` too:
```python
from euvd_watch.errors import (  # noqa: F401  (re-exported for back-compat)
    SbomError,
    SbomMismatchError,
    SbomParseError,
    UnknownSbomFormat,
)
```

**New tests:** add to `tests/test_errors.py`
- `issubclass(SbomParseError, SbomError)` and `issubclass(SbomMismatchError, SbomError)`.
- `SbomMismatchError(["a"], ["b"], {}).only_handrolled == ["a"]` and its `str()` mentions both sides.
- `ingest.SbomParseError is errors.SbomParseError` (re-export still works).

**Acceptance M1.2:** tests pass; existing `test_errors.py` cases still green.

---

## Task M1.3 — Format detection

**New file:** `src/euvd_watch/sbom/detect.py`

```python
from __future__ import annotations
from typing import Literal
from euvd_watch.errors import UnknownSbomFormat


def detect_format(doc: dict) -> Literal["cyclonedx", "spdx"]:
    """Classify an already-parsed JSON document. Raise UnknownSbomFormat if neither."""
    if doc.get("bomFormat") == "CycloneDX" or ("specVersion" in doc and "components" in doc):
        return "cyclonedx"
    if "spdxVersion" in doc or doc.get("SPDXID") == "SPDXRef-DOCUMENT" or "packages" in doc:
        return "spdx"
    schema = str(doc.get("$schema", "")).lower()
    if "cyclonedx" in schema:
        return "cyclonedx"
    if "spdx" in schema:
        return "spdx"
    raise UnknownSbomFormat("input is neither CycloneDX nor SPDX JSON")
```
(Order matters: CycloneDX checks first; the `$schema` fallbacks last.)

**New tests:** `tests/test_sbom_detect.py`
- `{"bomFormat": "CycloneDX", ...}` → `"cyclonedx"`; a minimal `{"specVersion": "1.5", "components": []}` → `"cyclonedx"`.
- `{"spdxVersion": "SPDX-2.3", "packages": []}` → `"spdx"`.
- `{"foo": 1}` → raises `UnknownSbomFormat`.

**Acceptance M1.3:** tests pass.

---

## Task M1.4 — CycloneDX parsing (hand-rolled + library)

**New file:** `src/euvd_watch/sbom/cyclonedx.py`

```python
from __future__ import annotations
from euvd_watch.sbom.models import Component


def _walk(components: list[dict]) -> list[Component]:
    """Flatten components[], recursing into nested .components, in document order."""
    out: list[Component] = []
    for raw in components or []:
        out.append(
            Component(
                name=raw.get("name") or raw.get("purl") or raw.get("bom-ref") or "unknown",
                version=raw.get("version"),
                purl=raw.get("purl"),
                cpe=raw.get("cpe"),
                bom_ref=raw.get("bom-ref"),
                type=raw.get("type"),
            )
        )
        nested = raw.get("components")
        if nested:
            out.extend(_walk(nested))
    return out


def parse_handrolled(doc: dict) -> tuple[str | None, list[Component]]:
    return doc.get("specVersion"), _walk(doc.get("components", []))


def parse_library(path: str) -> tuple[str | None, list[Component]]:
    """Parse + schema-validate via cyclonedx-python-lib. VERIFY the API vs the installed version."""
    # Guidance (confirm against installed lib in M1.0 probe):
    #   from cyclonedx.model.bom import Bom
    #   from cyclonedx.validation.json import JsonStrictValidator
    #   from cyclonedx.schema import SchemaVersion
    #   text = Path(path).read_text()
    #   validate -> if a validation error is returned, raise SbomParseError
    #   bom = Bom.from_json(json.loads(text))
    #   spec_version = the bom's spec version (e.g. str(bom.metadata...?) or from the JSON)
    #   components = flatten bom.components recursively into Component(name, version, purl, cpe, bom_ref, type)
    #   - PURL: component.purl may be a packageurl.PackageURL -> str(...) it
    #   - CPE: component.cpe ; bom_ref: component.bom_ref.value (or str)
    ...
```

Notes for the executor:
- Flatten the library's nested components the **same way** as `_walk` (recurse into each component's
  `.components`) so the two sides line up.
- If `cyclonedx-python-lib`'s schema validation reports a violation, raise `SbomParseError` (this is the
  "library validates the input" half of the gate).
- Keep field extraction defensive: a missing name falls back to purl → bom-ref → `"unknown"`, identical
  to the hand-rolled side, so empty-name components don't cause a false mismatch.

**New tests:** `tests/test_sbom_cyclonedx.py` (uses fixtures from M1.10; create the minimal ones inline
or under `tests/fixtures/` as needed)
- `parse_handrolled` on `examples/sample-sbom.cdx.json` → 1 component, name/version/purl correct.
- `parse_handrolled` on a **nested** CDX doc (a component with a child under `components`) → both the
  parent and child appear, flattened.
- `parse_handrolled` on a component with **no purl** but a `cpe` → `purl is None`, `cpe` set, not dropped.
- `parse_library` on the sample returns the **same component count** and the same raw
  `name`/`version`/`purl` as `parse_handrolled` (compare raw fields here — normalized-key agreement is
  exercised end-to-end in M1.8, once normalize/reconcile exist). If the lib API differs, fix the parser,
  not the test intent.

**Acceptance M1.4:** tests pass; `mypy src` clean (library imports covered by the M1.0 overrides).

---

## Task M1.5 — SPDX parsing (hand-rolled + library)

**New file:** `src/euvd_watch/sbom/spdx.py`

```python
from __future__ import annotations
from euvd_watch.sbom.models import Component

_CPE_TYPES = {"cpe23Type", "cpe22Type"}


def _component_from_package(pkg: dict) -> Component:
    purl = None
    cpe = None
    for ref in pkg.get("externalRefs", []) or []:
        rtype = ref.get("referenceType")
        loc = ref.get("referenceLocator")
        if rtype == "purl" and purl is None:
            purl = loc
        elif rtype in _CPE_TYPES and cpe is None:
            cpe = loc
    return Component(
        name=pkg.get("name") or pkg.get("SPDXID") or "unknown",
        version=pkg.get("versionInfo"),
        purl=purl,
        cpe=cpe,
        bom_ref=pkg.get("SPDXID"),
        type=None,
    )


def parse_handrolled(doc: dict) -> tuple[str | None, list[Component]]:
    spec = doc.get("spdxVersion")
    packages = doc.get("packages", []) or []
    return spec, [_component_from_package(p) for p in packages]


def parse_library(path: str) -> tuple[str | None, list[Component]]:
    """Parse + validate via spdx-tools. VERIFY the API vs the installed version."""
    # Guidance (confirm against installed lib in M1.0 probe):
    #   from spdx_tools.spdx.parser.parse_anything import parse_file
    #   from spdx_tools.spdx.validation.document_validator import validate_full_spdx_document
    #   document = parse_file(path)               # raises on malformed -> wrap in SbomParseError
    #   problems = validate_full_spdx_document(document)
    #   if problems: raise SbomParseError(...)    # the "library validates" half of the gate
    #   spec_version = str(document.creation_info.spdx_version)
    #   for pkg in document.packages: build Component(name, version=pkg.version, bom_ref=pkg.spdx_id,
    #       purl/cpe from pkg.external_references where ref.reference_type in {"purl","cpe23Type",...})
    ...
```

Notes:
- spdx-tools parses from a **file path** (`parse_file`). Catch its parse/validation exceptions and
  re-raise as `SbomParseError` so the CLI/exit-code handling is uniform.
- Read packages from `document.packages`; ignore SPDX `files`/`snippets` for M1 (components = packages).

**New tests:** `tests/test_sbom_spdx.py`
- `parse_handrolled` on an SPDX-2.3 JSON dict with a package that has `externalRefs` (a `purl` ref and a
  `cpe23Type` ref) → component has both `purl` and `cpe`, `version` from `versionInfo`, `bom_ref` from `SPDXID`.
- `parse_handrolled` with a package lacking purl/cpe → component kept, both `None`.
- Create `examples/sample-sbom.spdx.json` now (see M1.10 for the required SPDX fields), then assert
  `parse_library` on it returns the **same component count** and raw `name`/`version`/`purl` as
  `parse_handrolled` (normalized-key agreement is exercised in M1.8).

**Acceptance M1.5:** tests pass; `mypy src` clean.

---

## Task M1.6 — Normalize (PURL + CPE)

**Edit:** `src/euvd_watch/sbom/normalize.py` (currently just a docstring)

```python
from __future__ import annotations
from packageurl import PackageURL
from euvd_watch.logging import get_logger
from euvd_watch.sbom.models import Component, CpeIdentity, PackageIdentity

_log = get_logger("sbom.normalize")


def canonical_purl(purl: str) -> PackageIdentity | None:
    try:
        p = PackageURL.from_string(purl)
    except ValueError:
        _log.warning("invalid purl, leaving unparsed", extra={"context": {"purl": purl}})
        return None
    return PackageIdentity(
        type=p.type,
        namespace=p.namespace,
        name=p.name,
        version=p.version,
        qualifiers=dict(p.qualifiers or {}),
        subpath=p.subpath,
        canonical=p.to_string(),
    )


def _split_cpe(value: str) -> list[str]:
    """Split a CPE 2.3 formatted string on UNescaped colons."""
    fields, buf, esc = [], [], False
    for ch in value:
        if esc:
            buf.append(ch); esc = False
        elif ch == "\\":
            buf.append(ch); esc = True
        elif ch == ":":
            fields.append("".join(buf)); buf = []
        else:
            buf.append(ch)
    fields.append("".join(buf))
    return fields


def parse_cpe(cpe: str) -> CpeIdentity | None:
    # formatted-string binding: cpe:2.3:part:vendor:product:version:update:edition:lang:...
    parts = _split_cpe(cpe)
    if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
        _log.warning("unrecognized cpe, leaving unparsed", extra={"context": {"cpe": cpe}})
        return None
    def clean(x: str) -> str | None:
        return None if x in ("*", "-", "") else x
    version = clean(parts[5])
    return CpeIdentity(
        cpe=cpe, part=parts[2], vendor=parts[3], product=parts[4], version=version
    )


def normalize_component(c: Component) -> Component:
    if c.purl:
        c.package_identity = canonical_purl(c.purl)
    if c.cpe:
        c.cpe_identity = parse_cpe(c.cpe)
    return c


def normalize_all(components: list[Component]) -> list[Component]:
    return [normalize_component(c) for c in components]
```

Notes:
- Invalid PURL/CPE → `None` + a `warning` log; **the component is still kept** (its name/version remain
  for fallback matching in M2). Never raise here.
- Only M1.4 URI binding (`cpe:/a:...`) is out of scope; just leave it unparsed (returns `None`). M1
  targets the CPE 2.3 formatted-string binding.

**New tests:** `tests/test_sbom_normalize.py`
- `canonical_purl("pkg:pypi/Example-Lib@1.2.3")` → type `pypi`, name normalized, `canonical` round-trips.
- `canonical_purl("not-a-purl")` → `None`.
- `parse_cpe("cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*")` → part `a`, vendor/product set, version `1.0`.
- `parse_cpe("cpe:2.3:a:v:p:*:...")` → `version is None`.
- `parse_cpe("garbage")` → `None`.
- escaped colon: a CPE with `\:` inside a field stays in one field (test `_split_cpe`).
- `normalize_component` fills `package_identity`/`cpe_identity` and keeps the component on invalid input.

**Acceptance M1.6:** tests pass; `mypy src` clean.

---

## Task M1.7 — Reconcile (the agreement gate)

**New file:** `src/euvd_watch/sbom/reconcile.py`

```python
from __future__ import annotations
from collections import Counter
from euvd_watch.errors import SbomMismatchError
from euvd_watch.sbom.models import Component


def reconcile(handrolled: list[Component], library: list[Component]) -> None:
    """Raise SbomMismatchError unless the two component sets match as multisets of identity keys.

    Both lists MUST already be normalized (so identity_key() uses canonical PURLs on both sides).
    """
    hk = Counter(c.identity_key() for c in handrolled)
    lk = Counter(c.identity_key() for c in library)
    if hk == lk:
        return
    only_handrolled = sorted((hk - lk).keys())
    only_library = sorted((lk - hk).keys())
    count_diffs = {
        key: (hk[key], lk[key])
        for key in set(hk) & set(lk)
        if hk[key] != lk[key]
    }
    raise SbomMismatchError(only_handrolled, only_library, count_diffs)
```

**New tests:** `tests/test_sbom_reconcile.py` (build `Component` lists directly — deterministic, no libs)
- identical sets (same keys) → no raise.
- same keys in **different order** → no raise (order-independence).
- a key only in hand-rolled → `SbomMismatchError`, `only_handrolled` contains it.
- a key only in library → `SbomMismatchError`, `only_library` contains it.
- same key with different multiplicity (2 vs 1) → `SbomMismatchError`, `count_diffs` has it.
- **no false mismatch on PURL casing:** one side has raw `pkg:pypi/Foo@1`, the other
  `pkg:pypi/foo@1`; after `normalize_all`, both canonicalize to the same key → no raise. (Run
  `normalize.normalize_all` on both lists in the test before `reconcile`.)

**Acceptance M1.7:** tests pass.

---

## Task M1.8 — Orchestrator (`ingest.load`)

**Edit:** `src/euvd_watch/sbom/ingest.py` — replace the dataclass stubs + `NotImplementedError` `load`
with the real orchestrator. Keep the error re-export (M1.2) and re-export the models for back-compat.

```python
from __future__ import annotations
import json
from pathlib import Path

from euvd_watch.errors import (  # noqa: F401  (re-exported for back-compat)
    SbomError,
    SbomMismatchError,
    SbomParseError,
    UnknownSbomFormat,
)
from euvd_watch.sbom import cyclonedx, spdx
from euvd_watch.sbom.detect import detect_format
from euvd_watch.sbom.models import Component, Sbom  # noqa: F401  (re-exported)
from euvd_watch.sbom.normalize import normalize_all
from euvd_watch.sbom.reconcile import reconcile


def load(path: str) -> Sbom:
    """Parse + validate + normalize an SBOM file into an Sbom. See plans/01b for the contract."""
    raw = Path(path).read_bytes()  # FileNotFoundError propagates; CLI maps it to exit 2
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SbomParseError(f"{path}: not valid JSON ({exc})") from exc

    fmt = detect_format(doc)  # -> UnknownSbomFormat if neither
    if fmt == "cyclonedx":
        spec, handrolled = cyclonedx.parse_handrolled(doc)
        _, library = cyclonedx.parse_library(path)
    else:
        spec, handrolled = spdx.parse_handrolled(doc)
        _, library = spdx.parse_library(path)

    handrolled = normalize_all(handrolled)
    library = normalize_all(library)
    reconcile(handrolled, library)  # -> SbomMismatchError on disagreement

    return Sbom(format=fmt, spec_version=spec, source_path=path, components=handrolled)
```

Remove the old `@dataclass Component` / `@dataclass Sbom` definitions (they now live in `models.py`).

**New tests:** `tests/test_sbom_ingest.py`
- end-to-end on `examples/sample-sbom.cdx.json` → `Sbom(format="cyclonedx")`, 1 component, normalized.
- end-to-end on `examples/sample-sbom.spdx.json` (M1.10) → `Sbom(format="spdx")`, components normalized.
- unknown format file → `UnknownSbomFormat`.
- malformed JSON file → `SbomParseError`.
- (mismatch is covered by `test_sbom_reconcile.py`; for well-formed fixtures the two real parsers agree.)

**Acceptance M1.8:** tests pass; `test_errors.py` re-export tests still green; `mypy src` clean.

---

## Task M1.9 — CLI `scan`

**Edit:** `src/euvd_watch/cli.py` — replace the `scan` stub. Keep the body thin (logic lives in `sbom`).

```python
@app.command()
def scan(
    sbom: str = typer.Argument(..., help="Path to a CycloneDX or SPDX JSON SBOM"),
    json_output: bool = typer.Option(False, "--json", help="Emit the normalized SBOM as JSON"),
) -> None:
    """[M1] Ingest, validate, and normalize an SBOM into the internal component model."""
    from euvd_watch.errors import EuvdWatchError
    from euvd_watch.sbom import ingest

    try:
        result = ingest.load(sbom)
    except FileNotFoundError:
        typer.echo(f"error: file not found: {sbom}", err=True)
        raise typer.Exit(2)
    except EuvdWatchError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2)

    if json_output:
        typer.echo(result.model_dump_json(indent=2))
        return

    n = len(result.components)
    with_purl = sum(1 for c in result.components if c.package_identity is not None)
    with_cpe = sum(1 for c in result.components if c.cpe_identity is not None)
    typer.echo(
        f"Parsed {result.format} {result.spec_version or '?'}: "
        f"{n} components ({with_purl} with purl, {with_cpe} with cpe)"
    )
```

**New tests:** `tests/test_cli_scan.py` (use `typer.testing.CliRunner`, mirror `test_smoke.py`)
- `scan examples/sample-sbom.cdx.json` → exit 0, stdout contains `Parsed cyclonedx`.
- `scan examples/sample-sbom.cdx.json --json` → exit 0, stdout parses as JSON and has a `components` list.
- `scan <nonexistent>` → exit 2, stderr mentions "file not found".
- `scan <unknown-format fixture>` → exit 2.

**Acceptance M1.9:** tests pass.

---

## Task M1.10 — Fixtures, end-to-end check, docs

**New fixtures:**
- `examples/sample-sbom.spdx.json` — SPDX-2.3 JSON equivalent of the CDX sample: one package
  (`name: example-lib`, `versionInfo: 1.2.3`, `SPDXID: SPDXRef-Package-example-lib`) with an
  `externalRefs` `purl` ref `pkg:pypi/example-lib@1.2.3`. Include the minimal required SPDX fields
  (`spdxVersion`, `dataLicense`, `SPDXID: SPDXRef-DOCUMENT`, `name`, `documentNamespace`,
  `creationInfo`) so `spdx-tools` validation passes. **Verify it round-trips through `scan`.**
- `tests/fixtures/` as needed: a nested-components CDX doc, a no-purl/with-cpe component, a malformed
  JSON file, and an unknown-format JSON (`{"foo": 1}`). (Inline dicts in tests are fine where a file
  isn't required.)

**Manual end-to-end (run and eyeball):**
```bash
euvd-watch scan examples/sample-sbom.cdx.json
euvd-watch scan examples/sample-sbom.cdx.json --json
euvd-watch scan examples/sample-sbom.spdx.json
euvd-watch scan README.md ; echo "exit=$?"   # expect: error + exit 2
```

**Docs / plan bookkeeping:**
- `plans/plan.md`: flip `M1 (schelet)` → `M1 ✅` in the architecture table and update the "Stare curentă"
  line; if you add an M1 row to the step checklist, tick it.
- `CLAUDE.md` "Run the CLI" section already shows `scan`; add a one-liner that `--json` emits the
  normalized SBOM, and mention `examples/sample-sbom.spdx.json` as an SPDX example.
- `plans/research.md`: append an M1 entry (what was built, the library APIs you settled on, any
  surprises in the agreement gate).

**Acceptance M1.10:** all four manual commands behave as described; docs updated.

---

## Final gate (mandatory)

```bash
pip install -e ".[dev]"
pytest -q          # all tests (smoke + foundations + M1) green
ruff check .       # clean
mypy src           # clean (third-party libs covered by tool.mypy overrides)
```

When green, **one commit** for the whole step (per `CLAUDE.md`: one commit per completed request):

```
feat(sbom): M1 ingest + normalize (CycloneDX/SPDX JSON, hybrid agreement gate)

- Parse CycloneDX JSON + SPDX JSON into pydantic Sbom/Component models.
- Strict hybrid gate: hand-rolled parser + official library (cyclonedx-python-lib,
  spdx-tools) must agree on the component set (SbomMismatchError otherwise).
- Normalize identifiers: canonical PURL (packageurl-python) + parsed CPE 2.3.
- Wire `scan` (human summary + --json; exit 2 on parse/format/mismatch error).
- Add SbomParseError/SbomMismatchError; add SPDX example + fixtures.
- Flip plan.md M1 -> done.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>
```

Then push, and run the post-push routine from `CLAUDE.md` (update memory files + `plans/research.md`).
Only after this gate is green and committed, proceed to `plans/02-m2-euvd-matching.md`.

---

## Notes / open questions for the executor

- **Library API drift is the main risk.** If `cyclonedx-python-lib` / `spdx-tools` don't expose the
  exact calls sketched above, adapt the `parse_library` functions — the *contract* (return
  `(spec_version, list[Component])`, validate input, flatten nested components identically to the
  hand-rolled side) is what matters, not the specific method names.
- **If real well-formed fixtures trigger a false `SbomMismatchError`,** the bug is almost always (a)
  including `metadata.component` on one side, (b) flattening nested components differently, or (c)
  comparing before normalizing. Fix the parser/key, do not loosen the gate (the strict gate is the
  agreed design).
- **No network** in any M1 test (offline-only, like Foundations). `respx`/EUVD live tests belong to M2.
