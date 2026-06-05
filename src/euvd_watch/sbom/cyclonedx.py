from __future__ import annotations

import json
from pathlib import Path

from euvd_watch.errors import SbomParseError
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


def _schema_version_from_spec(spec: str | None):
    """Map a specVersion string like '1.5' to a SchemaVersion enum member."""
    from cyclonedx.schema import SchemaVersion

    if not spec:
        return None
    try:
        parts = tuple(int(x) for x in spec.split("."))
    except ValueError:
        return None
    for sv in SchemaVersion:
        if sv.value == parts:
            return sv
    return None


def _walk_library(components) -> list[Component]:
    """Recursively flatten a library component set (SortedSet) into Component models."""
    out: list[Component] = []
    for comp in components:
        purl = comp.purl
        if purl is not None:
            purl = str(purl)
        cpe = comp.cpe if hasattr(comp, "cpe") else None
        bom_ref = str(comp.bom_ref) if comp.bom_ref and str(comp.bom_ref) else None
        comp_type = str(comp.type).split(".")[-1].lower() if comp.type else None
        out.append(
            Component(
                name=comp.name or (purl or "") or (bom_ref or "") or "unknown",
                version=str(comp.version) if comp.version else None,
                purl=purl,
                cpe=cpe,
                bom_ref=bom_ref,
                type=comp_type,
            )
        )
        nested = getattr(comp, "components", None)
        if nested:
            out.extend(_walk_library(nested))
    return out


def parse_library(path: str) -> tuple[str | None, list[Component]]:
    """Parse + schema-validate via cyclonedx-python-lib."""
    from cyclonedx.model.bom import Bom
    from cyclonedx.validation.json import JsonStrictValidator

    text = Path(path).read_text(encoding="utf-8")
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SbomParseError(f"{path}: not valid JSON ({exc})") from exc

    spec = doc.get("specVersion")
    sv = _schema_version_from_spec(spec)
    if sv is not None:
        validator = JsonStrictValidator(sv)
        err = validator.validate_str(text)
        if err is not None:
            raise SbomParseError(f"{path}: CycloneDX schema validation failed: {err}")

    try:
        bom = Bom.from_json(doc)  # type: ignore[attr-defined]  # injected by py_serializable
    except Exception as exc:
        raise SbomParseError(f"{path}: cyclonedx-python-lib failed to parse: {exc}") from exc

    if bom is None:
        raise SbomParseError(f"{path}: cyclonedx-python-lib returned None")

    return spec, _walk_library(bom.components)
