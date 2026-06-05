from __future__ import annotations

from euvd_watch.errors import SbomParseError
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
    """Parse + validate via spdx-tools."""
    from spdx_tools.spdx.parser.parse_anything import parse_file
    from spdx_tools.spdx.validation.document_validator import validate_full_spdx_document

    try:
        document = parse_file(path)
    except Exception as exc:
        raise SbomParseError(f"{path}: spdx-tools failed to parse: {exc}") from exc

    problems = validate_full_spdx_document(document)
    if problems:
        msgs = "; ".join(str(p) for p in problems[:5])
        raise SbomParseError(f"{path}: SPDX validation failed: {msgs}")

    spec = str(document.creation_info.spdx_version)
    components: list[Component] = []
    for pkg in document.packages:
        purl = None
        cpe = None
        for ref in pkg.external_references or []:
            if ref.reference_type == "purl" and purl is None:
                purl = ref.locator
            elif ref.reference_type in _CPE_TYPES and cpe is None:
                cpe = ref.locator
        components.append(
            Component(
                name=pkg.name or pkg.spdx_id or "unknown",
                version=pkg.version,
                purl=purl,
                cpe=cpe,
                bom_ref=pkg.spdx_id,
                type=None,
            )
        )
    return spec, components
