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
