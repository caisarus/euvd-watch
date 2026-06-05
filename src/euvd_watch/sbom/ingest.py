"""[M1] Parse CycloneDX / SPDX documents into a common internal model."""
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
    """Parse + validate + normalize an SBOM file into an Sbom."""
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
