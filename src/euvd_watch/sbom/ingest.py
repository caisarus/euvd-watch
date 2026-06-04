"""[M1] Parse CycloneDX / SPDX documents into a common internal model."""
from __future__ import annotations

from dataclasses import dataclass, field

from euvd_watch.errors import SbomError, UnknownSbomFormat  # noqa: F401  (re-exported for back-compat)


@dataclass
class Component:
    name: str
    version: str | None = None
    purl: str | None = None
    cpe: str | None = None


@dataclass
class Sbom:
    components: list[Component] = field(default_factory=list)


def load(path: str) -> Sbom:
    """Load an SBOM file. TODO: detect CycloneDX vs SPDX and parse."""
    raise NotImplementedError("M1: SBOM parsing not implemented yet")
