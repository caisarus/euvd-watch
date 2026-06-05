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

    cpe: str  # original string
    part: str  # "a" | "o" | "h"
    vendor: str
    product: str
    version: str | None = None


class Component(BaseModel):
    name: str
    version: str | None = None
    purl: str | None = None  # raw, as found in the SBOM
    cpe: str | None = None  # raw, as found in the SBOM
    bom_ref: str | None = None  # CycloneDX bom-ref / SPDX SPDXID
    type: str | None = None  # library, application, ... (CycloneDX); None for SPDX
    package_identity: PackageIdentity | None = None  # filled by normalize
    cpe_identity: CpeIdentity | None = None  # filled by normalize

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
