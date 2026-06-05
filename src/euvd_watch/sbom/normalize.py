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
    """Split a CPE 2.3 formatted string on unescaped colons."""
    fields, buf, esc = [], [], False
    for ch in value:
        if esc:
            buf.append(ch)
            esc = False
        elif ch == "\\":
            buf.append(ch)
            esc = True
        elif ch == ":":
            fields.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    fields.append("".join(buf))
    return fields


def parse_cpe(cpe: str) -> CpeIdentity | None:
    parts = _split_cpe(cpe)
    if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
        _log.warning("unrecognized cpe, leaving unparsed", extra={"context": {"cpe": cpe}})
        return None

    def clean(x: str) -> str | None:
        return None if x in ("*", "-", "") else x

    version = clean(parts[5])
    return CpeIdentity(cpe=cpe, part=parts[2], vendor=parts[3], product=parts[4], version=version)


def normalize_component(c: Component) -> Component:
    if c.purl:
        c.package_identity = canonical_purl(c.purl)
    if c.cpe:
        c.cpe_identity = parse_cpe(c.cpe)
    return c


def normalize_all(components: list[Component]) -> list[Component]:
    return [normalize_component(c) for c in components]
