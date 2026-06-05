from __future__ import annotations


from euvd_watch.sbom.models import Component, PackageIdentity, Sbom


def _purl_identity(canonical: str = "pkg:pypi/example@1.0") -> PackageIdentity:
    return PackageIdentity(type="pypi", name="example", version="1.0", canonical=canonical)


def test_identity_key_prefers_package_identity() -> None:
    c = Component(name="example", version="1.0", purl="pkg:pypi/example@1.0")
    c.package_identity = _purl_identity("pkg:pypi/example@1.0")
    assert c.identity_key() == "purl:pkg:pypi/example@1.0"


def test_identity_key_raw_purl_fallback() -> None:
    c = Component(name="example", version="1.0", purl="PKG:PYPI/Example@1.0")
    assert c.identity_key() == "purl-raw:pkg:pypi/example@1.0"


def test_identity_key_name_version_fallback() -> None:
    c = Component(name="Example", version="1.0")
    assert c.identity_key() == "nv:example@1.0"


def test_identity_key_bom_ref_fallback() -> None:
    c = Component(name="example", bom_ref="SPDXRef-example")
    assert c.identity_key() == "ref:SPDXRef-example"


def test_identity_key_name_only_fallback() -> None:
    c = Component(name="Example")
    assert c.identity_key() == "name:example"


def test_component_roundtrip() -> None:
    c = Component(name="lib", version="2.0", purl="pkg:npm/lib@2.0")
    json_str = c.model_dump_json()
    c2 = Component.model_validate_json(json_str)
    assert c2.name == "lib"
    assert c2.version == "2.0"
    assert c2.purl == "pkg:npm/lib@2.0"


def test_sbom_roundtrip() -> None:
    sbom = Sbom(
        format="cyclonedx",
        spec_version="1.5",
        source_path="/tmp/test.json",
        components=[Component(name="lib", version="1.0")],
    )
    json_str = sbom.model_dump_json()
    sbom2 = Sbom.model_validate_json(json_str)
    assert sbom2.format == "cyclonedx"
    assert sbom2.spec_version == "1.5"
    assert len(sbom2.components) == 1
    assert sbom2.components[0].name == "lib"
