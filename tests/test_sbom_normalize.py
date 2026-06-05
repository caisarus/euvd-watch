from __future__ import annotations


from euvd_watch.sbom.models import Component
from euvd_watch.sbom.normalize import _split_cpe, canonical_purl, normalize_component, parse_cpe


def test_canonical_purl_basic():
    pi = canonical_purl("pkg:pypi/Example-Lib@1.2.3")
    assert pi is not None
    assert pi.type == "pypi"
    assert pi.name == "example-lib"  # packageurl-python lowercases pypi names
    assert pi.version == "1.2.3"
    assert pi.canonical.startswith("pkg:pypi/")


def test_canonical_purl_roundtrips():
    pi = canonical_purl("pkg:npm/lodash@4.17.21")
    assert pi is not None
    pi2 = canonical_purl(pi.canonical)
    assert pi2 is not None
    assert pi2.canonical == pi.canonical


def test_canonical_purl_invalid_returns_none():
    assert canonical_purl("not-a-purl") is None


def test_parse_cpe_basic():
    ci = parse_cpe("cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*")
    assert ci is not None
    assert ci.part == "a"
    assert ci.vendor == "vendor"
    assert ci.product == "product"
    assert ci.version == "1.0"


def test_parse_cpe_wildcard_version_is_none():
    ci = parse_cpe("cpe:2.3:a:v:p:*:*:*:*:*:*:*:*")
    assert ci is not None
    assert ci.version is None


def test_parse_cpe_garbage_returns_none():
    assert parse_cpe("garbage") is None


def test_parse_cpe_not_2_3_returns_none():
    assert parse_cpe("cpe:/a:vendor:product:1.0") is None


def test_split_cpe_escaped_colon():
    # A field with \: should stay as one field
    parts = _split_cpe(r"cpe:2.3:a:ve\:ndor:product:1.0:*:*:*:*:*:*:*")
    assert parts[3] == r"ve\:ndor"


def test_normalize_component_fills_identities():
    c = Component(
        name="lib",
        version="1.0",
        purl="pkg:pypi/lib@1.0",
        cpe="cpe:2.3:a:v:lib:1.0:*:*:*:*:*:*:*",
    )
    result = normalize_component(c)
    assert result.package_identity is not None
    assert result.cpe_identity is not None


def test_normalize_component_invalid_purl_kept():
    c = Component(name="lib", version="1.0", purl="not-a-purl")
    result = normalize_component(c)
    assert result.purl == "not-a-purl"
    assert result.package_identity is None


def test_normalize_component_no_identifiers():
    c = Component(name="lib", version="1.0")
    result = normalize_component(c)
    assert result.package_identity is None
    assert result.cpe_identity is None
    assert result.name == "lib"
