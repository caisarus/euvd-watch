from __future__ import annotations

from euvd_watch.sbom.spdx import parse_handrolled, parse_library

SAMPLE_SPDX = "examples/sample-sbom.spdx.json"

_PKG_WITH_REFS = {
    "SPDXID": "SPDXRef-pkg",
    "name": "some-lib",
    "versionInfo": "2.0.0",
    "externalRefs": [
        {"referenceType": "purl", "referenceLocator": "pkg:pypi/some-lib@2.0.0", "referenceCategory": "PACKAGE-MANAGER"},
        {"referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:v:some-lib:2.0.0:*:*:*:*:*:*:*", "referenceCategory": "SECURITY"},
    ],
}

_PKG_NO_REFS = {
    "SPDXID": "SPDXRef-nopurl",
    "name": "bare-lib",
    "versionInfo": "1.0",
}


def test_parse_handrolled_with_refs():
    _, components = parse_handrolled({"spdxVersion": "SPDX-2.3", "packages": [_PKG_WITH_REFS]})
    assert len(components) == 1
    c = components[0]
    assert c.name == "some-lib"
    assert c.version == "2.0.0"
    assert c.purl == "pkg:pypi/some-lib@2.0.0"
    assert c.cpe == "cpe:2.3:a:v:some-lib:2.0.0:*:*:*:*:*:*:*"
    assert c.bom_ref == "SPDXRef-pkg"


def test_parse_handrolled_no_refs():
    _, components = parse_handrolled({"spdxVersion": "SPDX-2.3", "packages": [_PKG_NO_REFS]})
    assert len(components) == 1
    c = components[0]
    assert c.purl is None
    assert c.cpe is None
    assert c.name == "bare-lib"


def test_parse_library_sample_matches_handrolled():
    import json

    with open(SAMPLE_SPDX) as f:
        doc = json.load(f)
    _, hr = parse_handrolled(doc)
    _, lib = parse_library(SAMPLE_SPDX)
    assert len(hr) == len(lib)
    assert hr[0].name == lib[0].name
    assert hr[0].version == lib[0].version
    assert hr[0].purl == lib[0].purl
