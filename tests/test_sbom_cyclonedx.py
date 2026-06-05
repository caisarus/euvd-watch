from __future__ import annotations

import json


from euvd_watch.sbom.cyclonedx import parse_handrolled, parse_library

SAMPLE_CDX = "examples/sample-sbom.cdx.json"

_NESTED_DOC = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "components": [
        {
            "type": "library",
            "name": "parent-lib",
            "version": "2.0",
            "purl": "pkg:pypi/parent-lib@2.0",
            "components": [
                {
                    "type": "library",
                    "name": "child-lib",
                    "version": "0.1",
                    "purl": "pkg:pypi/child-lib@0.1",
                }
            ],
        }
    ],
}

_CPE_ONLY_DOC = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "components": [
        {
            "type": "library",
            "name": "cpe-only-lib",
            "version": "3.0",
            "cpe": "cpe:2.3:a:vendor:cpe-only-lib:3.0:*:*:*:*:*:*:*",
        }
    ],
}


def test_parse_handrolled_sample():
    with open(SAMPLE_CDX) as f:
        doc = json.load(f)
    spec, components = parse_handrolled(doc)
    assert spec == "1.5"
    assert len(components) == 1
    c = components[0]
    assert c.name == "example-lib"
    assert c.version == "1.2.3"
    assert c.purl == "pkg:pypi/example-lib@1.2.3"


def test_parse_handrolled_nested():
    spec, components = parse_handrolled(_NESTED_DOC)
    names = [c.name for c in components]
    assert "parent-lib" in names
    assert "child-lib" in names
    assert len(components) == 2


def test_parse_handrolled_cpe_only():
    _, components = parse_handrolled(_CPE_ONLY_DOC)
    assert len(components) == 1
    c = components[0]
    assert c.purl is None
    assert c.cpe == "cpe:2.3:a:vendor:cpe-only-lib:3.0:*:*:*:*:*:*:*"


def test_parse_library_sample_matches_handrolled():
    with open(SAMPLE_CDX) as f:
        doc = json.load(f)
    _, hr = parse_handrolled(doc)
    _, lib = parse_library(SAMPLE_CDX)
    assert len(hr) == len(lib)
    assert hr[0].name == lib[0].name
    assert hr[0].version == lib[0].version
    assert hr[0].purl == lib[0].purl
