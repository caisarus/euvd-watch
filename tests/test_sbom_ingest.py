from __future__ import annotations

import json
import os
import tempfile

import pytest

from euvd_watch.errors import SbomParseError, UnknownSbomFormat
from euvd_watch.sbom.ingest import load

SAMPLE_CDX = "examples/sample-sbom.cdx.json"
SAMPLE_SPDX = "examples/sample-sbom.spdx.json"


def test_load_cyclonedx_sample():
    sbom = load(SAMPLE_CDX)
    assert sbom.format == "cyclonedx"
    assert sbom.spec_version == "1.5"
    assert len(sbom.components) == 1
    c = sbom.components[0]
    assert c.name == "example-lib"
    assert c.package_identity is not None
    assert "pypi" in c.package_identity.canonical


def test_load_spdx_sample():
    sbom = load(SAMPLE_SPDX)
    assert sbom.format == "spdx"
    assert len(sbom.components) == 1
    c = sbom.components[0]
    assert c.name == "example-lib"
    assert c.package_identity is not None


def test_load_unknown_format_raises():
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump({"foo": 1}, f)
        path = f.name
    try:
        with pytest.raises(UnknownSbomFormat):
            load(path)
    finally:
        os.unlink(path)


def test_load_malformed_json_raises():
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        f.write("{not valid json")
        path = f.name
    try:
        with pytest.raises(SbomParseError):
            load(path)
    finally:
        os.unlink(path)


def test_load_file_not_found_raises():
    with pytest.raises(FileNotFoundError):
        load("/nonexistent/path/sbom.json")
