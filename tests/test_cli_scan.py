from __future__ import annotations

import json
import os
import tempfile

from typer.testing import CliRunner

from euvd_watch.cli import app

runner = CliRunner()

SAMPLE_CDX = "examples/sample-sbom.cdx.json"
SAMPLE_SPDX = "examples/sample-sbom.spdx.json"


def test_scan_cdx_human_output():
    result = runner.invoke(app, ["scan", SAMPLE_CDX])
    assert result.exit_code == 0
    assert "Parsed cyclonedx" in result.output


def test_scan_json_output():
    result = runner.invoke(app, ["scan", SAMPLE_CDX, "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert "components" in data
    assert isinstance(data["components"], list)


def test_scan_nonexistent_file():
    result = runner.invoke(app, ["scan", "/nonexistent/sbom.json"])
    assert result.exit_code == 2
    assert "file not found" in result.output.lower() or "file not found" in (result.stderr or "").lower()


def test_scan_unknown_format():
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump({"foo": 1}, f)
        path = f.name
    try:
        result = runner.invoke(app, ["scan", path])
        assert result.exit_code == 2
    finally:
        os.unlink(path)
