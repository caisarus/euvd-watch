from __future__ import annotations

import pytest

from euvd_watch.errors import UnknownSbomFormat
from euvd_watch.sbom.detect import detect_format


def test_cyclonedx_bom_format_key():
    assert detect_format({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}) == "cyclonedx"


def test_cyclonedx_spec_version_and_components():
    assert detect_format({"specVersion": "1.5", "components": []}) == "cyclonedx"


def test_spdx_version_key():
    assert detect_format({"spdxVersion": "SPDX-2.3", "packages": []}) == "spdx"


def test_spdx_spdxid_document():
    assert detect_format({"SPDXID": "SPDXRef-DOCUMENT"}) == "spdx"


def test_spdx_packages_key():
    assert detect_format({"packages": []}) == "spdx"


def test_unknown_format_raises():
    with pytest.raises(UnknownSbomFormat):
        detect_format({"foo": 1})


def test_cyclonedx_schema_fallback():
    assert detect_format({"$schema": "http://cyclonedx.org/schema/bom-1.4.schema.json"}) == "cyclonedx"


def test_spdx_schema_fallback():
    assert detect_format({"$schema": "https://spdx.org/schema/2.3/spdx-schema.json"}) == "spdx"
