from __future__ import annotations

import pytest

from euvd_watch.errors import SbomMismatchError
from euvd_watch.sbom.models import Component
from euvd_watch.sbom.normalize import normalize_all
from euvd_watch.sbom.reconcile import reconcile


def _c(purl: str | None = None, name: str = "lib", version: str = "1.0") -> Component:
    return Component(name=name, version=version, purl=purl)


def test_identical_sets_no_raise():
    a = normalize_all([_c("pkg:pypi/lib@1.0")])
    b = normalize_all([_c("pkg:pypi/lib@1.0")])
    reconcile(a, b)  # must not raise


def test_different_order_no_raise():
    a = normalize_all([_c("pkg:pypi/a@1.0"), _c("pkg:pypi/b@1.0")])
    b = normalize_all([_c("pkg:pypi/b@1.0"), _c("pkg:pypi/a@1.0")])
    reconcile(a, b)  # must not raise


def test_extra_in_handrolled_raises():
    a = normalize_all([_c("pkg:pypi/a@1.0"), _c("pkg:pypi/b@1.0")])
    b = normalize_all([_c("pkg:pypi/a@1.0")])
    with pytest.raises(SbomMismatchError) as exc_info:
        reconcile(a, b)
    assert "pkg:pypi/b@1.0" in exc_info.value.only_handrolled[0]


def test_extra_in_library_raises():
    a = normalize_all([_c("pkg:pypi/a@1.0")])
    b = normalize_all([_c("pkg:pypi/a@1.0"), _c("pkg:pypi/b@1.0")])
    with pytest.raises(SbomMismatchError) as exc_info:
        reconcile(a, b)
    assert "pkg:pypi/b@1.0" in exc_info.value.only_library[0]


def test_different_multiplicity_raises():
    a = normalize_all([_c("pkg:pypi/a@1.0"), _c("pkg:pypi/a@1.0")])
    b = normalize_all([_c("pkg:pypi/a@1.0")])
    with pytest.raises(SbomMismatchError) as exc_info:
        reconcile(a, b)
    # count_diffs should note the key appears twice in handrolled, once in library
    key = list(exc_info.value.count_diffs.keys())[0]
    assert exc_info.value.count_diffs[key] == (2, 1)


def test_purl_casing_no_false_mismatch():
    # pkg:pypi/Foo@1 and pkg:pypi/foo@1 should canonicalize to the same key
    a = normalize_all([_c("pkg:pypi/Foo@1")])
    b = normalize_all([_c("pkg:pypi/foo@1")])
    reconcile(a, b)  # must not raise
