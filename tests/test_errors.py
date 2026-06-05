from __future__ import annotations

from euvd_watch import errors
from euvd_watch.errors import (
    EuvdApiError,
    EuvdWatchError,
    MatchError,
    ReportError,
    SbomError,
    SbomMismatchError,
    SbomParseError,
    UnknownSbomFormat,
)
from euvd_watch.sbom import ingest


def test_hierarchy():
    assert issubclass(SbomError, EuvdWatchError)
    assert issubclass(UnknownSbomFormat, SbomError)
    assert issubclass(UnknownSbomFormat, EuvdWatchError)
    assert issubclass(SbomParseError, SbomError)
    assert issubclass(SbomMismatchError, SbomError)
    assert issubclass(EuvdApiError, EuvdWatchError)
    assert issubclass(MatchError, EuvdWatchError)
    assert issubclass(ReportError, EuvdWatchError)


def test_base_catches_everything():
    for exc in (SbomError, UnknownSbomFormat, EuvdApiError, MatchError, ReportError):
        try:
            raise exc("boom")
        except EuvdWatchError:
            pass
        else:  # pragma: no cover - only reached on a broken hierarchy
            raise AssertionError(f"{exc.__name__} was not caught by EuvdWatchError")


def test_sbom_mismatch_error_attributes():
    err = SbomMismatchError(["a"], ["b"], {})
    assert err.only_handrolled == ["a"]
    assert err.only_library == ["b"]
    assert err.count_diffs == {}
    assert "a" in str(err)
    assert "b" in str(err)


def test_sbom_mismatch_error_message_mentions_both_sides():
    err = SbomMismatchError(["x"], ["y"], {"z": (2, 1)})
    msg = str(err)
    assert "hand-rolled" in msg
    assert "library" in msg
    assert "count differences" in msg


def test_ingest_reexports_sbom_errors():
    assert ingest.UnknownSbomFormat is errors.UnknownSbomFormat
    assert ingest.SbomError is errors.SbomError
    assert ingest.SbomParseError is errors.SbomParseError
    assert ingest.SbomMismatchError is errors.SbomMismatchError
