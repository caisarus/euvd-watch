from __future__ import annotations

from euvd_watch import errors
from euvd_watch.errors import (
    EuvdApiError,
    EuvdWatchError,
    MatchError,
    ReportError,
    SbomError,
    UnknownSbomFormat,
)
from euvd_watch.sbom import ingest


def test_hierarchy():
    assert issubclass(SbomError, EuvdWatchError)
    assert issubclass(UnknownSbomFormat, SbomError)
    assert issubclass(UnknownSbomFormat, EuvdWatchError)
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


def test_ingest_reexports_unknown_sbom_format():
    # Back-compat: callers importing UnknownSbomFormat from `ingest` keep working
    # now that the canonical definition lives in `errors`.
    assert ingest.UnknownSbomFormat is errors.UnknownSbomFormat
    assert ingest.SbomError is errors.SbomError
