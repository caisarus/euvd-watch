"""Exception hierarchy for euvd-watch.

Every error raised by the package derives from :class:`EuvdWatchError`, so a
caller (the CLI, an integration) can catch the whole family with one clause
while still being able to distinguish stages of the pipeline.

    EuvdWatchError            base
    ├── SbomError             SBOM ingest / normalize stage (M1)
    │   └── UnknownSbomFormat input is neither CycloneDX nor SPDX JSON
    ├── EuvdApiError          EUVD client / API stage (M2)
    ├── MatchError            component → vulnerability matching (M2)
    └── ReportError           CRA drafting + audit log (M4)
"""
from __future__ import annotations


class EuvdWatchError(Exception):
    """Base class for all errors raised by euvd-watch."""


class SbomError(EuvdWatchError):
    """An SBOM could not be ingested or normalized."""


class UnknownSbomFormat(SbomError):
    """The input is neither CycloneDX nor SPDX JSON."""


class EuvdApiError(EuvdWatchError):
    """The EUVD API call failed or returned an unusable response."""


class MatchError(EuvdWatchError):
    """Matching SBOM components against vulnerabilities failed."""


class ReportError(EuvdWatchError):
    """Drafting a CRA notification or writing the audit log failed."""
