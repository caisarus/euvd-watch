"""Exception hierarchy for euvd-watch.

Every error raised by the package derives from :class:`EuvdWatchError`, so a
caller (the CLI, an integration) can catch the whole family with one clause
while still being able to distinguish stages of the pipeline.

    EuvdWatchError            base
    ├── SbomError             SBOM ingest / normalize stage (M1)
    │   ├── UnknownSbomFormat input is neither CycloneDX nor SPDX JSON
    │   ├── SbomParseError    recognized format but malformed or invalid
    │   └── SbomMismatchError hand-rolled and library parsers disagree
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


class SbomParseError(SbomError):
    """An SBOM in a recognized format could not be parsed or failed schema validation."""


class SbomMismatchError(SbomError):
    """The hand-rolled parser and the validation library disagree on the component set."""

    def __init__(
        self,
        only_handrolled: list[str],
        only_library: list[str],
        count_diffs: dict[str, tuple[int, int]],
    ) -> None:
        self.only_handrolled = only_handrolled
        self.only_library = only_library
        self.count_diffs = count_diffs  # key -> (handrolled_count, library_count)
        super().__init__(self._render())

    def _render(self) -> str:
        parts = []
        if self.only_handrolled:
            parts.append(f"only in hand-rolled parser: {sorted(self.only_handrolled)}")
        if self.only_library:
            parts.append(f"only in library: {sorted(self.only_library)}")
        if self.count_diffs:
            parts.append(f"count differences: {self.count_diffs}")
        return "SBOM parsers disagree (" + "; ".join(parts) + ")"


class EuvdApiError(EuvdWatchError):
    """The EUVD API call failed or returned an unusable response."""


class MatchError(EuvdWatchError):
    """Matching SBOM components against vulnerabilities failed."""


class ReportError(EuvdWatchError):
    """Drafting a CRA notification or writing the audit log failed."""
