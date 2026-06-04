"""Structured logging for euvd-watch.

`get_logger("euvd.client")` returns a logger under the ``euvd_watch`` namespace
that writes ``key=value`` lines to stderr. Pass structured fields through the
standard logging ``extra`` argument under a ``context`` key::

    log = get_logger("sbom")
    log.info("ingested sbom", extra={"context": {"components": 42, "format": "cyclonedx"}})
    # ts=2026-06-04T12:00:00 level=INFO logger=euvd_watch.sbom msg="ingested sbom" components=42 format=cyclonedx

Security: never log secrets, API tokens, or the full contents of an SBOM — pass
only counts, identifiers, and coarse metadata in ``context``.

Note: this module is named ``logging`` but ``import logging`` below resolves to
the standard library, because Python 3 imports are absolute.
"""
from __future__ import annotations

import json
import logging
import sys

_ROOT = "euvd_watch"


def _quote(value: object) -> str:
    """Render a value for a key=value pair, quoting it if it would be ambiguous."""
    text = str(value)
    if text == "" or any(c.isspace() for c in text) or "=" in text or '"' in text:
        return json.dumps(text)
    return text


class StructuredFormatter(logging.Formatter):
    """Format records as ``key=value`` pairs, appending ``record.context`` fields."""

    def format(self, record: logging.LogRecord) -> str:
        parts = [
            f"ts={self.formatTime(record, '%Y-%m-%dT%H:%M:%S')}",
            f"level={record.levelname}",
            f"logger={record.name}",
            f"msg={_quote(record.getMessage())}",
        ]
        context = getattr(record, "context", None)
        if isinstance(context, dict):
            parts.extend(f"{key}={_quote(val)}" for key, val in context.items())
        return " ".join(parts)


def get_logger(name: str) -> logging.Logger:
    """Return a logger under the ``euvd_watch`` namespace.

    The stderr handler and structured formatter are attached once to the root
    ``euvd_watch`` logger; child loggers propagate up to it, so repeated calls
    never stack duplicate handlers.
    """
    full = name if name == _ROOT or name.startswith(f"{_ROOT}.") else f"{_ROOT}.{name}"

    root = logging.getLogger(_ROOT)
    if not root.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(StructuredFormatter())
        root.addHandler(handler)
        root.setLevel(logging.INFO)
        root.propagate = False

    return logging.getLogger(full)
