from __future__ import annotations

import logging

from euvd_watch.logging import get_logger


def test_logger_is_namespaced():
    assert get_logger("matcher").name == "euvd_watch.matcher"


def test_existing_namespace_is_not_double_prefixed():
    assert get_logger("euvd_watch.euvd.client").name == "euvd_watch.euvd.client"
    assert get_logger("euvd_watch").name == "euvd_watch"


def test_handler_is_configured_once():
    get_logger("a")
    get_logger("b")
    root = logging.getLogger("euvd_watch")
    assert len(root.handlers) == 1


def test_structured_context_renders_key_value():
    get_logger("render")  # ensures the handler + formatter are configured
    formatter = logging.getLogger("euvd_watch").handlers[0].formatter
    assert formatter is not None

    record = logging.LogRecord(
        name="euvd_watch.render",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="ingested sbom",
        args=None,
        exc_info=None,
    )
    record.context = {"components": 42, "format": "cyclonedx"}
    line = formatter.format(record)

    assert "level=INFO" in line
    assert "logger=euvd_watch.render" in line
    assert "components=42" in line
    assert "format=cyclonedx" in line
    assert 'msg="ingested sbom"' in line  # quoted because the message contains a space
