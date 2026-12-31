"""Regression tests for three listener defects found on 2026-12-30.

1. An empty ``SONATYPE_CACERTS`` made ``requests`` skip TLS verification
   (``verify=""`` is falsy) on a fetch that sends basic-auth credentials.
2. The Sonatype GETs had no timeout.
3. The ``reference`` returned to callers (``request_id``), and ``webhook_id``
   and ``public_id``, were passed only as ``extra=`` and never reached the log
   output, so a reference could not be traced to its log lines (root AGENTS.md
   rule 10: errors must stay diagnosable).
"""

from __future__ import annotations

import io
import logging
import logging.config
import secrets
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from sonatype_lifecycle_release_listener.app import SonaTypeClient
from sonatype_lifecycle_release_listener.log_context import ContextFormatter

CONFIG = {
    "SONATYPE_HOST": "iq.example.test",
    "SONATYPE_USERNAME": "svc",
    "SONATYPE_PASSWORD": secrets.token_urlsafe(16),  # generated (AGENTS.md rule 7)
    "SONATYPE_CACERTS": "certs/ca_bundle.pem",
}
LOGGING_CONF = Path(__file__).resolve().parents[1] / "logging.conf"


class TestCaBundleRequired:
    def test_empty_ca_path_is_refused(self) -> None:
        with pytest.raises(RuntimeError, match="SONATYPE_CACERTS"):
            SonaTypeClient({**CONFIG, "SONATYPE_CACERTS": ""})

    def test_configured_ca_path_is_used_for_verification(self) -> None:
        client = SonaTypeClient(CONFIG)
        try:
            assert client.session.verify == "certs/ca_bundle.pem"
        finally:
            client.close()


class TestSonatypeTimeouts:
    @pytest.mark.parametrize(
        ("method", "args"),
        [
            ("get_cyclonedx_sbom", ("a" * 32, "1.5", "release")),
            ("get_vex_document", ("a" * 32, "release")),
        ],
    )
    def test_every_fetch_has_a_timeout(self, method: str, args: tuple) -> None:
        client = SonaTypeClient(CONFIG)
        response = MagicMock(status_code=200)
        response.json.return_value = {}
        client.session.get = MagicMock(return_value=response)
        try:
            getattr(client, method)(*args)
        finally:
            client.close()

        timeout = client.session.get.call_args.kwargs.get("timeout")
        assert timeout is not None
        connect, read = timeout
        assert 0 < connect <= 30
        assert 0 < read <= 120


def _record(**extra: object) -> logging.LogRecord:
    record = logging.LogRecord(
        "t", logging.INFO, __file__, 1, "Received webhook", None, None
    )
    for key, value in extra.items():
        setattr(record, key, value)
    return record


class TestContextInLogs:
    def test_context_fields_are_rendered(self) -> None:
        line = ContextFormatter("%(message)s").format(
            _record(request_id="abc123", webhook_id="w-1", public_id="my-app")
        )
        assert (
            line == "Received webhook request_id=abc123 webhook_id=w-1 public_id=my-app"
        )

    def test_records_without_context_are_unchanged(self) -> None:
        assert ContextFormatter("%(message)s").format(_record()) == "Received webhook"

    def test_newlines_cannot_forge_log_lines(self) -> None:
        # webhook_id comes from the (signed) JSON body, so treat it as untrusted.
        line = ContextFormatter("%(message)s").format(
            _record(webhook_id="x\nFAKE - CRITICAL - forged line")
        )
        assert "\n" not in line
        assert "webhook_id=x\\nFAKE" in line

    def test_long_values_are_truncated(self) -> None:
        line = ContextFormatter("%(message)s").format(_record(webhook_id="w" * 500))
        assert len(line) < 250

    def test_logging_conf_uses_the_context_formatter(self) -> None:
        stream = io.StringIO()
        logging.config.fileConfig(LOGGING_CONF, disable_existing_loggers=False)
        logger = logging.getLogger("sonatype_lifecycle_release_listener.test_hardening")
        handler = logging.getLogger("sonatype_lifecycle_release_listener").handlers[0]
        original = handler.stream
        handler.setStream(stream)
        try:
            logger.info("Failed to process", extra={"request_id": "ref-42"})
        finally:
            handler.setStream(original)

        assert "request_id=ref-42" in stream.getvalue()
