"""Tests for :mod:`sbom_graph_model.log_redaction`.

The secret values below are fabricated test strings, not real credentials.
"""

from __future__ import annotations

import base64
import io
import logging
import secrets
import time
from collections.abc import Iterator

import pytest

from sbom_graph_model import log_redaction
from sbom_graph_model.log_redaction import (
    REDACTED,
    install_redaction,
    redact,
    redaction_installed,
)


def _fake_jwt(claims: str) -> str:
    """Build a JWT-shaped string at runtime; it is unsigned and not a credential.

    Built rather than written out so secret scanners do not flag the source.
    """

    def seg(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    return ".".join(
        (seg(b'{"alg":"HS256"}'), seg(claims.encode()), seg(b"not-a-signature"))
    )


# Shaped like real secrets so the patterns match; none of them is real.
FAKE_JWT = _fake_jwt('{"sub":"alice","jti":"123"}')
FAKE_FERNET = "gAAAAABn" + "x" * 60 + "=="
FAKE_PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEnotarealkey\nAAAA\n"
    "-----END RSA PRIVATE KEY-----"
)


@pytest.fixture
def redacting_logger() -> Iterator[tuple[logging.Logger, io.StringIO]]:
    """A logger writing to a buffer, with redaction installed for the test."""
    original_factory = logging.getLogRecordFactory()
    install_redaction()
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    logger = logging.getLogger("test.log_redaction")
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    try:
        yield logger, stream
    finally:
        logger.removeHandler(handler)
        logging.setLogRecordFactory(original_factory)


class TestRedact:
    """Each secret shape is masked; ordinary text is left alone."""

    @pytest.mark.parametrize(
        ("text", "secret"),
        [
            (f"Authorization: Bearer {FAKE_JWT}", FAKE_JWT),
            (f"token {FAKE_JWT} rejected", FAKE_JWT),
            (f"stored {FAKE_FERNET}", FAKE_FERNET),
            ("redis://:s3cr3t-pass@falkordb:6379/0", "s3cr3t-pass"),
            ("rediss://default:p@ss@host:6380", "p@ss"),
            ("ldaps://cn=svc:hunter2@ldap.example.com", "hunter2"),
            ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="),
            ("Cookie: session=abc123; csrf=def456", "abc123"),
            ("GET /x?token=abcdef123456&page=2", "abcdef123456"),
            ("password=hunter2 user=alice", "hunter2"),
            ("{'password': 'hunter2', 'user': 'alice'}", "hunter2"),
            ('{"client_secret": "zzz-top-secret"}', "zzz-top-secret"),
            ("api_key=AKIA0000EXAMPLE", "AKIA0000EXAMPLE"),
            (FAKE_PEM, "MIIEnotarealkey"),
            (
                (f"(sqlite3.IntegrityError) [parameters: ('alice', '{FAKE_FERNET}')]"),
                FAKE_FERNET,
            ),
        ],
    )
    def test_secret_is_masked(self, text: str, secret: str) -> None:
        assert secret not in redact(text)

    def test_session_id_is_masked(self) -> None:
        """The API's login-session id (threat model S7) is masked by its key name."""
        sid = secrets.token_urlsafe(32)
        for text in (f"sid={sid}", f'{{"sid": "{sid}"}}', f"{{'sid': '{sid}'}}"):
            assert sid not in redact(text)

    def test_url_keeps_user_and_host(self) -> None:
        assert (
            redact("redis://default:pw@falkordb:6379/0")
            == f"redis://default:{REDACTED}@falkordb:6379/0"
        )

    def test_key_value_keeps_other_fields(self) -> None:
        assert redact("password=hunter2 user=alice") == (
            f"password={REDACTED} user=alice"
        )

    @pytest.mark.parametrize(
        "text",
        [
            "Stored token 'ci-pipeline' for user alice",
            "token_name=ci-pipeline jti=0f9e",
            "sid_hash=0f9e login_sessions.sid_hash",
            "Failed to store token: UNIQUE constraint failed: tokens.jti",
            "Password changed for user 'alice'",
            "GET /reports/projects?page=2&limit=50 HTTP/1.1",
            "connected to redis://falkordb:6379/0",
            "pkg:maven/org.example/lib@1.2.3",
            "user@example.com opened /package/pkg:npm/left-pad@1.3.0",
        ],
    )
    def test_ordinary_text_is_unchanged(self, text: str) -> None:
        assert redact(text) == text


class TestInstalledFactory:
    """Records from any logger are redacted at creation."""

    def test_message_and_args_are_redacted(
        self, redacting_logger: tuple[logging.Logger, io.StringIO]
    ) -> None:
        logger, stream = redacting_logger
        logger.warning("Broker %s unreachable", "redis://:topsecret@host:6379/0")
        out = stream.getvalue()
        assert "topsecret" not in out
        assert f"redis://:{REDACTED}@host:6379/0 unreachable" in out

    def test_dict_args_are_redacted(
        self, redacting_logger: tuple[logging.Logger, io.StringIO]
    ) -> None:
        logger, stream = redacting_logger
        logger.info("%(url)s failed", {"url": "https://u:pw123456@example.com"})
        assert "pw123456" not in stream.getvalue()

    def test_exception_text_is_redacted(
        self, redacting_logger: tuple[logging.Logger, io.StringIO]
    ) -> None:
        logger, stream = redacting_logger
        try:
            raise RuntimeError(f"bind failed for token={FAKE_JWT}")
        except RuntimeError:
            logger.exception("LDAP lookup failed")
        out = stream.getvalue()
        assert FAKE_JWT not in out
        assert "RuntimeError" in out  # the traceback itself is kept
        assert "Traceback" in out

    def test_raw_exception_is_not_kept_on_the_record(
        self, redacting_logger: tuple[logging.Logger, io.StringIO]
    ) -> None:
        logger, _ = redacting_logger
        records: list[logging.LogRecord] = []

        class Capture(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                records.append(record)

        capture = Capture()
        logger.addHandler(capture)
        try:
            try:
                raise ValueError("password=hunter2")
            except ValueError:
                logger.exception("failed")
        finally:
            logger.removeHandler(capture)
        assert records[0].exc_info is None
        assert records[0].args is None
        assert "hunter2" not in (records[0].exc_text or "")

    def test_stack_info_is_redacted(
        self, redacting_logger: tuple[logging.Logger, io.StringIO]
    ) -> None:
        logger, stream = redacting_logger
        secret_local = "password=hunter2"  # appears in the source line
        logger.info("checkpoint %s", secret_local, stack_info=True)
        assert "hunter2" not in stream.getvalue()

    def test_bad_format_arguments_do_not_raise_or_leak(
        self, redacting_logger: tuple[logging.Logger, io.StringIO]
    ) -> None:
        logger, stream = redacting_logger
        # Deliberately one argument short: the mismatch must not leak it.
        logger.info("two placeholders %s %s", "password=hunter2")  # noqa: PLE1206
        out = stream.getvalue()
        assert "hunter2" not in out
        assert "log arguments dropped" in out

    def test_install_is_idempotent(self) -> None:
        original_factory = logging.getLogRecordFactory()
        try:
            install_redaction()
            first = logging.getLogRecordFactory()
            install_redaction()
            assert logging.getLogRecordFactory() is first
            assert redaction_installed()
        finally:
            logging.setLogRecordFactory(original_factory)

    def test_composes_with_an_earlier_factory(self) -> None:
        original_factory = logging.getLogRecordFactory()

        def tagging_factory(*args: object, **kwargs: object) -> logging.LogRecord:
            record = original_factory(*args, **kwargs)
            record.tagged = True
            return record

        try:
            logging.setLogRecordFactory(tagging_factory)
            install_redaction()
            record = logging.getLogger("t").makeRecord(
                "t", logging.INFO, __file__, 1, "password=%s", ("x1",), None
            )
            assert record.tagged is True
            assert record.getMessage() == f"password={REDACTED}"
        finally:
            logging.setLogRecordFactory(original_factory)


class TestPerformance:
    """Redaction runs on every record, so its cost is bounded."""

    def test_typical_record_costs_under_50_microseconds(self) -> None:
        message = (
            "127.0.0.1 - alice [30/Dec/2026:10:25:48 +0100] "
            '"GET /reports/projects?page=2&limit=50 HTTP/1.1" 200 2048'
        )
        n = 2000
        start = time.perf_counter()
        for _ in range(n):
            log_redaction.redact(message)
        per_record = (time.perf_counter() - start) / n
        # Measured at about 9 us on an Apple M-series laptop; the bound is
        # loose so a slow CI runner does not fail the build.
        assert per_record < 50e-6

    def test_adversarial_input_is_linear(self) -> None:
        # Long runs of characters the patterns care about must not trigger
        # catastrophic backtracking.
        for text in (
            "a:" * 20000 + "@",
            "eyJ" + "a" * 50000,
            "password=" * 10000,
            "Bearer " * 10000,
            "x://" + ":" * 50000,
        ):
            start = time.perf_counter()
            redact(text)
            assert time.perf_counter() - start < 0.5
