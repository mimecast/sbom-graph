"""Mask secrets in log records, whichever code logged them.

Why this exists
---------------
Rule 10 of the monorepo ``AGENTS.md`` forbids secrets in log output at every
level. Relying on each ``logger.*`` call to get that right does not work:
exception messages from third-party libraries (database drivers, HTTP and
Redis clients) quote the values they were given, and nobody reviewing the
call site can see that. This module enforces the rule in one place instead.

How it works
------------
:func:`install_redaction` wraps the process-wide log record factory
(:func:`logging.setLogRecordFactory`). Every record any logger creates is
redacted at creation, before any handler, filter or formatter sees it:

* the message is formatted (``msg % args``) and redacted, and ``args`` is
  cleared, so no handler can re-render the raw arguments;
* an attached exception is rendered to ``exc_text`` and redacted, and
  ``exc_info`` is cleared, so no formatter can re-render the raw traceback;
* ``stack_info`` is redacted.

The factory is used for records from every logger, including gunicorn's and
Celery's, whatever handlers are configured and whenever they are added; a
handler- or logger-level filter would miss records that bypass it.

What is masked (see :data:`_RULES`)
-----------------------------------
PEM private keys, JWTs, Fernet tokens, passwords in URLs
(``scheme://user:password@host``), ``Bearer``/``Basic`` credentials, cookie
headers, and the value in ``key=value`` / ``"key": value`` pairs whose key
names a secret (password, secret, token, api_key, sid, ...).

A byte-identical copy lives in ``sonatype-lifecycle-release-listener``, which
deliberately does not depend on this library; its
``tests/test_log_redaction_copy.py`` fails if the two drift apart.

This is a backstop, not a licence: do not log secrets and rely on it.
Patterns cannot recognise every secret, for example a bare password with no
key name next to it.

Performance
-----------
Measured on an Apple M-series laptop: ``logger.info`` with two arguments
went from 1.6 to 5.2 microseconds per record, and a 100-character access-log
line takes about 9 microseconds to redact. Writing a record to a stream
handler costs more than that. ``tests/test_log_redaction.py::TestPerformance``
guards a loose upper bound and linear behaviour on adversarial input.
"""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Callable
from typing import Any

__all__ = ["REDACTED", "install_redaction", "redact", "redaction_installed"]

#: The text that replaces a masked value.
REDACTED = "[REDACTED]"

# Key names whose value is a secret. Matched case-insensitively as a whole
# word, so ``token=`` is masked but ``token_name=`` and ``jti=`` are not.
# ``sid`` is the API's login-session id (threat model S7): a bearer secret,
# while ``sid_hash=`` (its SHA-256) is not masked.
_SECRET_KEYS = (  # nosec B105 -- a regex of key names to mask, not a credential
    r"password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?key"
    r"|private[_-]?key|token|access_token|refresh_token|id_token|auth_token"
    r"|authorization|session|sid"
)

# Ordered (pattern, replacement) pairs. Order matters: whole-token patterns
# (keys, JWTs, Fernet tokens) run before the key=value rule, so a secret is
# masked even when it appears without a key name.
_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    # PEM private keys, including the BEGIN/END lines.
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
            r".*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        "[REDACTED PRIVATE KEY]",
    ),
    # JWTs: three base64url segments, the first starting with '{"' encoded.
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+"),
        "[REDACTED JWT]",
    ),
    # Fernet tokens (cryptography.fernet): version byte 0x80 encodes as gAAAAA.
    (re.compile(r"\bgAAAAA[A-Za-z0-9_-]{40,}={0,2}"), "[REDACTED FERNET TOKEN]"),
    # Passwords in URLs: scheme://user:password@host -> scheme://user:[REDACTED]@
    (
        re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@]*):[^\s/@]+@"),
        rf"\1:{REDACTED}@",
    ),
    # HTTP credentials after an auth scheme name.
    (
        re.compile(r"(?i)\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}"),
        rf"\1 {REDACTED}",
    ),
    # Cookie headers: everything to the end of the line.
    (re.compile(r"(?im)\b((?:set-)?cookie\s*[:=]\s*)[^\r\n]+"), rf"\1{REDACTED}"),
    # key=value, "key": value and 'key': value where the key names a secret.
    # A bare "key: value" is not matched, so prose such as
    # "Failed to store token: <error>" keeps its diagnostic text.
    (
        re.compile(
            rf"(?i)(\b(?:{_SECRET_KEYS})\b(?:\s*=\s*|[\"']\s*:\s*)[\"']?)"
            r"[^\s\"'&,;)}\]]+"
        ),
        rf"\1{REDACTED}",
    ),
)

_install_lock = threading.Lock()
_MARKER = "_sbom_graph_redacting"


def redact(text: str) -> str:
    """Return ``text`` with every secret pattern in :data:`_RULES` masked.

    Args:
        text: Any string: a log message, a traceback, a URL.

    Returns:
        The string with secrets replaced by :data:`REDACTED` (or a more
        specific marker such as ``[REDACTED JWT]``).
    """
    for pattern, replacement in _RULES:
        text = pattern.sub(replacement, text)
    return text


def _redact_record(record: logging.LogRecord) -> None:
    """Redact a record in place: message, exception text and stack info."""
    try:
        message = record.getMessage()
    except Exception:  # noqa: BLE001 - a bad format string must not break logging
        # The arguments do not fit the format string. Keep the template
        # (redacted) and drop the arguments rather than risk leaking them.
        message = f"{record.msg} [log arguments dropped: they did not fit]"
    record.msg = redact(message)
    record.args = None

    if record.exc_info and not record.exc_text:
        record.exc_text = logging.Formatter().formatException(record.exc_info)
    if record.exc_text:
        record.exc_text = redact(record.exc_text)
    # Clearing exc_info stops any formatter from re-rendering the raw
    # exception; Formatter.format still appends the redacted exc_text.
    record.exc_info = None
    if record.stack_info:
        record.stack_info = redact(record.stack_info)


def redaction_installed() -> bool:
    """Return whether :func:`install_redaction` has wrapped the record factory."""
    return bool(getattr(logging.getLogRecordFactory(), _MARKER, False))


def install_redaction() -> None:
    """Redact every log record this process creates. Safe to call repeatedly.

    Wraps the current log record factory, so it composes with any factory
    installed earlier. Call it once at start-up, before work that may log.
    """
    with _install_lock:
        if redaction_installed():
            return
        previous: Callable[..., logging.LogRecord] = logging.getLogRecordFactory()

        def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
            record = previous(*args, **kwargs)
            _redact_record(record)
            return record

        setattr(factory, _MARKER, True)
        logging.setLogRecordFactory(factory)
