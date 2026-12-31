"""Log formatter that renders the listener's correlation fields.

The webhook handler passes ``request_id`` (the ``reference`` returned to the
caller), ``webhook_id``, ``public_id`` and ``error`` as ``extra=`` fields. A
``%(request_id)s`` placeholder in the format string would raise for every
record that lacks the field (library records, start-up messages), so this
formatter appends whichever of them a record carries, as ``key=value``.

Values are treated as untrusted: ``webhook_id`` comes from the JSON body. Each
is passed through secret redaction, has control characters escaped (so a
newline cannot forge a log line, CWE-117) and is truncated.
"""

from __future__ import annotations

import logging

from .log_redaction import redact

CONTEXT_FIELDS = ("request_id", "webhook_id", "public_id", "error")
_MAX_VALUE_LENGTH = 64


def _clean(value: object) -> str:
    """Return *value* as one short, redacted line."""
    text = redact(str(value))
    escaped = "".join(
        ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii")
        for ch in text
    )
    if len(escaped) > _MAX_VALUE_LENGTH:
        escaped = escaped[:_MAX_VALUE_LENGTH] + "..."
    return escaped


class ContextFormatter(logging.Formatter):
    """A ``logging.Formatter`` that appends the listener's context fields."""

    def format(self, record: logging.LogRecord) -> str:
        """Format *record*, then append any context fields it carries."""
        line = super().format(record)
        context = [
            f"{field}={_clean(getattr(record, field))}"
            for field in CONTEXT_FIELDS
            if getattr(record, field, None) is not None
        ]
        return f"{line} {' '.join(context)}" if context else line


class BelowErrorStreamHandler(logging.StreamHandler):  # type: ignore[type-arg]
    """A stream handler that writes only records below ``ERROR``.

    ``logging.conf`` pairs it on stdout with a stderr handler at ``ERROR``, so
    each record is written to exactly one stream. ``fileConfig`` cannot attach
    filters, hence a handler class rather than a filter.
    """

    def __init__(self, stream: object = None) -> None:
        """Create the handler on ``stream`` (``sys.stderr`` when omitted)."""
        super().__init__(stream)  # type: ignore[arg-type]
        self.addFilter(lambda record: record.levelno < logging.ERROR)
