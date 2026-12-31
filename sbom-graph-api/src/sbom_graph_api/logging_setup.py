"""Process-wide logging for the API: one handler, request IDs, redaction.

Why this module exists
----------------------
Under gunicorn nothing configures the root logger, so before this module
every application record below WARNING was dropped: Python's last-resort
handler prints WARNING and above only. That silently discarded INFO-level
security events, including the ``sbom_graph_api.audit`` trail.

:func:`configure_logging` (called from ``create_app``):

* installs :func:`sbom_graph_model.log_redaction.install_redaction`, so every
  record from every logger, gunicorn's included, has secrets masked;
* adds one stderr handler to the root logger when it has none (gunicorn,
  ``flask run``), at the level named by ``LOG_LEVEL`` (default ``INFO``).
  When something else already configured the root logger (pytest, an
  embedding application), it is left alone;
* tags each record with the current request's ID (``request_id=...``).

Request IDs
-----------
:func:`assign_request_id` gives every request an ID: the inbound
``X-Request-ID`` header when it is 8-64 characters of ``[A-Za-z0-9._-]``
(so a caller cannot forge log lines with it), otherwise a new random one.
The ID is echoed in the ``X-Request-ID`` response header, appears in the
gunicorn access log (``gunicorn.conf.py``) and in application log lines, and
is returned in the body of the generic 500 response, so a user's report can
be matched to the server-side traceback without exposing it.
"""

from __future__ import annotations

import logging
import os
import re
import sys
import uuid

from flask import g, has_request_context, request
from sbom_graph_model.log_redaction import install_redaction

__all__ = [
    "HANDLER_MARKER",
    "REQUEST_ID_HEADER",
    "RequestIdFilter",
    "assign_request_id",
    "configure_logging",
    "current_request_id",
]

#: Header carrying the request ID, inbound and outbound.
REQUEST_ID_HEADER = "X-Request-ID"
#: Attribute set on the handler this module adds, so it is added only once.
HANDLER_MARKER = "_sbom_graph_api_handler"

_INBOUND_ID = re.compile(r"[A-Za-z0-9._-]{8,64}")
_FORMAT = "%(asctime)s %(levelname)s [%(process)d] %(name)s request_id=%(request_id)s %(message)s"
_logger = logging.getLogger(__name__)


def current_request_id() -> str | None:
    """Return the ID of the request being handled, or None outside a request."""
    if has_request_context():
        return g.get("request_id")
    return None


def assign_request_id() -> None:
    """Set ``g.request_id`` for this request (a Flask ``before_request`` hook).

    Keeps a well-formed inbound ``X-Request-ID`` so the ID can be traced
    through a proxy that sets one; replaces anything else with a new
    random ID.
    """
    inbound = request.headers.get(REQUEST_ID_HEADER, "")
    g.request_id = inbound if _INBOUND_ID.fullmatch(inbound) else uuid.uuid4().hex


class RequestIdFilter(logging.Filter):
    """Add ``record.request_id``: the current request's ID, or ``-``."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Tag the record and always let it through."""
        record.request_id = current_request_id() or "-"
        return True


def _level_from_env() -> int:
    """Return the level named by ``LOG_LEVEL``; INFO when unset or invalid."""
    name = os.environ.get("LOG_LEVEL", "INFO").strip().upper()
    level = logging.getLevelNamesMapping().get(name)
    if level is None:
        _logger.warning("LOG_LEVEL %r is not a logging level; using INFO", name)
        return logging.INFO
    return level


def configure_logging() -> None:
    """Install redaction and, if nothing else has, a root stderr handler.

    Safe to call more than once (``create_app`` runs per app instance).
    """
    install_redaction()
    root = logging.getLogger()
    if any(getattr(h, HANDLER_MARKER, False) for h in root.handlers):
        return
    if root.handlers:
        # Configured elsewhere (pytest, an embedding app): keep their setup.
        return
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter(_FORMAT))
    handler.addFilter(RequestIdFilter())
    setattr(handler, HANDLER_MARKER, True)
    root.addHandler(handler)
    root.setLevel(_level_from_env())
