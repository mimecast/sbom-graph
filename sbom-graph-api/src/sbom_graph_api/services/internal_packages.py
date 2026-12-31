"""Whether a package is internal, decided as the enrichment workers decide it.

The workers never send an internal package to an external service
(:class:`sbom_graph_model.internal_guard.InternalGuard`), so no service scores
it. ``GET /api/v1/package/<purl>/trust-check`` asks the same guard, so the
gate reports such a package as internal rather than "no trust score", and
never trusts a stored score that came from looking up its public name.

One guard per process. Its rules are ``INTERNAL_PREFIXES`` plus the admin
overlay, read again every :data:`~sbom_graph_model.internal_guard.GUARD_TTL_SECONDS`.
If the overlay cannot be read or parsed, the guard is not ready and fails
closed; the trust-check then fails the package whatever ``allow_internal``
says.
"""

from __future__ import annotations

import logging
import os
import threading
from typing import Any

from sbom_graph_model import Persistence, Project
from sbom_graph_model.internal_guard import InternalGuard, IsInternal, RunQuery

from sbom_graph_api.config import get_config
from sbom_graph_api.services.ingestion_persistence import create_ingestion_persistence

logger = logging.getLogger(__name__)

_lock = threading.Lock()
_guard: InternalGuard | None = None
_persistence: Persistence | None = None


def _load() -> tuple[RunQuery, str, IsInternal, bool]:
    """The API's rules (environment and admin overlay) and graph access."""
    global _persistence  # pylint: disable=global-statement
    if _persistence is None:
        _persistence = create_ingestion_persistence()
    persistence = _persistence
    complete = True
    try:
        persistence.reload_internal_prefixes_from_env_and_overlay(
            os.environ.get("INTERNAL_PREFIXES", "") or ""
        )
    except ValueError:
        logger.warning("Internal-prefix overlay is malformed; trust-check fails closed")
        complete = False

    def run_query(query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        return persistence.run_query(query, params).result_set  # type: ignore[return-value]

    def is_internal(group: str, name: str, purl: str | None) -> bool:
        project = Project()
        project.group, project.name, project.purl = group or None, name or None, purl
        return persistence.is_internal(project)

    return run_query, get_config().falkordb.internal_label, is_internal, complete


def get_internal_guard() -> InternalGuard:
    """The per-process :class:`InternalGuard` the trust-check gate asks."""
    global _guard  # pylint: disable=global-statement
    with _lock:
        if _guard is None:
            _guard = InternalGuard(_load)
        return _guard
