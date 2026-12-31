"""Backstop for FalkorDB's silent result-set cap (threat model D4).

FalkorDB stops a result at ``RESULTSET_SIZE`` rows and reports no error. The
falkordb-server image sets it to 10,000 through its own entrypoint
(``FALKORDB_ARGS``), so ``docker run`` deployments, the integration tests and
the demo cut there; the Helm chart sets it explicitly
(``falkordb.server.module.resultsetSize``; design
``docs/design/falkordb-query-limits.md``). A result that reached the cap may
have lost rows, and code that used it would compute wrong answers without
noticing.

The code never relies on the cap: traversals and bulk reads keyset-page at
:data:`PAGE_ROWS` or aggregate to one row per key. This module is the safety
net behind that: the query helpers (``Persistence.run_query`` and the API's
``FalkorDBService.execute_query``) raise :class:`ResultCapReached` when a
result has :func:`result_cap_from_env` rows or more, so a query that was
missed fails loudly instead of returning a cut answer.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping

logger = logging.getLogger(__name__)

#: Environment variable holding the cap the server enforces. The Helm chart
#: sets it from ``falkordb.server.module.resultsetSize`` on every component
#: that queries the graph.
ENV_VAR = "FALKORDB_RESULTSET_CAP"

#: FalkorDB's ``RESULTSET_SIZE`` in the falkordb-server image and the chart's
#: default.
DEFAULT_RESULT_CAP = 10_000

#: Rows per keyset page for traversals and bulk reads: half the default cap,
#: so a page can never be the cut one.
PAGE_ROWS = 5_000


class ResultCapReached(RuntimeError):
    """A query returned the result-set cap's number of rows: it may be cut.

    The message never contains query text or parameters (AGENTS.md rule 10);
    API routes turn it into the generic 500 with the request ID.
    """


def result_cap_from_env(environ: Mapping[str, str] | None = None) -> int:
    """Return the configured result-set cap (``FALKORDB_RESULTSET_CAP``).

    A missing, non-integer or non-positive value gives
    :data:`DEFAULT_RESULT_CAP`; it is logged, because a wrong cap only
    weakens the backstop.
    """
    env = os.environ if environ is None else environ
    raw = (env.get(ENV_VAR) or "").strip()
    if not raw:
        return DEFAULT_RESULT_CAP
    try:
        value = int(raw)
    except ValueError:
        logger.warning("%s is not an integer; using %d", ENV_VAR, DEFAULT_RESULT_CAP)
        return DEFAULT_RESULT_CAP
    if value < 1:
        logger.warning("%s must be positive; using %d", ENV_VAR, DEFAULT_RESULT_CAP)
        return DEFAULT_RESULT_CAP
    if value <= PAGE_ROWS:
        # Pages of PAGE_ROWS would reach the cap: paged reads then fail
        # (loudly) instead of working. Allowed, but almost certainly a mistake.
        logger.warning(
            "%s=%d is not above the page size %d; paged reads will fail",
            ENV_VAR,
            value,
            PAGE_ROWS,
        )
    return value


def check_result_cap(rows: int, cap: int) -> None:
    """Raise :class:`ResultCapReached` when ``rows`` reaches ``cap``."""
    if rows >= cap:
        raise ResultCapReached(f"query result reached the result-set cap ({cap} rows)")
