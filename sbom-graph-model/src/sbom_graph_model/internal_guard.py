"""Which packages are internal, for every component that must know (finding H1).

Moved here from ``sbom_graph_enrichment.upstream.internal_guard`` on
2026-12-30, so the API's trust-check decides "internal" with the same rule
that keeps internal packages from every external service. The enrichment
module re-exports these names.

``upstream_key`` is the canonical deps.dev identity of a purl
(:func:`sbom_graph_model.upstream_key.upstream_key_for_purl`). Internal nodes
never carry one, so "an internal node has this key" can only be answered by
deriving the key of every internal-labelled node's ``package_url``: the
same library can appear as ``pkg:npm/@acme/x`` on its internal node and as
``pkg:npm/%40acme/x`` or ``pkg:NPM/acme/x`` elsewhere, or with an SPDX
supplier as its group, and all of those are one deps.dev name.

Two users:

- the upstream refresh (:mod:`.refresh`) reads the set once per run and
  refuses every key in it, and backfills no node to one;
- every outbound certifier (OSV, ClearlyDefined, OSS Index, Scorecard,
  deps.dev, endoflife.date, source repository), and ``enrich_package`` and
  ``enrich_all_packages`` before them, ask :class:`InternalGuard`
  (``sbom_graph_enrichment.certifiers.outbound.refuses_internal``) before
  each request;
- the API's ``GET /api/v1/package/<purl>/trust-check``, which reports an
  internal package as internal instead of "no trust score", because no
  external service scores it.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from typing import Any

from sbom_graph_model.upstream_key import upstream_key_for_purl

logger = logging.getLogger(__name__)

RunQuery = Callable[[str, dict[str, Any]], list[dict[str, Any]]]

#: Rows per page of :data:`INTERNAL_PURLS_QUERY` (below the result-set cap).
PAGE = 1_000
#: Seconds :class:`InternalGuard` keeps the rules and keys before reloading.
GUARD_TTL_SECONDS = 300.0

_INTERNAL_U = "($internal_label IN labels(u) OR 'INTERNAL' IN labels(u))"

#: Every internal-labelled node's purl, keyset-paged on id.
INTERNAL_PURLS_QUERY = f"""
    MATCH (u:Version)
    WHERE u.package_url IS NOT NULL AND {_INTERNAL_U} AND id(u) > $after
    RETURN id(u) AS id, u.package_url AS purl
    ORDER BY id LIMIT $limit
"""

#: The nodes that carry one purl, for the certifier's check.
PURL_NODES_QUERY = f"""
    MATCH (u:Version {{package_url: $purl}})
    RETURN coalesce(u.project_group, '') AS grp, u.project_name AS project,
           {_INTERNAL_U} AS internal
    LIMIT $limit
"""

#: Purls per query of :meth:`InternalGuard.refused` (below the result cap:
#: one row per purl).
BATCH = 1_000

#: The nodes of many purls at once, one row per purl, for dispatch.
PURLS_NODES_QUERY = f"""
    UNWIND $purls AS p
    MATCH (u:Version {{package_url: p}})
    WITH p, coalesce(u.project_group, '') AS grp,
         coalesce(u.project_name, '') AS project, {_INTERNAL_U} AS internal
    RETURN p AS purl, collect(DISTINCT [grp, project, internal]) AS nodes
"""


def internal_upstream_keys(run_query: RunQuery, internal_label: str) -> set[str]:
    """The ``upstream_key`` of every internal-labelled node's purl.

    Args:
        run_query: Executes a query and returns its rows as dicts.
        internal_label: ``FALKORDB_INTERNAL_LABEL`` (``INTERNAL`` also counts).

    Returns:
        The keys; purls without one (unsupported types) add nothing.
    """
    keys: set[str] = set()
    after = -1
    while True:
        rows = run_query(
            INTERNAL_PURLS_QUERY,
            {"internal_label": internal_label, "after": after, "limit": PAGE},
        )
        for row in rows:
            key = upstream_key_for_purl(row.get("purl") or "")
            if key is not None:
                keys.add(key)
        if len(rows) < PAGE:
            return keys
        after = rows[-1]["id"]


#: ``is_internal(project_group, project_name, purl)``: the prefix rules.
IsInternal = Callable[[str, str, str | None], bool]


class InternalGuard:
    """Refuses purls that name internal packages; fails closed.

    Holds the prefix rules (environment and admin overlay) and
    :func:`internal_upstream_keys`, reloaded every
    :data:`GUARD_TTL_SECONDS`. When they cannot be loaded in full,
    :meth:`refuses` refuses everything until a reload succeeds.

    Args:
        load: Returns ``(run_query, internal_label, is_internal,
            rules_complete)``; called on first use and after the TTL.
        clock: Monotonic clock (tests).
    """

    def __init__(
        self,
        load: Callable[[], tuple[RunQuery, str, IsInternal, bool]],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._load = load
        self._clock = clock
        self._lock = threading.Lock()
        self._loaded_at: float | None = None
        self._state: tuple[RunQuery, str, IsInternal, set[str]] | None = None

    def _current(self) -> tuple[RunQuery, str, IsInternal, set[str]] | None:
        with self._lock:
            now = self._clock()
            if (
                self._loaded_at is not None
                and now - self._loaded_at < GUARD_TTL_SECONDS
            ):
                return self._state
            self._loaded_at = now
            self._state = None
            try:
                run_query, label, is_internal, complete = self._load()
                if complete:
                    keys = internal_upstream_keys(run_query, label)
                    self._state = (run_query, label, is_internal, keys)
                else:
                    logger.warning(
                        "External lookups refused: internal prefix rules unavailable"
                    )
            except Exception:  # pylint: disable=broad-exception-caught
                logger.exception("External lookups refused: internal guard not loaded")
            return self._state

    def ready(self) -> bool:
        """Whether the rules and keys are loaded, so :meth:`refuses` is exact.

        ``False`` means :meth:`refuses` is failing closed and answers ``True``
        for every purl. A caller that must not treat "unknown" as "internal"
        (the trust-check gate, where internal may be allowed to pass) checks
        this first.
        """
        return self._current() is not None

    def refuses(self, purl: str) -> bool:
        """Whether an external request for ``purl`` must not be made.

        ``True`` when the purl's key is an internal node's key, when a node
        with this purl is internal-labelled or matches a prefix rule (in any
        spelling), when the purl itself matches one, or when the guard could
        not be loaded.
        """
        state = self._current()
        if state is None:
            return True
        run_query, label, is_internal, keys = state
        if upstream_key_for_purl(purl) in keys or is_internal("", "", purl):
            return True
        try:
            rows = run_query(
                PURL_NODES_QUERY,
                {"internal_label": label, "purl": purl, "limit": PAGE},
            )
        except Exception:  # pylint: disable=broad-exception-caught
            logger.exception("External lookup refused: purl nodes not read")
            return True
        return any(
            row.get("internal")
            or is_internal(row.get("grp") or "", row.get("project") or "", purl)
            for row in rows
        )

    def refused(self, purls: list[str]) -> set[str]:
        """The purls among ``purls`` that :meth:`refuses` would refuse.

        The same rule, with one graph query per :data:`BATCH` purls instead
        of one per purl (dispatch of 20,000 purls went from 6.5 s to well
        under a second; ``tests/test_dispatch_guard_cost_falkordb.py``).
        Fails closed: every purl when the guard is not loaded, and every
        purl of a batch whose nodes cannot be read. Never logs a purl.
        """
        state = self._current()
        if state is None:
            return set(purls)
        run_query, label, is_internal, keys = state
        out = {
            p
            for p in purls
            if upstream_key_for_purl(p) in keys or is_internal("", "", p)
        }
        rest = list(dict.fromkeys(p for p in purls if p not in out))
        for start in range(0, len(rest), BATCH):
            batch = rest[start : start + BATCH]
            try:
                rows = run_query(
                    PURLS_NODES_QUERY, {"internal_label": label, "purls": batch}
                )
            except Exception:  # pylint: disable=broad-exception-caught
                logger.exception("External lookups refused: purl nodes not read")
                out.update(batch)
                continue
            for row in rows:
                purl = row.get("purl")
                if any(
                    internal or is_internal(grp or "", project or "", purl)
                    for grp, project, internal in row.get("nodes") or []
                ):
                    out.add(purl)
        return out
