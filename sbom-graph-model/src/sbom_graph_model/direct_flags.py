"""Which project versions in scope depend *directly* on each Version node.

Maintainer decision 2026-12-30 (docs/design/version-scope-filtering.md §9,
R3): searching for a CVE must show the latest (or latest-minor) version of
each internal project that depends, over one ``DEPENDENCY_VERSION`` edge, on
an affected version. The vulnerability list keeps a CVE in the default view
when such a direct dependant exists, so each ``Version`` node carries, per
variant (the same variants as :mod:`sbom_graph_model.consumer_flags`):

=======================================  =====================================
Property                                 Counts direct dependants that are…
=======================================  =====================================
``latest_internal_direct_count``         internal and their project's latest
``latest_minor_internal_direct_count``   internal and the latest of their minor
``latest_direct_count``                  their project's latest (any label)
``latest_minor_direct_count``            the latest of their minor (any label)
``internal_direct_count``                internal (any version)
=======================================  =====================================

plus ``<variant>_direct_sample`` (up to :data:`SAMPLE_SIZE` ``name@version``)
for the four latest variants. A dependant whose own flags are missing counts
as latest (more rows, never fewer).

The counts are one hop, so they are computed exactly by one Cypher statement
per batch (:data:`DIRECT_REFRESH_QUERY`) from the dependants' *current*
flags. A statement is atomic in FalkorDB, so there is no read-merge-write
race. Query texts are constants and every value is a parameter (AGENTS.md
rule 9).
"""

from __future__ import annotations

import logging
from collections.abc import Iterable

from .consumer_flags import (
    EDGES_FROM_QUERY,
    ID_BATCH,
    PROJECT_VERSIONS_QUERY,
    VARIANTS,
    VERSION_IDS_QUERY,
    VERSION_KEYS_QUERY,
    WRITE_BATCH,
    RunQuery,
    _paged_ids,
)

logger = logging.getLogger(__name__)

SAMPLE_SIZE = 5
DIRECT_COUNT_PROPS = {v: f"{v}_direct_count" for v in VARIANTS}
DIRECT_SAMPLE_PROPS = {v: f"{v}_direct_sample" for v in VARIANTS[:4]}

#: Recomputes every direct-dependant property of the nodes in ``$ids`` from
#: their dependants' current flags and labels. Dependants are ordered by
#: name so samples are deterministic.
DIRECT_REFRESH_QUERY = """
    UNWIND $ids AS i
    MATCH (v:Version) WHERE id(v) = i
    OPTIONAL MATCH (u:Version)-[:DEPENDENCY_VERSION]->(v)
    WITH v, u ORDER BY u.project_name, u.name
    WITH v, collect(DISTINCT u) AS deps
    WITH v,
         [u IN deps WHERE coalesce(u.is_latest, true)] AS l,
         [u IN deps WHERE coalesce(u.is_latest_minor, true)] AS lm,
         [u IN deps WHERE $internal_label IN labels(u)] AS ints
    WITH v, l, lm, ints,
         [u IN l WHERE $internal_label IN labels(u)] AS li,
         [u IN lm WHERE $internal_label IN labels(u)] AS lmi
    SET v.latest_internal_direct_count = size(li),
        v.latest_internal_direct_sample =
            [u IN li | coalesce(u.project_name, '?') + '@' + coalesce(u.name, '?')][0..5],
        v.latest_minor_internal_direct_count = size(lmi),
        v.latest_minor_internal_direct_sample =
            [u IN lmi | coalesce(u.project_name, '?') + '@' + coalesce(u.name, '?')][0..5],
        v.latest_direct_count = size(l),
        v.latest_direct_sample =
            [u IN l | coalesce(u.project_name, '?') + '@' + coalesce(u.name, '?')][0..5],
        v.latest_minor_direct_count = size(lm),
        v.latest_minor_direct_sample =
            [u IN lm | coalesce(u.project_name, '?') + '@' + coalesce(u.name, '?')][0..5],
        v.internal_direct_count = size(ints)
    RETURN count(v) AS n
"""


def _refresh_ids(run_query: RunQuery, ids: Iterable[int], internal_label: str) -> int:
    """Run :data:`DIRECT_REFRESH_QUERY` over ``ids`` in batches."""
    ordered = sorted(set(ids))
    written = 0
    for begin in range(0, len(ordered), WRITE_BATCH):
        rows = run_query(
            DIRECT_REFRESH_QUERY,
            {
                "ids": ordered[begin : begin + WRITE_BATCH],
                "internal_label": internal_label,
            },
        )
        written += int(rows[0]["n"]) if rows else 0
    return written


def refresh_all_direct_flags(
    run_query: RunQuery, internal_label: str = "INTERNAL"
) -> int:
    """Exact backfill of the direct-dependant counts on every Version node.

    Holds only the Version ids (one int each); the counting runs in the
    database, :data:`~sbom_graph_model.consumer_flags.WRITE_BATCH` nodes per
    statement (threat model D4). Run after the version flags.

    Returns:
        Number of Version nodes written.
    """
    ids = [row["id"] for row in _paged_ids(run_query, VERSION_IDS_QUERY, {})]
    written = _refresh_ids(run_query, ids, internal_label)
    logger.info("Direct-dependant flag backfill: versions=%d", written)
    return written


def refresh_direct_flags(
    run_query: RunQuery,
    project_keys: list[tuple[str, str]],
    internal_label: str = "INTERNAL",
    version_keys: list[tuple[str, str, str]] | None = None,
) -> int:
    """Ingest-time, exact refresh for the ingested nodes and their dependencies.

    Every new edge leaves an ingested node and ends at one of its direct
    dependencies, so recomputing those nodes is enough for the new edges.
    Run after the version flags of the ingested projects. Counts on the
    dependencies of a release that just stopped being latest stay too high
    (more rows) until the backfill.

    Args:
        run_query: Executes a query and returns its rows as dicts.
        project_keys: ``(group or "", name)`` of the ingested projects; used
            when ``version_keys`` is not given (every version of them).
        internal_label: The INTERNAL label.
        version_keys: ``(group or "", name, version)`` of the ingested versions.

    Returns:
        Number of Version nodes written.
    """
    if version_keys is not None:
        keys = [
            {"grp": g or "", "name": n, "version": v}
            for g, n, v in sorted(set(version_keys))
            if n and v
        ]
        if not keys:
            return 0
        start = {row["id"] for row in run_query(VERSION_KEYS_QUERY, {"keys": keys})}
    else:
        pkeys = [{"grp": g or "", "name": n} for g, n in sorted(set(project_keys)) if n]
        if not pkeys:
            return 0
        start = {
            row["id"]
            for row in run_query(
                PROJECT_VERSIONS_QUERY,
                {"keys": pkeys, "internal_label": internal_label},
            )
        }
    targets = set(start)
    ordered = sorted(start)
    for begin in range(0, len(ordered), ID_BATCH):
        for row in run_query(
            EDGES_FROM_QUERY, {"ids": ordered[begin : begin + ID_BATCH]}
        ):
            targets.update(row["dsts"])
    written = _refresh_ids(run_query, targets, internal_label)
    logger.info(
        "Direct-dependant flag refresh: start=%d written=%d", len(start), written
    )
    return written
