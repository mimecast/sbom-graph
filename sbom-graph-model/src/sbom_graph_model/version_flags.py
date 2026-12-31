"""Write the ``is_latest`` / ``is_latest_minor`` flags onto Version nodes.

The ordering rules live in :mod:`sbom_graph_model.version_order`; this module
reads each project's versions from the graph, applies those rules, and writes
the result back in batches. It takes a ``run_query`` callable instead of a
connection so the same code serves :class:`sbom_graph_model.Persistence`
(ingest worker, API sync ingest, backfill task) and the demo loader
(``sbom-graph-api/scripts/populate_acme_corp.py``), which holds a bare graph.

Every value is a query parameter; the query texts are constants (AGENTS.md
rule 9). Design: ``docs/design/version-scope-filtering.md`` §3.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from .result_cap import DEFAULT_RESULT_CAP, ResultCapReached
from .version_order import compute_version_flags

logger = logging.getLogger(__name__)

#: ``run_query(query, params) -> rows``; each row is a dict keyed by column alias.
RunQuery = Callable[[str, dict[str, Any]], list[dict[str, Any]]]

#: Projects per read/write batch. One batch reads one row per version string
#: (four short columns), so 500 projects with a few dozen versions each stays
#: well under a megabyte (threat model D4).
DEFAULT_BATCH = 500

#: FalkorDB cuts a result set at ``RESULTSET_SIZE`` rows without an error.
#: The falkordb-server image sets 10,000 through its own entrypoint, so
#: ``docker run``, the integration tests and the demo cut there; the Helm
#: chart replaces that entrypoint's arguments and sets the limit itself
#: (``falkordb.server.module.resultsetSize``, default 10,000; before that
#: setting existed a Helm deployment had no cap at all). A flag computation
#: that read a cut result would write wrong counts and hide rows, so a result
#: of this many rows is treated as cut (review finding HIGH 1, design §9).
#: ``Persistence.run_query`` applies the configured cap
#: (``FALKORDB_RESULTSET_CAP``) to every query as well; see
#: :mod:`sbom_graph_model.result_cap`.
RESULT_CAP = DEFAULT_RESULT_CAP


READ_VERSIONS_QUERY = """
    UNWIND $keys AS k
    MATCH (v:Version {project_name: k.name})
    WHERE coalesce(v.project_group, '') = k.grp
    OPTIONAL MATCH (v)-[:PRODUCED_BY_SBOM]->(s:SBOMRecord)
    RETURN k.grp AS grp, k.name AS name, v.name AS version,
           min(s.ingested_at) AS ingested_at
"""

WRITE_FLAGS_QUERY = """
    UNWIND $rows AS r
    MATCH (v:Version {project_name: r.name, name: r.version})
    WHERE coalesce(v.project_group, '') = r.grp
    SET v.is_latest = r.is_latest,
        v.is_latest_minor = r.is_latest_minor,
        v.latest_version = r.latest_version,
        v.latest_approximate = r.latest_approximate
"""

PROJECT_KEYS_QUERY = """
    MATCH (v:Version)
    WHERE v.project_name IS NOT NULL
    WITH DISTINCT coalesce(v.project_group, '') AS grp, v.project_name AS name
    RETURN grp, name
    ORDER BY grp, name
    SKIP $offset LIMIT $limit
"""

#: ``consumers_stale`` is cleared only when it was set before the consumer
#: backfill started: a refresh that hit its cap or failed while the backfill
#: was running keeps the warning (review finding 2). Without a consumer
#: backfill (``$consumers_started`` null) the stale state is left as it is.
MARKER_QUERY = """
    MERGE (m:GraphMeta {key: 'version_flags'})
    SET m.backfilled_at = $now, m.projects = $projects, m.versions = $versions,
        m.consumers_stale = CASE
            WHEN $consumers_started IS NULL THEN coalesce(m.consumers_stale, false)
            ELSE coalesce(m.consumers_stale_at, '') >= $consumers_started
        END
"""


def _versions_per_project(
    rows: list[dict[str, Any]],
) -> dict[tuple[str, str], dict[str, str | None]]:
    """Group read rows into project -> {version: earliest ingest time}."""
    per_project: dict[tuple[str, str], dict[str, str | None]] = {}
    for row in rows:
        version = row.get("version")
        if not isinstance(version, str) or not version:
            continue
        versions = per_project.setdefault((row["grp"], row["name"]), {})
        ingested = row.get("ingested_at")
        ingested = ingested if isinstance(ingested, str) else None
        previous = versions.get(version)
        # Same version string on several nodes (purl split): keep the
        # earliest ingest time.
        if version not in versions or (
            ingested is not None and (previous is None or ingested < previous)
        ):
            versions[version] = ingested
    return per_project


def refresh_version_flags(
    run_query: RunQuery,
    project_keys: list[tuple[str, str]],
    batch: int = DEFAULT_BATCH,
) -> int:
    """Recompute and write the flags for the given projects.

    Args:
        run_query: Executes a query and returns its rows as dicts.
        project_keys: ``(project_group or "", project_name)`` pairs.
        batch: Projects per read/write query.

    Returns:
        Number of version strings whose flags were written.
    """
    # A name that is not a string (graph data) can neither be sorted with the
    # others nor matched by the string parameters of the flag queries: skip
    # it rather than fail the whole refresh.
    keys = sorted(
        {
            (g if isinstance(g, str) else "", n)
            for g, n in project_keys
            if isinstance(n, str) and n
        }
    )
    written = 0
    pending = [keys[start : start + batch] for start in range(0, len(keys), batch)]
    while pending:
        chunk = pending.pop(0)
        try:
            read = _read_versions(run_query, chunk)
        except ResultCapReached:
            # Too many versions for one result: halve the batch. One project
            # alone over the cap cannot be read safely, so it fails.
            if len(chunk) == 1:
                raise
            half = len(chunk) // 2
            pending[:0] = [chunk[:half], chunk[half:]]
            continue
        rows: list[dict[str, Any]] = []
        for (grp, name), versions in _versions_per_project(read).items():
            for version, flags in compute_version_flags(versions).items():
                rows.append(
                    {
                        "grp": grp,
                        "name": name,
                        "version": version,
                        "is_latest": flags.is_latest,
                        "is_latest_minor": flags.is_latest_minor,
                        "latest_version": flags.latest_version,
                        "latest_approximate": flags.latest_approximate,
                    }
                )
        if rows:
            run_query(WRITE_FLAGS_QUERY, {"rows": rows})
        written += len(rows)
    logger.info("Refreshed version flags: projects=%d versions=%d", len(keys), written)
    return written


def _read_versions(
    run_query: RunQuery, chunk: list[tuple[str, str]]
) -> list[dict[str, Any]]:
    read = run_query(
        READ_VERSIONS_QUERY, {"keys": [{"grp": g, "name": n} for g, n in chunk]}
    )
    if len(read) >= RESULT_CAP:
        raise ResultCapReached("version read reached the result-set cap")
    return read


def refresh_all_version_flags(
    run_query: RunQuery,
    batch: int = DEFAULT_BATCH,
    before_marker: Callable[[], int] | None = None,
) -> dict[str, int]:
    """Backfill / reconcile the flags for every project, then write the marker.

    Args:
        run_query: Executes a query and returns its rows as dicts.
        batch: Projects per page.
        before_marker: Optional step run after the version flags and before
            the marker is written (the consumer-flag backfill, which needs
            current ``is_latest`` values). Its return value is reported as
            ``consumers``.

    Returns:
        ``{"projects": n, "versions": m}``, plus ``consumers`` when
        ``before_marker`` is given.
    """
    projects = 0
    versions = 0
    offset = 0
    while True:
        page = run_query(PROJECT_KEYS_QUERY, {"offset": offset, "limit": batch})
        if not page:
            break
        keys = [(row["grp"], row["name"]) for row in page if row.get("name")]
        versions += refresh_version_flags(run_query, keys, batch=batch)
        projects += len(keys)
        if len(page) < batch:
            break
        offset += batch
    result = {"projects": projects, "versions": versions}
    consumers_started = None
    if before_marker is not None:
        # Taken before the consumer backfill reads anything; see MARKER_QUERY.
        consumers_started = datetime.now(UTC).isoformat()
        result["consumers"] = before_marker()
    run_query(
        MARKER_QUERY,
        {
            "now": datetime.now(UTC).isoformat(),
            "projects": projects,
            "versions": versions,
            "consumers_started": consumers_started,
        },
    )
    logger.info(
        "Version flag backfill complete: projects=%d versions=%d", projects, versions
    )
    return result
