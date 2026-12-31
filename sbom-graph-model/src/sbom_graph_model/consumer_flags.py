"""Which latest applications consume each Version node (todo.md section 18).

The vulnerability views filter a vulnerable version by the applications that
consume it, not by its own flags: a CVE in ``lib@1.0`` matters when the latest
release of some internal application still depends on ``lib@1.0``, directly or
transitively, even when ``lib@2.0`` exists (maintainer decision 2026-12-30,
docs/design/version-scope-filtering.md §3.3).

Each ``Version`` node carries, per *variant* of consuming application:

=====================================  ==========================================
Property                               Counts applications that are…
=====================================  ==========================================
``latest_internal_app_count``          internal and their project's latest release
``latest_minor_internal_app_count``    internal and the latest of their minor line
``latest_app_count``                   their project's latest release (any label)
``latest_minor_app_count``             the latest of their minor line (any label)
``internal_app_count``                 internal (any version)
=====================================  ==========================================

plus ``<variant>_app_sample`` (up to :data:`SAMPLE_SIZE` ``name@version``
strings) for the four latest variants, ``consumers_approximate`` and
``consumers_read_at``. An application consumes itself.

Missing values mean "not computed" and the API treats them as consumed (more
rows, never fewer). Two maintenance paths:

* :func:`refresh_all_consumer_flags` (beat backfill): exact. Loads the
  dependency edges in batches, walks forward from every application, and
  writes every Version node.
* :func:`refresh_consumer_flags` (after each ingest): cheap and only moves in
  the safe direction. It walks forward from the ingested Version nodes, adds
  the ingested applications' contributions, and clears to "not computed" any
  count that the new edges might have made non-zero. The merge runs in the
  write query itself (:data:`INCREMENTAL_WRITE_QUERY`), so two concurrent
  refreshes cannot overwrite each other's "not computed" with a stale zero.
  It never lowers or zeroes a count, except on nodes nothing depends on,
  whose consumers are exactly themselves (:data:`ROOT_WRITE_QUERY` re-checks
  that in the same query). Counts it touches are marked approximate until the
  next backfill.

"Latest application" means the application version's own ``is_latest`` /
``is_latest_minor``: one definition per project over all of its versions
(maintainer decision 2026-12-30, R1; design §9).

Concurrency with the backfill: every refresh stamps ``consumers_read_at`` on
every node it reaches *before* reading their flags, and the backfill write
skips nodes stamped after it started reading. A refresh that cannot finish
(cap or error) marks the flags stale, and the backfill's marker only clears
that mark when it was set before the backfill started
(:data:`sbom_graph_model.version_flags.MARKER_QUERY`).

Query texts are constants and every value is a parameter (AGENTS.md rule 9).
"""

from __future__ import annotations

import logging
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

logger = logging.getLogger(__name__)

#: ``run_query(query, params) -> rows`` (rows are dicts keyed by alias).
RunQuery = Callable[[str, dict[str, Any]], list[dict[str, Any]]]

VARIANTS: tuple[str, ...] = (
    "latest_internal",
    "latest_minor_internal",
    "latest",
    "latest_minor",
    "internal",
)
#: Variants whose consuming application names are sampled for display.
SAMPLED_VARIANTS: tuple[str, ...] = VARIANTS[:4]
SAMPLE_SIZE = 5
ID_BATCH = 2000
WRITE_BATCH = 500
#: Ingest-time walks stop here; the marker is then set stale and the
#: backfill repairs it (threat model D4).
MAX_INCREMENTAL_NODES = 100_000

COUNT_PROPS = {v: f"{v}_app_count" for v in VARIANTS}
SAMPLE_PROPS = {v: f"{v}_app_sample" for v in SAMPLED_VARIANTS}

VERSION_IDS_QUERY = """
    MATCH (v:Version) WHERE id(v) > $after
    RETURN id(v) AS id ORDER BY id LIMIT $limit
"""

APPS_QUERY = """
    MATCH (a:Application) WHERE id(a) > $after
    RETURN id(a) AS id, coalesce(a.project_group, '') AS grp,
           a.project_name AS name, a.name AS version,
           a.is_latest AS is_latest, a.is_latest_minor AS is_latest_minor,
           $internal_label IN labels(a) AS internal
    ORDER BY id LIMIT $limit
"""

#: One row per source (never more rows than ids), so a batch stays far under
#: FalkorDB's result-set cap (review finding HIGH 1).
EDGES_FROM_QUERY = """
    UNWIND $ids AS i
    MATCH (a:Version)-[:DEPENDENCY_VERSION]->(b:Version)
    WHERE id(a) = i
    RETURN i AS src, collect(id(b)) AS dsts
"""

PROJECT_VERSIONS_QUERY = """
    UNWIND $keys AS k
    MATCH (v:Version {project_name: k.name})
    WHERE coalesce(v.project_group, '') = k.grp
    RETURN id(v) AS id, 'Application' IN labels(v) AS is_app,
           coalesce(v.project_group, '') AS grp,
           v.project_name AS name, v.name AS version,
           v.is_latest AS is_latest, v.is_latest_minor AS is_latest_minor,
           $internal_label IN labels(v) AS internal
"""

#: The ingested Version nodes themselves: every new DEPENDENCY_VERSION edge
#: leaves one of them, so they are the refresh's start set (review finding 5).
VERSION_KEYS_QUERY = """
    UNWIND $keys AS k
    MATCH (v:Version {project_name: k.name, name: k.version})
    WHERE coalesce(v.project_group, '') = k.grp
    RETURN DISTINCT id(v) AS id
"""

#: The applications among the ingested nodes, with their own flags.
START_APPS_QUERY = """
    UNWIND $ids AS i
    MATCH (v:Application) WHERE id(v) = i
    RETURN id(v) AS id, true AS is_app, coalesce(v.project_group, '') AS grp,
           v.project_name AS name, v.name AS version,
           v.is_latest AS is_latest, v.is_latest_minor AS is_latest_minor,
           $internal_label IN labels(v) AS internal
"""

#: Stamped on every reached node before its flags are read, so a backfill
#: that started earlier skips it (review finding 2).
STAMP_QUERY = """
    UNWIND $ids AS i
    MATCH (v:Version) WHERE id(v) = i
    SET v.consumers_read_at = $read_at
"""

INDEGREE_QUERY = """
    UNWIND $ids AS i
    MATCH (v:Version) WHERE id(v) = i
    OPTIONAL MATCH (p:Version)-[:DEPENDENCY_VERSION]->(v)
    RETURN i AS id, count(p) AS n
"""

READ_FLAGS_QUERY = """
    UNWIND $ids AS i
    MATCH (v:Version) WHERE id(v) = i
    RETURN i AS id,
           v.latest_internal_app_count AS latest_internal,
           v.latest_minor_internal_app_count AS latest_minor_internal,
           v.latest_app_count AS latest,
           v.latest_minor_app_count AS latest_minor,
           v.internal_app_count AS internal,
           v.latest_internal_app_sample AS s_latest_internal,
           v.latest_minor_internal_app_sample AS s_latest_minor_internal,
           v.latest_app_sample AS s_latest,
           v.latest_minor_app_sample AS s_latest_minor
"""

_SET_FLAGS = """
    SET v.latest_internal_app_count = r.latest_internal,
        v.latest_minor_internal_app_count = r.latest_minor_internal,
        v.latest_app_count = r.latest,
        v.latest_minor_app_count = r.latest_minor,
        v.internal_app_count = r.internal,
        v.latest_internal_app_sample = r.s_latest_internal,
        v.latest_minor_internal_app_sample = r.s_latest_minor_internal,
        v.latest_app_sample = r.s_latest,
        v.latest_minor_app_sample = r.s_latest_minor,
        v.consumers_approximate = r.approximate,
        v.consumers_read_at = $read_at
"""

#: Backfill write: skips nodes an ingest refreshed after this backfill started
#: reading, so a slow backfill never overwrites newer edges with older ones.
BACKFILL_WRITE_QUERY = (
    """
    UNWIND $rows AS r
    MATCH (v:Version) WHERE id(v) = r.id
      AND coalesce(v.consumers_read_at, '') < $read_at
"""
    + _SET_FLAGS
)


def _merge_set(variant: str) -> str:
    """SET items for one variant of the server-side, safe-direction merge.

    ``r.op_<variant>`` is ``keep`` (leave the stored value), ``null`` (store
    "not computed") or ``max`` (store the larger of the stored count and
    ``r.<variant>``; a stored "not computed" becomes the lower bound). No
    branch ever stores a zero, so a concurrent refresh that read an older
    value cannot hide a row (review finding 1). Built at import time from
    the constant variant names: no input reaches the text (rule 9).
    """
    prop = COUNT_PROPS[variant]
    count_item = (
        f"v.{prop} = CASE r.op_{variant} WHEN 'null' THEN NULL "
        f"WHEN 'max' THEN CASE WHEN v.{prop} IS NULL OR r.{variant} > v.{prop} "
        f"THEN r.{variant} ELSE v.{prop} END ELSE v.{prop} END"
    )
    items = [count_item]
    if variant in SAMPLE_PROPS:
        sprop = SAMPLE_PROPS[variant]
        items.append(
            f"v.{sprop} = CASE r.op_{variant} WHEN 'null' THEN NULL "
            f"WHEN 'max' THEN r.s_{variant} ELSE v.{sprop} END"
        )
    return ",\n        ".join(items)


INCREMENTAL_WRITE_QUERY = (
    """
    UNWIND $rows AS r
    MATCH (v:Version) WHERE id(v) = r.id
    SET """
    + ",\n        ".join(_merge_set(v) for v in VARIANTS)
    + """,
        v.consumers_approximate = true,
        v.consumers_read_at = $read_at
"""
)

#: Exact write for ingested nodes nothing depends on (their consumers are
#: themselves). The in-degree is re-checked in the same query, so an edge
#: another ingest added meanwhile makes this a no-op (review finding 5).
ROOT_WRITE_QUERY = (
    """
    UNWIND $rows AS r
    MATCH (v:Version) WHERE id(v) = r.id
    OPTIONAL MATCH (p:Version)-[:DEPENDENCY_VERSION]->(v)
    WITH r, v, count(p) AS n
    WHERE n = 0
"""
    + _SET_FLAGS
)

MARK_STALE_QUERY = """
    MERGE (m:GraphMeta {key: 'version_flags'})
    SET m.consumers_stale = true, m.consumers_stale_at = $now
"""


@dataclass(frozen=True)
class AppInfo:
    """An application version as a consumer."""

    label: str
    is_latest: bool | None
    is_latest_minor: bool | None
    internal: bool

    def variants(self) -> tuple[str, ...]:
        """The variants this application counts towards.

        An application whose own flags are missing counts as latest (more
        rows, never fewer).
        """
        latest = self.is_latest is not False
        minor = self.is_latest_minor is not False
        out = []
        if latest and self.internal:
            out.append("latest_internal")
        if minor and self.internal:
            out.append("latest_minor_internal")
        if latest:
            out.append("latest")
        if minor:
            out.append("latest_minor")
        if self.internal:
            out.append("internal")
        return tuple(out)


_VARIANT_INDEX = {v: i for i, v in enumerate(VARIANTS)}


class Consumers:
    """Per-node consumer counts and samples.

    Compact on purpose (review finding 6): one five-int list per reached
    node, and sample lists only once a sampled variant has a consumer.
    """

    __slots__ = ("_counts", "_samples")

    def __init__(self) -> None:
        self._counts = [0] * len(VARIANTS)
        self._samples: list[list[str]] | None = None

    def count(self, variant: str) -> int:
        """Consumers counted for ``variant``."""
        return self._counts[_VARIANT_INDEX[variant]]

    def sample(self, variant: str) -> list[str]:
        """Up to :data:`SAMPLE_SIZE` consumer labels for a sampled variant."""
        if self._samples is None or variant not in SAMPLE_PROPS:
            return []
        return self._samples[_VARIANT_INDEX[variant]]

    @property
    def counts(self) -> dict[str, int]:
        """Counts keyed by variant."""
        return {v: self._counts[i] for i, v in enumerate(VARIANTS)}

    @property
    def samples(self) -> dict[str, list[str]]:
        """Samples keyed by sampled variant."""
        return {v: list(self.sample(v)) for v in SAMPLED_VARIANTS}

    def add(self, variant: str, label: str) -> None:
        """Count one consumer for ``variant``."""
        index = _VARIANT_INDEX[variant]
        self._counts[index] += 1
        if variant in SAMPLE_PROPS:
            if self._samples is None:
                self._samples = [[] for _ in SAMPLED_VARIANTS]
            sample = self._samples[index]
            if len(sample) < SAMPLE_SIZE:
                sample.append(label)


def _app_label(row: dict[str, Any]) -> str:
    return f"{row.get('name') or '?'}@{row.get('version') or '?'}"


def _app_infos(rows: list[dict[str, Any]]) -> dict[int, AppInfo]:
    """AppInfo per application row, from the project's own version flags.

    "Latest" is the project's ``is_latest`` / ``is_latest_minor`` over all of
    its versions, application or not (maintainer decision 2026-12-30, R1).
    """
    return {
        row["id"]: AppInfo(
            _app_label(row),
            row.get("is_latest"),
            row.get("is_latest_minor"),
            bool(row["internal"]),
        )
        for row in rows
    }


def reach(adjacency: dict[int, list[int]], start: int | Iterable[int]) -> set[int]:
    """Nodes reachable from ``start`` (one id or several; inclusive)."""
    seen = {start} if isinstance(start, int) else set(start)
    queue = deque(seen)
    while queue:
        node = queue.popleft()
        for nxt in adjacency.get(node, ()):
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    return seen


def compute_consumers(
    apps: dict[int, AppInfo], adjacency: dict[int, list[int]]
) -> dict[int, Consumers]:
    """Count, for every node any application reaches, its consumers per variant.

    Applications are processed in label order so samples are deterministic.
    Cost is the sum of the applications' reach sizes (threat model D4).
    """
    result: dict[int, Consumers] = {}
    for app_id, app in sorted(apps.items(), key=lambda item: (item[1].label, item[0])):
        variants = app.variants()
        if not variants:
            continue
        for node in reach(adjacency, app_id):
            rec = result.get(node)
            if rec is None:
                rec = result[node] = Consumers()
            for variant in variants:
                rec.add(variant, app.label)
    return result


def _row(
    node_id: int, counts: dict[str, int | None], samples: dict, approximate: bool
) -> dict:
    row: dict[str, Any] = {"id": node_id, "approximate": approximate}
    for variant in VARIANTS:
        row[variant] = counts.get(variant)
    for variant in SAMPLED_VARIANTS:
        row[f"s_{variant}"] = samples.get(variant)
    return row


_EMPTY = Consumers()


def _exact_row(node_id: int, rec: Consumers | None) -> dict[str, Any]:
    rec = rec or _EMPTY
    return _row(node_id, rec.counts, rec.samples, False)


def _load_edges(run_query: RunQuery, ids: Iterable[int]) -> dict[int, list[int]]:
    """Outgoing DEPENDENCY_VERSION edges of ``ids``, in batches."""
    adjacency: dict[int, list[int]] = {}
    batch: list[int] = []

    def flush() -> None:
        for row in run_query(EDGES_FROM_QUERY, {"ids": batch}):
            adjacency.setdefault(row["src"], []).extend(row["dsts"])
        batch.clear()

    for node_id in ids:
        batch.append(node_id)
        if len(batch) >= ID_BATCH:
            flush()
    if batch:
        flush()
    return adjacency


def _paged_ids(
    run_query: RunQuery, query: str, params: dict[str, Any]
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    after = -1
    while True:
        page = run_query(query, {**params, "after": after, "limit": ID_BATCH})
        rows.extend(page)
        if len(page) < ID_BATCH:
            return rows
        after = page[-1]["id"]


def _write(run_query: RunQuery, query: str, rows: Iterable[dict], read_at: str) -> int:
    """Write ``rows`` in batches of :data:`WRITE_BATCH`; return how many."""
    written = 0
    batch: list[dict] = []
    for row in rows:
        batch.append(row)
        if len(batch) >= WRITE_BATCH:
            run_query(query, {"rows": batch, "read_at": read_at})
            written += len(batch)
            batch = []
    if batch:
        run_query(query, {"rows": batch, "read_at": read_at})
        written += len(batch)
    return written


def _in_batches(
    run_query: RunQuery, query: str, ids: list[int], params: dict[str, Any]
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for begin in range(0, len(ids), ID_BATCH):
        out.extend(run_query(query, {**params, "ids": ids[begin : begin + ID_BATCH]}))
    return out


def refresh_all_consumer_flags(
    run_query: RunQuery, internal_label: str = "INTERNAL"
) -> int:
    """Exact backfill of the consumer flags on every Version node.

    Memory (measured with tracemalloc, review finding 6): the node ids and
    adjacency lists, plus one compact :class:`Consumers` per node some
    application reaches; rows are built and written :data:`WRITE_BATCH` at
    a time. Measured 2026-12-30: about 780 bytes per reached node with full
    samples plus about 160 bytes per node of adjacency (three edges each),
    so roughly 1 GB per million reached nodes (design doc §3.3). Called by the daily beat task, not on the
    request path.

    Returns:
        Number of Version nodes written (attempted; nodes an ingest refreshed
        after this backfill started are skipped by the write query).
    """
    read_at = datetime.now(UTC).isoformat()
    version_ids = [row["id"] for row in _paged_ids(run_query, VERSION_IDS_QUERY, {})]
    apps = _app_infos(
        _paged_ids(run_query, APPS_QUERY, {"internal_label": internal_label})
    )
    adjacency = _load_edges(run_query, version_ids)
    edges = sum(len(v) for v in adjacency.values())
    consumers = compute_consumers(apps, adjacency)
    del adjacency
    written = _write(
        run_query,
        BACKFILL_WRITE_QUERY,
        (_exact_row(n, consumers.get(n)) for n in version_ids),
        read_at,
    )
    logger.info(
        "Consumer flag backfill: versions=%d applications=%d edges=%d",
        len(version_ids),
        len(apps),
        edges,
    )
    return written


def _forward_closure(
    run_query: RunQuery, start: set[int]
) -> tuple[dict[int, list[int]], set[int]] | None:
    """Reach of ``start`` with its edges, or None past MAX_INCREMENTAL_NODES."""
    adjacency: dict[int, list[int]] = {}
    seen = set(start)
    frontier = list(start)
    while frontier:
        level = _load_edges(run_query, frontier)
        adjacency.update(level)
        frontier = []
        for targets in level.values():
            for node in targets:
                if node not in seen:
                    seen.add(node)
                    frontier.append(node)
        if len(seen) > MAX_INCREMENTAL_NODES:
            return None
    return adjacency, seen


def _merge_counts(
    nodes: set[int],
    adjacency: dict[int, list[int]],
    existing: dict[int, dict[str, Any]],
    contrib: dict[int, Consumers],
    roots: frozenset[int] | set[int] = frozenset(),
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Safe-direction merge of the ingested applications' contributions.

    * A count the ingested applications contribute to becomes
      ``max(stored, contribution)`` (op ``max``); their names join the
      sample.
    * A count that is ``0`` but sits downstream (within this ingest's reach)
      of a node whose stored count is non-zero or unknown may have been made
      non-zero by a new edge from another application's tree. It becomes
      unknown (op ``null``), which the API shows.
    * Nothing is ever lowered or zeroed; the write query applies the ops to
      the value stored *at write time* (review finding 1).
    * ``roots`` (ingested nodes nothing depends on) are consumed exactly by
      their own contribution; they are written exactly and are never
      sources (review finding 5).

    Returns:
        ``(merge_rows, root_rows)`` for :data:`INCREMENTAL_WRITE_QUERY` and
        :data:`ROOT_WRITE_QUERY`.
    """
    possibly: dict[str, set[int]] = {}
    for variant in VARIANTS:
        sources = [
            n
            for n in nodes
            if n not in roots
            and (existing.get(n, {}).get(variant) is None or existing[n][variant] > 0)
        ]
        possibly[variant] = reach(adjacency, sources) & nodes
    rows: list[dict[str, Any]] = []
    root_rows = [_exact_row(n, contrib.get(n)) for n in sorted(roots)]
    for node in sorted(nodes - roots):
        old = existing.get(node, {})
        rec = contrib.get(node)
        row: dict[str, Any] = {"id": node}
        changed = False
        for variant in VARIANTS:
            before = old.get(variant)
            added = rec.count(variant) if rec is not None else 0
            sample = list(old.get(f"s_{variant}") or [])
            if added > 0:
                op, value = "max", added
                if before is None or added > before:
                    changed = True
                for name in rec.sample(variant) if rec is not None else ():
                    if name not in sample and len(sample) < SAMPLE_SIZE:
                        sample.append(name)
                        changed = True
            elif before == 0 and node in possibly[variant]:
                op, value = "null", None
                changed = True
            else:
                op, value = "keep", None
            row[f"op_{variant}"] = op
            row[variant] = value
            if variant in SAMPLE_PROPS:
                row[f"s_{variant}"] = sample if op == "max" else None
        if changed:
            rows.append(row)
    return rows, root_rows


def refresh_consumer_flags(
    run_query: RunQuery,
    project_keys: list[tuple[str, str]],
    internal_label: str = "INTERNAL",
    version_keys: list[tuple[str, str, str]] | None = None,
) -> int:
    """Ingest-time, safe-direction refresh for one SBOM.

    Must run after the version flags of those projects were refreshed, so the
    ingested applications' ``is_latest`` values are current.

    Args:
        run_query: Executes a query and returns its rows as dicts.
        project_keys: ``(group or "", name)`` of the ingested projects.
        internal_label: The INTERNAL label.
        version_keys: ``(group or "", name, version)`` of the ingested
            versions. The walk then starts from those nodes only (every new
            edge leaves one of them). Without it, it starts from every
            version of ``project_keys`` (wider and slower, same safety).

    Returns:
        Number of Version nodes written; ``-1`` when the walk passed
        :data:`MAX_INCREMENTAL_NODES` (the marker is then set stale and the
        backfill repairs it).
    """
    keys = [{"grp": g or "", "name": n} for g, n in sorted(set(project_keys)) if n]
    vkeys = None
    if version_keys is not None:
        vkeys = [
            {"grp": g or "", "name": n, "version": v}
            for g, n, v in sorted(set(version_keys))
            if n and v
        ]
    if not keys and not vkeys:
        return 0
    read_at = datetime.now(UTC).isoformat()
    params = {"keys": keys, "internal_label": internal_label}
    if vkeys is None:
        rows = run_query(PROJECT_VERSIONS_QUERY, params)
        start = {row["id"] for row in rows}
        app_rows = [row for row in rows if row.get("is_app")]
    else:
        start = {row["id"] for row in run_query(VERSION_KEYS_QUERY, {"keys": vkeys})}
        app_rows = _in_batches(
            run_query,
            START_APPS_QUERY,
            sorted(start),
            {"internal_label": internal_label},
        )
    # Only the applications in the start set contribute: the others' trees
    # did not change in this ingest.
    apps = {i: a for i, a in _app_infos(app_rows).items() if i in start}
    if not start:
        return 0
    closure = _forward_closure(run_query, start)
    if closure is None:
        mark_consumers_stale(run_query)
        logger.warning(
            "Consumer flag refresh skipped: reach exceeds %d nodes; marked stale",
            MAX_INCREMENTAL_NODES,
        )
        return -1
    adjacency, nodes = closure
    ordered = sorted(nodes)
    # Stamp before reading: a backfill that started earlier then skips these
    # nodes, and one that writes before the stamp is read below (finding 2).
    for begin in range(0, len(ordered), ID_BATCH):
        run_query(
            STAMP_QUERY, {"ids": ordered[begin : begin + ID_BATCH], "read_at": read_at}
        )
    contrib = compute_consumers(apps, adjacency)
    existing = {
        row["id"]: row for row in _in_batches(run_query, READ_FLAGS_QUERY, ordered, {})
    }
    roots = {
        row["id"]
        for row in _in_batches(run_query, INDEGREE_QUERY, sorted(start), {})
        if row.get("n") == 0
    }
    out, root_rows = _merge_counts(nodes, adjacency, existing, contrib, roots)
    written = _write(run_query, ROOT_WRITE_QUERY, root_rows, read_at)
    written += _write(run_query, INCREMENTAL_WRITE_QUERY, out, read_at)
    logger.info(
        "Consumer flag refresh: start=%d reached=%d written=%d",
        len(start),
        len(nodes),
        written,
    )
    return written


def mark_consumers_stale(run_query: RunQuery) -> None:
    """Record that consumer flags may be stale until the next backfill.

    The API then reports ``version_flags_complete: false`` and shows the
    warning banner. A backfill already running when this is called does not
    clear it (its marker compares ``consumers_stale_at`` with its start).
    """
    run_query(MARK_STALE_QUERY, {"now": datetime.now(UTC).isoformat()})
