"""Dependency freshness against the upstream latest release (latest scopes).

Design: ``docs/design/dependency-freshness-upstream.md`` §4.4 (the stored
``upstream_*`` fields this module reads) and §4.5 (the report). The
enrichment task writes the fields; this module only reads them, with one
fixed, parameterised Cypher text per query (AGENTS.md rule 9).

Rows: one per (consuming internal release, direct dependency version), over
one ``DEPENDENCY_VERSION`` hop, deduplicated on (consumer group, name,
version; library group, name, version). The representative node of each
deduplicated side is the one with the lowest id, so every value of a row
comes from one node.

Status precedence (§4.5), computed in Cypher so the ``status`` and ``gap``
filters apply before paging:

1. ``unknown``: no data, ``upstream_status`` other than ``ok``, data older
   than 3 x ``UPSTREAM_LATEST_TTL`` (or a check time that does not compare,
   which fails closed), or ``upstream_relation`` other than ``equal``,
   ``behind`` or ``ahead``.
2. ``deprecated``: ``upstream_package_deprecated`` is ``true``.
3. ``on_latest``: ``upstream_relation = 'equal'``, and nothing else.
4. ``ahead``: ``upstream_relation = 'ahead'``.
5. ``behind``: ``upstream_relation = 'behind'``.

Two readers (design §15): :class:`PrecomputedFreshnessReader`, which the
report uses, reads the rows the enrichment worker stores
(:mod:`sbom_graph_model.freshness_rows`) and recomputes everything that
depends on the request clock; with no usable precomputed generation it runs
:class:`FreshnessReader`, the live query. Both share the status, rank, pair
and library-key fragments, and the parity tests
(``tests/test_dependency_freshness_precomputed.py``) check that they return
identical rows, summaries and totals.

Performance: see :func:`row_page_query` (live) and
:class:`PrecomputedFreshnessReader`.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sbom_graph_model import freshness_rows as stored
from sbom_graph_model.freshness_rows import (
    CATEGORY_SUMS,
    KNOWN_BAD_STATUSES,
    STALE_TTL_MULTIPLE,
    STATUS_RANK_CYPHER,
    SUMMARY_COUNTS,
    gap_rank_cypher,
    lib_key_cypher,
    od_key_cypher,
    pairs_cypher,
    rb_key_cypher,
    reason_case,
    status_case,
)

from sbom_graph_api.utils.version_scope import scope_predicate

logger = logging.getLogger(__name__)

STATUS_ON_LATEST = "on_latest"
STATUS_BEHIND = "behind"
STATUS_AHEAD = "ahead"
STATUS_DEPRECATED = "deprecated"
STATUS_UNKNOWN = "unknown"

#: Human labels for HTML and Excel. "deps.dev reports", never an instruction
#: to upgrade (design §6, dependency confusion).
STATUS_LABELS = {
    STATUS_ON_LATEST: "On latest",
    STATUS_BEHIND: "Behind",
    STATUS_AHEAD: "Ahead of latest",
    STATUS_DEPRECATED: "Deprecated package",
    STATUS_UNKNOWN: "Unknown",
}

#: Why a row is ``unknown`` (the code is in JSON, the label in HTML/Excel).
UNKNOWN_REASONS = {
    "not_checked": "Not checked yet",
    "stale": "Upstream data older than 3 x the refresh TTL",
    "not_found": "Package not found upstream",
    "no_default": "Upstream marks no default version",
    "unsupported": "Package type or registry not looked up",
    "invalid": "Upstream answer was invalid",
    "not_listed": "This version is not listed upstream",
    "unknown": "Versions do not compare",
    "other": "Upstream status not recognised",
}

#: ``upstream_status`` values other than ``ok`` that are reported by name.
#: The enrichment task's contract (``sbom_graph_enrichment.upstream``): it
#: writes ``ok``, ``not_found``, ``no_default``, ``unsupported`` or
#: ``invalid``, never ``disabled``; anything else is reported as ``other``.
_KNOWN_BAD_STATUSES = KNOWN_BAD_STATUSES

#: Keyset page size for exports (design §4.5).
EXPORT_CHUNK = 5000

#: Order of the export rows; exports say so (design §4.5).
EXPORT_ROW_ORDER = "consumer node id, library node id (stable and unique, not furthest-behind)"

#: Status rank for "furthest behind first": behind, deprecated, unknown,
#: on latest, ahead. The summary uses the same rank to pick the lowest
#: version of a (consumer, library) pair. The fragments are shared with the
#: precomputed rows (:mod:`sbom_graph_model.freshness_rows`), so the two
#: paths cannot drift apart.
_STATUS_RANK_CYPHER = STATUS_RANK_CYPHER
_GAP_RANK_CYPHER = gap_rank_cypher("d.upstream_gap")


@dataclass(frozen=True)
class FreshnessQuery:
    """Validated parameters of a latest-scope dependency-freshness request.

    Attributes:
        version_scope: ``latest`` or ``latest_minor``.
        application_only: ``consumer_type=application``.
        status: Optional status filter (validated allow-list value).
        gap: Optional gap filter (``major``, ``minor`` or ``patch``).
        library_glob: Optional lower-case ``*`` glob over the library name.
        ttl_seconds: ``UPSTREAM_LATEST_TTL``.
        now: Request time (UTC), for staleness and days behind.
    """

    version_scope: str
    application_only: bool = False
    status: str | None = None
    gap: str | None = None
    library_glob: str | None = None
    ttl_seconds: int = 86400
    now: datetime = field(default_factory=lambda: datetime.now(UTC))

    def stale_before(self) -> str:
        """ISO-8601 UTC time before which stored upstream data is stale."""
        cutoff = self.now - timedelta(seconds=STALE_TTL_MULTIPLE * self.ttl_seconds)
        return cutoff.isoformat()

    def params(self, internal_label: str) -> dict[str, Any]:
        """Bound parameters shared by every query of this module."""
        first, middle, last, has_star = split_glob(self.library_glob)
        return {
            "version_scope": self.version_scope,
            "application_only": self.application_only,
            "status": self.status,
            "gap": self.gap,
            "glob_on": self.library_glob is not None,
            "glob_first": first,
            "glob_middle": middle,
            "glob_last": last,
            "glob_star": has_star,
            "stale_before": self.stale_before(),
            "internal_label": internal_label,
            "known_bad": _KNOWN_BAD_STATUSES,
            "after_c": -1,
            "after_l": -1,
        }

    def filters(self) -> dict[str, Any]:
        """The filters this request applied, for JSON metadata."""
        return {
            "library": self.library_glob,
            "status": self.status,
            "gap": self.gap,
        }


def split_glob(pattern: str | None) -> tuple[str, list[str], str, bool]:
    """Split a ``*`` glob into (first part, middle parts, last part, has_star).

    FalkorDB has no regular expressions (``=~``), so the glob is matched in
    Cypher as: starts with the first part, then contains each middle part in
    order, then ends with the last part. Empty middle parts (from ``**``)
    are dropped: ``split(s, '')`` splits into characters, which would skip a
    character.
    """
    if not pattern:
        return "", [], "", False
    parts = pattern.split("*")
    if len(parts) == 1:
        return parts[0], [], "", False
    middle = [p for p in parts[1:-1] if p]
    return parts[0], middle, parts[-1], True


# The glob, over the lower-cased library name. ``rem`` is what is left after
# the first part and each middle part (null once a part is missing). Without
# a star the name must equal the pattern. FalkorDB evaluates the ELSE branch
# even when ``rem`` is null, and ``substring`` refuses a null start, so the
# start is coalesced to 0 (the result is still null).
def _glob_predicate(name: str) -> str:
    """The library glob over the Cypher expression ``name`` (a code constant)."""
    return f"""
  (NOT $glob_on OR (
    toLower({name}) STARTS WITH $glob_first
    AND reduce(rem = substring(toLower({name}), size($glob_first)),
               p IN $glob_middle |
               CASE WHEN rem IS NULL OR NOT rem CONTAINS p THEN null
                    ELSE substring(rem, coalesce(size(split(rem, p)[0]), 0) + size(p)) END)
        ENDS WITH $glob_last
    AND ($glob_star OR toLower({name}) = $glob_first)
  ))"""


_GLOB_PREDICATE = _glob_predicate("d.project_name")


def _lib_key(var: str) -> str:
    """Cypher expression for the library identity of node ``var`` (design §4.5).

    Internal libraries by group and name; external ones by ``upstream_key``
    (``unkeyed:`` plus group and name until the key is backfilled). ``var``
    is a code constant.
    """
    return lib_key_cypher(var)


def _core(internal_label: str) -> str:
    """The shared row pipeline, ending with the filtered rows.

    Variables in scope afterwards: ``cid``, ``lid`` (representative node
    ids), ``d`` (the library node), ``status``, ``unknown_reason``,
    ``status_rank``, ``gap_rank``, ``rb_key`` (releases behind, -1 when not
    behind) and ``od_key`` (``upstream_outdated_since``, ``'9999'`` when not
    behind). ``multiple_versions`` and ``direct_approximate`` do not affect
    the filters or the order, so they are computed for the page only
    (:data:`_ROW_PROJECTION`); that halves the cost at 100,000 versions.

    Anchor: the internal label. On the 100,000-version graph FalkorDB scans
    ``INTERNAL`` (the smaller label) for this text; anchoring on the
    ``is_latest`` index instead was no faster (§8), and would drop versions
    whose flags are not computed yet, which the scope predicate keeps.

    ``internal_label`` comes from configuration and is checked as a safe
    identifier there (``config._SAFE_LABEL_RE``); every request value is a
    bound parameter.
    """
    return f"""
    MATCH (c:Version:{internal_label})
    WHERE {scope_predicate("c")} AND (NOT $application_only OR c:Application)
    WITH coalesce(c.project_group, '') AS cg, c.project_name AS cn, c.name AS cv,
         collect(c) AS cs, min(id(c)) AS cid
    // Keyset anchor before the dependency expansion (review M2): an export
    // page skips earlier consumers without expanding their dependencies.
    // Offset pages and counts pass after_c = -1, which keeps every consumer.
    WHERE cid >= $after_c
    UNWIND cs AS c
    MATCH (c)-[:DEPENDENCY_VERSION]->(d:Version)
    WHERE NOT (coalesce(d.project_group, '') = cg AND d.project_name = cn)
      AND {_GLOB_PREDICATE}
    // The purl type keeps npm foo@1.0.0 and PyPI foo@1.0.0 apart (review L3).
    WITH cid, coalesce(d.project_group, '') AS lg, d.project_name AS ln, d.name AS lv,
         toLower(split(coalesce(d.package_url, ''), '/')[0]) AS lt,
         min(id(d)) AS lid
    MATCH (d) WHERE id(d) = lid
    WITH cid, lid, d,
         {reason_case("d.upstream_status", "d.upstream_checked_at", "d.upstream_relation")}
           AS unknown_reason
    WITH cid, lid, d, unknown_reason,
         {status_case("unknown_reason", "d.upstream_package_deprecated", "d.upstream_relation")}
           AS status
    WITH cid, lid, d, unknown_reason, status,
         {_STATUS_RANK_CYPHER} AS status_rank,
         {_GAP_RANK_CYPHER} AS gap_rank,
         {rb_key_cypher("d.upstream_releases_behind")} AS rb_key,
         {od_key_cypher("d.upstream_outdated_since")} AS od_key
    WHERE ($status IS NULL OR status = $status)
      AND ($gap IS NULL OR (status = 'behind' AND d.upstream_gap = $gap))
      AND (cid > $after_c OR (cid = $after_c AND lid > $after_l))
    """


_ROW_VARS = "cid, lid, d, unknown_reason, status, status_rank, gap_rank, rb_key, od_key"

# Columns returned per row, after paging.
# * ``multiple_versions``: the consumer reaches another version of the same
#   library (same identity as :func:`_lib_key`).
# * ``direct_approximate``: any SBOMRecord whose root is the consumer lacks
#   ``has_dependency_graph = true``, or none is found (records ingested
#   before the field existed count as approximate, design §4.5).
_ROW_PROJECTION = (
    f"""
    MATCH (c:Version) WHERE id(c) = cid
    WITH {_ROW_VARS}, c, {_lib_key("d")} AS lib_key
    OPTIONAL MATCH (c)-[:DEPENDENCY_VERSION]->(o:Version)
    WHERE o.name <> d.name AND {_lib_key("o")} = {_lib_key("d")}
    WITH {_ROW_VARS}, c, lib_key, count(o) > 0 AS multiple_versions
    OPTIONAL MATCH (c)-[:PRODUCED_BY_SBOM]->(s:SBOMRecord)
    WHERE c.package_url IS NOT NULL AND s.root_purl = c.package_url
    WITH {_ROW_VARS}, c, lib_key, multiple_versions, count(s) AS root_records,
         sum(CASE WHEN s IS NOT NULL AND s.has_dependency_graph = true THEN 0 ELSE 1 END)
           AS approximate_records
    """
    + """
    RETURN cid, lid,
           c.project_group, c.project_name, c.name, c.package_url,
           d.project_group, d.project_name, d.name, d.package_url,
           lib_key, $internal_label IN labels(d),
           CASE WHEN d.upstream_relation = 'not_listed' OR d.upstream_status <> 'ok'
                THEN null ELSE d.upstream_latest_version END,
           status, unknown_reason, d.upstream_relation, d.upstream_gap,
           d.upstream_releases_behind, d.upstream_outdated_since,
           d.upstream_variant, d.upstream_deprecated, d.upstream_package_deprecated,
           d.upstream_source, d.upstream_checked_at, d.upstream_status,
           d.upstream_order_approximate, d.upstream_key, multiple_versions,
           root_records = 0 OR approximate_records > 0,
           d.upstream_latest_published_at
    """
)

_ROW_ORDER = "status_rank ASC, gap_rank ASC, rb_key DESC, od_key ASC, cid ASC, lid ASC"


def row_page_query(internal_label: str) -> str:
    """Rows furthest behind first, one offset page (HTML).

    Performance (2026-12-30, FalkorDB v4.24.1 in Docker, Apple-silicon
    laptop, medians of 5, page size 100): 12,000 versions / 33,200 edges
    (8,292 rows): first page 37 ms, last page 41 ms, summary page 54 ms,
    totals 44 ms. 100,000 versions / 500,000 edges (124,979 rows): first
    page 377 ms, last page 522 ms, summary page 994 ms, totals 796 ms; the
    cost is the aggregate, not the offset. Numbers and loose bounds in
    ``tests/test_dependency_freshness_integration.py``.
    """
    return (
        _core(internal_label)
        + f"""
    WITH {_ROW_VARS}
    ORDER BY {_ROW_ORDER}
    SKIP $offset LIMIT $limit
    """
        + _ROW_PROJECTION
        + f" ORDER BY {_ROW_ORDER}"
    )


def row_keyset_query(internal_label: str) -> str:
    """Rows in (consumer id, library id) order after a keyset cursor (exports)."""
    return (
        _core(internal_label)
        + f"""
    WITH {_ROW_VARS}
    ORDER BY cid ASC, lid ASC
    LIMIT $limit
    """
        + _ROW_PROJECTION
        + " ORDER BY cid ASC, lid ASC"
    )


def row_count_query(internal_label: str) -> str:
    """Number of rows after the filters."""
    return _core(internal_label) + " RETURN count(*)"


# One (consumer, library) pair at its lowest version: the row with the
# smallest rank key (status rank, gap rank, most releases behind), so the
# pair is counted once, design §4.5 "Duplicates and several versions".
# Only integers are aggregated here; the library's display fields are read
# from one representative node (``rep``) after paging, which keeps the
# summary page cheap at 100,000 versions.
_PAIRS = pairs_cypher("cid", "lid", _lib_key("d"))

_CATEGORY_SUMS = CATEGORY_SUMS

_SUMMARY_COUNTS = SUMMARY_COUNTS

_SUMMARY_GROUP = (
    """
    WITH lib_key, min(rep) AS rep, count(*) AS consumers,
    """
    + _CATEGORY_SUMS
    + f"""
    WITH lib_key, rep, {_SUMMARY_COUNTS},
         behind_major + behind_minor + behind_patch + behind_other AS behind
"""
)

# The upstream latest is shown only from a listed, ``ok`` representative,
# never for ``not_listed`` (design §4.5).
_SUMMARY_RETURN = """
    MATCH (d) WHERE id(d) = rep
    RETURN lib_key, d.project_group, d.project_name,
           CASE WHEN d.upstream_status = 'ok'
                 AND d.upstream_relation IN ['equal', 'behind', 'ahead']
                THEN d.upstream_latest_version END,
           d.upstream_source, $internal_label IN labels(d), consumers, behind,
           on_latest, behind_major, behind_minor, behind_patch, behind_other, ahead,
           deprecated, unknown
"""


def summary_page_query(internal_label: str) -> str:
    """Per-library summary, most consumers behind first, one offset page."""
    return (
        _core(internal_label)
        + _PAIRS
        + _SUMMARY_GROUP
        + f"""
    WITH lib_key, rep, {_SUMMARY_COUNTS}, behind
    ORDER BY behind DESC, lib_key ASC SKIP $offset LIMIT $limit
    """
        + _SUMMARY_RETURN
        + " ORDER BY behind DESC, lib_key ASC"
    )


def summary_keyset_query(internal_label: str) -> str:
    """Per-library summary in ``lib_key`` order after a keyset cursor (exports)."""
    return (
        _core(internal_label)
        + _PAIRS
        + _SUMMARY_GROUP
        + f"""
    WITH lib_key, rep, {_SUMMARY_COUNTS}, behind
    WHERE lib_key > $after_key
    WITH lib_key, rep, {_SUMMARY_COUNTS}, behind
    ORDER BY lib_key ASC LIMIT $limit
    """
        + _SUMMARY_RETURN
        + " ORDER BY lib_key ASC"
    )


def totals_query(internal_label: str) -> str:
    """One aggregate over every (consumer, library) pair; also the row count."""
    return (
        _core(internal_label)
        + _PAIRS
        + """
    RETURN sum(row_count) AS rows, count(*) AS pairs, count(DISTINCT cid) AS consumers,
           count(DISTINCT lib_key) AS libraries,
    """
        + _CATEGORY_SUMS
    )


_TOTAL_KEYS = (
    "rows",
    "pairs",
    "consumers",
    "libraries",
    "on_latest",
    "behind_major",
    "behind_minor",
    "behind_patch",
    "behind_other",
    "ahead",
    "deprecated",
    "unknown",
)

_SUMMARY_COUNT_KEYS = (
    "consumers",
    "behind",
    "on_latest",
    "behind_major",
    "behind_minor",
    "behind_patch",
    "behind_other",
    "ahead",
    "deprecated",
    "unknown",
)


def _as_bool(value: Any) -> bool:
    """Only a stored ``true`` is true; anything else (missing, a string) is false."""
    return value is True


def _as_int(value: Any) -> int | None:
    try:
        return int(value) if value is not None and not isinstance(value, bool) else None
    except (TypeError, ValueError):
        return None


def days_behind(outdated_since: Any, now: datetime) -> int | None:
    """Whole days since ``upstream_outdated_since``, never negative.

    Computed at request time (design §4.4), so the number is never a TTL old.
    Returns ``None`` for a missing or unparseable value.
    """
    if not isinstance(outdated_since, str) or not outdated_since:
        return None
    try:
        when = datetime.fromisoformat(outdated_since)
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0, (now - when).days)


def map_row(row: list[Any], now: datetime) -> dict[str, Any]:
    """Turn one projected row into the report's row dict (JSON v2 shape).

    Enforces the ``not_listed`` rule a second time: no upstream version is
    returned for a version that is not listed upstream, even if one were
    stored (design §4.5, §6 dependency confusion). Gap, releases behind and
    days behind are given only when the status is not ``unknown`` and the
    relation is ``behind``.
    """
    (
        cid,
        lid,
        c_group,
        c_name,
        c_version,
        c_purl,
        l_group,
        l_name,
        l_version,
        l_purl,
        lib_key,
        lib_internal,
        latest,
        status,
        unknown_reason,
        relation,
        gap,
        releases_behind,
        outdated_since,
        variant,
        deprecated,
        package_deprecated,
        source,
        checked_at,
        upstream_status,
        order_approximate,
        upstream_key,
        multiple_versions,
        direct_approximate,
        latest_published_at,
    ) = row
    listed = relation != "not_listed" and upstream_status == "ok"
    behind = status != STATUS_UNKNOWN and relation == "behind"
    if status == STATUS_UNKNOWN:
        shown_gap = "unknown"
    elif relation == "equal":
        shown_gap = "none"
    elif behind:
        shown_gap = gap if isinstance(gap, str) else "unknown"
    else:
        shown_gap = "unknown"
    return {
        "consumer_id": int(cid),
        "library_id": int(lid),
        "consumer_group": c_group or "",
        "consumer_name": c_name or "",
        "consumer_version": c_version or "",
        "consumer_purl": c_purl or "",
        "library_group": l_group or "",
        "library_name": l_name or "",
        "library_version": l_version or "",
        "library_purl": l_purl or "",
        "library_key": lib_key,
        "library_internal": _as_bool(lib_internal),
        "upstream_key": upstream_key if isinstance(upstream_key, str) else None,
        "upstream_latest_version": (latest if listed and isinstance(latest, str) else None),
        "upstream_latest_published_at": (
            latest_published_at if listed and isinstance(latest_published_at, str) else None
        ),
        "status": status,
        "unknown_reason": unknown_reason,
        "upstream_relation": relation if isinstance(relation, str) else None,
        "gap": shown_gap,
        "releases_behind": _as_int(releases_behind) if behind else None,
        "days_behind": days_behind(outdated_since, now) if behind else None,
        "outdated_since": outdated_since if behind and isinstance(outdated_since, str) else None,
        "variant": _as_bool(variant),
        "version_deprecated": _as_bool(deprecated),
        "package_deprecated": _as_bool(package_deprecated),
        "upstream_source": source if isinstance(source, str) else None,
        "upstream_checked_at": str(checked_at) if checked_at is not None else None,
        "upstream_status": upstream_status if isinstance(upstream_status, str) else None,
        "order_approximate": _as_bool(order_approximate),
        "multiple_versions": _as_bool(multiple_versions),
        "direct_approximate": _as_bool(direct_approximate),
    }


def map_summary_row(row: list[Any]) -> dict[str, Any]:
    """Turn one summary row into the report's summary dict."""
    lib_key, group, name, latest, source, internal, *counts = row
    out: dict[str, Any] = {
        "library_key": lib_key,
        "library_group": group or "",
        "library_name": name or "",
        "library_internal": internal is True,
        "upstream_latest_version": latest if isinstance(latest, str) else None,
        "upstream_source": source if isinstance(source, str) else None,
    }
    out.update(
        {key: int(value or 0) for key, value in zip(_SUMMARY_COUNT_KEYS, counts, strict=True)}
    )
    return out


QueryFn = Callable[..., list[Any]]


class FreshnessReader:
    """Runs the latest-scope queries through a service's ``execute_query``.

    Args:
        execute_query: ``FalkorDBService.execute_query`` (result-cap checked).
        internal_label: The configured internal label (a safe identifier).
    """

    def __init__(self, execute_query: QueryFn, internal_label: str) -> None:
        self._execute = execute_query
        self._label = internal_label

    def rows(self, query: FreshnessQuery, offset: int, limit: int) -> list[dict[str, Any]]:
        """One page of rows, furthest behind first."""
        params = query.params(self._label) | {"offset": int(offset), "limit": int(limit)}
        result = self._execute(row_page_query(self._label), params)
        return [map_row(r, query.now) for r in result]

    def count_rows(self, query: FreshnessQuery) -> int:
        """Rows after the filters."""
        result = self._execute(row_count_query(self._label), query.params(self._label))
        return int(result[0][0] or 0) if result else 0

    def iter_row_pages(
        self, query: FreshnessQuery, chunk: int = EXPORT_CHUNK
    ) -> Iterator[list[dict[str, Any]]]:
        """Every row in keyset pages of ``chunk`` on (consumer id, library id)."""
        after_c, after_l = -1, -1
        while True:
            params = query.params(self._label) | {
                "after_c": after_c,
                "after_l": after_l,
                "limit": int(chunk),
            }
            result = self._execute(row_keyset_query(self._label), params)
            page = [map_row(r, query.now) for r in result]
            if not page:
                return
            yield page
            if len(page) < chunk:
                return
            after_c, after_l = page[-1]["consumer_id"], page[-1]["library_id"]

    def summary(self, query: FreshnessQuery, offset: int, limit: int) -> list[dict[str, Any]]:
        """One page of the per-library summary, most consumers behind first."""
        params = query.params(self._label) | {"offset": int(offset), "limit": int(limit)}
        result = self._execute(summary_page_query(self._label), params)
        return [map_summary_row(r) for r in result]

    def iter_summary_pages(
        self, query: FreshnessQuery, chunk: int = EXPORT_CHUNK
    ) -> Iterator[list[dict[str, Any]]]:
        """Every summary row in keyset pages of ``chunk`` on ``library_key``."""
        after_key = ""
        while True:
            params = query.params(self._label) | {"after_key": after_key, "limit": int(chunk)}
            result = self._execute(summary_keyset_query(self._label), params)
            page = [map_summary_row(r) for r in result]
            if not page:
                return
            yield page
            if len(page) < chunk:
                return
            after_key = page[-1]["library_key"]

    def totals(self, query: FreshnessQuery) -> dict[str, int]:
        """Totals over every (consumer, library) pair, plus the row count."""
        result = self._execute(totals_query(self._label), query.params(self._label))
        row = result[0] if result else [0] * len(_TOTAL_KEYS)
        return {key: int(value or 0) for key, value in zip(_TOTAL_KEYS, row, strict=True)}


# ---------------------------------------------------------------------------
# Precomputed rows (design §15): the enrichment worker's FreshnessRow nodes
# ---------------------------------------------------------------------------

#: Stored-row columns in :func:`map_row` order. The status and reason are
#: bound by the caller (stored, or recomputed at request time).
_STORED_RETURN = """
    RETURN r.cid, r.lid, r.c_group, r.c_name, r.c_version, r.c_purl,
           r.l_group, r.l_name, r.l_version, r.l_purl, r.lib_key, r.lib_internal,
           r.up_latest, status, unknown_reason, r.up_relation, r.up_gap, r.up_rb, r.up_od,
           r.up_variant, r.up_dep, r.up_pkgdep, r.up_source, r.up_checked_at, r.up_status,
           r.up_order_approx, r.up_key, r.multiple_versions, r.direct_approximate,
           r.up_latest_published_at
"""

_STORED_VARS = "r, unknown_reason, status, status_rank, gap_rank, rb_key, od_key"


def _stored_core(row_label: str) -> str:
    """Stored rows of one variant with the request's filters, status at request time.

    The same reason and status fragments as :func:`_core`, over the stored
    copies of the library's ``upstream_*`` fields, so ``stale`` follows the
    request clock and TTL. ``row_label`` is a code constant
    (:func:`sbom_graph_model.freshness_rows.row_label`).
    """
    return (
        f"""
    MATCH (r:{row_label}) WHERE r.gen = $gen AND {_glob_predicate("r.l_name")}
    """
        + stored.stored_status_pipeline()
        + """
    WHERE ($status IS NULL OR status = $status)
      AND ($gap IS NULL OR (status = 'behind' AND r.up_gap = $gap))
      AND (r.cid > $after_c OR (r.cid = $after_c AND r.lid > $after_l))
    """
    )


def stored_row_page_query(row_label: str) -> str:
    """Stored rows furthest behind first, one offset page (status at request time)."""
    return (
        _stored_core(row_label)
        + f"""
    WITH {_STORED_VARS}
    ORDER BY {stored.ROW_ORDER}
    SKIP $offset LIMIT $limit
    """
        + _STORED_RETURN
        + f" ORDER BY {stored.ROW_ORDER}"
    )


def stored_row_keyset_query(row_label: str) -> str:
    """Stored rows in (consumer id, library id) order after a keyset cursor."""
    return (
        _stored_core(row_label)
        + f"""
    WITH {_STORED_VARS}
    ORDER BY r.cid ASC, r.lid ASC
    LIMIT $limit
    """
        + _STORED_RETURN
        + " ORDER BY r.cid ASC, r.lid ASC"
    )


def stored_row_count_query(row_label: str) -> str:
    """Stored rows after the filters."""
    return _stored_core(row_label) + " RETURN count(*)"


def stored_row_position_query(row_label: str, pos: str) -> str:
    """One page of stored rows by their stored report position (no filters).

    Valid only while the stored statuses still hold (the marker's
    ``consistent``); the stored status and reason are returned as they are.
    """
    return (
        f"""
    MATCH (r:{row_label})
    WHERE r.gen = $gen AND r.{pos} >= $offset AND r.{pos} < $offset + $limit
    WITH r, r.status_w AS status, r.reason_w AS unknown_reason
    """
        + _STORED_RETURN
        + f" ORDER BY r.{pos}"
    )


_STORED_PAIRS = stored.pairs_cypher("r.cid", "r.lid", "r.lib_key")

# The summary carries its display fields from the stored row of the
# representative library (``repd``, design §15.6), never from the node with
# that id: ids are reused after a delete (review 2, L3).
_STORED_SUMMARY_PAIRS = stored.pairs_cypher(
    "r.cid", "r.lid", "r.lib_key", carry=stored.STORED_DISPLAY
)

_STORED_SUMMARY_GROUP = (
    """
    WITH lib_key, min(repd) AS repd, count(*) AS consumers,
    """
    + _CATEGORY_SUMS
    + f"""
    WITH lib_key, repd, {_SUMMARY_COUNTS},
         behind_major + behind_minor + behind_patch + behind_other AS behind
"""
)

_STORED_SUMMARY_RETURN = """
    RETURN lib_key, head(repd[2]), head(repd[3]), head(repd[4]), head(repd[5]),
           coalesce(head(repd[6]) = true, false),
           consumers,
           behind, on_latest, behind_major, behind_minor, behind_patch, behind_other,
           ahead, deprecated, unknown
"""


def stored_summary_page_query(row_label: str) -> str:
    """Per-library summary over stored rows, most consumers behind first."""
    return (
        _stored_core(row_label)
        + _STORED_SUMMARY_PAIRS
        + _STORED_SUMMARY_GROUP
        + f"""
    WITH lib_key, repd, {_SUMMARY_COUNTS}, behind
    ORDER BY behind DESC, lib_key ASC SKIP $offset LIMIT $limit
    """
        + _STORED_SUMMARY_RETURN
        + " ORDER BY behind DESC, lib_key ASC"
    )


def stored_summary_keyset_query(row_label: str) -> str:
    """Per-library summary over stored rows in ``lib_key`` order (exports)."""
    return (
        _stored_core(row_label)
        + _STORED_SUMMARY_PAIRS
        + _STORED_SUMMARY_GROUP
        + f"""
    WITH lib_key, repd, {_SUMMARY_COUNTS}, behind
    WHERE lib_key > $after_key
    WITH lib_key, repd, {_SUMMARY_COUNTS}, behind
    ORDER BY lib_key ASC LIMIT $limit
    """
        + _STORED_SUMMARY_RETURN
        + " ORDER BY lib_key ASC"
    )


def stored_totals_query(row_label: str) -> str:
    """Totals over stored rows (status at request time)."""
    return (
        _stored_core(row_label)
        + _STORED_PAIRS
        + """
    RETURN sum(row_count) AS rows, count(*) AS pairs, count(DISTINCT cid) AS consumers,
           count(DISTINCT lib_key) AS libraries,
    """
        + _CATEGORY_SUMS
    )


def stored_generation_count_query(label: str) -> str:
    """Nodes of ``label`` (a row or summary label) in generation ``$gen``."""
    return f"MATCH (n:{label}) WHERE n.gen = $gen RETURN count(n)"


def stored_generation_present_query(slot: str) -> str:
    """Whether ``slot`` holds any node of generation ``$gen`` (one row, or none)."""
    return f"MATCH (n:{stored.slot_label(slot)}) WHERE n.gen = $gen RETURN 1 LIMIT 1"


_STORED_SUMMARY_FIELDS = """
    RETURN s.lib_key, s.l_group, s.l_name, s.latest, s.source, s.internal = true,
           s.consumers, s.behind, s.on_latest, s.behind_major, s.behind_minor,
           s.behind_patch, s.behind_other, s.ahead, s.deprecated, s.unknown
"""


def summary_position_query(summary_label: str) -> str:
    """One page of the stored summary by position (no filters, statuses hold)."""
    return (
        f"""
    MATCH (s:{summary_label})
    WHERE s.gen = $gen AND s.pos >= $offset AND s.pos < $offset + $limit
    """
        + _STORED_SUMMARY_FIELDS
        + " ORDER BY s.pos"
    )


def summary_stored_keyset_query(summary_label: str) -> str:
    """The stored summary in ``lib_key`` order after a keyset cursor."""
    return (
        f"""
    MATCH (s:{summary_label}) WHERE s.gen = $gen AND s.lib_key > $after_key
    WITH s ORDER BY s.lib_key ASC LIMIT $limit
    """
        + _STORED_SUMMARY_FIELDS
        + " ORDER BY s.lib_key ASC"
    )


class FreshnessRowsChanged(RuntimeError):
    """The precomputed generation an export was reading lost rows mid-stream.

    Raised instead of ending the export early (design §15.4): the streaming
    layer then ends the document with its error object (SEC-007), and an
    Excel export becomes a 500. The message is fixed; it carries no data.
    """


@dataclass(frozen=True)
class FreshnessSource:
    """Where a request's rows came from, for the page and the JSON metadata.

    Attributes:
        source: ``precomputed`` or ``live``.
        computed_at: When the precomputed rows were read from the graph
            (ISO-8601), or ``None`` for live rows.
        generation: The precomputed generation, or ``None``.
        reason: Why the live query ran (``not_built``, ``too_old``,
            ``label_mismatch``, ``disabled``, ``unreadable``, ``empty``), or
            ``None``.
        stored_order: True when the stored order, summary and totals served
            the request (no filter, statuses unchanged since the build).
    """

    source: str
    computed_at: str | None = None
    generation: int | None = None
    reason: str | None = None
    stored_order: bool = False

    def as_meta(self) -> dict[str, Any]:
        """JSON metadata (``precomputed`` in the v2 document)."""
        return {
            "source": self.source,
            "computed_at": self.computed_at,
            "generation": self.generation,
            "live_reason": self.reason,
        }


@dataclass(frozen=True)
class _Generation:
    slot: str
    generation: int
    computed_at: str
    consistent: bool
    totals: dict[str, list[int] | None]


class PrecomputedFreshnessReader:
    """The report's reader: precomputed rows when they exist, else the live query.

    Same interface as :class:`FreshnessReader`. Create one per request: the
    marker (slot, generation, build time) is read once, on first use, and
    every later query of the request reads that generation, so a request
    never mixes two generations (design §15.4).

    Performance (2026-12-30, FalkorDB v4.24.1 in Docker, Apple-silicon
    laptop, medians of 5, page size 100, marker read included). Scaled graph,
    100,000 versions / 500,000 edges / 124,979 rows: first page 25 ms (live
    501), last page 18, count 0.4, summary page 6 (live 1,211), totals 0.5
    (live 953), 5,000-row export page 375, ``status=behind`` page 156 and
    totals 358, ``latest_minor`` page (499,930 rows) 84. After review 2 (same
    graph): first page 26, ``status=behind`` summary page 567 (454 with the
    display fields read by node id, which review 2 L3 removed), end-of-export
    size check 11. 12,000 versions: page 6 ms (live 37), summary 3 (live 55),
    totals 0.5 (live 48). Bounds in
    ``tests/test_dependency_freshness_precomputed.py``; design §15.7.

    Args:
        execute_query: ``FalkorDBService.execute_query`` (result-cap checked).
        internal_label: The configured internal label (a safe identifier).
        max_age_seconds: Use precomputed rows at most this old; 0 never.
        now: Wall clock for the age check (tests).
    """

    def __init__(
        self,
        execute_query: QueryFn,
        internal_label: str,
        max_age_seconds: int,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._execute = execute_query
        self._label = internal_label
        self._max_age = max_age_seconds
        self._now = now
        self._live = FreshnessReader(execute_query, internal_label)
        self._state: tuple[str, _Generation | None, FreshnessSource] | None = None

    def _resolve(self, query: FreshnessQuery) -> tuple[_Generation | None, FreshnessSource]:
        """Read the marker once per request (per staleness cut-off)."""
        cutoff = query.stale_before()
        if self._state is not None and self._state[0] == cutoff:
            return self._state[1], self._state[2]
        gen, source = self._read_marker(cutoff)
        self._state = (cutoff, gen, source)
        return gen, source

    def _read_marker(self, cutoff: str) -> tuple[_Generation | None, FreshnessSource]:
        if self._max_age <= 0:
            return None, FreshnessSource("live", reason="disabled")
        try:
            result = self._execute(
                stored.META_QUERY, {"key": stored.META_KEY, "stale_before": cutoff}
            )
        except Exception:  # pylint: disable=broad-exception-caught
            # A marker that cannot be read must not break the report: the
            # live query is always correct, only slower.
            logger.exception("Could not read the freshness-rows marker")
            return None, FreshnessSource("live", reason="unreadable")
        row = result[0] if result else None
        if not row or row[0] is None:
            return None, FreshnessSource("live", reason="not_built")
        slot, generation, computed_at, label, consistent, *totals = row
        # The marker is graph data. The slot names labels in query text:
        # accept only the two constants. The generation is a parameter, but
        # an out-of-range value would only ever match nothing.
        if slot not in stored.SLOTS or not _valid_generation(generation):
            return None, FreshnessSource("live", reason="not_built")
        if label != self._label:
            return None, FreshnessSource("live", reason="label_mismatch")
        shown = computed_at if isinstance(computed_at, str) else None
        built = _parse_utc(computed_at)
        if built is None or (self._now() - built).total_seconds() > self._max_age:
            return None, FreshnessSource("live", reason="too_old", computed_at=shown)
        present = self._execute(stored_generation_present_query(slot), {"gen": generation})
        if not present:
            # A marker whose slot holds nothing of its generation (cleared by
            # hand, or a bug) must not serve an empty report.
            return None, FreshnessSource("live", reason="empty", computed_at=shown)
        by_variant = {
            variant: _valid_totals(value)
            for variant, value in zip(("L", "LA", "M", "MA"), totals, strict=True)
        }
        gen = _Generation(slot, generation, str(computed_at), consistent is True, by_variant)
        return gen, FreshnessSource("precomputed", str(computed_at), generation)

    def source(self, query: FreshnessQuery) -> FreshnessSource:
        """Where this request's rows come from."""
        gen, source = self._resolve(query)
        if gen is not None and self._stored_order(gen, query):
            return FreshnessSource(source.source, source.computed_at, source.generation, None, True)
        return source

    @staticmethod
    def _variant(query: FreshnessQuery) -> str:
        return stored.VARIANTS[(query.version_scope, query.application_only)]

    @staticmethod
    def _stored_order(gen: _Generation, query: FreshnessQuery) -> bool:
        # The stored order, summary and totals were computed without filters
        # and with the statuses as of the build.
        return (
            gen.consistent
            and query.status is None
            and query.gap is None
            and query.library_glob is None
        )

    def _params(self, query: FreshnessQuery, gen: _Generation) -> dict[str, Any]:
        return query.params(self._label) | {"gen": gen.generation}

    def rows(self, query: FreshnessQuery, offset: int, limit: int) -> list[dict[str, Any]]:
        """One page of rows, furthest behind first."""
        gen, _ = self._resolve(query)
        if gen is None:
            return self._live.rows(query, offset, limit)
        variant = self._variant(query)
        label = stored.row_label(gen.slot, variant)
        params = self._params(query, gen) | {"offset": int(offset), "limit": int(limit)}
        if self._stored_order(gen, query):
            text = stored_row_position_query(label, stored.pos_property(variant))
        else:
            text = stored_row_page_query(label)
        return [map_row(r, query.now) for r in self._execute(text, params)]

    def count_rows(self, query: FreshnessQuery) -> int:
        """Rows after the filters."""
        gen, _ = self._resolve(query)
        if gen is None:
            return self._live.count_rows(query)
        if self._stored_order(gen, query):
            return self.totals(query)["rows"]
        label = stored.row_label(gen.slot, self._variant(query))
        result = self._execute(stored_row_count_query(label), self._params(query, gen))
        return int(result[0][0] or 0) if result else 0

    def iter_row_pages(
        self, query: FreshnessQuery, chunk: int = EXPORT_CHUNK
    ) -> Iterator[list[dict[str, Any]]]:
        """Every row in keyset pages of ``chunk`` on (consumer id, library id)."""
        gen, _ = self._resolve(query)
        if gen is None:
            yield from self._live.iter_row_pages(query, chunk)
            return
        variant = self._variant(query)
        label = stored.row_label(gen.slot, variant)
        expected = self._expected(gen, variant, "rows", label)
        after_c, after_l = -1, -1
        while True:
            params = self._params(query, gen) | {
                "after_c": after_c,
                "after_l": after_l,
                "limit": int(chunk),
            }
            result = self._execute(stored_row_keyset_query(label), params)
            page = [map_row(r, query.now) for r in result]
            if len(page) < chunk:
                # The end of the stream, or the slot was cleared under a slow
                # export: tell them apart before ending the document.
                self._check_unchanged(gen, label, expected)
            if not page:
                return
            yield page
            if len(page) < chunk:
                return
            after_c, after_l = page[-1]["consumer_id"], page[-1]["library_id"]

    def summary(self, query: FreshnessQuery, offset: int, limit: int) -> list[dict[str, Any]]:
        """One page of the per-library summary, most consumers behind first."""
        gen, _ = self._resolve(query)
        if gen is None:
            return self._live.summary(query, offset, limit)
        variant = self._variant(query)
        params = self._params(query, gen) | {"offset": int(offset), "limit": int(limit)}
        if self._stored_order(gen, query):
            text = summary_position_query(stored.summary_label(gen.slot, variant))
        else:
            text = stored_summary_page_query(stored.row_label(gen.slot, variant))
        return [map_summary_row(r) for r in self._execute(text, params)]

    def iter_summary_pages(
        self, query: FreshnessQuery, chunk: int = EXPORT_CHUNK
    ) -> Iterator[list[dict[str, Any]]]:
        """Every summary row in keyset pages of ``chunk`` on ``library_key``."""
        gen, _ = self._resolve(query)
        if gen is None:
            yield from self._live.iter_summary_pages(query, chunk)
            return
        variant = self._variant(query)
        if self._stored_order(gen, query):
            label = stored.summary_label(gen.slot, variant)
            expected = self._expected(gen, variant, "libraries", label)
            text = summary_stored_keyset_query(label)
        else:
            label = stored.row_label(gen.slot, variant)
            expected = self._expected(gen, variant, "rows", label)
            text = stored_summary_keyset_query(label)
        after_key = ""
        while True:
            params = self._params(query, gen) | {"after_key": after_key, "limit": int(chunk)}
            page = [map_summary_row(r) for r in self._execute(text, params)]
            if len(page) < chunk:
                self._check_unchanged(gen, label, expected)
            if not page:
                return
            yield page
            if len(page) < chunk:
                return
            after_key = page[-1]["library_key"]

    def _count(self, gen: _Generation, label: str) -> int:
        result = self._execute(stored_generation_count_query(label), {"gen": gen.generation})
        return int(result[0][0] or 0) if result else 0

    def _expected(self, gen: _Generation, variant: str, key: str, label: str) -> int:
        """How many ``label`` nodes the generation has (``key`` of its totals).

        From the marker's totals, written in the flip after the writer
        checked that the slot holds them all; counted now when those totals
        are unusable.
        """
        totals = gen.totals.get(variant)
        if totals is not None:
            return totals[_TOTAL_KEYS.index(key)]
        return self._count(gen, label)

    def _check_unchanged(self, gen: _Generation, label: str, expected: int) -> None:
        """Raise if the generation lost ``label`` nodes while an export read it.

        A streaming export is not bounded by the API's request timeout, so it
        can outlive the writer's grace period and lose its slot (review 2,
        M2). Ending the document early would look complete; this fails it.
        """
        if self._count(gen, label) != expected:
            logger.error(
                "Freshness export lost its precomputed generation %s mid-stream",
                gen.generation,
            )
            raise FreshnessRowsChanged("precomputed rows changed during the export")

    def totals(self, query: FreshnessQuery) -> dict[str, int]:
        """Totals over every (consumer, library) pair, plus the row count."""
        gen, _ = self._resolve(query)
        if gen is None:
            return self._live.totals(query)
        variant = self._variant(query)
        stored_totals = gen.totals.get(variant)
        if self._stored_order(gen, query) and stored_totals is not None:
            row: list[Any] = stored_totals
        else:
            label = stored.row_label(gen.slot, variant)
            result = self._execute(stored_totals_query(label), self._params(query, gen))
            row = result[0] if result else [0] * len(_TOTAL_KEYS)
        return {key: int(value or 0) for key, value in zip(_TOTAL_KEYS, row, strict=True)}


def _valid_generation(value: Any) -> bool:
    return (
        isinstance(value, int) and not isinstance(value, bool) and 0 < value < stored.MAX_GENERATION
    )


def _valid_totals(value: Any) -> list[int] | None:
    """The marker's totals for one variant, or ``None`` when they are unusable.

    Graph data: anything but a list of :data:`_TOTAL_KEYS` non-negative
    integers (floats from ``sum()`` included) means "recompute from the rows".
    """
    if not isinstance(value, list) or len(value) != len(_TOTAL_KEYS):
        return None
    out: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int | float):
            return None
        if item != item or item < 0 or item >= stored.MAX_GENERATION or item != int(item):
            return None
        out.append(int(item))
    return out


def _parse_utc(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=UTC)
