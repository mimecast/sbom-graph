"""Precomputed rows of the dependency-freshness report (latest scopes).

Design: ``docs/design/dependency-freshness-upstream.md`` §15 (revision 4). The
report's live query (``sbom_graph_api.services.dependency_freshness``)
aggregates every consumer edge on every request: about 0.5 s a page and 1 s
for the totals at 100,000 versions. This module writes the same rows once per
run, so a request reads stored rows instead:

* one ``FreshnessRow`` node per report row of any of the four variants
  (``latest`` / ``latest_minor`` x any consumer / applications only), carrying
  the fields the report filters, sorts and shows, plus the status and order
  position as of the build;
* one ``FreshnessSummary`` node per (variant, library) with the summary counts
  and its position in the summary order;
* the totals of each variant, and the state of the build, on
  ``(:GraphMeta {key: 'freshness_rows'})``.

Readers never see a half-written table. Rows live in one of two slots, ``A``
and ``B``, each with its own labels. A run clears and fills the slot that is
*not* current, then flips ``GraphMeta.slot`` in one write; readers read the
slot (and generation) the marker named when their request started. A run
never deletes the current slot's rows (the delete query re-checks the marker),
and it does not clear the other slot until :data:`GRACE_SECONDS` after the
last flip, so a request that began before a flip finishes on the old rows.

Everything that depends on the request clock stays correct: rows store
``upstream_checked_at``, and the reader recomputes ``stale`` (and so the
status, the filters, the order and the summary) at request time. The stored
order, summary and totals are used only when no row has changed staleness
since the build (:data:`META_QUERY`'s ``consistent``) and no
status, gap or library filter is set; otherwise the reader aggregates the
variant's stored rows itself, which is still several times cheaper than the
live query. ``days_behind`` is always computed at read time, from
``upstream_outdated_since``.

The stored rows contain only values already on the graph's nodes. The
``not_listed`` rule holds in stored data too: no upstream version is stored
for a version that is not listed upstream, or whose lookup did not succeed
(threat model T8, design §6). This module makes no outbound calls.

Query texts are built from code constants only (labels, the configured
internal label, which the callers check as a safe identifier); every value is
a parameter (AGENTS.md rule 9).
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

logger = logging.getLogger(__name__)

#: ``run_query(query, params) -> rows``; each row is a dict keyed by column alias.
RunQuery = Callable[[str, dict[str, Any]], list[dict[str, Any]]]

#: Every stored row carries this label (and its slot's labels).
ROW_LABEL = "FreshnessRow"
#: Every stored summary node carries this label (and its slot's labels).
SUMMARY_LABEL = "FreshnessSummary"
#: ``GraphMeta.key`` of the marker.
META_KEY = "freshness_rows"
#: The two slots. ``GraphMeta.slot`` is graph data: callers accept only these.
SLOTS = ("A", "B")

#: ``(version_scope, application_only)`` -> variant code. A row carries the
#: label of every variant whose report contains it.
VARIANTS: dict[tuple[str, bool], str] = {
    ("latest", False): "L",
    ("latest", True): "LA",
    ("latest_minor", False): "M",
    ("latest_minor", True): "MA",
}

#: Seconds after a flip before the previous slot may be cleared. Above the
#: API's gunicorn timeout (300 s), which bounds an ordinary page request. It
#: does not bound a streaming export (the gthread worker does not apply the
#: timeout to a request in progress), so an export that outlives it can lose
#: its slot: the reader detects that at the end of the stream and fails the
#: export instead of ending it early (design §15.4).
GRACE_SECONDS = 330

#: Generation numbers are kept below this (exact as a float in any client).
MAX_GENERATION = 2**53

#: Consumer project names per build batch.
DEFAULT_NAME_BATCH = 100
#: Nodes per delete batch.
DELETE_BATCH = 10000
#: Names per page of the consumer-name read (below the 10,000-row cap).
NAME_PAGE = 5000

#: Order of the summary keys in ``GraphMeta.totals_<variant>``.
TOTAL_KEYS = (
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

#: ``upstream_status`` values other than ``ok`` that are reported by name
#: (the enrichment task's contract; anything else is ``other``).
KNOWN_BAD_STATUSES = ["not_found", "no_default", "unsupported", "invalid"]

#: Stale after this many TTLs (design §4.5, status rule 1).
STALE_TTL_MULTIPLE = 3

_SAFE_LABEL = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


def _checked_slot(slot: str) -> str:
    if slot not in SLOTS:
        raise ValueError("slot must be A or B")
    return slot


def _checked_variant(variant: str) -> str:
    if variant not in VARIANTS.values():
        raise ValueError("unknown freshness variant")
    return variant


def checked_label(label: str) -> str:
    """Return ``label`` if it is a safe Cypher identifier, else raise ValueError."""
    if not _SAFE_LABEL.match(label):
        raise ValueError("internal label must be a plain identifier")
    return label


def slot_label(slot: str) -> str:
    """Label on every node (rows and summaries) of ``slot``."""
    return f"FreshnessSlot{_checked_slot(slot)}"


def row_label(slot: str, variant: str) -> str:
    """Label on the rows of ``slot`` that belong to ``variant``'s report."""
    return f"FreshnessRow{_checked_slot(slot)}{_checked_variant(variant)}"


def summary_label(slot: str, variant: str) -> str:
    """Label on the summary nodes of ``slot`` for ``variant``."""
    return f"FreshnessSummary{_checked_slot(slot)}{_checked_variant(variant)}"


def pos_property(variant: str) -> str:
    """Row property holding the row's position in ``variant``'s report order."""
    return f"pos_{_checked_variant(variant).lower()}"


def totals_property(variant: str) -> str:
    """``GraphMeta`` property holding ``variant``'s totals (:data:`TOTAL_KEYS`)."""
    return f"totals_{_checked_variant(variant).lower()}"


# ---------------------------------------------------------------------------
# Shared Cypher fragments: the live report query and the stored rows use the
# same text, so the status precedence cannot drift between them.
# ---------------------------------------------------------------------------


def reason_case(status: str, checked_at: str, relation: str) -> str:
    """Why a row is ``unknown`` (or null), design §4.5 status rule 1.

    The arguments are Cypher expressions (code constants) for the stored
    ``upstream_status``, ``upstream_checked_at`` and ``upstream_relation``.
    Reads ``$known_bad`` and ``$stale_before``. A check time that does not
    compare with ``$stale_before`` (not a string) is stale: fail closed.
    """
    return f"""CASE
           WHEN {status} IS NULL OR {checked_at} IS NULL THEN 'not_checked'
           WHEN {status} <> 'ok' THEN
             CASE WHEN {status} IN $known_bad THEN {status} ELSE 'other' END
           WHEN NOT coalesce({checked_at} >= $stale_before, false) THEN 'stale'
           WHEN {relation} = 'not_listed' THEN 'not_listed'
           WHEN {relation} IN ['equal', 'behind', 'ahead'] THEN null
           ELSE 'unknown'
         END"""


def status_case(reason: str, package_deprecated: str, relation: str) -> str:
    """The row status from its unknown reason, design §4.5 rules 2 to 5."""
    return f"""CASE
           WHEN {reason} IS NOT NULL THEN 'unknown'
           WHEN {package_deprecated} = true THEN 'deprecated'
           WHEN {relation} = 'equal' THEN 'on_latest'
           WHEN {relation} = 'ahead' THEN 'ahead'
           ELSE 'behind'
         END"""


#: Status rank for "furthest behind first": behind, deprecated, unknown, on
#: latest, ahead. Reads the variable ``status``.
STATUS_RANK_CYPHER = (
    "CASE status WHEN 'behind' THEN 0 WHEN 'deprecated' THEN 1 WHEN 'unknown' THEN 2"
    " WHEN 'on_latest' THEN 3 ELSE 4 END"
)


def gap_rank_cypher(gap: str) -> str:
    """Gap rank of a behind row (9 when not behind). Reads ``status``."""
    return (
        f"CASE WHEN status <> 'behind' THEN 9 ELSE CASE {gap} WHEN 'major' THEN 0"
        " WHEN 'minor' THEN 1 WHEN 'patch' THEN 2 WHEN 'prerelease' THEN 3"
        " ELSE 4 END END"
    )


def rb_key_cypher(releases_behind: str) -> str:
    """Releases behind as a sort key, -1 when not behind. Reads ``status``."""
    return f"CASE WHEN status = 'behind' THEN coalesce(toInteger({releases_behind}), 0) ELSE -1 END"


def od_key_cypher(outdated_since: str) -> str:
    """Outdated-since as a sort key, ``'9999'`` when not behind."""
    return (
        f"CASE WHEN status = 'behind' THEN coalesce(toString({outdated_since}), '9999')"
        " ELSE '9999' END"
    )


def lib_key_cypher(var: str) -> str:
    """Library identity of node ``var`` (design §4.5); reads ``$internal_label``.

    Internal libraries by group and name; external ones by ``upstream_key``
    (``unkeyed:`` plus group and name until the key is backfilled).
    """
    return (
        f"CASE WHEN $internal_label IN labels({var})"
        f" THEN 'internal:' + coalesce({var}.project_group, '') + ':'"
        f" + coalesce({var}.project_name, '')"
        f" WHEN {var}.upstream_key IS NOT NULL THEN toString({var}.upstream_key)"
        f" ELSE 'unkeyed:' + coalesce({var}.project_group, '') + ':'"
        f" + coalesce({var}.project_name, '') END"
    )


def pairs_cypher(cid: str, lid: str, lib_key: str, *, carry: str | None = None) -> str:
    """One (consumer, library) pair at its lowest version (design §4.5).

    Reads ``status_rank``, ``gap_rank`` and ``rb_key``; leaves ``cid``,
    ``lib_key``, ``row_count``, ``rep`` (lowest library node id), ``sr``
    (status rank) and ``gr`` (gap rank) in scope.

    ``carry`` (stored rows only) is a list expression that starts with the
    library id; ``repd``, its minimum, is then also left in scope. Lists
    compare element by element, so ``repd`` is the carried list of the row
    whose library id is ``rep``.
    """
    carried = f", {carry} AS carry" if carry else ""
    agg = ", min(carry) AS repd" if carry else ""
    keep = ", repd" if carry else ""
    return f"""
    WITH {cid} AS cid, {lid} AS lid, {lib_key} AS lib_key{carried},
         status_rank * 10000000 + gap_rank * 1000000
           + (999999 - CASE WHEN rb_key > 999999 THEN 999999
                            WHEN rb_key < 0 THEN 0 ELSE rb_key END) AS rank_key
    WITH cid, lib_key, count(*) AS row_count, min(rank_key) AS worst, min(lid) AS rep{agg}
    WITH cid, lib_key, row_count, rep{keep},
         toInteger(worst / 10000000) AS sr, toInteger(worst / 1000000) % 10 AS gr
    """


#: The summary's display fields, carried from the stored row of the
#: representative library (lowest library id): library id, consumer id, group,
#: name, shown latest (only from a listed ``ok`` row, as the live summary
#: shows it), source and the internal flag. Read from the row, never from the
#: node by id: node ids are reused after a delete (``merge_duplicate_versions``),
#: so the node with that id may be another library by now (review 2, L3).
#:
#: Rows of one library id can differ when the node changed during the build,
#: and the choice must not depend on read order (review 3). (library id,
#: consumer id) is unique among a variant's rows, so the lowest consumer id
#: wins. Every display field is wrapped in a list (``[]`` for null, read back
#: with ``head()``): FalkorDB v4.24.1's ``min()`` over lists that contain a
#: null anywhere does not follow the earlier elements (measured 2026-12-30:
#: ``min([[10,1,'a'],[10,2,null]])`` is ``[10,2,null]``), and a list without
#: nulls compares element by element.
def _wrapped(expr: str) -> str:
    return f"CASE WHEN {expr} IS NULL THEN [] ELSE [{expr}] END"


STORED_DISPLAY = (
    "[r.lid, r.cid, "
    + ", ".join(
        _wrapped(e)
        for e in (
            "r.l_group",
            "r.l_name",
            (
                "CASE WHEN r.up_status = 'ok'"
                " AND r.up_relation IN ['equal', 'behind', 'ahead'] THEN r.up_latest END"
            ),
            "r.up_source",
            "r.lib_internal",
        )
    )
    + "]"
)


#: Category counts over pairs (reads ``sr`` and ``gr``).
CATEGORY_SUMS = """
         sum(CASE WHEN sr = 3 THEN 1 ELSE 0 END) AS on_latest,
         sum(CASE WHEN sr = 0 AND gr = 0 THEN 1 ELSE 0 END) AS behind_major,
         sum(CASE WHEN sr = 0 AND gr = 1 THEN 1 ELSE 0 END) AS behind_minor,
         sum(CASE WHEN sr = 0 AND gr = 2 THEN 1 ELSE 0 END) AS behind_patch,
         sum(CASE WHEN sr = 0 AND gr > 2 THEN 1 ELSE 0 END) AS behind_other,
         sum(CASE WHEN sr = 4 THEN 1 ELSE 0 END) AS ahead,
         sum(CASE WHEN sr = 1 THEN 1 ELSE 0 END) AS deprecated,
         sum(CASE WHEN sr = 2 THEN 1 ELSE 0 END) AS unknown
"""

#: Summary counts, in the order the summary rows return them.
SUMMARY_COUNTS = (
    "consumers, on_latest, behind_major, behind_minor, behind_patch, behind_other,"
    " ahead, deprecated, unknown"
)

#: The stored-row expressions (``r`` is a ``FreshnessRow``).
ROW_FIELDS = {
    "status": "r.up_status",
    "checked_at": "r.up_checked_at",
    "relation": "r.up_relation",
    "package_deprecated": "r.up_pkgdep",
    "gap": "r.up_gap",
    "releases_behind": "r.up_rb",
    "outdated_since": "r.up_od",
}


def stored_status_pipeline(var: str = "r") -> str:
    """``WITH`` clauses that compute ``unknown_reason``, ``status`` and the
    rank keys of stored rows ``var`` at request time (reads ``$stale_before``).

    Leaves ``var``, ``unknown_reason``, ``status``, ``status_rank``,
    ``gap_rank``, ``rb_key`` and ``od_key`` in scope.
    """
    if var != "r":
        raise ValueError("stored rows are bound to r")
    f = ROW_FIELDS
    return f"""
    WITH r, {reason_case(f["status"], f["checked_at"], f["relation"])} AS unknown_reason
    WITH r, unknown_reason,
         {status_case("unknown_reason", f["package_deprecated"], f["relation"])} AS status
    WITH r, unknown_reason, status,
         {STATUS_RANK_CYPHER} AS status_rank,
         {gap_rank_cypher(f["gap"])} AS gap_rank,
         {rb_key_cypher(f["releases_behind"])} AS rb_key,
         {od_key_cypher(f["outdated_since"])} AS od_key
    """


# ---------------------------------------------------------------------------
# Writer queries
# ---------------------------------------------------------------------------

#: The marker, read at the start of a run.
WRITER_META_QUERY = """
    OPTIONAL MATCH (m:GraphMeta {key: $key})
    RETURN m.slot AS slot, m.generation AS generation, m.flipped_at AS flipped_at,
           m.next_generation AS next_generation
"""

#: A new, unique generation number for this run, above both the last
#: allocated and the current generation. Allocated before the run deletes
#: anything, so a run deletes only older generations' rows. Values that are
#: not integers (graph data) count as 0; the caller checks the result's range.
ALLOCATE_QUERY = """
    MERGE (m:GraphMeta {key: $key})
    WITH m, coalesce(toInteger(m.next_generation), 0) AS n,
         coalesce(toInteger(m.generation), 0) AS g
    SET m.next_generation = CASE WHEN n > g THEN n ELSE g END + 1
    RETURN m.next_generation AS generation
"""


def delete_slot_query(slot: str) -> str:
    """Delete up to ``$limit`` nodes of ``slot`` older than generation ``$gen``.

    Never the current slot's: the marker is re-read in the same query, so a
    run whose view of the marker is out of date (an expired lock, D12) still
    cannot delete the rows readers are using. Never a newer run's: only
    generations below this run's own (allocated before the delete) go. The
    check is on a collected list: FalkorDB v4.24.1 drops a ``WITH m WHERE
    ...`` filter on a variable of an ``OPTIONAL MATCH`` that is the query's
    first clause (measured 2026-12-30), which deleted the current slot.
    """
    return f"""
    OPTIONAL MATCH (m:GraphMeta {{key: $key}})
    WITH collect(coalesce(m.slot, '')) AS current
    WHERE NOT $slot IN current
    MATCH (n:{slot_label(slot)})
    WHERE NOT coalesce(n.gen >= $gen, false)
    WITH n LIMIT $limit
    DELETE n
    RETURN count(n) AS deleted
    """


def consumer_names_query(internal_label: str) -> str:
    """One page of distinct non-empty string consumer project names.

    ``$after`` is null for the first page, then the last name of the page
    before. The empty name and names that are not strings are built by a
    batch of their own (:func:`build_query` ``names="other"``), as are
    missing names (``names="null"``): FalkorDB v4.24.1 finds no node for
    ``project_name IN ['']`` or ``= ''`` through the string index (measured
    2026-12-30, design §15.10 defect 3), so the empty name cannot go in an
    ``IN $names`` batch.

    The comparisons are on the projected value, never on the indexed
    property: FalkorDB v4.24.1's range scan of a string index with an upper
    bound returns values above it (measured 2026-12-30: ``project_name >=
    'app-0' AND project_name <= 'app-1087'`` matched ``'app-1999'``), so
    batches select names with ``IN`` rather than by range.
    """
    label = checked_label(internal_label)
    return f"""
    MATCH (c:Version:{label})
    WHERE c.project_name IS NOT NULL
      AND (coalesce(c.is_latest, true) OR coalesce(c.is_latest_minor, true))
    WITH DISTINCT c.project_name AS name
    WHERE coalesce(name > '', false) AND ($after IS NULL OR name > $after)
    RETURN name ORDER BY name LIMIT $limit
    """


#: The consumer selections of :func:`build_query`.
_NAME_SELECTIONS = {
    "names": "c.project_name IN $names",
    "null": "c.project_name IS NULL",
    # The empty name, or not a string (an integer, a list): never in a name
    # page. Not an indexable predicate, so the label scan finds ''.
    "other": "c.project_name IS NOT NULL AND NOT coalesce(c.project_name > '', false)",
}


def build_query(internal_label: str, slot: str, *, names: str = "names") -> str:
    """Write the rows of one batch of consumer projects into ``slot``.

    The consumer side is the live query's (``dependency_freshness._core``):
    internal ``Version`` nodes grouped by (group, name, version), one
    ``DEPENDENCY_VERSION`` hop, the consumer's own project excluded, the
    dependency side deduplicated on (group, name, version, purl type) with the
    lowest node id as representative. Which consumer nodes a group contains
    depends on the variant (the scope flags and the ``Application`` label), so
    the representative ids are computed per variant (``c1``/``l1`` for
    ``L``, ``c2``/``l2`` for ``LA``, ``c4``/``l4`` for ``M``, ``c8``/``l8``
    for ``MA``); a row is one distinct (consumer id, library id) and carries
    the label of every variant that produces it.

    Batches select whole project names, so a (group, name, version) group is
    never split across batches. ``names`` is ``"names"`` (the names in
    ``$names``), ``"null"`` (consumers without a project name) or
    ``"other"`` (the empty project name, and names that are not strings).

    Stored values: only what the graph's nodes already hold. The upstream
    latest version (and its date) is stored only for a listed version whose
    lookup succeeded. Booleans are stored only when true. ``status_w`` and
    ``reason_w`` are the status as of ``$stale_before`` (the build's clock);
    readers recompute them when the staleness of any row has changed.
    """
    label = checked_label(internal_label)
    selection = _NAME_SELECTIONS[names]
    lbl = {v: row_label(slot, v) for v in VARIANTS.values()}
    up = {
        "status": "d.upstream_status",
        "checked_at": "d.upstream_checked_at",
        "relation": "d.upstream_relation",
    }
    return f"""
    MATCH (c:Version:{label})
    WHERE {selection}
    WITH c, coalesce(c.is_latest, true) AS il, coalesce(c.is_latest_minor, true) AS im,
         c:Application AS ap
    WHERE il OR im
    WITH coalesce(c.project_group, '') AS cg, c.project_name AS cn, c.name AS cv,
         collect(c) AS cs,
         min(CASE WHEN il THEN id(c) END) AS c1,
         min(CASE WHEN il AND ap THEN id(c) END) AS c2,
         min(CASE WHEN im THEN id(c) END) AS c4,
         min(CASE WHEN im AND ap THEN id(c) END) AS c8
    UNWIND cs AS c
    WITH cg, cn, cv, c1, c2, c4, c8, c,
         coalesce(c.is_latest, true) AS il, coalesce(c.is_latest_minor, true) AS im,
         c:Application AS ap
    MATCH (c)-[:DEPENDENCY_VERSION]->(d:Version)
    WHERE NOT (coalesce(d.project_group, '') = cg AND d.project_name = cn)
    WITH cg, cn, cv, c1, c2, c4, c8,
         coalesce(d.project_group, '') AS lg, d.project_name AS ln, d.name AS lv,
         toLower(split(coalesce(d.package_url, ''), '/')[0]) AS lt,
         min(CASE WHEN il THEN id(d) END) AS l1,
         min(CASE WHEN il AND ap THEN id(d) END) AS l2,
         min(CASE WHEN im THEN id(d) END) AS l4,
         min(CASE WHEN im AND ap THEN id(d) END) AS l8
    UNWIND [[c1, l1, 1], [c2, l2, 2], [c4, l4, 4], [c8, l8, 8]] AS t
    WITH t WHERE t[0] IS NOT NULL AND t[1] IS NOT NULL
    WITH t[0] AS cid, t[1] AS lid, collect(t[2]) AS bits
    MATCH (c:Version) WHERE id(c) = cid
    MATCH (d:Version) WHERE id(d) = lid
    WITH cid, lid, bits, c, d, {lib_key_cypher("d")} AS lib_key
    OPTIONAL MATCH (c)-[:DEPENDENCY_VERSION]->(o:Version)
    WHERE o.name <> d.name AND {lib_key_cypher("o")} = lib_key
    WITH cid, lid, bits, c, d, lib_key, count(o) > 0 AS multiple_versions
    OPTIONAL MATCH (c)-[:PRODUCED_BY_SBOM]->(s:SBOMRecord)
    WHERE c.package_url IS NOT NULL AND s.root_purl = c.package_url
    WITH cid, lid, bits, c, d, lib_key, multiple_versions, count(s) AS root_records,
         sum(CASE WHEN s IS NOT NULL AND s.has_dependency_graph = true THEN 0 ELSE 1 END)
           AS approximate_records
    WITH cid, lid, bits, c, d, lib_key, multiple_versions,
         root_records = 0 OR approximate_records > 0 AS direct_approximate,
         d.upstream_status = 'ok' AND coalesce(d.upstream_relation, '') <> 'not_listed'
           AS listed,
         {reason_case(up["status"], up["checked_at"], up["relation"])} AS reason_w
    CREATE (r:{ROW_LABEL}:{slot_label(slot)} {{
        gen: $gen, cid: cid, lid: lid,
        c_group: c.project_group, c_name: c.project_name, c_version: c.name,
        c_purl: c.package_url,
        l_group: d.project_group, l_name: d.project_name, l_version: d.name,
        l_purl: d.package_url, lib_key: lib_key,
        lib_internal: CASE WHEN $internal_label IN labels(d) THEN true END,
        multiple_versions: CASE WHEN multiple_versions THEN true END,
        direct_approximate: CASE WHEN direct_approximate THEN true END,
        up_status: d.upstream_status, up_relation: d.upstream_relation,
        up_checked_at: d.upstream_checked_at,
        up_latest: CASE WHEN listed THEN d.upstream_latest_version END,
        up_latest_published_at:
          CASE WHEN listed THEN d.upstream_latest_published_at END,
        up_gap: d.upstream_gap, up_rb: d.upstream_releases_behind,
        up_od: d.upstream_outdated_since,
        up_variant: CASE WHEN d.upstream_variant = true THEN true END,
        up_dep: CASE WHEN d.upstream_deprecated = true THEN true END,
        up_pkgdep: CASE WHEN d.upstream_package_deprecated = true THEN true END,
        up_source: d.upstream_source,
        up_order_approx: CASE WHEN d.upstream_order_approximate = true THEN true END,
        up_key: d.upstream_key,
        reason_w: reason_w,
        status_w: {status_case("reason_w", "d.upstream_package_deprecated", "d.upstream_relation")}
    }})
    FOREACH (_ IN CASE WHEN 1 IN bits THEN [1] ELSE [] END | SET r:{lbl["L"]})
    FOREACH (_ IN CASE WHEN 2 IN bits THEN [1] ELSE [] END | SET r:{lbl["LA"]})
    FOREACH (_ IN CASE WHEN 4 IN bits THEN [1] ELSE [] END | SET r:{lbl["M"]})
    FOREACH (_ IN CASE WHEN 8 IN bits THEN [1] ELSE [] END | SET r:{lbl["MA"]})
    RETURN count(r) AS rows
    """


def _stored_ranks() -> str:
    """Rank keys of stored rows ``r`` from the build-time status ``status_w``."""
    f = ROW_FIELDS
    return f"""
    WITH r, r.status_w AS status
    WITH r, status,
         {STATUS_RANK_CYPHER} AS status_rank,
         {gap_rank_cypher(f["gap"])} AS gap_rank,
         {rb_key_cypher(f["releases_behind"])} AS rb_key,
         {od_key_cypher(f["outdated_since"])} AS od_key
    """


#: The report's row order (furthest behind first), over the rank keys.
ROW_ORDER = (
    "status_rank ASC, gap_rank ASC, rb_key DESC, od_key ASC, r.cid ASC, r.lid ASC"
)


def positions_query(slot: str, variant: str) -> str:
    """Number ``variant``'s rows of ``slot`` in report order (0-based)."""
    return f"""
    MATCH (r:{row_label(slot, variant)}) WHERE r.gen = $gen
    {_stored_ranks()}
    WITH r ORDER BY {ROW_ORDER}
    WITH collect(r) AS rows
    UNWIND range(0, size(rows) - 1) AS i
    WITH rows[i] AS r, i
    SET r.{pos_property(variant)} = i
    RETURN count(r) AS rows
    """


def _stored_pairs(slot: str, variant: str, *, display: bool = False) -> str:
    return (
        f"""
    MATCH (r:{row_label(slot, variant)}) WHERE r.gen = $gen
    """
        + _stored_ranks()
        + pairs_cypher(
            "r.cid", "r.lid", "r.lib_key", carry=STORED_DISPLAY if display else None
        )
    )


def summary_build_query(slot: str, variant: str) -> str:
    """Write ``variant``'s per-library summary of ``slot``, numbered in order.

    Same aggregate as the live summary (pairs at their lowest version, then
    per library, most consumers behind first). The library's display fields
    come from the stored row of its representative (the lowest library id,
    :data:`STORED_DISPLAY`), as the live summary reads them from that node;
    the upstream latest is shown only from a listed ``ok`` row.
    """
    return (
        _stored_pairs(slot, variant, display=True)
        + f"""
    WITH lib_key, min(repd) AS repd, count(*) AS consumers,
    {CATEGORY_SUMS}
    WITH lib_key, repd, {SUMMARY_COUNTS},
         behind_major + behind_minor + behind_patch + behind_other AS behind
    ORDER BY behind DESC, lib_key ASC
    WITH collect([lib_key, repd, consumers, behind, on_latest, behind_major,
                  behind_minor, behind_patch, behind_other, ahead, deprecated,
                  unknown]) AS libs
    UNWIND range(0, size(libs) - 1) AS i
    WITH i, libs[i] AS s
    CREATE (n:{SUMMARY_LABEL}:{slot_label(slot)}:{summary_label(slot, variant)} {{
        gen: $gen, pos: i, lib_key: s[0], rep: s[1][0],
        l_group: head(s[1][2]), l_name: head(s[1][3]), latest: head(s[1][4]),
        source: head(s[1][5]),
        internal: CASE WHEN head(s[1][6]) = true THEN true END,
        consumers: s[2], behind: s[3], on_latest: s[4], behind_major: s[5],
        behind_minor: s[6], behind_patch: s[7], behind_other: s[8], ahead: s[9],
        deprecated: s[10], unknown: s[11]
    }})
    RETURN count(n) AS libraries
    """
    )


def totals_build_query(slot: str, variant: str) -> str:
    """``variant``'s totals of ``slot`` (:data:`TOTAL_KEYS` order)."""
    return (
        _stored_pairs(slot, variant)
        + """
    RETURN sum(row_count) AS rows, count(*) AS pairs, count(DISTINCT cid) AS consumers,
           count(DISTINCT lib_key) AS libraries,
    """
        + CATEGORY_SUMS
    )


def checked_bounds_query(slot: str) -> str:
    """The check times that decide whether the stored statuses still hold.

    Among rows whose staleness depends on the clock (status ``ok`` with a
    check time): ``fresh_min``, the oldest check time of a row that was fresh
    at the build, and ``stale_max``, the newest string check time of a row
    that was stale. While ``fresh_min >= stale_before`` and ``stale_max <
    stale_before`` at request time, every stored status still holds.
    """
    return f"""
    MATCH (r:{slot_label(slot)}:{ROW_LABEL}) WHERE r.gen = $gen
      AND r.up_status = 'ok' AND r.up_checked_at IS NOT NULL
    WITH r, coalesce(r.up_checked_at >= $stale_before, false) AS fresh
    RETURN min(CASE WHEN fresh THEN r.up_checked_at END) AS fresh_min,
           max(CASE WHEN NOT fresh AND coalesce(r.up_checked_at >= '', false)
                    THEN r.up_checked_at END) AS stale_max
    """


def flip_query(slot: str) -> str:
    """The flip: one write, so readers see the old marker or the new one.

    It happens only if, in the same query, ``slot`` still holds every row
    (``$rows``) and every summary node (``$summaries``) this run wrote. FalkorDB
    runs one write query at a time per graph, so no delete can fall between
    this check and the ``SET`` (a separate count query left that gap: review
    2, M1). Never moves to an older generation (two runs after an expired or
    deleted lock). Returns no row when it did not flip. The ``OPTIONAL
    MATCH`` clauses are not the first clause, so the ``WITH ... WHERE``
    filters after them hold (design §15.10, defect 2).
    """
    return f"""
    MATCH (m:GraphMeta {{key: $key}})
    WHERE coalesce(m.generation, 0) < $gen
    OPTIONAL MATCH (r:{slot_label(slot)}:{ROW_LABEL}) WHERE r.gen = $gen
    WITH m, count(r) AS stored_rows
    WHERE stored_rows = $rows
    OPTIONAL MATCH (s:{slot_label(slot)}:{SUMMARY_LABEL}) WHERE s.gen = $gen
    WITH m, count(s) AS stored_summaries
    WHERE stored_summaries = $summaries
    SET m.slot = $slot, m.generation = $gen, m.computed_at = $computed_at,
        m.flipped_at = $flipped_at, m.internal_label = $internal_label,
        m.rows = $rows, m.fresh_min = $fresh_min, m.stale_max = $stale_max,
        m.build_seconds = $build_seconds,
        m.totals_l = $totals_l, m.totals_la = $totals_la,
        m.totals_m = $totals_m, m.totals_ma = $totals_ma
    RETURN m.generation AS generation
    """


#: The reader's view of the marker. ``consistent`` is true while no row's
#: staleness has changed since the build (see :func:`checked_bounds_query`).
META_QUERY = """
    MATCH (m:GraphMeta {key: $key})
    RETURN m.slot AS slot, m.generation AS generation, m.computed_at AS computed_at,
           m.internal_label AS internal_label,
           (m.fresh_min IS NULL OR coalesce(m.fresh_min >= $stale_before, false))
             AND (m.stale_max IS NULL
                  OR NOT coalesce(m.stale_max >= $stale_before, false)) AS consistent,
           m.totals_l AS totals_l, m.totals_la AS totals_la,
           m.totals_m AS totals_m, m.totals_ma AS totals_ma
    LIMIT 1
"""


def stale_before(now: datetime, ttl_seconds: int) -> str:
    """ISO-8601 time before which upstream data is stale (as the API computes it)."""
    return (now - timedelta(seconds=STALE_TTL_MULTIPLE * ttl_seconds)).isoformat()


class BuildAborted(RuntimeError):
    """The run stopped before the flip (budget, bad marker); nothing changed."""


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def _first(rows: list[dict[str, Any]], key: str) -> Any:
    return rows[0].get(key) if rows else None


def _delete_slot(
    run_query: RunQuery, slot: str, gen: int, check: Callable[[], None]
) -> int:
    deleted = 0
    while True:
        check()
        rows = run_query(
            delete_slot_query(slot),
            {"key": META_KEY, "slot": slot, "gen": gen, "limit": DELETE_BATCH},
        )
        count = int(_first(rows, "deleted") or 0)
        deleted += count
        if count < DELETE_BATCH:
            return deleted


def _consumer_names(
    run_query: RunQuery, internal_label: str, check: Callable[[], None]
) -> list[str]:
    names: list[str] = []
    after: str | None = None
    while True:
        check()
        rows = run_query(
            consumer_names_query(internal_label), {"after": after, "limit": NAME_PAGE}
        )
        page = [r["name"] for r in rows if isinstance(r.get("name"), str)]
        names.extend(page)
        if len(rows) < NAME_PAGE or not page:
            return names
        after = page[-1]


def rebuild(
    run_query: RunQuery,
    internal_label: str,
    *,
    ttl_seconds: int,
    run_seconds: float,
    name_batch: int = DEFAULT_NAME_BATCH,
    clock: Callable[[], float] = time.monotonic,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> dict[str, Any]:
    """Build a new generation in the non-current slot and flip to it.

    Args:
        run_query: Executes a write or read query; returns rows as dicts.
        internal_label: The configured internal label (a safe identifier).
        ttl_seconds: ``UPSTREAM_LATEST_TTL``; the build's statuses use it, and
            readers recheck them against their own TTL and clock.
        run_seconds: Wall-time budget. Past it the run stops before the flip;
            the current slot keeps serving and the next run clears the rest.
        name_batch: Consumer project names per build batch.
        clock: Monotonic clock (tests).
        now: UTC wall clock (tests).

    Order matters for readers (design §15.4): allocate the generation, then
    delete only older generations of the non-current slot, write, and flip
    only if the flip query itself still counts every row and summary.

    Cost (2026-12-30, FalkorDB v4.24.1 in Docker, Apple-silicon laptop):
    40-45 s for 499,930 rows (100,000 versions, 500,000 edges): 52 build
    batches of at most 0.6 s, positions 2.4 s, summaries 6.5 s (at most 2.6 s
    for one variant), totals 3.4 s, flip 0.25 s; 1.6 s for 33,174 rows
    (12,000 versions). Reads during the scaled rebuild: median 0.6 ms, p99
    50 ms, max 198 ms. Memory: about 565 bytes of attributes per row, both
    slots kept (design §15.2). Ceiling: a variant of about 5 million rows
    makes the summary build reach 30 s (design §15.7).

    Returns:
        ``{"status": "ok", ...stats}``, ``{"status": "grace"}`` when the last
        flip is younger than :data:`GRACE_SECONDS`, or ``{"status":
        "aborted", "reason": ...}``.
    """
    label = checked_label(internal_label)
    if name_batch < 1:
        raise ValueError("name_batch must be at least 1")
    started = clock()
    computed_at = now()

    def check() -> None:
        if clock() - started > run_seconds:
            raise BuildAborted("budget")

    meta = run_query(WRITER_META_QUERY, {"key": META_KEY})
    current = _first(meta, "slot")
    flipped = _parse_time(_first(meta, "flipped_at"))
    if flipped is not None and (computed_at - flipped).total_seconds() < GRACE_SECONDS:
        return {"status": "grace"}
    target = "B" if current == "A" else "A"
    try:
        gen = _first(run_query(ALLOCATE_QUERY, {"key": META_KEY}), "generation")
        if (
            isinstance(gen, bool)
            or not isinstance(gen, int)
            or not 0 < gen < MAX_GENERATION
        ):
            raise BuildAborted("bad_marker")
        cleared = _delete_slot(run_query, target, gen, check)
        sb = stale_before(computed_at, ttl_seconds)
        params = {
            "gen": gen,
            "internal_label": label,
            "stale_before": sb,
            "known_bad": KNOWN_BAD_STATUSES,
        }
        names = _consumer_names(run_query, label, check)
        written = 0
        for start in range(0, len(names), name_batch):
            check()
            rows = run_query(
                build_query(label, target),
                params | {"names": names[start : start + name_batch]},
            )
            written += int(_first(rows, "rows") or 0)
        for selection in ("null", "other"):
            check()
            rows = run_query(build_query(label, target, names=selection), params)
            written += int(_first(rows, "rows") or 0)
        totals: dict[str, list[int]] = {}
        summaries = 0
        for variant in VARIANTS.values():
            check()
            run_query(positions_query(target, variant), {"gen": gen})
            libraries = run_query(summary_build_query(target, variant), {"gen": gen})
            summaries += int(_first(libraries, "libraries") or 0)
            row = (
                run_query(totals_build_query(target, variant), {"gen": gen}) or [{}]
            )[0]
            totals[variant] = [int(row.get(k) or 0) for k in TOTAL_KEYS]
        bounds = (run_query(checked_bounds_query(target), params) or [{}])[0]
        check()
        flipped_rows = run_query(
            flip_query(target),
            {
                "key": META_KEY,
                "gen": gen,
                "slot": target,
                "computed_at": computed_at.isoformat(),
                "flipped_at": now().isoformat(),
                "internal_label": label,
                "rows": written,
                "summaries": summaries,
                "fresh_min": bounds.get("fresh_min"),
                "stale_max": bounds.get("stale_max"),
                "build_seconds": round(clock() - started, 3),
                **{totals_property(v): totals[v] for v in VARIANTS.values()},
            },
        )
    except BuildAborted as exc:
        logger.warning("Freshness rows not rebuilt this run: %s", exc)
        return {"status": "aborted", "reason": str(exc)}
    if not flipped_rows:
        # Either a newer generation is current, or another run cleared some
        # of this run's rows or summaries (an expired or deleted lock, threat
        # model D12): never flip to a partial table.
        latest = _first(run_query(WRITER_META_QUERY, {"key": META_KEY}), "generation")
        if isinstance(latest, int) and not isinstance(latest, bool) and latest >= gen:
            logger.warning("Freshness rows not flipped: a newer generation is current")
            return {"status": "aborted", "reason": "superseded"}
        logger.warning("Freshness rows not flipped: rows were lost during the build")
        return {"status": "aborted", "reason": "rows_lost"}
    return {
        "status": "ok",
        "slot": target,
        "generation": gen,
        "rows": written,
        "cleared": cleared,
        "seconds": round(clock() - started, 3),
    }
