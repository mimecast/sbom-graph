"""Read-only report of suspected past mis-merges (threat model T29).

Before decision F1 (2026-12-31), ingest left a missing identity field out of
the ``Version`` MERGE pattern. An occurrence without a group, a purl or a
version therefore matched, and was merged into, a node of the same project
that had one: it took that node's identity, and its scan IDs and edges were
added to it. When several nodes matched, all of them were updated. The graph
does not record which SBOM wrote each edge, so these merges cannot be split
back. Re-ingesting the affected SBOMs creates the correct nodes.

This report lists what the graph still shows, so an operator knows what to
re-ingest and which edges to check. It never writes to the graph.

**Pairs.** A pair is a *specific* node and an *under-specified* node of the
same project (``project_name``): every identity field the under-specified node
has is equal on the specific one, and it lacks at least one field that the
specific one has (``missing_fields``). That is the form which merged into the
specific node before F1. Each pair carries its evidence, strongest first:

- ``shared_parent``: a parent version depends on both. Before F1 the
  under-specified form's edges went to every node it matched; after a
  re-ingest the stale edge to the specific node stays (``shared_parent_ids``).
- ``shared_record``: one SBOM record is linked to both.
- ``coexisting``: both nodes exist. Before F1 the under-specified form
  merged into the specific node whenever that node existed; a node made by a
  re-ingest under 2.0.0 also shows up here.

Each pair lists the SBOM records linked to the specific node
(``specific_record_ids``): one of them may have described the
under-specified form. A mis-merge that left neither node behind leaves no
trace, so the report also lists the records to re-ingest.

**Records.** A record without ``has_dependency_graph`` was ingested before
2.0.0, since every 2.0.0 ingest writes it. Such a record is *re-ingested* when
a 2.0.0 record has the same ``document_hash``. The rest are listed in
``records_not_reingested``: their SBOMs went through the old MERGE.

Identity text is compared in its stored form
(:func:`sbom_graph_model.identity_text.coerce_identity`), so a graph not yet
repaired by ``merge_duplicate_versions`` gives the same pairs. A node whose
identity is not text or a number, or has no project name, is counted
``invalid`` and skipped.

Run it with the repair's environment variables
(:mod:`sbom_graph_model.merge_duplicate_versions`)::

    FALKORDB_HOST=... FALKORDB_PASSWORD=... FALKORDB_GRAPH_NAME=acme-corp \\
        python -m sbom_graph_model.report_mismerges > mismerges.json

Benchmark (2026-12-31, FalkorDB v4.24.1 in Docker on a laptop): 100,000
Version nodes with 5,000 pairs and 10,000 SBOM records took 4.9 s, with a
peak of 48 MB of Python memory
(``tests/test_report_mismerges_benchmark_falkordb.py``).
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections import defaultdict
from collections.abc import Iterable
from typing import Any, LiteralString

from .identity_text import IdentityTypeError, coerce_identity
from .log_redaction import install_redaction
from .merge_duplicate_versions import _persistence_from_env
from .persistence import Persistence

logger = logging.getLogger(__name__)

#: The identity fields of a Version, in the order of the page query's columns.
FIELDS: tuple[str, ...] = ("name", "project_name", "project_group", "package_url")
#: The fields an occurrence could lack and still match before F1.
_OPTIONAL = ("name", "project_group", "package_url")
#: Evidence kinds, strongest first.
EVIDENCE: tuple[str, ...] = ("shared_parent", "shared_record", "coexisting")

PAGE_ROWS = 5000
#: Node ids per evidence query.
EVIDENCE_BATCH = 500
DEFAULT_MAX_ITEMS = 1000

_VERSION_PAGE: LiteralString = """
    MATCH (v:Version)
    WHERE id(v) > $after
    RETURN id(v) AS id, v.name AS name, v.project_name AS project_name,
           v.project_group AS project_group, v.package_url AS package_url
    ORDER BY id
    LIMIT $limit
"""

# ``UNWIND ... id(v) = i`` is an id seek; ``id(v) IN $ids`` scans the label
# (FalkorDB v4.24.1, see Persistence._merge_version_group).
_PARENTS: LiteralString = """
    UNWIND $ids AS i
    MATCH (v:Version) WHERE id(v) = i
    MATCH (p:Version)-[:DEPENDENCY_VERSION]->(v)
    RETURN i AS id, collect(DISTINCT id(p)) AS linked
"""

_RECORDS_OF: LiteralString = """
    UNWIND $ids AS i
    MATCH (v:Version) WHERE id(v) = i
    MATCH (v)-[:PRODUCED_BY_SBOM]->(s:SBOMRecord)
    RETURN i AS id, collect(DISTINCT s.record_id) AS linked
"""

_RECORD_PAGE: LiteralString = """
    MATCH (s:SBOMRecord)
    WHERE id(s) > $after
    RETURN id(s) AS id, s.record_id AS record_id, s.ingested_at AS ingested_at,
           s.source AS source, s.document_hash AS document_hash,
           s.has_dependency_graph IS NOT NULL AS current
    ORDER BY id
    LIMIT $limit
"""

Identity = tuple[Any, ...]
Pair = tuple[int, int, tuple[str, ...]]


def _stored(identity: Identity) -> Identity | None:
    """Return the stored form of one raw identity, or ``None`` when invalid."""
    try:
        stored = tuple(coerce_identity(value) for value in identity)
    except IdentityTypeError:
        return None
    if stored[FIELDS.index("project_name")] is None:
        return None
    return stored


def _missing_fields(specific: Identity, under: Identity) -> tuple[str, ...] | None:
    """Return the fields ``under`` lacks, when it is a form of ``specific``.

    ``None`` when the two are not a pair: a field both have differs, ``under``
    has a field that ``specific`` lacks, or ``under`` lacks nothing.
    """
    missing: list[str] = []
    for field in _OPTIONAL:
        index = FIELDS.index(field)
        mine, theirs = specific[index], under[index]
        if theirs is None:
            if mine is not None:
                missing.append(field)
        elif mine != theirs:
            return None
    return tuple(missing) or None


def suspected_pairs(identities: dict[int, Identity]) -> tuple[list[Pair], int]:
    """Find the pairs among Version identities, without the graph.

    Args:
        identities: ``{node id: (name, project_name, project_group,
            package_url)}`` as stored, possibly not normalised.

    Returns:
        ``([(specific id, under-specified id, missing fields)], invalid)``,
        the pairs sorted by ids, and the number of identities skipped as
        invalid.
    """
    by_project: dict[Any, list[tuple[int, Identity]]] = defaultdict(list)
    invalid = 0
    for node_id, raw in identities.items():
        stored = _stored(raw)
        if stored is None:
            invalid += 1
            continue
        by_project[stored[FIELDS.index("project_name")]].append((node_id, stored))

    pairs: list[Pair] = []
    for nodes in by_project.values():
        # Only a node lacking a field can be under-specified, so the cost is
        # those nodes times the size of their project, not the square of it.
        under_nodes = [
            (i, s)
            for i, s in nodes
            if any(s[FIELDS.index(f)] is None for f in _OPTIONAL)
        ]
        for under_id, under in under_nodes:
            for specific_id, specific in nodes:
                if specific_id == under_id:
                    continue
                missing = _missing_fields(specific, under)
                if missing is not None:
                    pairs.append((specific_id, under_id, missing))
    pairs.sort()
    return pairs, invalid


def _pages(persistence: Persistence, query: LiteralString) -> Iterable[dict[str, Any]]:
    """Yield every row of a paged ``id > $after`` query."""
    after = -1
    while True:
        rows = persistence.run_query(
            query, params={"after": after, "limit": PAGE_ROWS}
        ).result_set
        yield from rows
        if len(rows) < PAGE_ROWS:
            return
        after = int(rows[-1]["id"])


def _linked(
    persistence: Persistence, query: LiteralString, ids: list[int]
) -> dict[int, list[Any]]:
    """Return ``{node id: sorted linked values}`` for a batched id query."""
    linked: dict[int, list[Any]] = {}
    for start in range(0, len(ids), EVIDENCE_BATCH):
        batch = ids[start : start + EVIDENCE_BATCH]
        for row in persistence.run_query(query, params={"ids": batch}).result_set:
            linked[int(row["id"])] = sorted(
                (v for v in row["linked"] if v is not None), key=str
            )
    return linked


def _node(node_id: int, identity: Identity) -> dict[str, Any]:
    return {"id": node_id, **dict(zip(FIELDS, identity, strict=True))}


def _records(persistence: Persistence) -> tuple[int, list[dict[str, Any]]]:
    """Return the count of pre-2.0.0 records and those not re-ingested."""
    old: list[dict[str, Any]] = []
    current_hashes: set[Any] = set()
    for row in _pages(persistence, _RECORD_PAGE):
        if row["current"]:
            if row["document_hash"] is not None:
                current_hashes.add(row["document_hash"])
        else:
            old.append(row)
    pending = [
        {
            "record_id": row["record_id"],
            "ingested_at": row["ingested_at"],
            "source": row["source"],
            "document_hash": row["document_hash"],
        }
        for row in old
        if row["document_hash"] is None or row["document_hash"] not in current_hashes
    ]
    pending.sort(key=lambda r: (str(r["ingested_at"]), str(r["record_id"])))
    return len(old), pending


def report_suspected_mismerges(
    persistence: Persistence, *, max_items: int = DEFAULT_MAX_ITEMS
) -> dict[str, Any]:
    """Build the report (module docstring); read-only.

    Args:
        persistence: The graph connection.
        max_items: The most pairs and records to list; the counts are always
            complete.

    Returns:
        ``{"counts": {...}, "pairs": [...], "records_not_reingested": [...],
        "truncated": bool}``. Pairs are sorted by their strongest evidence,
        then by node ids.
    """
    raw = {
        int(row["id"]): tuple(row[f] for f in FIELDS)
        for row in _pages(persistence, _VERSION_PAGE)
    }
    pairs, invalid = suspected_pairs(raw)
    ids = sorted({i for a, b, _ in pairs for i in (a, b)})
    parents = _linked(persistence, _PARENTS, ids)
    records = _linked(persistence, _RECORDS_OF, ids)

    listed: list[dict[str, Any]] = []
    by_evidence = dict.fromkeys(EVIDENCE, 0)
    for specific_id, under_id, missing in pairs:
        shared_parents = sorted(
            set(parents.get(specific_id, ())) & set(parents.get(under_id, ()))
        )
        shared_records = sorted(
            set(records.get(specific_id, ())) & set(records.get(under_id, ())),
            key=str,
        )
        evidence = [
            kind
            for kind, found in zip(
                EVIDENCE, (shared_parents, shared_records, True), strict=True
            )
            if found
        ]
        by_evidence[evidence[0]] += 1
        listed.append(
            {
                "specific": _node(specific_id, _stored(raw[specific_id]) or ()),
                "under_specified": _node(under_id, _stored(raw[under_id]) or ()),
                "missing_fields": list(missing),
                "evidence": evidence,
                "shared_parent_ids": shared_parents,
                "shared_record_ids": shared_records,
                "specific_record_ids": records.get(specific_id, []),
            }
        )
    listed.sort(key=lambda p: EVIDENCE.index(p["evidence"][0]))  # stable: ids kept

    old_count, pending = _records(persistence)
    counts = {
        "versions": len(raw),
        "invalid": invalid,
        "pairs": len(pairs),
        "by_evidence": by_evidence,
        "records_before_2_0": old_count,
        "records_not_reingested": len(pending),
    }
    # Counts only: the identities go to stdout, for the operator.
    logger.info("Suspected mis-merge report: %s", counts)
    return {
        "counts": counts,
        "pairs": listed[:max_items],
        "records_not_reingested": pending[:max_items],
        "truncated": len(listed) > max_items or len(pending) > max_items,
    }


def _positive(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def main(argv: list[str] | None = None) -> int:
    """Print the report as JSON and return the exit code.

    Args:
        argv: Command-line arguments (default: ``sys.argv[1:]``).

    Returns:
        ``0`` when the report was printed (whatever it found), ``1`` when it
        failed (logged with its traceback; stdout then carries a fixed
        message).
    """
    parser = argparse.ArgumentParser(
        prog="python -m sbom_graph_model.report_mismerges",
        description=(
            "List Version nodes that ingest may have mis-merged before 2.0.0, "
            "and the SBOM records not re-ingested since. Read-only."
        ),
    )
    parser.add_argument(
        "--max-items",
        type=_positive,
        default=DEFAULT_MAX_ITEMS,
        help=f"most pairs and records to list (default {DEFAULT_MAX_ITEMS}); "
        "counts are always complete",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    install_redaction()  # AGENTS.md rule 10: before anything can log a secret.

    persistence = _persistence_from_env()
    try:
        report = report_suspected_mismerges(persistence, max_items=args.max_items)
    except Exception:  # pylint: disable=broad-exception-caught
        logger.exception("The suspected mis-merge report failed")
        print(json.dumps({"error": "report failed; see the log"}))
        return 1
    finally:
        persistence.close()
    report["max_items"] = args.max_items
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
