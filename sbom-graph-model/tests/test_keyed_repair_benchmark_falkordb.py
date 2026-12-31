"""Cost of the two one-off repairs, bounded loosely, on a real FalkorDB.

Requirement: root ``AGENTS.md`` "Performance", for decisions F1 and F2
(2026-12-31). ``Persistence.merge_duplicate_versions`` and
``Persistence.merge_duplicate_keyed_nodes`` read every node of their labels
in pages and merge each duplicate group with a few id-seek queries.

Benchmark (2026-12-31, FalkorDB v4.24.1 in Docker on a laptop; 100,000
nodes plus 1,000 padded duplicates, each with one relationship; peak Python
memory by ``tracemalloc``):

=============================  ========  ======  ===========  ===========
repair                         dry run   repair  second run   peak memory
=============================  ========  ======  ===========  ===========
merge_duplicate_versions       3.2 s     6.2 s   3.1 s        54 MB
merge_duplicate_keyed_nodes    1.4 s     4.1 s   1.4 s        23 MB
=============================  ========  ======  ===========  ===========

Before the merge queries found nodes by ``UNWIND ... id(n) = i`` (an id seek)
rather than ``id(n) IN $ids`` (a scan of the label), each repair took about
65 s on the same graphs.

This test runs a fifth of that size (20,000 nodes, 200 duplicates) so the
suite stays quick, and fails only on a real regression: each dry run within
10 s, each repair within 30 s.

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set (see
``tests/test_identity_missing_falkordb.py``).
"""

import os
import time
import uuid

import pytest

from sbom_graph_model.persistence import Persistence

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
pytestmark = pytest.mark.skipif(
    not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set"
)

NODES = 20_000
DUPLICATES = 200


@pytest.fixture
def persistence():
    p = Persistence(
        host=HOST or "",
        port=PORT,
        graph_name=f"test_repair_bench_{uuid.uuid4().hex[:12]}",
        password=PASSWORD,
        ssl=False,
    )
    assert p.create_indexes()["failed"] == 0
    yield p
    try:
        p.graph.delete()
    finally:
        p.close()


def _timed(fn):
    start = time.perf_counter()
    result = fn()
    return result, time.perf_counter() - start


def test_merge_duplicate_versions_cost(persistence):
    for start in range(0, NODES, 10_000):
        persistence.run_query(
            "UNWIND range($a, $b) AS i CREATE (:Version:Library {name: '1.0', "
            "project_name: 'p' + toString(i), project_group: 'g', "
            "package_url: 'pkg:npm/p' + toString(i) + '@1.0'})",
            {"a": start, "b": start + 9_999},
        )
    persistence.run_query(
        "UNWIND range(0, $d) AS i CREATE (v:Version:Library {name: '1.0', "
        "project_name: 'p' + toString(i), project_group: 'g ', "
        "package_url: 'pkg:npm/p' + toString(i) + '@1.0'}) "
        "CREATE (v)-[:HAS_LICENSE]->(:License {spdx_id: 'L' + toString(i)})",
        {"d": DUPLICATES - 1},
    )
    expected = {
        "groups": DUPLICATES,
        "removed": DUPLICATES,
        "normalised": DUPLICATES,
        "invalid": 0,
    }  # Requirement moved (review M2): "invalid" added.
    dry, dry_s = _timed(lambda: persistence.merge_duplicate_versions(dry_run=True))
    assert dry == expected
    done, run_s = _timed(persistence.merge_duplicate_versions)
    assert done == expected
    assert dry_s < 10.0, dry_s
    assert run_s < 30.0, run_s


def test_merge_duplicate_keyed_nodes_cost(persistence):
    for start in range(0, NODES, 10_000):
        persistence.run_query(
            "UNWIND range($a, $b) AS i CREATE (:Defect {id: 'CVE-2026-' + toString(i)})",
            {"a": start, "b": start + 9_999},
        )
    persistence.run_query(
        "UNWIND range(0, $d) AS i CREATE (d:Defect {id: ' CVE-2026-' + toString(i)}) "
        "CREATE (:Version {project_name: 'x'})-[:VERSION_DEFECT]->(d)",
        {"d": DUPLICATES - 1},
    )
    expected = {
        "groups": DUPLICATES,
        "removed": DUPLICATES,
        "normalised": DUPLICATES,
        "blank": 0,
        # Requirement moved (review M2, 2026-12-31): "invalid" is counted too.
        "invalid": 0,
    }
    dry, dry_s = _timed(lambda: persistence.merge_duplicate_keyed_nodes(dry_run=True))
    assert dry["Defect.id"] == expected
    done, run_s = _timed(persistence.merge_duplicate_keyed_nodes)
    assert done["Defect.id"] == expected
    edges = persistence.run_query(
        "MATCH (:Version)-[r:VERSION_DEFECT]->(d:Defect) "
        "WHERE d.id STARTS WITH 'CVE' RETURN count(r) AS c"
    ).result_set[0]["c"]
    assert edges == DUPLICATES
    assert dry_s < 10.0, dry_s
    assert run_s < 30.0, run_s
