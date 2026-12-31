"""Cost of the suspected mis-merge report, bounded loosely, on a real FalkorDB.

Requirement: root ``AGENTS.md`` "Performance". ``report_suspected_mismerges``
reads every Version and SBOMRecord node in pages, pairs them in Python, and
reads the edges of the paired nodes with batched id seeks.

Benchmark (2026-12-31, FalkorDB v4.24.1 in Docker on a laptop; BENCH_SCALE=5:
100,000 Version nodes, 5,000 of them under-specified forms of another, each
pair with a shared parent; 10,000 SBOM records; peak Python memory by
``tracemalloc``): the report took 4.9 s, with a peak of 48 MB.

This test runs a fifth of that size so the suite stays quick, and fails only
on a real regression: the report within 20 s.

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set (see
``tests/test_identity_missing_falkordb.py``).
"""

import os
import time
import tracemalloc
import uuid

import pytest

from sbom_graph_model import report_mismerges
from sbom_graph_model.persistence import Persistence

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
SCALE = int(os.environ.get("BENCH_SCALE", "1"))
pytestmark = pytest.mark.skipif(
    not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set"
)

NODES = 20_000 * SCALE
PAIRS = 1_000 * SCALE
RECORDS = 2_000 * SCALE


@pytest.fixture
def persistence():
    p = Persistence(
        host=HOST or "",
        port=PORT,
        graph_name=f"test_mismerge_bench_{uuid.uuid4().hex[:12]}",
        password=PASSWORD,
        ssl=False,
    )
    assert p.create_indexes()["failed"] == 0
    yield p
    try:
        p.graph.delete()
    finally:
        p.close()


def _build(p):
    batch = 5_000
    for start in range(0, NODES - PAIRS, batch):
        stop = min(start + batch, NODES - PAIRS)
        p.run_query(
            "UNWIND range($a, $b) AS i CREATE (:Version {project_name: 'p' + "
            "toString(i % 2000), name: toString(i), project_group: 'g', "
            "package_url: 'pkg:x/' + toString(i)})",
            params={"a": start, "b": stop - 1},
        )
    # Under-specified forms of the first PAIRS nodes, each with a parent
    # that depends on both (the pre-F1 multi-match).
    p.run_query(
        "UNWIND range(0, $n - 1) AS i "
        "MATCH (s:Version {package_url: 'pkg:x/' + toString(i)}) "
        "CREATE (u:Version {project_name: s.project_name, name: s.name}) "
        "CREATE (parent:Version {project_name: 'app' + toString(i), name: '1'}) "
        "CREATE (parent)-[:DEPENDENCY_VERSION]->(s), "
        "(parent)-[:DEPENDENCY_VERSION]->(u)",
        params={"n": PAIRS},
    )
    p.run_query(
        "UNWIND range(0, $n - 1) AS i CREATE (:SBOMRecord {record_id: "
        "'r' + toString(i), document_hash: 'h' + toString(i % ($n / 2)), "
        "has_dependency_graph: CASE WHEN i % 2 = 0 THEN true ELSE null END})",
        params={"n": RECORDS},
    )


def test_report_cost(persistence):
    _build(persistence)

    tracemalloc.start()
    started = time.perf_counter()
    report = report_mismerges.report_suspected_mismerges(persistence)
    elapsed = time.perf_counter() - started
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print(f"report {elapsed:.1f} s, peak Python memory {peak / 1e6:.0f} MB")

    assert report["counts"]["pairs"] == PAIRS
    assert report["counts"]["by_evidence"]["shared_parent"] == PAIRS
    assert report["counts"]["versions"] == NODES + PAIRS
    assert report["counts"]["records_before_2_0"] == RECORDS // 2
    assert elapsed < 20 * SCALE
