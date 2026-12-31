"""Ingest cost with and without the ``Version.package_url`` index.

Requirement: root ``AGENTS.md`` "Performance" for the 2026-12-30 contained
fixes: ``create_indexes`` now runs in production and indexes
``Version.package_url``, and the Version MERGE is on identity properties only
with the labels set after it (lead L8). This measures the two ingest hot
paths, ``create_project_version`` and ``create_dependency``, on a
2,000-component CycloneDX SBOM, with every index and with every index but
``Version.package_url``, and bounds them loosely.

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set (see
``tests/test_ingest_identity_falkordb.py``).

Benchmark (2026-12-30, FalkorDB v4.24.1 in Docker on a laptop, 2,000 npm
components with no group, so ``create_dependency`` matches by name and purl
prefix; median of 3 runs, each on a fresh graph; two invocations, seconds,
"without the package_url index / with every index"):

=======================  ====================  ==========================
                         empty graph           graph holding 20 other
                                               releases of each package
=======================  ====================  ==========================
create_project_version   1.30 / 1.34,          3.16 / 3.34,
                         1.40 / 1.34           3.01 / 3.02
create_dependency        0.63 / 0.68,          0.74 / 0.79,
                         0.67 / 0.63           0.68 / 0.69
whole ingest             1.93 / 2.02,          3.91 / 4.15,
                         2.11 / 1.96           3.70 / 3.73
=======================  ====================  ==========================

So the index does not change ingest: the MERGE and the dependency match
also name ``project_name``, already indexed and selective. Where it matters
is a match on the purl alone (``get_versions_by_purl``, trust-score and
licence links, API lookups by purl): 1,000 such lookups over 42,000 Version
nodes took 2.24 / 2.28 s without it and 0.35 / 0.29 s with it
(``test_package_url_index_speeds_purl_lookups``). The whole-ingest figures
for an empty graph match the 1.8-1.9 s recorded before the L8 change in
``tests/test_upstream_ingest_falkordb.py`` (1.83 / 1.92 s when re-run on
2026-12-30), so setting the labels after the MERGE costs nothing measurable.

Re-run on 2026-12-31 after decision F1 (the Version write is a guarded
lookup and a conditional CREATE, and ``create_dependency`` matches the purl
exactly instead of by prefix), two invocations, "without / with":
create_project_version 1.46 / 1.47 and 1.44 / 1.50 s on an empty graph,
3.08 / 3.10 and 2.82 / 3.15 s with 20 releases; create_dependency 0.69-0.74 s
throughout; whole ingest 2.17 / 2.17 and 2.15 / 2.21 s on an empty graph.

The bounds are deliberately loose so that only a real regression fails: the
index must not make ingest slower than half again plus a second, a
2,000-component ingest must finish within 30 s, and purl lookups must be
faster with the index than without.
"""

import os
import statistics
import time
import uuid
from collections import defaultdict

import pytest

from sbom_graph_model.cyclonedx.processor import CycloneDXProcessor
from sbom_graph_model.persistence import Persistence

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
pytestmark = pytest.mark.skipif(
    not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set"
)

N = 2_000
RUNS = 3


def _large_sbom(n: int) -> dict:
    components = [
        {
            "bom-ref": f"c{i}",
            "type": "library",
            "name": f"pkg-{i}",
            "version": f"1.{i % 10}.0",
            "purl": f"pkg:npm/pkg-{i}@1.{i % 10}.0",
        }
        for i in range(n)
    ]
    # The root declares 50 direct dependencies; each declares 39 more.
    dependencies = [{"ref": "root", "dependsOn": [f"c{i}" for i in range(50)]}]
    for d in range(50):
        dependencies.append(
            {"ref": f"c{d}", "dependsOn": [f"c{50 + d * 39 + j}" for j in range(39)]}
        )
    return {
        "bomFormat": "CycloneDX",
        "metadata": {
            "component": {
                "bom-ref": "root",
                "name": "portal",
                "version": "3.1.0",
                "type": "application",
                "purl": "pkg:npm/portal@3.1.0",
            }
        },
        "components": components,
        "dependencies": dependencies,
    }


class _Timed(Persistence):
    """Persistence that adds up the time spent in the two hot paths."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.spent: dict[str, float] = defaultdict(float)

    def create_project_version(self, version):
        start = time.perf_counter()
        super().create_project_version(version)
        self.spent["create_project_version"] += time.perf_counter() - start

    def create_dependency(self, parent, child):
        start = time.perf_counter()
        super().create_dependency(parent, child)
        self.spent["create_dependency"] += time.perf_counter() - start


def _prepopulate(p: Persistence, releases: int) -> None:
    """Add ``releases`` other versions of every package, as a graph that has
    ingested many SBOMs holds, so ``project_name`` is no longer selective."""
    for r in range(releases):
        p.run_query(
            "UNWIND range(0, $n - 1) AS i "
            "CREATE (:Version:Library {name: '0.' + toString($r) + '.0', "
            "project_name: 'pkg-' + toString(i), "
            "package_url: 'pkg:npm/pkg-' + toString(i) + '@0.' + toString($r) + '.0'})",
            params={"n": N, "r": r},
        )


def _run(with_purl_index: bool, releases: int = 0) -> dict[str, float]:
    timings: dict[str, list[float]] = defaultdict(list)
    for _ in range(RUNS):
        p = _Timed(
            host=HOST or "",
            port=PORT,
            graph_name=f"test_cost_{uuid.uuid4().hex[:12]}",
            password=PASSWORD,
            ssl=False,
        )
        try:
            p.create_indexes()
            if not with_purl_index:
                p.run_query("DROP INDEX ON :Version(package_url)")
            _prepopulate(p, releases)
            doc = _large_sbom(N)
            start = time.perf_counter()
            CycloneDXProcessor(p).process_cyclone_dx_json("a", "portal", None, doc)
            timings["whole ingest"].append(time.perf_counter() - start)
            for key, value in p.spent.items():
                timings[key].append(value)
            count = p.run_query("MATCH (v:Version) RETURN count(v) AS c").result_set
            assert count[0]["c"] == N * (releases + 1) + 1
        finally:
            p.graph.delete()
            p.close()
    return {key: statistics.median(values) for key, values in timings.items()}


@pytest.mark.parametrize("releases", [0, 20])
def test_package_url_index_cost_is_bounded(releases):
    without = _run(with_purl_index=False, releases=releases)
    with_index = _run(with_purl_index=True, releases=releases)
    for key in ("create_project_version", "create_dependency", "whole ingest"):
        print(
            f"\n[{releases} releases] {key}: without package_url index "
            f"{without[key]:.2f}s, with {with_index[key]:.2f}s"
        )
    assert with_index["whole ingest"] <= without["whole ingest"] * 1.5 + 1.0
    assert with_index["whole ingest"] < 30.0


def test_package_url_index_speeds_purl_lookups():
    """The lookups by purl alone (enrichment, trust scores, API reads)."""
    p = Persistence(
        host=HOST or "",
        port=PORT,
        graph_name=f"test_cost_{uuid.uuid4().hex[:12]}",
        password=PASSWORD,
        ssl=False,
    )
    try:
        p.create_indexes()
        p.run_query("DROP INDEX ON :Version(package_url)")
        _prepopulate(p, 21)

        def lookups() -> float:
            start = time.perf_counter()
            for i in range(1_000):
                p.run_query(
                    "MATCH (v:Version {package_url: $p}) RETURN v.name AS n",
                    params={"p": f"pkg:npm/pkg-{i}@0.3.0"},
                )
            return time.perf_counter() - start

        without = lookups()
        p.create_indexes()
        # FalkorDB builds a new index in the background; wait until it is used.
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            rows = p.run_query(
                "CALL db.indexes() YIELD label, properties, status "
                "RETURN label, properties, status"
            ).result_set
            if any(
                r["label"] == "Version"
                and "package_url" in r["properties"]
                and r["status"] == "OPERATIONAL"
                for r in rows
            ):
                break
            time.sleep(0.1)
        with_index = lookups()
        print(
            f"\n1,000 purl lookups over {N * 21:,} Version nodes: without index "
            f"{without:.2f}s, with {with_index:.2f}s"
        )
        assert with_index < without
    finally:
        p.graph.delete()
        p.close()
