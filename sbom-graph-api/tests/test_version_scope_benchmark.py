"""Benchmark and loose upper bound for version-scope filtering (AGENTS.md "Performance").

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set (see
tests/test_version_scope_integration.py). Builds a generated graph once per
module: 300 internal libraries and 2,700 internal applications, 4 versions
each (12,000 Version nodes), 1,000 affected library versions over 300
defects, and 33,200 dependency edges. Then it times the main affected
queries with ``version_scope=all`` and ``latest`` (median of 5 runs) and
asserts each stays under a loose bound, so a regression (for example a scope
predicate that defeats the plan, or an N+1 query) fails the test.

Print the numbers with ``-s``. Recorded numbers are in the docstrings of
FalkorDBService.get_all_vulnerabilities_paged, compute_blast_radius and
get_transitive_dependants_scoped, and in docs/design/version-scope-filtering.md.
"""

import os
import random
import statistics
import time
import uuid

import pytest
from sbom_graph_model import Persistence

from sbom_graph_api.config import FalkorDBConfig
from sbom_graph_api.services.falkordb_service import FalkorDBService

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
pytestmark = pytest.mark.skipif(not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set")

LIBS = 300
APPS = 2700
VERSIONS = ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]
DEPS_PER_APP_VERSION = 3

#: Loose upper bounds in milliseconds (about 10x the numbers measured on a
#: developer laptop, so CI noise does not fail the build but an order-of-
#: magnitude regression does).
#: Measured 2026-12-30 on an Apple-silicon laptop, medians, all / latest:
#:
#: * FalkorDB v4.24.1, consumer-scoped vulnerability views (current code):
#:   vuln_page 30.6 / 29.3 ms, vuln_count 9.5 / 6.6 ms, blast_radius
#:   155 / 155 ms, dependants 102 / 99 ms, applications_page 58 / 16 ms,
#:   refresh_all (version + consumer flags, 12,000 versions) 794 ms,
#:   refresh_ingest 3.5 ms.
#: * v4.24.1 after design §9 (direct-dependant counts, CVE impact report):
#:   vuln_page 38.7 / 37.5 ms, vuln_count 9.8 / 9.1 ms, blast_radius
#:   156 / 154 ms, dependants 148 / 147 ms, applications_page 57 / 17 ms,
#:   cve_impact 23.7 / 23.1 ms, refresh_all 1,017 ms, refresh_ingest
#:   11.2 ms (project keys) / 9.8 ms (version keys).
#: * After the review fixes (keyset-paged impact walk, aggregated edge reads):
#:   cve_impact 25.6 / 26.0 ms; cve_impact_fan_in (one version with 15,000
#:   dependants, past FalkorDB's 10,000-row cap) 1,667 ms, 22 MB peak;
#:   other numbers unchanged within noise.
#: * Same code on v4.18.11: the same, except refresh_all 8.9 s (the
#:   ``UNWIND`` + ``id()`` lookups are slow there), which fails the 5 s bound.
#: * Before consumer scoping (v4.18.11, flag-on-the-vulnerable-node filter):
#:   vuln_page 19.6 / 9.7 ms, vuln_count 0.8 / 2.8 ms, blast_radius
#:   152 / 156 ms, dependants 47 / 50 ms, refresh_all 357 ms.
BOUNDS_MS = {
    "vuln_page": 300,
    "vuln_count": 100,
    "blast_radius": 1500,
    "dependants": 600,
    "applications_page": 600,
    "refresh_all": 5000,
    "refresh_ingest": 2000,
    "refresh_ingest_keys": 2000,
    "cve_impact": 1500,
    "cve_impact_fan_in": 5000,
}


def _lib_purl(i: int, v: str) -> str:
    return f"pkg:maven/com.acme/lib-{i}@{v}"


def _app_purl(j: int, v: str) -> str:
    return f"pkg:maven/com.acme/app-{j}@{v}"


@pytest.fixture(scope="module")
def bench():
    graph_name = f"bench_vscope_{uuid.uuid4().hex}"
    p = Persistence(host=HOST or "", port=PORT, graph_name=graph_name, password=PASSWORD, ssl=False)
    rng = random.Random(1234)
    libs = [
        {"g": "com.acme", "n": f"lib-{i}", "v": v, "purl": _lib_purl(i, v)}
        for i in range(LIBS)
        for v in VERSIONS
    ]
    apps = [
        {"g": "com.acme", "n": f"app-{j}", "v": v, "purl": _app_purl(j, v)}
        for j in range(APPS)
        for v in VERSIONS
    ]
    p.run_query(
        "UNWIND $rows AS r CREATE (:Version:Library:INTERNAL {project_group: r.g,"
        " project_name: r.n, name: r.v, package_url: r.purl})",
        {"rows": libs},
    )
    p.run_query(
        "UNWIND $rows AS r CREATE (:Version:Application:INTERNAL {project_group: r.g,"
        " project_name: r.n, name: r.v, package_url: r.purl})",
        {"rows": apps},
    )
    p.create_indexes()
    # Defects: every library is affected in 1.x; every third also in 2.0.0.
    affected = [
        {"purl": _lib_purl(i, v), "d": f"CVE-2026-{i:05d}"}
        for i in range(LIBS)
        for v in VERSIONS
        if v != "2.0.0" or i % 3 == 0
    ]
    p.run_query(
        "UNWIND $rows AS r MATCH (v:Version {package_url: r.purl})"
        " MERGE (d:Defect {id: r.d}) ON CREATE SET d.severity = 'HIGH'"
        " CREATE (v)-[:VERSION_DEFECT]->(d)",
        {"rows": affected},
    )
    edges = [
        {"a": _app_purl(j, v), "b": _lib_purl(rng.randrange(LIBS), rng.choice(VERSIONS))}
        for j in range(APPS)
        for v in VERSIONS
        for _ in range(DEPS_PER_APP_VERSION)
    ]
    # lib-0@1.0.0 gets a known set of dependants for the blast-radius timing.
    edges += [
        {"a": _app_purl(j, v), "b": _lib_purl(0, "1.0.0")} for j in range(0, 200) for v in VERSIONS
    ]
    for start in range(0, len(edges), 5000):
        p.run_query(
            "UNWIND $rows AS r MATCH (a:Version {package_url: r.a}), (b:Version {package_url: r.b})"
            " CREATE (a)-[:DEPENDENCY_VERSION]->(b)",
            {"rows": edges[start : start + 5000]},
        )
    t0 = time.perf_counter()
    p.refresh_all_version_flags()
    refresh_ms = (time.perf_counter() - t0) * 1000
    service = FalkorDBService(
        FalkorDBConfig(
            host=HOST or "",
            port=PORT,
            password=PASSWORD,
            graph_name=graph_name,
            socket_timeout=60.0,
            socket_connect_timeout=5.0,
            internal_label="INTERNAL",
            ssl=False,
            ssl_ca_certs=None,
        )
    )
    yield service, refresh_ms, len(affected), len(edges), p
    p.graph.delete()


def _median_ms(fn, runs: int = 5) -> float:
    fn()  # warm the plan cache
    samples = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000)
    return statistics.median(samples)


def test_version_scope_benchmark(bench):
    service, refresh_ms, affected_count, edge_count, persistence = bench
    timings: dict[str, float] = {"refresh_all": refresh_ms}
    # Ingest-time refresh (version + consumer flags) for one application and
    # one popular library, as after a CycloneDX ingest of that application.
    timings["refresh_ingest"] = _median_ms(
        lambda: persistence.refresh_version_flags_safely(
            [("com.acme", "app-7"), ("com.acme", "lib-0")]
        ),
        runs=3,
    )
    # The enrichment ingest path passes the ingested version keys (design §9).
    timings["refresh_ingest_keys"] = _median_ms(
        lambda: persistence.refresh_version_flags_safely(
            [("com.acme", "app-7"), ("com.acme", "lib-0")],
            [("com.acme", "app-7", "2.0.0"), ("com.acme", "lib-0", "1.0.0")],
        ),
        runs=3,
    )
    root = _lib_purl(0, "1.0.0")
    for scope in ("all", "latest"):
        # lib-0 is affected in four versions with 800+ application dependants.
        timings[f"cve_impact[{scope}]"] = _median_ms(
            lambda s=scope: service.get_cve_impact(
                "CVE-2026-00000", version_scope=s, internal_only=True
            )
        )
        timings[f"vuln_page[{scope}]"] = _median_ms(
            lambda s=scope: service.get_all_vulnerabilities_paged(
                internal_only=True, offset=0, limit=100, version_scope=s
            )
        )
        timings[f"vuln_count[{scope}]"] = _median_ms(
            lambda s=scope: service.count_all_vulnerabilities(internal_only=True, version_scope=s)
        )
        timings[f"blast_radius[{scope}]"] = _median_ms(
            lambda s=scope: service.compute_blast_radius(root, internal_only=True, version_scope=s)
        )
        timings[f"dependants[{scope}]"] = _median_ms(
            lambda s=scope: service.get_transitive_dependants_scoped(
                root, internal_only=True, version_scope=s
            )
        )
        timings[f"applications_page[{scope}]"] = _median_ms(
            lambda s=scope: service.get_all_applications(
                limit=100, internal_only=True, version_scope=s
            )
        )

    # Review finding MEDIUM 3: one version with 15,000 dependants (past
    # FalkorDB's 10,000-row result cap), walked through every page.
    persistence.run_query(
        "MATCH (h:Version {package_url: $p}) UNWIND range(1, 15000) AS x"
        " CREATE (:Version:Library {project_group: 'org.fan', project_name: 'fan-' + toString(x),"
        " name: '1.0.0'})-[:DEPENDENCY_VERSION]->(h)",
        {"p": _lib_purl(1, "1.0.0")},
    )
    import tracemalloc

    tracemalloc.start()
    timings["cve_impact_fan_in"] = _median_ms(
        lambda: service.get_cve_impact("CVE-2026-00001", version_scope="all", internal_only=False),
        runs=3,
    )
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    fan = service.get_cve_impact("CVE-2026-00001", version_scope="all", internal_only=False)
    assert fan["stats"]["truncated"] is False
    assert len(fan["direct_dependants"]) >= 15000
    print(f"\ncve_impact fan-in: peak {peak / 1e6:.1f} MB, {fan['stats']['nodes_visited']} nodes")
    assert peak < 200e6

    print(f"\nversion-scope benchmark: {affected_count} affected versions, {edge_count} edges")
    for key, value in timings.items():
        print(f"  {key:28s} {value:8.1f} ms")

    # Correctness on the generated graph. Requirement change 2026-12-30
    # (maintainer decision on review finding 2): the latest view lists a CVE
    # when a latest application release consumes an affected version, so old
    # library versions appear and the row count is no longer 100. What must
    # hold: page and count agree, and every listed row names a consumer.
    latest_rows = service.get_all_vulnerabilities_paged(
        internal_only=True, offset=0, limit=1000, version_scope="latest"
    )
    assert len(latest_rows) == service.count_all_vulnerabilities(True, version_scope="latest")
    assert latest_rows
    assert all(r["consuming_apps"] for r in latest_rows)
    assert all(a.endswith("2.0.0") for r in latest_rows for a in r["consuming_apps"])
    # Design §9, R3: here every direct dependant is an application, so the
    # direct-dependant sample names latest releases too.
    assert all(a.endswith("2.0.0") for r in latest_rows for a in r["direct_dependants"])
    impact = service.get_cve_impact("CVE-2026-00000", version_scope="latest", internal_only=True)
    assert impact["affected_applications"]
    assert all(a["version"] == "2.0.0" for a in impact["affected_applications"])
    assert impact["stats"]["truncated"] is False

    for key, value in timings.items():
        bound = BOUNDS_MS[key.split("[", 1)[0]]
        assert value < bound, f"{key} took {value:.1f} ms (bound {bound} ms)"
