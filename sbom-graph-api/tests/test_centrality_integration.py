"""Internal-library centrality against a real FalkorDB (maintainer decision 2026-12-30).

Requirements:

* By default (``mode=latest``) the report shows, for each internal project, the
  centrality of its latest released version.
* ``mode=library`` ignores versions: a library is ranked by how many distinct
  projects depend on any of its versions, so its importance is not split
  across its releases.
* Only dependency edges (``DEPENDENCY_VERSION``) count. Links to SBOM records,
  licences, trust scores, defects, source repositories or the project node
  are not dependencies. Before 2026-12-30 every relationship was counted.
* A version depending on another version of its own project is not a
  dependant of that project.
* Libraries are identified by group and name, so two ``utils`` libraries in
  different groups stay separate.
* Totals and maxima describe every row, not just the page returned.

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set, e.g.:

    docker run -d --rm -p 127.0.0.1:6390:6379 falkordb/falkordb-server:v4.24.1
    SBOM_GRAPH_TEST_FALKORDB_HOST=127.0.0.1 SBOM_GRAPH_TEST_FALKORDB_PORT=6390 \\
        .venv-ci/bin/python -m pytest tests/test_centrality_integration.py
"""

from __future__ import annotations

import os
import uuid

import pytest
from sbom_graph_model import Persistence

from sbom_graph_api.config import FalkorDBConfig
from sbom_graph_api.services.falkordb_service import FalkorDBService

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")

pytestmark = pytest.mark.skipif(not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set")

# (labels, group, name, version)
VERSIONS = [
    ("Library:INTERNAL", "com.acme", "acme-lib", "1.0.0"),
    ("Library:INTERNAL", "com.acme", "acme-lib", "2.0.0"),
    ("Library:INTERNAL", "com.acme", "core-lib", "1.0.0"),
    ("Library:INTERNAL", "com.acme", "utils", "1.0.0"),
    ("Library:INTERNAL", "com.other", "utils", "1.0.0"),
    ("Library", "org.apache.logging.log4j", "log4j-core", "2.17.1"),
    ("Application:INTERNAL", "com.acme", "app-a", "1.0.0"),
    ("Application:INTERNAL", "com.acme", "app-a", "2.0.0"),
    ("Application:INTERNAL", "com.acme", "app-b", "1.0.0"),
]

# (parent group/name@version, child group/name@version)
EDGES = [
    ("com.acme/app-a@1.0.0", "com.acme/acme-lib@1.0.0"),
    ("com.acme/app-a@2.0.0", "com.acme/acme-lib@2.0.0"),
    ("com.acme/app-b@1.0.0", "com.acme/acme-lib@1.0.0"),
    ("com.acme/app-b@1.0.0", "com.acme/utils@1.0.0"),
    ("com.acme/acme-lib@1.0.0", "com.acme/core-lib@1.0.0"),
    ("com.acme/acme-lib@2.0.0", "com.acme/core-lib@1.0.0"),
    ("com.acme/acme-lib@2.0.0", "org.apache.logging.log4j/log4j-core@2.17.1"),
    # A dependency on an older release of its own project (shading): not a
    # dependant of acme-lib, and not a library acme-lib depends on.
    ("com.acme/acme-lib@2.0.0", "com.acme/acme-lib@1.0.0"),
]


def purl(key: str) -> str:
    group_name, version = key.split("@")
    return f"pkg:maven/{group_name}@{version}"


@pytest.fixture
def graph_name() -> str:
    return f"test_centrality_{uuid.uuid4().hex}"


@pytest.fixture
def persistence(graph_name: str):
    p = Persistence(host=HOST or "", port=PORT, graph_name=graph_name, password=PASSWORD, ssl=False)
    for labels, group, name, version in VERSIONS:
        # labels come from the constant table above, not from input.
        p.run_query(
            f"CREATE (:Version:{labels} {{project_group: $g, project_name: $n, name: $v,"  # type: ignore[arg-type]
            " package_url: $purl})",
            {"g": group, "n": name, "v": version, "purl": purl(f"{group}/{name}@{version}")},
        )
    for parent, child in EDGES:
        p.run_query(
            "MATCH (a:Version {package_url: $a}), (b:Version {package_url: $b})"
            " CREATE (a)-[:DEPENDENCY_VERSION]->(b)",
            {"a": purl(parent), "b": purl(child)},
        )
    # Relationships that are not dependencies, in and out of acme-lib 2.0.0.
    target = purl("com.acme/acme-lib@2.0.0")
    for statement in (
        "CREATE (:Project {name: 'acme-lib'})-[:HAS_VERSION]->(v)",
        "CREATE (v)-[:PRODUCED_BY_SBOM]->(:SBOMRecord {record_id: 'r1'})",
        "CREATE (v)-[:HAS_LICENSE]->(:License {id: 'Apache-2.0'})",
        "CREATE (v)-[:HAS_TRUST_SCORE]->(:TrustScore {score: 7})",
        "CREATE (v)-[:VERSION_DEFECT]->(:Defect {id: 'CVE-X'})",
        "CREATE (v)-[:HAS_SOURCE]->(:SourceRepository {url: 'https://example.invalid/r'})",
    ):
        p.run_query(f"MATCH (v:Version {{package_url: $p}}) {statement}", {"p": target})  # type: ignore[arg-type]
    p.create_indexes()
    p.refresh_all_version_flags()
    yield p
    p.graph.delete()


@pytest.fixture
def service(graph_name: str, persistence: Persistence) -> FalkorDBService:
    return FalkorDBService(
        FalkorDBConfig(
            host=HOST or "",
            port=PORT,
            password=PASSWORD,
            graph_name=graph_name,
            socket_timeout=10.0,
            socket_connect_timeout=5.0,
            internal_label="INTERNAL",
            ssl=False,
            ssl_ca_certs=None,
        )
    )


def _by_key(rows: list[dict]) -> dict[tuple[str, str], dict]:
    return {(r["project_group"], r["project_name"]): r for r in rows}


class TestLatestMode:
    """Default: the latest released version of each internal project."""

    def test_default_mode_is_latest(self, service: FalkorDBService) -> None:
        assert _by_key(service.get_internal_centrality()) == _by_key(
            service.get_internal_centrality(mode="latest")
        )

    def test_one_row_per_project_for_its_latest_version(self, service: FalkorDBService) -> None:
        rows = service.get_internal_centrality(mode="latest")
        by_key = _by_key(rows)
        assert len(rows) == len(by_key), "one row per project"
        assert by_key[("com.acme", "acme-lib")]["version_name"] == "2.0.0"
        assert by_key[("com.acme", "app-a")]["version_name"] == "2.0.0"
        assert ("org.apache.logging.log4j", "log4j-core") not in by_key, "internal only"

    def test_counts_only_dependency_edges(self, service: FalkorDBService) -> None:
        acme = _by_key(service.get_internal_centrality(mode="latest"))[("com.acme", "acme-lib")]
        # Depended on by app-a 2.0.0 only; the Project HAS_VERSION edge and
        # its own 2.0.0 -> 1.0.0 edge do not count.
        assert acme["inDegree"] == 1
        assert acme["dependant_versions"] == 1
        # Depends on core-lib and log4j-core; licence, SBOM, trust score,
        # defect, source repository and its own 1.0.0 do not count.
        assert acme["outDegree"] == 2

    def test_in_degree_counts_projects_not_versions(self, service: FalkorDBService) -> None:
        core = _by_key(service.get_internal_centrality(mode="latest"))[("com.acme", "core-lib")]
        assert core["inDegree"] == 1, "acme-lib, once, although two of its versions depend on it"
        assert core["dependant_versions"] == 2


class TestLibraryMode:
    """Version-agnostic: importance of the library as a whole."""

    def test_counts_dependant_projects_across_all_versions(self, service: FalkorDBService) -> None:
        rows = _by_key(service.get_internal_centrality(mode="library"))
        acme = rows[("com.acme", "acme-lib")]
        assert acme["inDegree"] == 2, "app-a and app-b"
        assert acme["dependant_versions"] == 3
        assert acme["outDegree"] == 2, "core-lib and log4j-core, not itself"
        assert acme["versions"] == 2
        assert acme["version_name"] == "2.0.0", "the latest release, for reference"

    def test_same_name_in_different_groups_stays_separate(self, service: FalkorDBService) -> None:
        rows = _by_key(service.get_internal_centrality(mode="library"))
        assert rows[("com.acme", "utils")]["inDegree"] == 1
        assert rows[("com.other", "utils")]["inDegree"] == 0

    def test_sorted_by_in_degree_descending_by_default(self, service: FalkorDBService) -> None:
        rows = service.get_internal_centrality(mode="library")
        degrees = [r["inDegree"] for r in rows]
        assert degrees == sorted(degrees, reverse=True)
        assert (rows[0]["project_group"], rows[0]["project_name"]) == ("com.acme", "acme-lib")


class TestStats:
    """Totals describe every row, not just the returned page."""

    @pytest.mark.parametrize("mode", ["latest", "library"])
    def test_stats_ignore_the_limit(self, service: FalkorDBService, mode: str) -> None:
        rows = service.get_internal_centrality(mode=mode, limit=5000)
        stats = service.get_internal_centrality_stats(mode=mode)
        assert stats["total"] == len(rows)
        assert stats["total_in"] == sum(r["inDegree"] for r in rows)
        assert stats["total_out"] == sum(r["outDegree"] for r in rows)
        assert stats["max_in"] == max(r["inDegree"] for r in rows)
        assert stats["max_out"] == max(r["outDegree"] for r in rows)
        assert len(service.get_internal_centrality(mode=mode, limit=1)) == 1


def test_unknown_mode_is_refused(service: FalkorDBService) -> None:
    with pytest.raises(ValueError):
        service.get_internal_centrality(mode="everything")


def test_stored_degrees_use_the_report_definition(persistence: Persistence) -> None:
    """The beat task's stored ``inDegree``/``outDegree`` match the report's counts.

    Requirement (2026-12-30): ``Persistence.refresh_internal_degree_centrality``
    stored untyped ``SIZE((n)<--())``, so acme-lib 2.0.0 got inDegree 2 and
    outDegree 8 from its project, SBOM, licence, trust-score, defect and
    source-repository links. Stored values are per version and count distinct
    other projects over dependency edges only, as in ``mode=latest``.
    """
    persistence.refresh_internal_degree_centrality()
    rows = persistence.run_query(
        "MATCH (v:Version:INTERNAL) RETURN v.project_group AS g, v.project_name AS n,"
        " v.name AS v, v.inDegree AS i, v.outDegree AS o"
    ).result_set
    stored = {(r["g"], r["n"], r["v"]): (r["i"], r["o"]) for r in rows}
    assert stored[("com.acme", "acme-lib", "1.0.0")] == (2, 1)
    assert stored[("com.acme", "acme-lib", "2.0.0")] == (1, 2)
    assert stored[("com.acme", "utils", "1.0.0")] == (1, 0)
    assert stored[("com.other", "utils", "1.0.0")] == (0, 0)
    assert stored[("com.acme", "app-b", "1.0.0")] == (0, 2)


# The 12,000-version benchmark graph (300 libraries and 2,700 applications,
# 4 versions each, about 33,000 dependency edges), shared with
# tests/test_version_scope_benchmark.py.
from tests.test_version_scope_benchmark import _median_ms, bench  # noqa: E402,F401

#: Measured 2026-12-30, FalkorDB v4.24.1 in Docker, Apple-silicon laptop,
#: medians of 5 (limit 1000): latest 60.5 ms, library 201.9 ms,
#: stats_latest 53.5 ms, stats_library 192.5 ms (also in the docstring of
#: ``FalkorDBService.get_internal_centrality``). Loose bounds catch an
#: order-of-magnitude regression without failing on CI noise.
CENTRALITY_BOUNDS_MS = {
    "latest": 1500,
    "library": 3000,
    "stats_latest": 1500,
    "stats_library": 3000,
}


def test_centrality_benchmark(bench) -> None:  # noqa: F811
    service = bench[0]
    timings = {
        "latest": _median_ms(lambda: service.get_internal_centrality(mode="latest")),
        "library": _median_ms(lambda: service.get_internal_centrality(mode="library")),
        "stats_latest": _median_ms(lambda: service.get_internal_centrality_stats(mode="latest")),
        "stats_library": _median_ms(lambda: service.get_internal_centrality_stats(mode="library")),
    }
    print("centrality timings (ms):", {k: round(v, 1) for k, v in timings.items()})
    for name, bound in CENTRALITY_BOUNDS_MS.items():
        assert timings[name] < bound, (name, timings[name])
    assert len(service.get_internal_centrality(mode="library", limit=5000)) == 3000
    assert len(service.get_internal_centrality(mode="latest", limit=5000)) == 3000
