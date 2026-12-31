"""Reads past FalkorDB's result-set cap, against a real FalkorDB (threat model D4).

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set, e.g.:

    docker run -d --rm -p 127.0.0.1:6390:6379 falkordb/falkordb-server:v4.24.1
    SBOM_GRAPH_TEST_FALKORDB_HOST=127.0.0.1 SBOM_GRAPH_TEST_FALKORDB_PORT=6390 \\
        .venv-ci/bin/python -m pytest tests/test_query_limits_integration.py

The falkordb-server image cuts every result at 10,000 rows without an error
(``RESULTSET_SIZE``). Audit 2026-12-30 (H2-H7, M8, M9, M14): several reports
read more than that in one query, or more than their own fixed LIMIT, and
silently lost rows. Each test builds a graph just past the cut and checks
that nothing is lost and nothing is reported as complete when it is not.
Design: docs/design/falkordb-query-limits.md.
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

#: Just past the image's 10,000-row cut and past the old 5,000-row batch LIMIT.
WIDE = 10_500
#: Libraries x defects per library for the (version, defect) row explosions.
LIBS = 500
CVES = 21
REPO_W = "https://github.com/acme/wide-lib"
REPO_D = "https://github.com/acme/deps"
WIDE_PURL = "pkg:maven/com.acme/wide-lib@1.0"
BIG_APP_PURL = "pkg:maven/com.acme/big-app@1.0"


def _p(name: str, version: str = "1.0") -> str:
    return f"pkg:maven/com.acme/{name}@{version}"


@pytest.fixture(scope="module")
def graph_name():
    return f"test_qlimits_{uuid.uuid4().hex}"


@pytest.fixture(scope="module")
def persistence(graph_name):
    p = Persistence(host=HOST or "", port=PORT, graph_name=graph_name, password=PASSWORD, ssl=False)
    run = p.run_query
    p.create_indexes()  # before the bulk matches below, which use project_name
    # wide-lib@1.0 (CVE-W, from REPO_W) with WIDE direct dependant apps.
    run(
        "CREATE (:Version:Library:INTERNAL {project_group: 'com.acme', project_name: 'wide-lib',"
        " name: '1.0', package_url: $purl})",
        {"purl": WIDE_PURL},
    )
    run(
        "MATCH (v:Version {package_url: $purl})"
        " CREATE (v)-[:VERSION_DEFECT]->(:Defect {id: 'CVE-W', severity: 'HIGH'}),"
        " (v)-[:HAS_SOURCE]->(:SourceRepository {url: $repo})",
        {"purl": WIDE_PURL, "repo": REPO_W},
    )
    run(
        "MATCH (lib:Version {package_url: $purl}) UNWIND range(0, $n - 1) AS i"
        " CREATE (:Version:Application:INTERNAL {project_group: 'com.acme',"
        " project_name: 'app-' + toString(i), name: '1.0',"
        " package_url: 'pkg:maven/com.acme/app-' + toString(i) + '@1.0'})"
        "-[:DEPENDENCY_VERSION]->(lib)",
        {"purl": WIDE_PURL, "n": WIDE},
    )
    # big-app@1.0 depends on WIDE libraries; the last LIBS (created last, so
    # first to be cut) come from REPO_D and have CVES defects each (CVE-D-0 is CRITICAL, the rest LOW), with
    # a VEX statement per (library, defect): not_affected for CVE-D-0.
    run(
        "CREATE (:Version:Application:INTERNAL {project_group: 'com.acme',"
        " project_name: 'big-app', name: '1.0', package_url: $purl})",
        {"purl": BIG_APP_PURL},
    )
    run(
        "MATCH (app:Version {package_url: $purl}) UNWIND range(0, $n - 1) AS i"
        " CREATE (app)-[:DEPENDENCY_VERSION]->(:Version:Library {project_group: 'com.acme',"
        " project_name: 'dep-' + toString(i), name: '1.0',"
        " package_url: 'pkg:maven/com.acme/dep-' + toString(i) + '@1.0'})",
        {"purl": BIG_APP_PURL, "n": WIDE},
    )
    run(
        "UNWIND range(0, $c - 1) AS j CREATE (:Defect {id: 'CVE-D-' + toString(j),"
        " severity: CASE WHEN j = 0 THEN 'CRITICAL' ELSE 'LOW' END})",
        {"c": CVES},
    )
    run("CREATE (:SourceRepository {url: $repo})", {"repo": REPO_D})
    run(
        "MATCH (r:SourceRepository {url: $repo}) UNWIND range($w - $n, $w - 1) AS i"
        " MATCH (v:Version {project_name: 'dep-' + toString(i)})"
        " CREATE (v)-[:HAS_SOURCE]->(r)",
        {"repo": REPO_D, "n": LIBS, "w": WIDE},
    )
    run(
        "UNWIND range($w - $n, $w - 1) AS i"
        " MATCH (v:Version {project_name: 'dep-' + toString(i)})"
        " MATCH (d:Defect) WHERE d.id STARTS WITH 'CVE-D-'"
        " CREATE (v)-[:VERSION_DEFECT]->(d),"
        " (v)-[:HAS_VEX]->(:VexStatement {status: CASE WHEN d.id = 'CVE-D-0'"
        " THEN 'not_affected' ELSE 'affected' END, timestamp: '2026-06-01T00:00:00Z'})"
        "-[:REFERS_TO]->(d)",
        {"n": LIBS, "w": WIDE},
    )
    # many-cve-lib@1.0 has WIDE defects of its own (summary statistics).
    run(
        "CREATE (v:Version:Library {project_group: 'com.acme', project_name: 'many-cve-lib',"
        " name: '1.0', package_url: $purl}) WITH v UNWIND range(0, $n - 1) AS i"
        " CREATE (v)-[:VERSION_DEFECT]->(:Defect {id: 'CVE-S-' + toString(i), severity: 'MEDIUM'})",
        {"purl": _p("many-cve-lib"), "n": WIDE},
    )
    p.refresh_all_version_flags()  # every version here is its project's latest
    yield p
    p.graph.delete()
    p.close()


@pytest.fixture(scope="module")
def service(persistence, graph_name):
    return FalkorDBService(
        FalkorDBConfig(
            host=HOST or "",
            port=PORT,
            password=PASSWORD or None,
            graph_name=graph_name,
            socket_timeout=60.0,
            socket_connect_timeout=10.0,
            internal_label="INTERNAL",
            ssl=False,
            ssl_ca_certs=None,
        )
    )


def test_server_cuts_at_10000(persistence):
    """The premise: the image cuts a plain read at 10,000 rows, silently."""
    rows = persistence.graph.query("MATCH (v:Version) RETURN v.package_url").result_set
    assert len(rows) == 10_000


def test_backstop_raises_instead_of_returning_a_cut_result(service):
    from sbom_graph_model.result_cap import ResultCapReached

    with pytest.raises(ResultCapReached):
        service.execute_query("MATCH (v:Version) RETURN v.package_url")


def test_dependants_walk_finds_every_dependant(service):
    """H2: a batch with more than 5,000 dependant edges lost an arbitrary subset."""
    nodes, edges, truncated = service.walk_transitive_dependants(
        "wide-lib", "1.0", skip_scan_filter=True
    )
    apps = {n["project_name"] for n in nodes if n["project_name"].startswith("app-")}
    assert len(apps) == WIDE
    assert len(edges) == WIDE
    assert truncated is False


def test_transitive_dependencies_finds_every_dependency(service):
    """M8: one batch with more than 10,000 dependency edges was cut silently."""
    nodes, edges, truncated = service.walk_transitive_dependencies("big-app", "1.0")
    deps = {n["project_name"] for n in nodes if n["project_name"].startswith("dep-")}
    assert len(deps) == WIDE
    assert len(edges) == WIDE
    assert truncated is False
    nodes2, _ = service.get_transitive_dependencies("big-app", "1.0")
    assert len(nodes2) == len(nodes)
    purls, cut = service.walk_transitive_dependency_purls(BIG_APP_PURL)
    assert len(purls) == WIDE
    assert cut is False


def test_blast_radius_counts_every_dependant(service):
    """H4: one unpaged DISTINCT-parent query per level."""
    result = service.compute_blast_radius(WIDE_PURL, max_depth=3)
    assert result["total_affected"] == WIDE
    assert result["truncated"] is False


def test_patch_plan_counts_every_dependant(service):
    """H3: same level query as the blast radius."""
    plan = service.compute_patch_plan("CVE-W", max_depth=3)
    assert plan["total_affected"] == WIDE + 1  # the cause plus its dependants
    assert plan["truncated"] is False


def test_source_repo_impact_counts_every_dependant(service):
    """H5: variable-length paths, DISTINCT rows cut at 10,000."""
    impact = service.get_source_repo_impact(REPO_W, max_depth=5)
    assert len(impact["dependants"]) == WIDE
    assert len(impact["affected_applications"]) == WIDE
    assert impact["packages"][0]["direct_dependants"] == WIDE
    assert impact["packages"][0]["transitive_dependants"] == 0
    assert impact["stats"]["truncated"] is False
    assert {a["latest_status"] for a in impact["affected_applications"]} == {"vulnerable_in_latest"}


def test_package_vulnerabilities_with_dependencies(service):
    """H6: unbatched level query and one row per (version, defect)."""
    result = service.get_package_vulnerabilities(BIG_APP_PURL, include_dependencies=True)
    assert result["transitive_count"] == LIBS * CVES
    packages = {v["package"] for v in result["transitive_vulnerabilities"]}
    assert len(packages) == LIBS


def test_vulnerabilities_by_source_repo(service):
    """H7: one row per (version, defect) in a single query."""
    vulns = service.get_vulnerabilities_by_source_repo(REPO_D)
    assert len(vulns) == LIBS * CVES
    assert vulns[0]["severity"] == "CRITICAL"  # still ordered by severity


def test_severity_and_vex_badges_for_every_purl(service):
    """M9: one row per (version, defect) for 500 purls lost badges."""
    purls = [_p(f"dep-{i}") for i in range(WIDE - LIBS, WIDE)]
    severities = service.get_vulnerability_severities_for_versions(purls)
    assert len(severities) == LIBS
    assert set(severities.values()) == {"CRITICAL"}
    vex = service.get_vex_statuses_for_versions(purls)
    assert len(vex) == LIBS
    assert set(vex.values()) == {"not_affected"}


def test_vulnerability_summary_stats_counts_every_defect(service):
    """M14: one row per defect, cut at 10,000."""
    stats = service.get_vulnerability_summary_stats(False, version_scope="all")
    assert stats["total"] == WIDE + CVES + 1
    assert stats["severity_counts"]["MEDIUM"] == WIDE
    # affected_versions are distinct by version name, as on the report page:
    # every dep-* library is "1.0", so each CVE-D-* counts one.
    assert stats["total_affected"] == WIDE + CVES + 1
    assert stats["with_vex"] == CVES


@pytest.fixture
def small_pages(monkeypatch):
    """Force every keyset read across many page boundaries (review finding L8)."""
    from sbom_graph_api.services import falkordb_service as fs

    monkeypatch.setattr(fs, "PAGE_ROWS", 97)
    monkeypatch.setattr(FalkorDBService, "_LEVEL_BATCH", 89)


def test_small_pages_give_the_same_answers(service, request):
    """Each paged read returns the same answer at 97-row pages as at 5,000."""

    def answers():
        impact_d = service.get_source_repo_impact(REPO_D, max_depth=5)
        plan = service.compute_patch_plan("CVE-D-1", max_depth=3)
        vulns = service.get_package_vulnerabilities(BIG_APP_PURL, include_dependencies=True)
        return {
            "h7": sorted(
                (v["affected_project"], v["defect_id"])
                for v in service.get_vulnerabilities_by_source_repo(REPO_D)
            ),
            "h5_packages": sorted(
                (p["project_name"], p["direct_dependants"], p["transitive_dependants"])
                for p in impact_d["packages"]
            ),
            "h5_dependants": len(impact_d["dependants"]),
            "h3": (plan["total_affected"], plan["truncated"]),
            "h4": service.compute_blast_radius(WIDE_PURL, max_depth=3)["total_affected"],
            "h6": sorted((v["package"], v["id"]) for v in vulns["transitive_vulnerabilities"]),
            "h2": len(
                service.walk_transitive_dependants("wide-lib", "1.0", skip_scan_filter=True)[1]
            ),
        }

    full = answers()
    request.getfixturevalue("small_pages")
    assert answers() == full
    assert full["h7"] and full["h5_packages"] and full["h6"]


@pytest.fixture
def small_node_cap(monkeypatch):
    from sbom_graph_api.services import falkordb_service as fs

    monkeypatch.setattr(fs, "MAX_TRANSITIVE_NODES", 100)


def test_node_cap_is_checked_within_a_level(service, small_node_cap):
    """Review finding M3: the cap was checked only after a whole level, so one
    level of a hub package read every parent into memory."""
    blast = service.compute_blast_radius(WIDE_PURL, max_depth=3)
    assert blast["total_affected"] <= 100
    assert blast["truncated"] is True
    plan = service.compute_patch_plan("CVE-W", max_depth=3)
    assert plan["total_affected"] <= 100
    assert plan["truncated"] is True
    vulns = service.get_package_vulnerabilities(BIG_APP_PURL, include_dependencies=True)
    assert vulns["transitive_truncated"] is True


def test_package_vulnerabilities_reports_a_complete_walk(service):
    """Review finding M1: H6 had no flag for a cut walk."""
    vulns = service.get_package_vulnerabilities(BIG_APP_PURL, include_dependencies=True)
    assert vulns["transitive_truncated"] is False
    shallow = service.get_package_vulnerabilities(
        BIG_APP_PURL, include_dependencies=True, max_depth=0
    )
    assert shallow["transitive_truncated"] is True
