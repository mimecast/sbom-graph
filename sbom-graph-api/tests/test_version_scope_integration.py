"""Version-scope filtering against a real FalkorDB (todo.md section 18).

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set, e.g.:

    docker run -d --rm -p 127.0.0.1:6390:6379 falkordb/falkordb-server:v4.24.1
    SBOM_GRAPH_TEST_FALKORDB_HOST=127.0.0.1 SBOM_GRAPH_TEST_FALKORDB_PORT=6390 \\
        .venv-ci/bin/python -m pytest tests/test_version_scope_integration.py

Each test builds its own throwaway graph, runs the real flag maintenance from
sbom-graph-model (``Persistence.refresh_all_version_flags``) and the real
report queries, and deletes the graph afterwards.
Design: docs/design/version-scope-filtering.md.
"""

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

REPO = "https://github.com/acme/acme-lib"

# (labels, group, name, version, defects)
VERSIONS = [
    ("Library", "org.apache.logging.log4j", "log4j-core", "2.14.1", ["CVE-L"]),
    ("Library", "org.apache.logging.log4j", "log4j-core", "2.17.1", []),
    ("Library:INTERNAL", "com.acme", "acme-lib", "1.0.0", ["CVE-A"]),
    ("Library:INTERNAL", "com.acme", "acme-lib", "1.0.5", ["CVE-A"]),
    ("Library:INTERNAL", "com.acme", "acme-lib", "1.1.0", ["CVE-A"]),
    ("Library:INTERNAL", "com.acme", "acme-lib", "1.2.0-rc.1", []),
    ("Library:INTERNAL", "com.acme", "old-lib", "2.0.0", ["CVE-B"]),
    ("Library:INTERNAL", "com.acme", "old-lib", "2.1.0", []),
    ("Library:INTERNAL", "com.acme", "vex-lib", "3.0.0", ["CVE-C"]),
    ("Library:INTERNAL", "com.acme", "build-lib", "build-a", ["CVE-D"]),
    ("Library:INTERNAL", "com.acme", "build-lib", "build-b", ["CVE-D"]),
    ("Application:INTERNAL", "com.acme", "app-x", "1.0.0", []),
    ("Application:INTERNAL", "com.acme", "app-x", "2.0.0", []),
    ("Application:INTERNAL", "com.acme", "app-y", "1.0.0", []),
    ("Application:INTERNAL", "com.acme", "app-y", "2.0.0", []),
]
# (parent name@version, child name@version)
EDGES = [
    ("app-x@1.0.0", "log4j-core@2.14.1"),
    ("app-x@2.0.0", "log4j-core@2.17.1"),
    ("app-y@1.0.0", "acme-lib@1.0.0"),
    # The latest app release still uses an OLD library version: the walk
    # must not be pruned to latest versions.
    ("app-y@2.0.0", "acme-lib@1.0.0"),
]
# build-lib is not SemVer: ordered by first SBOM ingest. build-b was
# ingested first, build-a last, so build-a is latest (string order would
# say build-b).
INGESTED = {"build-a": "2026-03-01T00:00:00+00:00", "build-b": "2026-01-01T00:00:00+00:00"}


def purl(name: str, version: str) -> str:
    group = next(g for _, g, n, _, _ in VERSIONS if n == name)
    return f"pkg:maven/{group}/{name}@{version}"


@pytest.fixture
def graph_name():
    return f"test_vscope_{uuid.uuid4().hex}"


@pytest.fixture
def persistence(graph_name):
    p = Persistence(host=HOST or "", port=PORT, graph_name=graph_name, password=PASSWORD, ssl=False)
    for labels, group, name, version, defects in VERSIONS:
        # labels come from the constant table above, not from input.
        p.run_query(
            f"CREATE (:Version:{labels} {{project_group: $g, project_name: $n, name: $v,"  # type: ignore[arg-type]
            " package_url: $purl})",
            {"g": group, "n": name, "v": version, "purl": purl(name, version)},
        )
        for defect in defects:
            p.run_query(
                "MATCH (v:Version {package_url: $purl}) MERGE (d:Defect {id: $d})"
                " ON CREATE SET d.severity = 'HIGH' MERGE (v)-[:VERSION_DEFECT]->(d)",
                {"purl": purl(name, version), "d": defect},
            )
    for parent, child in EDGES:
        p.run_query(
            "MATCH (a:Version {package_url: $a}), (b:Version {package_url: $b})"
            " CREATE (a)-[:DEPENDENCY_VERSION]->(b)",
            {"a": purl(*parent.split("@")), "b": purl(*child.split("@"))},
        )
    for version, ingested_at in INGESTED.items():
        p.run_query(
            "MATCH (v:Version {package_url: $purl})"
            " CREATE (v)-[:PRODUCED_BY_SBOM]->(:SBOMRecord {record_id: $rid, ingested_at: $t})",
            {"purl": purl("build-lib", version), "rid": uuid.uuid4().hex, "t": ingested_at},
        )
    # VEX: the latest vex-lib release is not affected by CVE-C.
    p.run_query(
        "MATCH (v:Version {package_url: $purl}), (d:Defect {id: 'CVE-C'})"
        " CREATE (v)-[:HAS_VEX]->(:VexStatement {statement_id: 's1', status: 'not_affected',"
        " timestamp: '2026-06-01T00:00:00Z'})-[:REFERS_TO]->(d)",
        {"purl": purl("vex-lib", "3.0.0")},
    )
    p.run_query(
        "CREATE (:SourceRepository {url: $u})",
        {"u": REPO},
    )
    for version in ("1.0.0", "1.1.0"):
        p.run_query(
            "MATCH (v:Version {package_url: $purl}), (r:SourceRepository {url: $u})"
            " CREATE (v)-[:HAS_SOURCE]->(r)",
            {"purl": purl("acme-lib", version), "u": REPO},
        )
    p.create_indexes()
    yield p
    p.graph.delete()


@pytest.fixture
def service(graph_name, persistence):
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


def _flags(service, name):
    rows = service.execute_query(
        "MATCH (v:Version {project_name: $n}) RETURN v.name, v.is_latest, v.is_latest_minor,"
        " v.latest_version, v.latest_approximate ORDER BY v.name",
        {"n": name},
    )
    return {r[0]: tuple(r[1:]) for r in rows}


def _ids(rows):
    return sorted(r["defect_id"] for r in rows)


def _status(row, project):
    return next(p["status"] for p in row["project_status"] if p["project_name"] == project)


class TestFlagMaintenance:
    def test_backfill_flags_and_marker(self, persistence, service):
        assert service.version_flags_complete() is False
        result = persistence.refresh_all_version_flags()
        assert result["projects"] == 7
        assert service.version_flags_complete() is True

        acme = _flags(service, "acme-lib")
        assert acme["1.1.0"] == (True, True, "1.1.0", False)
        assert acme["1.0.5"] == (False, True, "1.1.0", False)  # latest of 1.0.x
        assert acme["1.0.0"] == (False, False, "1.1.0", False)
        # Pre-release excluded from latest while releases exist.
        assert acme["1.2.0-rc.1"][0] is False
        build = _flags(service, "build-lib")
        assert build["build-a"] == (True, True, "build-a", True)
        assert build["build-b"] == (False, False, "build-a", True)

    def test_stale_consumer_flags_report_incomplete(self, persistence, service):
        """A failed ingest-time consumer refresh must show the banner."""
        from sbom_graph_model import consumer_flags

        persistence.refresh_all_version_flags()
        assert service.version_flags_complete() is True
        consumer_flags.mark_consumers_stale(persistence._flag_rows)
        assert service.version_flags_complete() is False
        persistence.refresh_all_version_flags()  # the backfill clears it
        assert service.version_flags_complete() is True

    def test_incremental_refresh_moves_latest(self, persistence, service):
        persistence.refresh_all_version_flags()
        persistence.run_query(
            "CREATE (:Version:Library:INTERNAL {project_group: 'com.acme',"
            " project_name: 'acme-lib', name: '1.3.0', package_url: $p})",
            {"p": purl("acme-lib", "1.3.0")},
        )
        persistence.refresh_version_flags([("com.acme", "acme-lib")])
        acme = _flags(service, "acme-lib")
        assert acme["1.3.0"][0] is True
        assert acme["1.1.0"][:2] == (False, True)
        assert acme["1.1.0"][2] == "1.3.0"

    def test_before_backfill_latest_shows_unflagged(self, service):
        """Missing flags read as in scope: more rows, never fewer (design §5)."""
        # Requirement change 2026-12-30 (todo.md section 18, maintainer decision
        # on review finding 2): the vulnerability views apply version_scope and
        # internal_only to the applications that CONSUME an affected version,
        # not to the version's own flags or labels.
        # Before the backfill no consumer counts exist, so every CVE is listed
        # (log4j's external CVE-L included: internal_only no longer filters the
        # vulnerable node's own label).
        latest = service.count_all_vulnerabilities(internal_only=True, version_scope="latest")
        everything = service.count_all_vulnerabilities(internal_only=False, version_scope="all")
        assert latest == everything == 5


class TestVulnerabilityReport:
    def test_latest_internal_default_view(self, persistence, service):
        persistence.refresh_all_version_flags()
        rows = service.get_all_vulnerabilities_paged(
            internal_only=True, offset=0, limit=100, version_scope="latest"
        )
        # Requirement change 2026-12-30 (todo.md section 18, maintainer decision
        # on review finding 2): the vulnerability views apply version_scope and
        # internal_only to the applications that CONSUME an affected version,
        # not to the version's own flags or labels.
        # Only CVE-A reaches a latest internal application: app-y 2.0.0 still
        # ships the OLD acme-lib 1.0.0. CVE-B/C/D affect libraries no
        # application consumes; CVE-L is only in the old app-x 1.0.0.
        assert _ids(rows) == ["CVE-A"]
        cve_a = rows[0]
        assert [a["version"] for a in cve_a["affected_versions"]] == ["1.0.0"]
        assert cve_a["consumer_status"] == "vulnerable_in_latest"
        assert cve_a["consuming_apps"] == ["app-y@2.0.0"]
        assert cve_a["consuming_apps_min_count"] == 1
        assert cve_a["consumers_approximate"] is False
        # The library's own latest release (1.1.0) is affected too; the
        # per-project status still uses every affected version.
        assert _status(cve_a, "acme-lib") == "vulnerable_in_latest"

    def test_all_versions_status(self, persistence, service):
        persistence.refresh_all_version_flags()
        rows = service.get_all_vulnerabilities_paged(
            internal_only=False, offset=0, limit=100, version_scope="all"
        )
        by_id = {r["defect_id"]: r for r in rows}
        assert _ids(rows) == ["CVE-A", "CVE-B", "CVE-C", "CVE-D", "CVE-L"]
        assert _status(by_id["CVE-L"], "log4j-core") == "patched_in_latest"
        # Consumers: only the old app-x 1.0.0 ships log4j 2.14.1.
        assert by_id["CVE-L"]["consumer_status"] == "patched_in_latest"
        assert by_id["CVE-A"]["consumer_status"] == "vulnerable_in_latest"
        # No application consumes old-lib: nothing to patch in a latest release.
        assert by_id["CVE-B"]["consumer_status"] == "patched_in_latest"
        assert _status(by_id["CVE-B"], "old-lib") == "patched_in_latest"
        assert _status(by_id["CVE-A"], "acme-lib") == "vulnerable_in_latest"
        assert by_id["CVE-A"]["vulnerable_in_latest_count"] == 1

    def test_latest_minor(self, persistence, service):
        persistence.refresh_all_version_flags()
        rows = service.get_all_vulnerabilities_paged(
            internal_only=True, offset=0, limit=100, version_scope="latest_minor"
        )
        by_id = {r["defect_id"]: r for r in rows}
        # Requirement change 2026-12-30 (todo.md section 18, maintainer decision
        # on review finding 2): the vulnerability views apply version_scope and
        # internal_only to the applications that CONSUME an affected version,
        # not to the version's own flags or labels.
        # app-x 1.0.0 is the latest of its 1.0 line and ships log4j 2.14.1.
        assert _ids(rows) == ["CVE-A", "CVE-L"]
        assert [a["version"] for a in by_id["CVE-A"]["affected_versions"]] == ["1.0.0"]
        assert by_id["CVE-A"]["consuming_apps"] == ["app-y@1.0.0", "app-y@2.0.0"]
        assert by_id["CVE-L"]["consuming_apps"] == ["app-x@1.0.0"]
        # Status is still about the LATEST release: app-x 2.0.0 is clean.
        assert by_id["CVE-L"]["consumer_status"] == "patched_in_latest"

    def test_all_internal_means_consumed_by_any_internal_app(self, persistence, service):
        persistence.refresh_all_version_flags()
        rows = service.get_all_vulnerabilities_paged(
            internal_only=True, offset=0, limit=100, version_scope="all"
        )
        assert _ids(rows) == ["CVE-A", "CVE-L"]

    def test_new_latest_app_on_old_library_after_ingest(self, persistence, service):
        """Ingest-time refresh: a new latest release shipping old-lib 2.0.0."""
        persistence.refresh_all_version_flags()
        assert "CVE-B" not in _ids(
            service.get_all_vulnerabilities_paged(True, offset=0, limit=100, version_scope="latest")
        )
        persistence.run_query(
            "CREATE (:Version:Application:INTERNAL {project_group: 'com.acme',"
            " project_name: 'app-x', name: '3.0.0', package_url: $p})",
            {"p": purl("app-x", "3.0.0")},
        )
        persistence.run_query(
            "MATCH (a:Version {package_url: $a}), (b:Version {package_url: $b})"
            " CREATE (a)-[:DEPENDENCY_VERSION]->(b)",
            {"a": purl("app-x", "3.0.0"), "b": purl("old-lib", "2.0.0")},
        )
        persistence.refresh_version_flags_safely([("com.acme", "app-x"), ("com.acme", "old-lib")])
        rows = service.get_all_vulnerabilities_paged(
            True, offset=0, limit=100, version_scope="latest"
        )
        cve_b = next(r for r in rows if r["defect_id"] == "CVE-B")
        assert cve_b["consuming_apps"] == ["app-x@3.0.0"]
        assert cve_b["consumers_approximate"] is True
        assert service.count_all_vulnerabilities(True, version_scope="latest") == len(rows)

    @pytest.mark.parametrize(
        "scope,internal",
        [
            ("latest", True),
            ("all", False),
            ("latest_minor", True),
            ("all", True),
            ("latest", False),
        ],
    )
    def test_page_and_count_agree(self, persistence, service, scope, internal):
        persistence.refresh_all_version_flags()
        total = service.count_all_vulnerabilities(internal_only=internal, version_scope=scope)
        pages = []
        offset = 0
        while True:
            page = service.get_all_vulnerabilities_paged(
                internal_only=internal, offset=offset, limit=2, version_scope=scope
            )
            if not page:
                break
            pages.extend(page)
            offset += 2
        assert len(pages) == total
        stats = service.get_vulnerability_summary_stats(internal, version_scope=scope)
        assert stats["total"] == total


class TestTraversalReports:
    def test_blast_radius_keeps_old_library_paths(self, persistence, service):
        persistence.refresh_all_version_flags()
        latest = service.compute_blast_radius(
            purl("acme-lib", "1.0.0"), internal_only=True, version_scope="latest"
        )
        listed = [p for f in latest["frontiers"] for p in f["packages"]]
        assert [(p["project_name"], p["version"]) for p in listed] == [("app-y", "2.0.0")]
        assert listed[0]["latest_status"] == "vulnerable_in_latest"
        assert latest["hidden_by_scope"] == 1
        everything = service.compute_blast_radius(
            purl("acme-lib", "1.0.0"), internal_only=True, version_scope="all"
        )
        assert everything["total_affected"] == 2

    def test_patch_plan_status(self, persistence, service):
        persistence.refresh_all_version_flags()
        plan = service.compute_patch_plan("CVE-L", internal_only=False, version_scope="latest")
        levels = {f["level"]: f["packages"] for f in plan["frontiers"]}
        assert [p["version"] for p in levels[0]] == ["2.14.1"]  # cause always listed
        assert 1 not in levels  # app-x 1.0.0 is not app-x's latest release
        assert plan["hidden_by_scope"] == 1
        plan_all = service.compute_patch_plan("CVE-L", internal_only=False, version_scope="all")
        app = plan_all["frontiers"][1]["packages"][0]
        assert (app["project_name"], app["latest_status"]) == ("app-x", "patched_in_latest")
        assert levels[0][0]["latest_status"] == "patched_in_latest"

    def test_dependants_scoped(self, persistence, service):
        persistence.refresh_all_version_flags()
        deps = service.get_transitive_dependants_scoped(
            purl("acme-lib", "1.0.0"), internal_only=True, version_scope="latest"
        )
        assert [(d["project_name"], d["version"], d["latest_status"]) for d in deps] == [
            ("app-y", "2.0.0", "vulnerable_in_latest")
        ]

    def test_vulnerability_dependants_and_incident(self, persistence, service):
        persistence.refresh_all_version_flags()
        deps = service.get_vulnerability_dependants("CVE-L", version_scope="all")
        assert [(d["project_name"], d["version"], d["latest_status"]) for d in deps] == [
            ("app-x", "1.0.0", "patched_in_latest")
        ]
        assert service.get_vulnerability_dependants("CVE-L", version_scope="latest") == []
        blast = service.get_blast_radius("CVE-A", internal_only=True, version_scope="latest")
        assert [a["project_name"] for a in blast["affected_applications"]] == ["app-y"]
        # The cause (affected versions) is listed in full.
        assert len(blast["affected_versions"]) == 3

    def test_dependants_report(self, persistence, service):
        persistence.refresh_all_version_flags()
        report = service.get_dependants_with_partitions_and_paths(
            "acme-lib",
            "1.0.0",
            internal_only=True,
            version_scope="latest",
            project_group="com.acme",
        )
        assert [d["version"] for d in report["dependants"]] == ["2.0.0"]
        assert report["stats"]["hidden_by_scope"] == 1


class TestOtherEndpoints:
    def test_applications(self, persistence, service):
        persistence.refresh_all_version_flags()
        latest = service.get_all_applications(internal_only=True, version_scope="latest")
        assert sorted((a["project_name"], a["version"]) for a in latest) == [
            ("app-x", "2.0.0"),
            ("app-y", "2.0.0"),
        ]
        assert service.count_all_applications(True, version_scope="latest") == 2
        assert service.count_all_applications(True, latest_only=True) == 2
        assert service.count_all_applications(True, version_scope="all") == 4

    def test_source_repo(self, persistence, service):
        persistence.refresh_all_version_flags()
        vulns = service.get_vulnerabilities_by_source_repo(
            REPO, internal_only=False, version_scope="all"
        )
        status = {(v["affected_version"], v["latest_status"]) for v in vulns}
        assert status == {("1.0.0", "vulnerable_in_latest"), ("1.1.0", "vulnerable_in_latest")}
        # Requirement change 2026-12-30 (todo.md section 18, maintainer decision
        # on review finding 2): the vulnerability views apply version_scope and
        # internal_only to the applications that CONSUME an affected version,
        # not to the version's own flags or labels.
        # acme-lib 1.0.0 is shipped by app-y's latest release; 1.1.0 by nothing.
        latest = service.get_vulnerabilities_by_source_repo(REPO, True, "latest")
        assert [v["affected_version"] for v in latest] == ["1.0.0"]
        assert latest[0]["consuming_apps"] == ["app-y@2.0.0"]
        assert latest[0]["consumer_status"] == "vulnerable_in_latest"
        impact = service.get_source_repo_impact(REPO, internal_only=True, version_scope="latest")
        assert [(a["project_name"], a["version"]) for a in impact["affected_applications"]] == [
            ("app-y", "2.0.0")
        ]

    def test_package_status_and_evaluate(self, persistence, service):
        persistence.refresh_all_version_flags()
        result = service.get_package_vulnerabilities(purl("log4j-core", "2.14.1"))
        result = service.annotate_package_vulns_latest_status(result)
        assert result["latest_version"] == "2.17.1"
        assert result["vulnerabilities"][0]["latest_status"] == "patched_in_latest"
        ev = service.evaluate_patch_plan(purl("log4j-core", "2.14.1"), "2.14.1", "2.17.1")
        assert ev["target_is_latest"] is True
        assert ev["resolved"] == ["CVE-L"]

    def test_remediation_priorities_scope(self, persistence, service):
        persistence.refresh_all_version_flags()
        persistence.run_query(
            "CREATE (:TrustScore {purl: $p, effective_score: 2.0})",
            {"p": purl("log4j-core", "2.14.1")},
        )
        assert service.get_remediation_priorities(internal_only=False, version_scope="all")
        # Only app-x 1.0.0 (not its latest release) uses log4j 2.14.1.
        assert service.get_remediation_priorities(internal_only=False, version_scope="latest") == []


def _add_external_intermediate(p):
    """app-z (internal) -> spring-starter (external) -> log4j-core 2.14.1 (CVE-L)."""
    p.run_query(
        "CREATE (:Version:Library {project_group: 'org.spring', project_name: 'spring-starter',"
        " name: '1.0.0', package_url: 'pkg:maven/org.spring/spring-starter@1.0.0'})"
    )
    p.run_query(
        "CREATE (:Version:Application:INTERNAL {project_group: 'com.acme', project_name: 'app-z',"
        " name: '1.0.0', package_url: 'pkg:maven/com.acme/app-z@1.0.0'})"
    )
    for parent, child in (
        ("pkg:maven/com.acme/app-z@1.0.0", "pkg:maven/org.spring/spring-starter@1.0.0"),
        ("pkg:maven/org.spring/spring-starter@1.0.0", purl("log4j-core", "2.14.1")),
    ):
        p.run_query(
            "MATCH (a:Version {package_url: $a}), (b:Version {package_url: $b})"
            " CREATE (a)-[:DEPENDENCY_VERSION]->(b)",
            {"a": parent, "b": child},
        )
    p.refresh_all_version_flags()


class TestReviewFindings:
    """Independent security review, 2026-12-30 (findings 1 and 5).

    With the new defaults (internal_only=true, version_scope=latest), an
    internal application that reaches a vulnerable EXTERNAL library through
    another external package must still be listed: internal_only selects the
    listed nodes, it must not cut the walk.
    """

    def test_blast_radius_walks_through_external_nodes(self, persistence, service):
        _add_external_intermediate(persistence)
        result = service.compute_blast_radius(
            purl("log4j-core", "2.14.1"), internal_only=True, version_scope="latest"
        )
        listed = [
            (p["project_name"], p["version"]) for f in result["frontiers"] for p in f["packages"]
        ]
        assert listed == [("app-z", "1.0.0")]

    def test_patch_plan_external_cause(self, persistence, service):
        _add_external_intermediate(persistence)
        plan = service.compute_patch_plan("CVE-L", internal_only=True, version_scope="latest")
        levels = {f["level"]: f["packages"] for f in plan["frontiers"]}
        assert [p["project_name"] for p in levels[0]] == ["log4j-core"]  # cause listed
        listed = [p["project_name"] for lvl, pkgs in levels.items() if lvl > 0 for p in pkgs]
        assert listed == ["app-z"]

    def test_dependants_views_walk_through_external_nodes(self, persistence, service):
        _add_external_intermediate(persistence)
        scoped = service.get_transitive_dependants_scoped(
            purl("log4j-core", "2.14.1"), internal_only=True, version_scope="latest"
        )
        assert [d["project_name"] for d in scoped] == ["app-z"]
        report = service.get_dependants_with_partitions_and_paths(
            "log4j-core",
            "2.14.1",
            internal_only=True,
            version_scope="latest",
            project_group="org.apache.logging.log4j",
        )
        assert [d["project_name"] for d in report["dependants"]] == ["app-z"]
        vdeps = service.get_vulnerability_dependants(
            "CVE-L", internal_only=True, version_scope="latest"
        )
        assert [d["project_name"] for d in vdeps] == ["app-z"]

    def test_patch_plan_cause_respects_vex(self, persistence, service):
        persistence.refresh_all_version_flags()
        plan = service.compute_patch_plan("CVE-C", internal_only=True, version_scope="latest")
        cause = plan["frontiers"][0]["packages"][0]
        # vex-lib 3.0.0 is the latest release and VEX says not_affected.
        assert (cause["project_name"], cause["latest_status"]) == ("vex-lib", "patched_in_latest")

    def test_source_impact_external_repository(self, persistence, service):
        _add_external_intermediate(persistence)
        ext = "https://github.com/apache/logging-log4j2"
        persistence.run_query(
            "MATCH (v:Version {package_url: $p}) CREATE (v)-[:HAS_SOURCE]->(:SourceRepository {url: $u})",
            {"p": purl("log4j-core", "2.14.1"), "u": ext},
        )
        impact = service.get_source_repo_impact(ext, internal_only=True, version_scope="latest")
        assert [p["project_name"] for p in impact["packages"]] == ["log4j-core"]
        assert [a["project_name"] for a in impact["affected_applications"]] == ["app-z"]
        # Dependants list internal consumers only; spring-starter is walked through.
        assert [d["project_name"] for d in impact["dependants"]] == ["app-z"]


class TestDepthTruncation:
    """A depth cut-off must give "unknown", never "patched" (review follow-up).

    app-x 1.0.0 -> log4j 2.14.1 (depth 1); the latest app-x 2.0.0 reaches
    log4j 2.14.1 only at depth 2, through mid-lib.
    """

    @pytest.fixture
    def deep(self, persistence):
        persistence.run_query(
            "CREATE (:Version:Library:INTERNAL {project_group: 'com.acme', project_name: 'mid-lib',"
            " name: '1.0.0', package_url: 'pkg:maven/com.acme/mid-lib@1.0.0'})"
        )
        for parent, child in (
            (purl("app-x", "2.0.0"), "pkg:maven/com.acme/mid-lib@1.0.0"),
            ("pkg:maven/com.acme/mid-lib@1.0.0", purl("log4j-core", "2.14.1")),
        ):
            persistence.run_query(
                "MATCH (a:Version {package_url: $a}), (b:Version {package_url: $b})"
                " CREATE (a)-[:DEPENDENCY_VERSION]->(b)",
                {"a": parent, "b": child},
            )
        persistence.refresh_all_version_flags()

    def _status(self, rows, project):
        return {r["project_name"]: r["latest_status"] for r in rows}[project]

    def test_dependants_report(self, deep, service):
        shallow = service.get_dependants_with_partitions_and_paths(
            "log4j-core",
            "2.14.1",
            max_depth=1,
            version_scope="all",
            project_group="org.apache.logging.log4j",
        )
        assert self._status(shallow["dependants"], "app-x") == "unknown"
        assert shallow["stats"]["truncated"] is True
        full = service.get_dependants_with_partitions_and_paths(
            "log4j-core",
            "2.14.1",
            max_depth=5,
            version_scope="all",
            project_group="org.apache.logging.log4j",
        )
        assert self._status(full["dependants"], "app-x") == "vulnerable_in_latest"
        assert full["stats"]["truncated"] is False

    def test_dependants_scoped(self, deep, service):
        shallow = service.get_transitive_dependants_scoped(
            purl("log4j-core", "2.14.1"), max_depth=1, version_scope="all"
        )
        assert self._status(shallow, "app-x") == "unknown"
        full = service.get_transitive_dependants_scoped(
            purl("log4j-core", "2.14.1"), max_depth=5, version_scope="all"
        )
        assert self._status(full, "app-x") == "vulnerable_in_latest"

    def test_vulnerability_dependants(self, deep, service):
        shallow = service.get_vulnerability_dependants("CVE-L", max_depth=1, version_scope="all")
        assert self._status(shallow, "app-x") == "unknown"


class TestConsumerFlagReview2:
    """Second independent review (2026-12-30), findings 1-5, on real FalkorDB."""

    def _node(self, persistence, name, version):
        return persistence.run_query(
            "MATCH (v:Version {package_url: $p}) RETURN id(v) AS id,"
            " v.latest_internal_app_count AS li, v.latest_app_count AS l,"
            " v.latest_internal_app_sample AS s",
            {"p": purl(name, version)},
        ).result_set[0]

    def test_merge_write_never_stores_a_stale_zero(self, persistence):
        """Finding 1: the merge runs in the write query, against the stored value."""
        from sbom_graph_model import consumer_flags as cf

        persistence.refresh_all_version_flags()
        node = self._node(persistence, "old-lib", "2.0.0")
        persistence.run_query(
            "MATCH (v:Version) WHERE id(v) = $i SET v.latest_internal_app_count = NULL,"
            " v.latest_app_count = 3",
            {"i": node["id"]},
        )
        row = {"id": node["id"]}
        for variant in cf.VARIANTS:
            row[f"op_{variant}"] = "keep"
            row[variant] = None
            row[f"s_{variant}"] = None
        row["op_latest"], row["latest"], row["s_latest"] = "max", 1, ["x@1"]
        persistence._flag_rows(cf.INCREMENTAL_WRITE_QUERY, {"rows": [row], "read_at": "z"})
        after = self._node(persistence, "old-lib", "2.0.0")
        assert after["li"] is None  # kept "not computed", not a stale 0
        assert after["l"] == 3  # max with the stored value

    def test_root_write_skips_a_node_with_an_incoming_edge(self, persistence):
        from sbom_graph_model import consumer_flags as cf

        persistence.refresh_all_version_flags()
        node = self._node(persistence, "acme-lib", "1.0.0")  # app-y depends on it
        row = {"id": node["id"], "approximate": False}
        for variant in cf.VARIANTS:
            row[variant] = 0
        for variant in cf.SAMPLED_VARIANTS:
            row[f"s_{variant}"] = None
        persistence._flag_rows(cf.ROOT_WRITE_QUERY, {"rows": [row], "read_at": "z"})
        assert self._node(persistence, "acme-lib", "1.0.0")["li"] == 1

    def test_version_keys_refresh_lists_new_release(self, persistence, service):
        """Finding 5: the walk starts from the ingested nodes only."""
        persistence.refresh_all_version_flags()
        persistence.run_query(
            "CREATE (:Version:Application:INTERNAL {project_group: 'com.acme',"
            " project_name: 'app-x', name: '3.0.0', package_url: $p})",
            {"p": purl("app-x", "3.0.0")},
        )
        persistence.run_query(
            "MATCH (a:Version {package_url: $a}), (b:Version {package_url: $b})"
            " CREATE (a)-[:DEPENDENCY_VERSION]->(b)",
            {"a": purl("app-x", "3.0.0"), "b": purl("old-lib", "2.0.0")},
        )
        persistence.refresh_version_flags_safely(
            [("com.acme", "app-x"), ("com.acme", "old-lib")],
            [("com.acme", "app-x", "3.0.0"), ("com.acme", "old-lib", "2.0.0")],
        )
        rows = service.get_all_vulnerabilities_paged(
            True, offset=0, limit=100, version_scope="latest"
        )
        cve_b = next(r for r in rows if r["defect_id"] == "CVE-B")
        assert cve_b["consuming_apps"] == ["app-x@3.0.0"]
        # The new root is exact: it consumes itself only.
        root = self._node(persistence, "app-x", "3.0.0")
        assert root["li"] == 1
        assert root["s"] == ["app-x@3.0.0"]
        assert service.version_flags_complete() is True

    def test_stale_mark_during_backfill_survives_the_marker(self, persistence, service):
        """Finding 2: the marker keeps a stale mark set after the backfill started."""
        from sbom_graph_model import consumer_flags, version_flags

        def backfill_with_failed_ingest() -> int:
            written = consumer_flags.refresh_all_consumer_flags(persistence._flag_rows)
            consumer_flags.mark_consumers_stale(persistence._flag_rows)
            return written

        version_flags.refresh_all_version_flags(
            persistence._flag_rows, before_marker=backfill_with_failed_ingest
        )
        assert service.version_flags_complete() is False
        persistence.refresh_all_version_flags()  # a later backfill clears it
        assert service.version_flags_complete() is True

    def test_labelling_marks_stale(self, persistence, service):
        """Finding 3: new INTERNAL labels are not in the counts until the backfill."""
        persistence.refresh_all_version_flags()
        persistence.apply_internal_label_for_prefix_rules("INTERNAL", [("name", "log4j")])
        assert service.version_flags_complete() is False

    def test_project_latest_is_over_all_versions(self, persistence, service):
        """R1 (maintainer decision 2026-12-30, replaces review 2 finding 4).

        Requirement change: a higher version ingested under a project's name
        becomes its latest, application or not. app-y 9.0.0 (a component
        node) is app-y's latest, so app-y 2.0.0 no longer makes CVE-A (in
        acme-lib 1.0.0) appear under the default view.
        """
        persistence.run_query(
            "CREATE (:Version:Library {project_group: 'com.acme', project_name: 'app-y',"
            " name: '9.0.0', package_url: 'pkg:npm/app-y@9.0.0'})"
        )
        persistence.refresh_all_version_flags()
        rows = service.get_all_vulnerabilities_paged(
            True, offset=0, limit=100, version_scope="latest"
        )
        assert "CVE-A" not in _ids(rows)
        assert "CVE-A" in _ids(
            service.get_all_vulnerabilities_paged(True, offset=0, limit=100, version_scope="all")
        )


class TestDirectDependants:
    """Design §9, R3a: direct latest internal dependants keep a CVE listed."""

    @pytest.fixture
    def lib_only(self, persistence):
        # mid-lib 1.0.0 (internal library, latest) -> ext-z 1.0.0 (CVE-Z).
        # No application consumes either.
        persistence.run_query(
            "CREATE (:Version:Library:INTERNAL {project_group: 'com.acme', project_name: 'mid-lib',"
            " name: '1.0.0', package_url: 'pkg:maven/com.acme/mid-lib@1.0.0'})"
            "-[:DEPENDENCY_VERSION]->"
            "(z:Version:Library {project_group: 'org.z', project_name: 'ext-z', name: '1.0.0',"
            " package_url: 'pkg:maven/org.z/ext-z@1.0.0'})"
            " CREATE (z)-[:VERSION_DEFECT]->(:Defect {id: 'CVE-Z', severity: 'HIGH'})"
        )
        persistence.refresh_all_version_flags()

    def _node(self, persistence, purl_):
        return persistence.run_query(
            "MATCH (v:Version {package_url: $p}) RETURN v.latest_internal_direct_count AS n,"
            " v.latest_internal_direct_sample AS s, v.internal_direct_count AS i,"
            " v.latest_direct_count AS l",
            {"p": purl_},
        ).result_set[0]

    def test_backfill_counts(self, persistence):
        persistence.refresh_all_version_flags()
        acme = self._node(persistence, purl("acme-lib", "1.0.0"))
        # app-y 1.0.0 and 2.0.0 both depend on it; only 2.0.0 is latest.
        assert acme["n"] == 1
        assert acme["s"] == ["app-y@2.0.0"]
        assert acme["i"] == 2

    def test_cve_listed_through_a_direct_latest_dependant(self, lib_only, service):
        rows = service.get_all_vulnerabilities_paged(
            True, offset=0, limit=100, version_scope="latest"
        )
        cve = next(r for r in rows if r["defect_id"] == "CVE-Z")
        assert cve["direct_dependants"] == ["mid-lib@1.0.0"]
        assert cve["direct_status"] == "vulnerable_in_latest"
        assert cve["consuming_apps"] == []
        assert cve["consumer_status"] == "patched_in_latest"
        assert service.count_all_vulnerabilities(True, version_scope="latest") == len(rows)
        stats = service.get_vulnerability_summary_stats(True, version_scope="latest")
        assert stats["total"] == len(rows)

    def test_new_release_without_the_dependency_drops_it(self, lib_only, persistence, service):
        """A project whose latest release no longer depends on it is not listed."""
        persistence.run_query(
            "CREATE (:Version:Library:INTERNAL {project_group: 'com.acme', project_name: 'mid-lib',"
            " name: '1.1.0', package_url: 'pkg:maven/com.acme/mid-lib@1.1.0'})"
        )
        # The ingest-time refresh leaves the old count (more rows) ...
        persistence.refresh_version_flags_safely(
            [("com.acme", "mid-lib")], [("com.acme", "mid-lib", "1.1.0")]
        )
        # ... and the backfill makes it exact.
        persistence.refresh_all_version_flags()
        assert "CVE-Z" not in _ids(
            service.get_all_vulnerabilities_paged(True, offset=0, limit=100, version_scope="latest")
        )
        assert "CVE-Z" in _ids(
            service.get_all_vulnerabilities_paged(True, offset=0, limit=100, version_scope="all")
        )

    def test_ingest_refresh_counts_new_direct_edge(self, lib_only, persistence, service):
        persistence.run_query(
            "MATCH (z:Version {package_url: 'pkg:maven/org.z/ext-z@1.0.0'})"
            " CREATE (:Version:Library:INTERNAL {project_group: 'com.acme', project_name: 'new-lib',"
            " name: '1.0.0', package_url: 'pkg:maven/com.acme/new-lib@1.0.0'})"
            "-[:DEPENDENCY_VERSION]->(z)"
        )
        persistence.refresh_version_flags_safely(
            [("com.acme", "new-lib")], [("com.acme", "new-lib", "1.0.0")]
        )
        z = self._node(persistence, "pkg:maven/org.z/ext-z@1.0.0")
        assert z["n"] == 2
        assert z["s"] == ["mid-lib@1.0.0", "new-lib@1.0.0"]

    def test_missing_counts_list_the_row(self, lib_only, persistence, service):
        persistence.run_query(
            "MATCH (v:Version) REMOVE v.latest_internal_direct_count, v.latest_internal_app_count"
        )
        assert "CVE-Z" in _ids(
            service.get_all_vulnerabilities_paged(True, offset=0, limit=100, version_scope="latest")
        )

    def test_source_repo_rows_carry_direct_fields(self, persistence, service):
        persistence.refresh_all_version_flags()
        rows = service.get_vulnerabilities_by_source_repo(REPO, True, "latest")
        row = next(r for r in rows if r["affected_version"] == "1.0.0")
        assert row["direct_dependants"] == ["app-y@2.0.0"]
        assert row["direct_status"] == "vulnerable_in_latest"


class TestCveImpact:
    """Design §9, R3/R4: direct dependants and affected applications."""

    def _names(self, rows):
        return [f"{r['project_name']}@{r['version']}" for r in rows]

    @pytest.fixture
    def deep(self, persistence):
        """app-x 2.0.0 -> mid-lib 1.0.0 -> log4j 2.14.1; app-e (external) too."""
        persistence.run_query(
            "CREATE (:Version:Library:INTERNAL {project_group: 'com.acme', project_name: 'mid-lib',"
            " name: '1.0.0', package_url: 'pkg:maven/com.acme/mid-lib@1.0.0'})"
        )
        persistence.run_query(
            "CREATE (:Version:Application {project_group: 'org.e', project_name: 'app-e',"
            " name: '1.0.0', package_url: 'pkg:maven/org.e/app-e@1.0.0'})"
        )
        for parent, child in (
            (purl("app-x", "2.0.0"), "pkg:maven/com.acme/mid-lib@1.0.0"),
            ("pkg:maven/com.acme/mid-lib@1.0.0", purl("log4j-core", "2.14.1")),
            ("pkg:maven/org.e/app-e@1.0.0", purl("log4j-core", "2.14.1")),
        ):
            persistence.run_query(
                "MATCH (a:Version {package_url: $a}), (b:Version {package_url: $b})"
                " CREATE (a)-[:DEPENDENCY_VERSION]->(b)",
                {"a": parent, "b": child},
            )
        persistence.refresh_all_version_flags()

    def test_unknown_defect(self, persistence, service):
        assert service.get_cve_impact("CVE-NOPE", "latest", True) is None

    def test_default_scope_lists_latest_endpoints_through_old_versions(self, persistence, service):
        persistence.refresh_all_version_flags()
        impact = service.get_cve_impact("CVE-A", "latest", True)
        # acme-lib 1.0.0 is an OLD version; app-y 2.0.0 (latest) uses it.
        assert self._names(impact["direct_dependants"]) == ["app-y@2.0.0"]
        assert impact["direct_dependants"][0]["via"] == ["acme-lib@1.0.0"]
        assert impact["direct_dependants"][0]["latest_status"] == "vulnerable_in_latest"
        apps = impact["affected_applications"]
        assert self._names(apps) == ["app-y@2.0.0"]
        assert apps[0]["path"] == ["app-y@2.0.0", "acme-lib@1.0.0"]
        assert impact["stats"]["truncated"] is False

    def test_patched_project_shows_only_under_all(self, persistence, service):
        persistence.refresh_all_version_flags()
        latest = service.get_cve_impact("CVE-L", "latest", True)
        assert latest["direct_dependants"] == []
        assert latest["affected_applications"] == []
        everything = service.get_cve_impact("CVE-L", "all", True)
        assert self._names(everything["direct_dependants"]) == ["app-x@1.0.0"]
        assert everything["direct_dependants"][0]["latest_status"] == "patched_in_latest"
        assert everything["affected_applications"][0]["latest_status"] == "patched_in_latest"

    def test_transitive_application_and_direct_library(self, deep, service):
        impact = service.get_cve_impact("CVE-L", "latest", True)
        assert self._names(impact["direct_dependants"]) == ["mid-lib@1.0.0"]
        apps = impact["affected_applications"]
        assert self._names(apps) == ["app-x@2.0.0"]
        assert apps[0]["path"] == ["app-x@2.0.0", "mid-lib@1.0.0", "log4j-core@2.14.1"]
        assert apps[0]["depth"] == 2
        assert apps[0]["latest_status"] == "vulnerable_in_latest"

    def test_internal_only_false_adds_external_application(self, deep, service):
        impact = service.get_cve_impact("CVE-L", "latest", False)
        assert "app-e@1.0.0" in self._names(impact["affected_applications"])
        assert "app-e@1.0.0" in self._names(impact["direct_dependants"])

    def test_depth_cut_off_is_unknown_not_patched(self, deep, service):
        impact = service.get_cve_impact("CVE-L", "all", True, max_depth=1)
        assert impact["stats"]["truncated"] is True
        app_x = next(a for a in impact["affected_applications"] if a["project_name"] == "app-x")
        assert app_x["version"] == "1.0.0"
        assert app_x["latest_status"] == "unknown"
        full = service.get_cve_impact("CVE-L", "all", True, max_depth=5)
        assert full["stats"]["truncated"] is False

    def test_exact_depth_is_not_truncated(self, persistence, service):
        persistence.refresh_all_version_flags()
        impact = service.get_cve_impact("CVE-A", "all", True, max_depth=1)
        assert impact["stats"]["truncated"] is False

    def test_vex_cleared_version_is_not_walked(self, persistence, service):
        persistence.run_query(
            "MATCH (v:Version {package_url: $p})"
            " CREATE (:Version:Application:INTERNAL {project_group: 'com.acme',"
            " project_name: 'app-v', name: '1.0.0', package_url: 'pkg:maven/com.acme/app-v@1.0.0'})"
            "-[:DEPENDENCY_VERSION]->(v)",
            {"p": purl("vex-lib", "3.0.0")},
        )
        persistence.refresh_all_version_flags()
        impact = service.get_cve_impact("CVE-C", "latest", True)
        assert impact["affected_versions"][0]["vex_status"] == "not_affected"
        assert impact["affected_versions"][0]["exposed"] is False
        assert impact["direct_dependants"] == []
        assert impact["affected_applications"] == []

    def test_node_cap_truncates(self, deep, service, monkeypatch):
        monkeypatch.setattr(type(service), "MAX_IMPACT_NODES", 2)
        impact = service.get_cve_impact("CVE-L", "all", True)
        assert impact["stats"]["truncated"] is True


class TestProjectViewsScope:
    """Design §9, R2: the scope predicate in the project/application queries."""

    def test_projects(self, persistence, service):
        persistence.refresh_all_version_flags()
        rows = service.get_all_projects(limit=100, name="app-x", version_scope="latest")
        assert [r["version"] for r in rows] == ["2.0.0"]
        assert service.count_all_projects(name="app-x", version_scope="latest") == 1
        assert service.count_all_projects(name="app-x", version_scope="all") == 2
        assert service.count_unique_projects(name="app-x", version_scope="latest") == 1
        assert len(service.get_all_projects(limit=100, version_scope="all")) == len(VERSIONS)

    def test_application_risk_dashboard(self, persistence, service):
        persistence.refresh_all_version_flags()
        latest = service.get_application_risk_dashboard(version_scope="latest")
        assert sorted((r["project_name"], r["version"]) for r in latest) == [
            ("app-x", "2.0.0"),
            ("app-y", "2.0.0"),
        ]
        assert len(service.get_application_risk_dashboard(version_scope="all")) == 4

    def test_library_usage_and_direct_dependants(self, persistence, service):
        persistence.refresh_all_version_flags()
        usage = service.get_library_version_usage("acme-lib", version_scope="latest")
        v100 = next(v for v in usage["versions"] if v["version"] == "1.0.0")
        assert [d["version"] for d in v100["dependants"]] == ["2.0.0"]
        # Every library version is still listed.
        assert len(usage["versions"]) == 4
        everything = service.get_library_version_usage("acme-lib", version_scope="all")
        v100 = next(v for v in everything["versions"] if v["version"] == "1.0.0")
        assert len(v100["dependants"]) == 2
        direct = service.get_direct_dependants("acme-lib", version_scope="latest")
        assert [d["dependant_version"] for d in direct] == ["2.0.0"]

    def test_snapshots_and_unreleased(self, persistence, service):
        persistence.run_query(
            "MATCH (a:Version {package_url: $a}), (b:Version {package_url: $b})"
            " CREATE (a)-[:DEPENDENCY_VERSION]->(:Version:Library:INTERNAL"
            " {project_group: 'com.acme', project_name: 'snap', name: '1.0-SNAPSHOT'}),"
            " (b)-[:DEPENDENCY_VERSION]->(:Version:Library:INTERNAL"
            " {project_group: 'com.acme', project_name: 'snap2', name: '1.0-SNAPSHOT'})",
            {"a": purl("app-x", "1.0.0"), "b": purl("app-x", "2.0.0")},
        )
        persistence.refresh_all_version_flags()
        latest = service.find_snapshot_dependencies(version_scope="latest")
        assert [r["app_version"] for r in latest if r["application"] == "app-x"] == ["2.0.0"]
        assert service.count_snapshot_dependencies(version_scope="all") >= 2
        assert service.count_snapshot_dependencies(version_scope="latest") == len(latest)
        unreleased = service.get_unreleased_in_production(version_scope="latest")
        assert {r["application_version"] for r in unreleased if r["application"] == "app-x"} <= {
            "2.0.0"
        }


class TestImpactReviewFindings:
    """Independent review 2026-12-30 of the CVE impact report (design §9)."""

    def _names(self, rows):
        return [f"{r['project_name']}@{r['version']}" for r in rows]

    def _hot(self, persistence, fillers: int):
        """hot@1.0.0 (CVE-HOT) with ``fillers`` dependants plus pay-app 1.0.0 / 2.0.0."""
        persistence.run_query(
            "CREATE (h:Version:Library:INTERNAL {project_group: 'com.acme', project_name: 'hot',"
            " name: '1.0.0', package_url: 'pkg:maven/com.acme/hot@1.0.0'})"
            "-[:VERSION_DEFECT]->(:Defect {id: 'CVE-HOT', severity: 'HIGH'})"
        )
        persistence.run_query(
            "MATCH (h:Version {project_name: 'hot'}) UNWIND range(1, $n) AS x"
            " CREATE (:Version:Library {project_group: 'org.f', project_name: 'f' + toString(x),"
            " name: '1.0.0'})-[:DEPENDENCY_VERSION]->(h)",
            {"n": fillers},
        )
        for v in ("1.0.0", "2.0.0"):
            persistence.run_query(
                "MATCH (h:Version {project_name: 'hot'})"
                " CREATE (:Version:Application:INTERNAL {project_group: 'com.acme',"
                " project_name: 'pay-app', name: $v})-[:DEPENDENCY_VERSION]->(h)",
                {"v": v},
            )
        persistence.refresh_all_version_flags()

    def test_high_1_fan_in_over_the_result_cap_is_not_lost(self, persistence, service):
        """More than 10,000 dependants of one version: nothing silently dropped."""
        self._hot(persistence, 10_500)
        impact = service.get_cve_impact("CVE-HOT", "latest", True)
        assert "pay-app@2.0.0" in self._names(impact["direct_dependants"])
        assert "pay-app@2.0.0" in self._names(impact["affected_applications"])
        everything = service.get_cve_impact("CVE-HOT", "all", False)
        assert everything["stats"]["truncated"] is False
        # Every filler, hot's two pay-app releases.
        assert len(everything["direct_dependants"]) == 10_502

    def test_high_1_node_cap_truncates_and_never_says_patched(
        self, persistence, service, monkeypatch
    ):
        self._hot(persistence, 300)
        monkeypatch.setattr(type(service), "MAX_IMPACT_NODES", 50)
        impact = service.get_cve_impact("CVE-HOT", "all", True)
        assert impact["stats"]["truncated"] is True
        statuses = {r["latest_status"] for r in impact["direct_dependants"]}
        statuses |= {r["latest_status"] for r in impact["affected_applications"]}
        assert "patched_in_latest" not in statuses

    def test_high_1_backfill_counts_survive_fan_out_over_the_cap(self, persistence, service):
        """One latest internal app with 12,000 dependencies: every one is counted."""
        persistence.run_query(
            "CREATE (a:Version:Application:INTERNAL {project_group: 'com.acme',"
            " project_name: 'big-app', name: '1.0.0'})"
            " WITH a UNWIND range(1, 12000) AS x"
            " CREATE (a)-[:DEPENDENCY_VERSION]->(:Version:Library {project_group: 'org.b',"
            " project_name: 'b' + toString(x), name: '1.0.0'})"
        )
        persistence.refresh_all_version_flags()
        rows = persistence.run_query(
            "MATCH (v:Version) WHERE v.project_group = 'org.b'"
            " RETURN sum(CASE WHEN v.latest_internal_app_count >= 1 THEN 1 ELSE 0 END),"
            " sum(CASE WHEN v.latest_internal_direct_count >= 1 THEN 1 ELSE 0 END)"
        ).result_set
        assert list(rows[0].values()) == [12000, 12000]
        # The ingest-time refresh from big-app reaches all of them as well.
        persistence.run_query(
            "MATCH (v:Version) WHERE v.project_group = 'org.b'"
            " REMOVE v.latest_internal_direct_count"
        )
        persistence.refresh_direct_flags(
            [("com.acme", "big-app")], [("com.acme", "big-app", "1.0.0")]
        )
        rows = persistence.run_query(
            "MATCH (v:Version) WHERE v.project_group = 'org.b'"
            " RETURN sum(CASE WHEN v.latest_internal_direct_count >= 1 THEN 1 ELSE 0 END)"
        ).result_set
        assert list(rows[0].values()) == [12000]

    def test_medium_2_direct_status_uses_the_whole_walk(self, persistence, service):
        """app-x 1.0.0 is direct; app-x 2.0.0 reaches the CVE transitively: vulnerable."""
        persistence.run_query(
            "CREATE (:Version:Library:INTERNAL {project_group: 'com.acme', project_name: 'mid-lib',"
            " name: '1.0.0', package_url: 'pkg:maven/com.acme/mid-lib@1.0.0'})"
        )
        for parent, child in (
            (purl("app-x", "2.0.0"), "pkg:maven/com.acme/mid-lib@1.0.0"),
            ("pkg:maven/com.acme/mid-lib@1.0.0", purl("log4j-core", "2.14.1")),
        ):
            persistence.run_query(
                "MATCH (a:Version {package_url: $a}), (b:Version {package_url: $b})"
                " CREATE (a)-[:DEPENDENCY_VERSION]->(b)",
                {"a": parent, "b": child},
            )
        persistence.refresh_all_version_flags()
        impact = service.get_cve_impact("CVE-L", "all", True)
        by_name = {f"{r['project_name']}@{r['version']}": r for r in impact["direct_dependants"]}
        assert by_name["app-x@1.0.0"]["latest_status"] == "vulnerable_in_latest"

    def test_low_7_self_loop_is_not_its_own_direct_dependant(self, persistence, service):
        persistence.run_query(
            "MATCH (v:Version {package_url: $p}) CREATE (v)-[:DEPENDENCY_VERSION]->(v)",
            {"p": purl("log4j-core", "2.14.1")},
        )
        persistence.refresh_all_version_flags()
        impact = service.get_cve_impact("CVE-L", "all", False)
        assert "log4j-core@2.14.1" not in self._names(impact["direct_dependants"])


def test_low_8_unique_projects_counts_group_and_name(persistence, service):
    """Review finding LOW 8: two groups with the same project name are two projects."""
    persistence.run_query(
        "CREATE (:Version:Library {project_group: 'org.one', project_name: 'twin', name: '1'}),"
        " (:Version:Library {project_group: 'org.two', project_name: 'twin', name: '1'})"
    )
    persistence.refresh_all_version_flags()
    assert service.count_unique_projects(name="twin", version_scope="all") == 2
