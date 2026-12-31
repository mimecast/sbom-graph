"""Unit tests for version-scope filtering (todo.md section 18).

Validators, the scope helpers, and each endpoint's defaults, explicit values,
invalid input and the ``latest_only`` alias. Real-graph behaviour is in
tests/test_version_scope_integration.py.
"""

from unittest.mock import MagicMock, patch

import pytest

from sbom_graph_api.utils.validation import (
    build_url_params,
    parse_tristate_boolean,
    validate_version_scope,
)
from sbom_graph_api.utils.version_scope import (
    ScopeArgs,
    affected_project_statuses,
    in_scope,
    parse_scope_args,
    reached_project_statuses,
    scope_predicate,
    summarise_statuses,
)


class TestValidators:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            (None, "latest"),
            ("", "latest"),
            ("  ", "latest"),
            ("all", "all"),
            ("LATEST", "latest"),
            (" latest_minor ", "latest_minor"),
            ("newest", None),
            ("latest' OR 1=1", None),
        ],
    )
    def test_validate_version_scope(self, raw, expected):
        assert validate_version_scope(raw) == expected

    @pytest.mark.parametrize(
        "raw,default,expected",
        [
            (None, True, True),
            ("", True, True),
            ("false", True, False),
            ("FALSE", True, False),
            ("0", True, False),
            ("no", True, False),
            ("off", True, False),
            ("true", False, True),
            ("1", False, True),
            ("maybe", True, None),
        ],
    )
    def test_parse_tristate_boolean(self, raw, default, expected):
        assert parse_tristate_boolean(raw, default) is expected

    def test_build_url_params_writes_explicit_false_when_default_true(self):
        assert build_url_params(internal_only=False, internal_only_default=True) == (
            "internal_only=false"
        )
        assert build_url_params(internal_only=False) == ""
        assert build_url_params(version_scope="all") == "version_scope=all"


class TestHelpers:
    def test_scope_predicate_is_constant_and_parameterised(self):
        pred = scope_predicate("v")
        assert "$version_scope" in pred
        assert "coalesce(v.is_latest, true)" in pred
        assert "coalesce(v.is_latest_minor, true)" in pred

    @pytest.mark.parametrize("bad", ["v)", "V", "v.name", "1v", "v; DROP", ""])
    def test_scope_predicate_rejects_unsafe_variable(self, bad):
        with pytest.raises(ValueError):
            scope_predicate(bad)

    def test_in_scope_treats_missing_flags_as_in_scope(self):
        assert in_scope({}, "latest")
        assert in_scope({"is_latest": None}, "latest")
        assert not in_scope({"is_latest": False}, "latest")
        assert in_scope({"is_latest": False, "is_latest_minor": True}, "latest_minor")
        assert in_scope({"is_latest": False}, "all")

    def test_reached_statuses(self):
        nodes = [
            {"project_name": "a", "is_latest": False},
            {"project_name": "a", "is_latest": True},
            {"project_name": "b", "is_latest": False},
            {"project_name": "c"},
            {"project_name": "b", "project_group": "g", "is_latest": True},
        ]
        statuses = reached_project_statuses(nodes)
        assert statuses[("", "a")] == "vulnerable_in_latest"
        assert statuses[("", "b")] == "patched_in_latest"
        assert statuses[("", "c")] == "unknown"
        assert statuses[("g", "b")] == "vulnerable_in_latest"

    def test_affected_statuses_respect_vex(self):
        affected = [
            {"project_name": "lib", "version": "1.0", "is_latest": False, "latest_version": "2.0"},
            {
                "project_name": "lib",
                "version": "2.0",
                "is_latest": True,
                "vex_status": "not_affected",
            },
            {"project_name": "app", "version": "3.0", "is_latest": True, "vex_status": "affected"},
            {"project_name": "fix", "version": "1.0", "is_latest": True, "vex_status": "fixed"},
            {"project_name": "new", "version": "1.0"},
        ]
        result = {p["project_name"]: p["status"] for p in affected_project_statuses(affected)}
        assert result == {
            "app": "vulnerable_in_latest",
            "fix": "patched_in_latest",
            "lib": "patched_in_latest",
            "new": "unknown",
        }
        counts = summarise_statuses(affected_project_statuses(affected))
        assert counts == {"vulnerable_in_latest": 1, "patched_in_latest": 2, "unknown": 1}

    def test_parse_scope_args_alias_and_errors(self, app):
        with app.test_request_context():
            assert parse_scope_args({}) == ScopeArgs("latest", True)
            assert parse_scope_args({"internal_only": "false"}) == ScopeArgs("latest", False)
            assert parse_scope_args({"latest_only": "true"}, latest_only_alias=True) == ScopeArgs(
                "latest", True
            )
            assert parse_scope_args({"latest_only": "false"}, latest_only_alias=True) == ScopeArgs(
                "all", True
            )
            # Explicit version_scope wins over the alias.
            assert parse_scope_args(
                {"latest_only": "true", "version_scope": "all"}, latest_only_alias=True
            ) == ScopeArgs("all", True)
            # Without the alias flag, latest_only is ignored.
            assert parse_scope_args({"latest_only": "false"}) == ScopeArgs("latest", True)
            resp, status = parse_scope_args({"version_scope": "bogus"})
            assert status == 400
            assert "bogus" not in resp.get_data(as_text=True)
            _, status = parse_scope_args({"internal_only": "perhaps"})
            assert status == 400

    def test_scope_args_url_params_and_meta(self):
        scope = ScopeArgs("latest_minor", False)
        assert scope.url_params() == {"internal_only": "false", "version_scope": "latest_minor"}
        assert scope.meta(True) == {
            "version_scope": "latest_minor",
            "internal_only": False,
            "version_flags_complete": True,
        }
        assert scope.label == "Latest release per minor line"


def _vuln_service():
    service = MagicMock()
    service.get_all_vulnerabilities_paged.return_value = [
        {
            "defect_id": "CVE-1",
            "severity": "HIGH",
            "affected_versions": [
                {"project_name": "lib", "version": "2.0", "is_latest": True},
            ],
            "project_status": [
                {
                    "project_name": "lib",
                    "project_group": "",
                    "latest_version": "2.0",
                    "latest_approximate": False,
                    "status": "vulnerable_in_latest",
                }
            ],
        }
    ]
    service.count_all_vulnerabilities.return_value = 1
    service.get_vulnerability_summary_stats.return_value = {
        "total": 1,
        "with_vex": 0,
        "severity_counts": {"HIGH": 1},
        "total_affected": 1,
    }
    service.version_flags_complete.return_value = False
    return service


class TestVulnerabilityReportRoute:
    URL = "/reports/vulnerabilities"

    def _get(self, client, service, query=""):
        with patch(
            "sbom_graph_api.routes.reports.vulnerabilities.get_falkordb_service",
            return_value=service,
        ):
            resp = client.get(self.URL + query)
            resp.get_data()  # exports stream: consume inside the patch
            return resp

    def test_defaults_are_latest_and_internal(self, client):
        service = _vuln_service()
        resp = self._get(client, service)
        assert resp.status_code == 200
        kwargs = service.get_all_vulnerabilities_paged.call_args
        assert kwargs.args[0] is True  # internal_only
        assert kwargs.kwargs["version_scope"] == "latest"
        assert service.count_all_vulnerabilities.call_args.kwargs["version_scope"] == "latest"
        html = resp.get_data(as_text=True)
        assert "Vulnerable in latest release" in html
        assert "versionScopeSelect" in html
        # Flags not computed yet: the page says so.
        # Requirement change (review finding LOW 6, 2026-12-30): the banner
        # also covers stale dependant counts.
        assert "Latest-release flags or dependant counts are not up to date" in html
        # The download links carry the scope, and internal_only explicitly.
        assert "version_scope=latest" in html
        assert "safe" not in html.lower().replace("safe_", "")

    def test_explicit_all_and_internal_false(self, client):
        service = _vuln_service()
        self._get(client, service, "?version_scope=all&internal_only=false")
        call = service.get_all_vulnerabilities_paged.call_args
        assert call.args[0] is False
        assert call.kwargs["version_scope"] == "all"

    def test_latest_minor(self, client):
        service = _vuln_service()
        self._get(client, service, "?version_scope=latest_minor")
        assert (
            service.get_all_vulnerabilities_paged.call_args.kwargs["version_scope"]
            == "latest_minor"
        )

    def test_invalid_scope_is_400(self, client):
        service = _vuln_service()
        resp = self._get(client, service, "?version_scope=newest")
        assert resp.status_code == 400
        service.get_all_vulnerabilities_paged.assert_not_called()

    def test_json_records_scope(self, client):
        service = _vuln_service()
        resp = self._get(client, service, "?format=json&version_scope=all&internal_only=false")
        body = resp.get_json()
        assert body["version_scope"] == "all"
        assert body["internal_only"] is False
        assert body["version_flags_complete"] is False
        assert body["data"][0]["project_status"][0]["status"] == "vulnerable_in_latest"

    def test_excel_has_status_columns(self, client):
        import io

        from openpyxl import load_workbook

        service = _vuln_service()
        resp = self._get(client, service, "?format=excel")
        wb = load_workbook(io.BytesIO(resp.data))
        header = [c.value for c in next(wb.worksheets[0].iter_rows(max_row=1))]
        assert "Vulnerable in latest release" in header
        summary = {r[0].value: r[1].value for r in wb["Summary"].iter_rows(min_row=2)}
        assert summary["Version Scope"] == "Latest release per project"


class TestApplicationsRoute:
    def _get(self, client, query=""):
        service = MagicMock()
        service.get_all_applications.return_value = []
        service.count_all_applications.return_value = 0
        service.count_unique_applications.return_value = 0
        service.version_flags_complete.return_value = True
        with patch(
            "sbom_graph_api.routes.reports.inventory.get_falkordb_service",
            return_value=service,
        ):
            resp = client.get("/reports/applications" + query)
            resp.get_data()  # JSON exports stream: consume inside the patch
        return resp, service

    def test_default_latest_internal(self, client):
        resp, service = self._get(client, "?format=json")
        call = service.get_all_applications.call_args.kwargs
        assert call["version_scope"] == "latest"
        assert call["internal_only"] is True
        assert resp.get_json()["version_mode"] == "latest_only"

    def test_latest_only_false_alias_means_all(self, client):
        _, service = self._get(client, "?latest_only=false&format=json")
        assert service.get_all_applications.call_args.kwargs["version_scope"] == "all"
        assert service.count_all_applications.call_args.kwargs["version_scope"] == "all"

    def test_latest_only_true_alias(self, client):
        _, service = self._get(client, "?latest_only=true&internal_only=false&format=json")
        call = service.get_all_applications.call_args.kwargs
        assert call["version_scope"] == "latest"
        assert call["internal_only"] is False


class TestApiV1Routes:
    def _service(self):
        service = MagicMock()
        service.version_flags_complete.return_value = True
        service.compute_blast_radius.return_value = {"package": "p", "frontiers": []}
        service.compute_patch_plan.return_value = {"defect": {"id": "CVE-1"}, "frontiers": []}
        service.get_vulnerabilities_by_source_repo.return_value = []
        service.get_remediation_priorities.return_value = []
        service.get_transitive_dependants_scoped.return_value = []
        return service

    @pytest.mark.parametrize(
        "url,method",
        [
            ("/api/v1/blast-radius/pkg:npm/a@1.0.0", "compute_blast_radius"),
            ("/api/v1/patch-plan/CVE-2024-1", "compute_patch_plan"),
            (
                "/api/v1/source/vulnerabilities?repo_url=https://github.com/a/b",
                "get_vulnerabilities_by_source_repo",
            ),
            ("/api/v1/analysis/remediation-priorities", "get_remediation_priorities"),
            ("/api/v1/package/pkg:npm/a@1.0.0/dependants", "get_transitive_dependants_scoped"),
        ],
    )
    def test_defaults_and_meta(self, client, url, method):
        service = self._service()
        with patch("sbom_graph_api.routes.api_v1.get_falkordb_service", return_value=service):
            resp = client.get(url)
            assert resp.status_code == 200
            kwargs = getattr(service, method).call_args.kwargs
            assert kwargs["version_scope"] == "latest"
            assert kwargs["internal_only"] is True
            body = resp.get_json()
            body = body.get("data", body)
            assert body["version_scope"] == "latest"
            assert body["internal_only"] is True

            sep = "&" if "?" in url else "?"
            resp = client.get(f"{url}{sep}version_scope=all&internal_only=false")
            kwargs = getattr(service, method).call_args.kwargs
            assert (kwargs["version_scope"], kwargs["internal_only"]) == ("all", False)

            resp = client.get(f"{url}{sep}version_scope=everything")
            assert resp.status_code == 400

    def test_package_vulns_annotated(self, client):
        service = self._service()
        service.get_package_vulnerabilities.return_value = {
            "package": "pkg:npm/a@1.0.0",
            "vulnerabilities": [],
        }
        service.annotate_package_vulns_latest_status.side_effect = lambda r: {
            **r,
            "latest_version": "2.0.0",
        }
        with patch("sbom_graph_api.routes.api_v1.get_falkordb_service", return_value=service):
            resp = client.get("/api/v1/package/pkg:npm/a@1.0.0/vulns")
        assert resp.get_json()["latest_version"] == "2.0.0"


class TestTraversalReportRoutes:
    def test_dependants_report_defaults(self, client):
        service = MagicMock()
        service.find_version.return_value = {"project_name": "lib"}
        service.version_flags_complete.return_value = True
        service.get_dependants_with_partitions_and_paths.return_value = {
            "target": {},
            "stats": {},
            "dependants": [
                {
                    "project_name": "app",
                    "version": "2.0",
                    "labels": [],
                    "paths": [],
                    "latest_status": "patched_in_latest",
                    "latest_version": "3.0",
                }
            ],
        }
        with patch(
            "sbom_graph_api.routes.reports.dependencies.get_falkordb_service",
            return_value=service,
        ):
            resp = client.get("/reports/dependants/lib/1.0.0")
            assert resp.status_code == 200
            assert "Only older releases" in resp.get_data(as_text=True)
            kwargs = service.get_dependants_with_partitions_and_paths.call_args.kwargs
            assert kwargs["version_scope"] == "latest"
            assert service.get_dependants_with_partitions_and_paths.call_args.args[3] is True
            resp = client.get("/reports/dependants/lib/1.0.0?format=json&version_scope=all")
            body = resp.get_json()
            assert body["version_scope"] == "all"

    def test_vulnerability_dependants_status_column(self, client):
        service = MagicMock()
        service.get_vulnerability_by_id.return_value = {"defect_id": "CVE-1"}
        service.version_flags_complete.return_value = True
        service.get_vulnerability_dependants.return_value = [
            {
                "project_name": "app",
                "version": "1.0",
                "partition": 1,
                "labels": [],
                "affected_by": [],
                "latest_status": "patched_in_latest",
                "latest_version": "2.0",
            }
        ]
        with patch(
            "sbom_graph_api.routes.reports.vulnerabilities.get_falkordb_service",
            return_value=service,
        ):
            resp = client.get("/reports/vulnerability-dependants/CVE-1?version_scope=all")
        assert "Patched in latest release" in resp.get_data(as_text=True)
        assert service.get_vulnerability_dependants.call_args.kwargs["version_scope"] == "all"

    def test_source_impact_scope(self, client):
        service = MagicMock()
        service.version_flags_complete.return_value = True
        service.get_source_repo_impact.return_value = {
            "packages": [],
            "affected_applications": [
                {"project_name": "app", "version": "2.0", "latest_status": "vulnerable_in_latest"}
            ],
            "stats": {},
        }
        with patch(
            "sbom_graph_api.routes.reports.inventory.get_falkordb_service",
            return_value=service,
        ):
            resp = client.get("/reports/source-impact?repo_url=https://github.com/a/b")
            assert "Vulnerable in latest release" in resp.get_data(as_text=True)
            assert service.get_source_repo_impact.call_args.kwargs["version_scope"] == "latest"
            resp = client.get("/reports/source-impact?repo_url=https://github.com/a/b&format=json")
            assert resp.get_json()["version_scope"] == "latest"


class TestSyncIngestRefreshesFlags:
    """The API's ?sync=true path refreshes flags like the worker (design §3.1)."""

    def test_cyclonedx_sync_refreshes_flags(self, client):
        project = MagicMock()
        project.name = "app"
        project.group = "com.acme"
        project.purl = "pkg:maven/com.acme/app@2.0.0"
        persistence = MagicMock()
        with (
            patch(
                "sbom_graph_api.routes.ingest.create_ingestion_persistence",
                return_value=persistence,
            ),
            patch("sbom_graph_api.routes.ingest.CycloneDXProcessor") as proc_cls,
        ):
            proc_cls.return_value.process_cyclone_dx_json.return_value = (
                {"a": (project, MagicMock(version="2.0.0"))},
                {},
                {},
            )
            resp = client.post(
                "/ingest/cyclonedx?sync=true",
                json={"sbom": {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}},
            )
        assert resp.status_code == 201
        # Requirement changed 2026-12-30 (maintainer decision: vulnerability
        # views scope by consuming applications; review finding 5): the sync
        # path, like the worker, starts the consumer-flag walk from the
        # ingested versions only, so it passes their keys as well.
        persistence.refresh_version_flags_safely.assert_called_once_with(
            [("com.acme", "app")], [("com.acme", "app", "2.0.0")]
        )

    def test_spdx_sync_passes_version_keys(self, client):
        project = MagicMock()
        project.name = "lib"
        project.group = None
        project.purl = "pkg:npm/lib@1.4.0"
        persistence = MagicMock()
        with (
            patch(
                "sbom_graph_api.routes.ingest.create_ingestion_persistence",
                return_value=persistence,
            ),
            patch("sbom_graph_api.routes.ingest.SPDXProcessor") as proc_cls,
        ):
            proc_cls.return_value.process_spdx_json.return_value = (
                {"a": (project, MagicMock(version="1.4.0"))},
                {},
                {},
            )
            resp = client.post(
                "/ingest/spdx?sync=true",
                json={
                    "sbom": {
                        "spdxVersion": "SPDX-2.3",
                        "SPDXID": "SPDXRef-DOCUMENT",
                        "name": "x",
                        "packages": [],
                    }
                },
            )
        assert resp.status_code == 201, resp.get_data(as_text=True)
        persistence.refresh_version_flags_safely.assert_called_once_with(
            [("", "lib")], [("", "lib", "1.4.0")]
        )


class TestReviewFindingStatusRules:
    """Independent security review, 2026-12-30 (findings 3 and 4).

    "Patched in latest release" is a positive claim; it must not be made
    when a project's flags are missing or the walk was cut short.
    """

    def test_latest_vex_status_prefers_newest_timestamp(self):
        from sbom_graph_api.services.falkordb_service import FalkorDBService

        service = FalkorDBService.__new__(FalkorDBService)
        stmts = [
            {"status": "affected", "timestamp": "2026-12-01T00:00:00Z"},
            {"status": "not_affected", "timestamp": None},
        ]
        assert service._latest_vex_status(stmts) == "affected"
        assert service._latest_vex_status([{"status": "fixed", "timestamp": None}]) == "fixed"

    def test_reached_unflagged_version_is_unknown_not_patched(self):
        nodes = [
            {"project_name": "a", "is_latest": False},
            {"project_name": "a", "is_latest": None},
        ]
        assert reached_project_statuses(nodes)[("", "a")] == "unknown"

    def test_reached_truncated_walk_is_unknown_not_patched(self):
        nodes = [
            {"project_name": "a", "is_latest": False},
            {"project_name": "b", "is_latest": True},
        ]
        statuses = reached_project_statuses(nodes, truncated=True)
        assert statuses[("", "a")] == "unknown"
        assert statuses[("", "b")] == "vulnerable_in_latest"

    def test_affected_unflagged_version_is_unknown_not_patched(self):
        affected = [
            {"project_name": "lib", "version": "1.0", "is_latest": False},
            {"project_name": "lib", "version": "2.0"},
        ]
        assert affected_project_statuses(affected)[0]["status"] == "unknown"
        affected.append({"project_name": "lib", "version": "3.0", "is_latest": True})
        assert affected_project_statuses(affected)[0]["status"] == "vulnerable_in_latest"


class TestConsumerHelpers:
    """Maintainer decision 2026-12-30 (review finding 2): scope by consumers."""

    def test_consumer_predicate_is_parameterised(self):
        from sbom_graph_api.utils.version_scope import consumer_columns, consumer_predicate

        pred = consumer_predicate("v")
        assert "$version_scope" in pred and "$internal_only" in pred
        assert "coalesce(v.latest_internal_app_count, 1) > 0" in pred
        assert "IN ['all', 'latest', 'latest_minor']" in pred
        assert "consumer_sample" in consumer_columns("v")
        for bad in ("v)", "V", ""):
            with pytest.raises(ValueError):
                consumer_predicate(bad)
            with pytest.raises(ValueError):
                consumer_columns(bad)

    def test_consumer_status(self):
        from sbom_graph_api.utils.version_scope import consumer_status

        assert consumer_status([{"latest_consumer_count": 2}]) == "vulnerable_in_latest"
        assert consumer_status([{"latest_consumer_count": 0}]) == "patched_in_latest"
        assert consumer_status([{"latest_consumer_count": None}]) == "unknown"
        # VEX on the vulnerable version: not exposed, whatever consumes it.
        assert (
            consumer_status([{"latest_consumer_count": 3, "vex_status": "not_affected"}])
            == "patched_in_latest"
        )
        assert (
            consumer_status([{"latest_consumer_count": 0}, {"latest_consumer_count": None}])
            == "unknown"
        )
        assert consumer_status([]) == "patched_in_latest"

    def test_consumer_summary(self):
        from sbom_graph_api.utils.version_scope import consumer_summary

        summary = consumer_summary(
            [
                {"consumer_count": 7, "consumer_sample": ["b@1", "a@2"]},
                {"consumer_count": 2, "consumer_sample": ["a@2", "c@1"]},
            ]
        )
        assert summary == {
            "consuming_apps": ["a@2", "b@1", "c@1"],
            "consuming_apps_min_count": 7,
            "consumers_approximate": False,
        }
        many = consumer_summary(
            [{"consumer_count": 1, "consumer_sample": [f"x{i}@1"]} for i in range(9)]
        )
        assert len(many["consuming_apps"]) == 5
        assert many["consuming_apps_min_count"] == 5
        assert consumer_summary([{"consumer_count": None}])["consumers_approximate"] is True
        assert (
            consumer_summary([{"consumer_count": 1, "consumers_approximate": True}])[
                "consumers_approximate"
            ]
            is True
        )


class TestFinding7Performance:
    """Review finding 7: no per-package contact query, no reused-work queries."""

    def _service(self):
        from sbom_graph_api.services.falkordb_service import FalkorDBService

        return FalkorDBService.__new__(FalkorDBService)

    def test_patch_plan_fetches_contacts_once(self):
        service = self._service()
        service.config = MagicMock(internal_label="INTERNAL")
        calls: list[str] = []

        def execute(query, params=None):
            calls.append(query)
            if "MATCH (d:Defect)" in query and "LIMIT 1" in query:
                return [["CVE-1", "CVE-1", "HIGH", [], "d"]]
            if "VERSION_DEFECT" in query and "UNWIND" not in query:
                return [
                    ["lib", "1.0", "pkg:npm/lib@1.0", "", True, True, "1.0", False],
                    ["lib2", "1.0", "pkg:npm/lib2@1.0", "", True, True, "1.0", False],
                ]
            if "DEPENDENCY_VERSION" in query:
                if "pkg:npm/lib@1.0" in (params or {}).get("purls", []):
                    return [
                        ["app", "1.0", "pkg:npm/app@1.0", "", True, True, "1.0", False, True],
                        ["app2", "1.0", "pkg:npm/app2@1.0", "", True, True, "1.0", False, True],
                    ]
                return []
            if "PointOfContact" in query:
                return [
                    [p, f"{p}@example.com", "team", "#c"] for p in (params or {}).get("purls", [])
                ]
            return []

        service.execute_query = execute
        plan = service.compute_patch_plan("CVE-1", version_scope="all")
        assert sum("PointOfContact" in q for q in calls) == 1
        assert len(plan["contacts"]) == 4
        level1 = plan["frontiers"][1]["packages"]
        assert level1[0]["contacts"][0]["email"] == "pkg:npm/app@1.0@example.com"

    def test_blast_radius_reads_the_vulnerability_once(self):
        service = self._service()
        service.get_vulnerability_by_id = MagicMock(
            return_value={"defect_id": "CVE-1", "affected_versions": []}
        )
        service.get_blast_radius("CVE-1")
        assert service.get_vulnerability_by_id.call_count == 1


class TestScopedDependantsStatusNodes:
    """Review 2 finding 7: nodes without a purl still decide the status."""

    def test_latest_release_without_purl_makes_project_vulnerable(self):
        from sbom_graph_api.services.falkordb_service import FalkorDBService

        service = FalkorDBService.__new__(FalkorDBService)
        service.config = MagicMock(internal_label="INTERNAL")
        service.find_version_by_purl = MagicMock(
            return_value={"project_name": "lib", "version_name": "1.0", "project_group": ""}
        )

        def node(name, version, latest, purl=None):
            props = {"project_name": name, "name": version, "is_latest": latest}
            if purl:
                props["package_url"] = purl
            return {"id": f"{name}:{version}", "properties": props, "labels": ["INTERNAL"]}

        nodes = [
            node("lib", "1.0", False, "pkg:npm/lib@1.0"),
            # X's latest release is an Application root without a purl.
            node("X", "2.0", True),
            node("X", "1.0", False, "pkg:npm/X@1.0"),
        ]
        with patch.object(
            FalkorDBService, "walk_transitive_dependants", return_value=(nodes, [], False)
        ):
            rows = service.get_transitive_dependants_scoped(
                "pkg:npm/lib@1.0", version_scope="all", internal_only=False
            )
        assert [r["purl"] for r in rows] == ["pkg:npm/X@1.0"]
        assert rows[0]["latest_status"] == "vulnerable_in_latest"


class TestPagedPostFilters:
    """Review 2 finding 8: VEX and glob filters must agree with the total.

    Pages used to be cut by SKIP/LIMIT before the VEX / defect-id glob
    filters ran, so pages came back short and offsets drifted against
    count_all_vulnerabilities.
    """

    def _service(self, rows):
        from sbom_graph_api.services.falkordb_service import FalkorDBService

        service = FalkorDBService.__new__(FalkorDBService)
        service.config = MagicMock(internal_label="INTERNAL")

        def execute(query, params=None):
            params = params or {}
            if "SKIP $offset LIMIT $limit" in query:
                return rows[params["offset"] : params["offset"] + params["limit"]]
            return rows

        service.execute_query = MagicMock(side_effect=execute)
        return service

    @staticmethod
    def _row(defect_id, vex):
        statements = [{"status": vex, "timestamp": "2026-01-01"}] if vex else []
        return [defect_id, "", "", "HIGH", 7.0, None, None, None, [], None, [], statements]

    def test_vex_filter_pages_agree_with_count(self):
        rows = [self._row(f"CVE-{i}", "not_affected" if i % 2 else None) for i in range(10)]
        service = self._service(rows)
        total = service.count_all_vulnerabilities(vex_filter="hide_not_affected")
        pages = [
            service.get_all_vulnerabilities_paged(
                vex_filter="hide_not_affected", offset=offset, limit=2
            )
            for offset in (0, 2, 4)
        ]
        assert total == 5
        assert [len(p) for p in pages] == [2, 2, 1]
        ids = [v["defect_id"] for p in pages for v in p]
        assert ids == ["CVE-0", "CVE-2", "CVE-4", "CVE-6", "CVE-8"]

    def test_glob_pages_agree_with_count(self):
        rows = [self._row(f"{'GHSA' if i % 3 else 'CVE'}-{i}", None) for i in range(9)]
        service = self._service(rows)
        total = service.count_all_vulnerabilities(defect_id_match="cve-*")
        page = service.get_all_vulnerabilities_paged(defect_id_match="cve-*", offset=0, limit=2)
        rest = service.get_all_vulnerabilities_paged(defect_id_match="cve-*", offset=2, limit=2)
        assert total == 3
        assert [v["defect_id"] for v in page + rest] == ["CVE-0", "CVE-3", "CVE-6"]
