"""CVE impact report and API routes (design §9, R4)."""

from __future__ import annotations

import io
from unittest.mock import MagicMock, patch

import pytest
from openpyxl import load_workbook

from sbom_graph_api.utils.token_scopes import READ, required_scope

REPORT = "sbom_graph_api.routes.reports.vulnerabilities.get_falkordb_service"
API = "sbom_graph_api.routes.api_v1.get_falkordb_service"


def _impact():
    app = {
        "project_name": "app-y",
        "project_group": "com.acme",
        "version": "2.0.0",
        "purl": "",
        "is_internal": True,
        "is_application": True,
        "is_latest": True,
        "is_latest_minor": True,
        "latest_version": "2.0.0",
        "latest_approximate": False,
        "latest_status": "vulnerable_in_latest",
    }
    return {
        "affected_versions": [
            {
                **app,
                "project_name": "=lib",
                "version": "1.0.0",
                "is_application": False,
                "vex_status": None,
                "exposed": True,
            }
        ],
        "direct_dependants": [{**app, "via": ["=lib@1.0.0"]}],
        "affected_applications": [
            {**app, "depth": 1, "path": ["app-y@2.0.0", "<script>x</script>@1.0.0"]}
        ],
        "stats": {
            "affected_versions": 1,
            "exposed_versions": 1,
            "direct_dependants": 1,
            "affected_applications": 1,
            "nodes_visited": 2,
            "max_depth": 25,
            "truncated": False,
        },
    }


def _service(impact=None):
    service = MagicMock()
    service.version_flags_complete.return_value = True
    service.get_cve_impact.return_value = _impact() if impact is None else impact
    service.get_vulnerability_by_id.return_value = {"defect_id": "CVE-1", "title": "t"}
    return service


class TestScopeMap:
    """Both routes are GET only, so API tokens need the read scope."""

    @pytest.mark.parametrize("endpoint", ["reports.cve_impact", "api_v1.get_vulnerability_impact"])
    def test_routes_exist_and_need_read(self, app, endpoint):
        rules = [r for r in app.url_map.iter_rules() if r.endpoint == endpoint]
        assert rules, endpoint
        for rule in rules:
            assert (rule.methods or set()) <= {"GET", "HEAD", "OPTIONS"}
        assert required_scope(endpoint, "GET") == READ
        assert required_scope(endpoint, "POST") is None


class TestReportRoute:
    def test_defaults_are_latest_and_internal(self, client):
        service = _service()
        with patch(REPORT, return_value=service):
            resp = client.get("/reports/cve-impact/CVE-1?format=json")
        assert resp.status_code == 200
        kwargs = service.get_cve_impact.call_args.kwargs
        assert kwargs["version_scope"] == "latest"
        assert kwargs["internal_only"] is True
        assert kwargs["max_depth"] == 25
        body = resp.get_json()
        assert body["version_scope"] == "latest"
        assert body["internal_only"] is True
        assert body["version_flags_complete"] is True
        assert body["affected_applications"][0]["path"][0] == "app-y@2.0.0"

    def test_scope_parameters(self, client):
        service = _service()
        with patch(REPORT, return_value=service):
            client.get(
                "/reports/cve-impact/CVE-1?format=json&version_scope=latest_minor"
                "&internal_only=false&max_depth=3"
            )
        kwargs = service.get_cve_impact.call_args.kwargs
        assert (kwargs["version_scope"], kwargs["internal_only"], kwargs["max_depth"]) == (
            "latest_minor",
            False,
            3,
        )

    @pytest.mark.parametrize(
        "url,status",
        [
            ("/reports/cve-impact/CVE-1;DROP?format=json", 400),
            ("/reports/cve-impact/CVE-1?version_scope=everything", 400),
            ("/reports/cve-impact/CVE-1?internal_only=maybe", 400),
        ],
    )
    def test_invalid_input(self, client, url, status):
        service = _service()
        with patch(REPORT, return_value=service):
            resp = client.get(url)
        assert resp.status_code == status
        service.get_cve_impact.assert_not_called()

    def test_unknown_defect_is_404(self, client):
        service = _service()
        service.get_cve_impact.return_value = None
        with patch(REPORT, return_value=service):
            resp = client.get("/reports/cve-impact/CVE-404")
        assert resp.status_code == 404
        assert resp.get_json() == {"error": "Vulnerability not found"}

    def test_html_escapes_and_links(self, client):
        with patch(REPORT, return_value=_service()):
            resp = client.get("/reports/cve-impact/CVE-1")
        html = resp.get_data(as_text=True)
        assert resp.status_code == 200
        assert "<script>x</script>" not in html
        assert "&lt;script&gt;" in html
        assert "/reports/incident-response/CVE-1?" in html
        assert "/reports/vulnerability-dependants/CVE-1?" in html
        assert "Vulnerable in latest release" in html

    def test_html_truncation_warning(self, client):
        impact = _impact()
        impact["stats"]["truncated"] = True
        with patch(REPORT, return_value=_service(impact)):
            html = client.get("/reports/cve-impact/CVE-1").get_data(as_text=True)
        # Requirement change (review finding MEDIUM 3, 2026-12-30): the walk
        # also stops at an edge limit, and the warning says so.
        assert "stopped at its depth, node or edge limit" in html

    def test_excel_sheets_and_formula_safety(self, client):
        with patch(REPORT, return_value=_service()):
            resp = client.get("/reports/cve-impact/CVE-1?format=excel")
        assert resp.status_code == 200
        wb = load_workbook(io.BytesIO(resp.data))
        assert wb.sheetnames == [
            "Direct Dependants",
            "Affected Applications",
            "Affected Versions",
            "Summary",
        ]
        cell = wb["Affected Versions"]["A2"]
        assert cell.value == "=lib"
        assert cell.data_type == "s"  # text, not a formula (CWE-1236)


class TestApiRoute:
    def test_defaults_and_meta(self, client):
        service = _service()
        with patch(API, return_value=service):
            resp = client.get("/api/v1/vulnerability/CVE-1/impact")
        assert resp.status_code == 200
        kwargs = service.get_cve_impact.call_args.kwargs
        assert (kwargs["version_scope"], kwargs["internal_only"]) == ("latest", True)
        body = resp.get_json()
        body = body.get("data", body)
        assert body["defect_id"] == "CVE-1"
        assert body["version_scope"] == "latest"
        assert body["direct_dependants"][0]["via"] == ["=lib@1.0.0"]

    def test_invalid_and_unknown(self, client):
        service = _service()
        with patch(API, return_value=service):
            assert client.get("/api/v1/vulnerability/CVE%201/impact").status_code == 400
            assert (
                client.get("/api/v1/vulnerability/CVE-1/impact?version_scope=x").status_code == 400
            )
            service.get_cve_impact.return_value = None
            assert client.get("/api/v1/vulnerability/CVE-1/impact").status_code == 404


def test_json_matches_schema(client):
    import jsonschema

    from sbom_graph_api.schemas.definitions import CVE_IMPACT_SCHEMA, SCHEMA_INDEX

    with patch(REPORT, return_value=_service()):
        body = client.get("/reports/cve-impact/CVE-1?format=json").get_json()
    jsonschema.validate(body, CVE_IMPACT_SCHEMA)
    assert SCHEMA_INDEX["cve-impact"]["schema"] is CVE_IMPACT_SCHEMA


def test_unpaged_vulnerability_list_pages_below_the_result_cap():
    """Review finding HIGH 1: FalkorDB cuts results at 10,000 rows, so the
    full list (glob and VEX filter paths) must page, never read one result."""
    from sbom_graph_api.services.falkordb_service import FalkorDBService

    service = FalkorDBService.__new__(FalkorDBService)
    total = 12_345
    seen = []

    def fake(query, params):
        seen.append(params.get("limit"))
        assert "SKIP $offset LIMIT $limit" in query
        assert "id(d)" in query  # deterministic order across pages
        start = params["offset"]
        return [[i] for i in range(start, min(start + params["limit"], total))]

    service.execute_query = fake
    service._vulnerability_row_to_dict = lambda row: {"defect_id": row[0]}
    rows = service.get_all_vulnerabilities(False, None, "all")
    assert [r["defect_id"] for r in rows] == list(range(total))
    assert max(seen) < 10_000


class TestReviewLinksAndLimits:
    """Independent review 2026-12-30, findings LOW 5 and MEDIUM 3."""

    def test_links_encode_slashes_and_carry_the_group(self, client):
        impact = _impact()
        impact["direct_dependants"][0].update(
            {"project_name": "@scope/pkg", "project_group": "", "version": "../../x"}
        )
        with patch(REPORT, return_value=_service(impact)):
            html = client.get("/reports/cve-impact/CVE-1").get_data(as_text=True)
        assert "/reports/dependants/%40scope%2Fpkg/..%2F..%2Fx?" in html
        assert "/reports/dependants/@scope/pkg" not in html

    def test_link_uses_the_purl_route_when_known(self, client):
        impact = _impact()
        impact["direct_dependants"][0]["purl"] = "pkg:npm/%40scope/pkg@1.0.0"
        with patch(REPORT, return_value=_service(impact)):
            html = client.get("/reports/cve-impact/CVE-1").get_data(as_text=True)
        assert "/reports/dependants/purl/pkg%3Anpm/%2540scope/pkg%401.0.0?" in html

    def test_group_is_passed_without_purl(self, client):
        with patch(REPORT, return_value=_service()):
            html = client.get("/reports/cve-impact/CVE-1").get_data(as_text=True)
        assert "project_group=com.acme" in html

    def test_html_shows_at_most_the_display_limit(self, client, monkeypatch):
        from sbom_graph_api.routes.reports import vulnerabilities as module

        monkeypatch.setattr(module, "CVE_IMPACT_HTML_ROWS", 2)
        impact = _impact()
        row = impact["affected_applications"][0]
        impact["affected_applications"] = [{**row, "project_name": f"app-{i}"} for i in range(5)]
        with patch(REPORT, return_value=_service(impact)):
            html = client.get("/reports/cve-impact/CVE-1").get_data(as_text=True)
        assert "app-1" in html and "app-2" not in html
        assert "Showing 2 of 5" in html

    def test_vulnerabilities_page_encodes_defect_link(self, client):
        service = MagicMock()
        service.version_flags_complete.return_value = True
        service.count_all_vulnerabilities.return_value = 1
        service.get_vulnerability_summary_stats.return_value = {}
        service.get_all_vulnerabilities_paged.return_value = [
            {
                "defect_id": "A B?x",
                "severity": "HIGH",
                "affected_versions": [],
                "project_status": [],
            }
        ]
        with patch(REPORT, return_value=service):
            html = client.get("/reports/vulnerabilities").get_data(as_text=True)
        assert "/reports/vulnerability-dependants/A%20B%3Fx?" in html
        assert "/reports/vulnerability-dependants/A B" not in html
