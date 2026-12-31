"""Unit tests for vulnerability enrichment routes."""

from unittest.mock import MagicMock, patch


class TestPackageVulnerabilities:
    """Tests for GET /api/v1/package/<purl>/vulns."""

    def test_returns_direct_vulns(self, client) -> None:
        """Direct vulnerabilities are returned with correct structure."""
        mock_service = MagicMock()
        # Requirement change 2026-12-30 (todo.md section 18.3): the route adds
        # latest-release status via annotate_package_vulns_latest_status; the
        # mock passes the result through unchanged.
        mock_service.annotate_package_vulns_latest_status.side_effect = lambda r: r
        mock_service.get_package_vulnerabilities.return_value = {
            "package": "pkg:maven/org.example/lib@1.0",
            "vulnerabilities": [
                {
                    "id": "CVE-2024-1",
                    "severity": "high",
                    "cvss": 8.1,
                    "cvss_vector": "CVSS:3.1/...",
                    "description": "Test",
                    "aliases": ["GHSA-xxx"],
                    "source": "osv",
                    "last_enriched_at": "2024-06-01T00:00:00Z",
                },
            ],
            "count": 1,
        }

        with patch(
            "sbom_graph_api.routes.api_v1.get_falkordb_service",
            return_value=mock_service,
        ):
            resp = client.get("/api/v1/package/pkg:maven/org.example/lib@1.0/vulns")

        assert resp.status_code == 200
        data = resp.get_json()
        assert data["count"] == 1
        assert data["vulnerabilities"][0]["id"] == "CVE-2024-1"

    def test_include_dependencies(self, client) -> None:
        """Transitive vulnerabilities are included when requested."""
        mock_service = MagicMock()
        # Requirement change 2026-12-30 (todo.md section 18.3): the route adds
        # latest-release status via annotate_package_vulns_latest_status; the
        # mock passes the result through unchanged.
        mock_service.annotate_package_vulns_latest_status.side_effect = lambda r: r
        mock_service.get_package_vulnerabilities.return_value = {
            "package": "pkg:maven/org.example/lib@1.0",
            "vulnerabilities": [],
            "count": 0,
            "transitive_vulnerabilities": [
                {
                    "package": "pkg:maven/dep/a@1.0",
                    "id": "CVE-2024-2",
                    "severity": "medium",
                    "description": "dep vuln",
                    "aliases": [],
                    "source": "osv",
                },
            ],
            "transitive_count": 1,
        }

        with patch(
            "sbom_graph_api.routes.api_v1.get_falkordb_service",
            return_value=mock_service,
        ):
            resp = client.get(
                "/api/v1/package/pkg:maven/org.example/lib@1.0/vulns?include_dependencies=true"
            )

        assert resp.status_code == 200
        data = resp.get_json()
        assert data["transitive_count"] == 1
        mock_service.get_package_vulnerabilities.assert_called_once_with(
            "pkg:maven/org.example/lib@1.0", include_dependencies=True
        )

    def test_invalid_purl_returns_400(self, client) -> None:
        """PURL without pkg: prefix returns 400."""
        resp = client.get("/api/v1/package/not-a-purl/vulns")
        assert resp.status_code == 400

    def test_empty_purl_returns_error(self, client) -> None:
        """Empty PURL path (double slash) returns 404 after redirect."""
        resp = client.get("/api/v1/package//vulns", follow_redirects=True)
        assert resp.status_code in (400, 404)


# TestTriggerEnrichment removed 2026-12-30: the requirement it verified is gone
# (maintainer decision, POST /api/v1/enrich/vulnerabilities removed, threat model
# L11). tests/test_enrich_route_removed.py verifies the removal.


class TestVulnerabilityFreshness:
    """Tests for GET /reports/vulnerability-freshness."""

    def test_json_format(self, client) -> None:
        """JSON format returns streamed data with report_type in meta."""
        rows = [
            {
                "project_group": "com.example",
                "project_name": "my-lib",
                "version_name": "1.0",
                "purl": "pkg:maven/com.example/my-lib@1.0",
                "last_enriched_at": "2024-06-01T00:00:00Z",
            },
            {
                "project_group": "com.example",
                "project_name": "my-app",
                "version_name": "2.0",
                "purl": "pkg:maven/com.example/my-app@2.0",
                "last_enriched_at": None,
            },
        ]
        mock_service = MagicMock()
        mock_service.get_vulnerability_freshness.return_value = rows
        mock_service.count_vulnerability_freshness.return_value = 2

        with patch(
            "sbom_graph_api.routes.reports.vulnerabilities.get_falkordb_service",
            return_value=mock_service,
        ):
            resp = client.get("/reports/vulnerability-freshness?format=json")

        assert resp.status_code == 200
        data = resp.get_json()
        assert data["report_type"] == "vulnerability-freshness"
        assert any(r["purl"] == "pkg:maven/com.example/my-lib@1.0" for r in data["data"])

    def test_html_format(self, client) -> None:
        """HTML format returns table page."""
        mock_service = MagicMock()
        mock_service.get_vulnerability_freshness.return_value = []

        with patch(
            "sbom_graph_api.routes.reports.vulnerabilities.get_falkordb_service",
            return_value=mock_service,
        ):
            resp = client.get("/reports/vulnerability-freshness")

        assert resp.status_code == 200
        assert b"Vulnerability Enrichment Freshness" in resp.data

    def test_internal_only(self, client) -> None:
        """internal_only filter is passed to service."""
        mock_service = MagicMock()
        mock_service.get_vulnerability_freshness.return_value = []
        mock_service.count_vulnerability_freshness.return_value = 0

        with patch(
            "sbom_graph_api.routes.reports.vulnerabilities.get_falkordb_service",
            return_value=mock_service,
        ):
            resp = client.get("/reports/vulnerability-freshness?internal_only=true&format=html")

        assert resp.status_code == 200
        call_kwargs = mock_service.get_vulnerability_freshness.call_args.kwargs
        assert call_kwargs["internal_only"] is True
