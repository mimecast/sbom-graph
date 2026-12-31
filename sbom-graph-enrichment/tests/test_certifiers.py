"""Unit tests for enrichment certifiers."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import httpx
import pytest

from sbom_graph_enrichment.certifiers.base import FindingKind
from sbom_graph_enrichment.certifiers.license import (
    LicenseCertifier,
    _purl_to_coordinates,
    classify_license,
)
from sbom_graph_enrichment.certifiers.osv import (
    OSVCertifier,
    _cvss_vector_to_severity,
    _extract_severity,
)

# Requirement change 2026-12-30 (certifier review, item 1): requests are made
# only for packages the internal-package guard allows, and the guard fails
# closed without a graph; these tests are about external packages. See
# conftest.external_packages_only and tests/test_internal_never_sent.py.
pytestmark = pytest.mark.usefixtures("external_packages_only")


def _mock_response(status_code: int, json_data: dict | None = None) -> httpx.Response:
    """Build an httpx.Response with a request attached so raise_for_status works."""
    request = httpx.Request("GET", "https://test.example.com")
    resp = httpx.Response(status_code, json=json_data, request=request)
    return resp


class TestOSVCertifier:
    """Tests for the OSV.dev certifier."""

    def test_name(self) -> None:
        assert OSVCertifier().name == "osv"

    @patch("sbom_graph_enrichment.certifiers.osv._bucket")
    def test_enrich_returns_vulnerabilities(self, mock_bucket: MagicMock) -> None:
        osv_response = {
            "vulns": [
                {
                    "id": "GHSA-1234-5678-abcd",
                    "summary": "Test vulnerability",
                    "aliases": ["CVE-2024-12345"],
                    "severity": [
                        {
                            "type": "CVSS_V3",
                            "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        }
                    ],
                },
                {
                    "id": "OSV-2024-999",
                    "summary": "Another vuln",
                    "aliases": [],
                    "database_specific": {"severity": "LOW"},
                },
            ]
        }

        mock_response = _mock_response(200, osv_response)
        mock_client = MagicMock(spec=httpx.Client)
        mock_client.post.return_value = mock_response

        certifier = OSVCertifier()
        findings = certifier.enrich(
            "pkg:maven/org.example/lib@1.0.0", client=mock_client
        )

        assert len(findings) == 2
        assert findings[0].kind == FindingKind.VULNERABILITY
        assert findings[0].source == "osv"
        assert findings[0].data["id"] == "GHSA-1234-5678-abcd"
        assert findings[0].data["aliases"] == ["CVE-2024-12345"]
        assert findings[1].data["id"] == "OSV-2024-999"

    @patch("sbom_graph_enrichment.certifiers.osv._bucket")
    def test_enrich_no_vulns(self, mock_bucket: MagicMock) -> None:
        mock_response = _mock_response(200, {"vulns": []})
        mock_client = MagicMock(spec=httpx.Client)
        mock_client.post.return_value = mock_response

        certifier = OSVCertifier()
        findings = certifier.enrich(
            "pkg:maven/org.example/safe@1.0.0", client=mock_client
        )

        assert findings == []


class TestOsvExtractSeverity:
    """Tests for OSV severity extraction helpers."""

    def test_extract_severity_empty_returns_unknown(self) -> None:
        result = _extract_severity({"severity": []})
        assert result["severity"] == "unknown"

    def test_extract_severity_no_severity_uses_database_specific(
        self,
    ) -> None:
        result = _extract_severity({"database_specific": {"severity": "HIGH"}})
        assert result["severity"] == "high"

    def test_cvss_vector_to_severity_empty_returns_unknown(self) -> None:
        assert _cvss_vector_to_severity("") == "unknown"


class TestLicenseCertifier:
    """Tests for the ClearlyDefined certifier."""

    def test_name(self) -> None:
        assert LicenseCertifier().name == "clearlydefined"

    def test_enrich_returns_licenses(self) -> None:
        cd_response = {
            "licensed": {
                "declared": "MIT",
                "discovered": {"expressions": ["MIT", "Apache-2.0"]},
            }
        }

        mock_response = _mock_response(200, cd_response)
        mock_client = MagicMock(spec=httpx.Client)
        mock_client.get.return_value = mock_response

        certifier = LicenseCertifier()
        findings = certifier.enrich(
            "pkg:maven/org.apache/commons-lang3@3.12.0", client=mock_client
        )

        assert len(findings) == 2
        spdx_ids = {f.data["spdx_id"] for f in findings}
        assert spdx_ids == {"MIT", "Apache-2.0"}
        assert all(f.kind == FindingKind.LICENSE for f in findings)

    def test_enrich_404_returns_empty(self) -> None:
        mock_response = _mock_response(404)
        mock_client = MagicMock(spec=httpx.Client)
        mock_client.get.return_value = mock_response

        certifier = LicenseCertifier()
        findings = certifier.enrich("pkg:maven/unknown/pkg@0.0.1", client=mock_client)

        assert findings == []

    def test_enrich_empty_body_returns_empty(self) -> None:
        request = httpx.Request(
            "GET",
            "https://api.clearlydefined.io/definitions/go/golang/foo/bar/v1",
        )
        mock_response = httpx.Response(200, content=b"", request=request)
        mock_client = MagicMock(spec=httpx.Client)
        mock_client.get.return_value = mock_response

        certifier = LicenseCertifier()
        findings = certifier.enrich(
            "pkg:golang/github.com/foo/bar@v1", client=mock_client
        )

        assert findings == []

    def test_enrich_discovered_only(self) -> None:
        cd_response = {
            "licensed": {
                "declared": None,
                "discovered": {"expressions": ["Apache-2.0"]},
            }
        }
        mock_response = _mock_response(200, cd_response)
        mock_client = MagicMock(spec=httpx.Client)
        mock_client.get.return_value = mock_response

        certifier = LicenseCertifier()
        findings = certifier.enrich(
            "pkg:maven/org.apache/commons@1.0", client=mock_client
        )

        assert len(findings) == 1
        assert findings[0].data["spdx_id"] == "Apache-2.0"


class TestPurlToCoordinates:
    """Tests for purl-to-ClearlyDefined coordinate conversion."""

    def test_maven(self) -> None:
        assert (
            _purl_to_coordinates("pkg:maven/org.apache/commons-lang3@3.12.0")
            == "maven/mavencentral/org.apache/commons-lang3/3.12.0"
        )

    def test_npm_scoped(self) -> None:
        assert (
            _purl_to_coordinates("pkg:npm/%40angular/core@16.0.0")
            == "npm/npmjs/%40angular/core/16.0.0"
        )

    def test_pypi(self) -> None:
        assert (
            _purl_to_coordinates("pkg:pypi/-/requests@2.31.0")
            == "pypi/pypi/-/requests/2.31.0"
        )

    def test_golang_simple(self) -> None:
        assert (
            _purl_to_coordinates("pkg:golang/github.com/gorilla/context@v1.0.0")
            == "go/golang/github.com%2Fgorilla/context/v1.0.0"
        )

    def test_golang_deep_path(self) -> None:
        assert (
            _purl_to_coordinates(
                "pkg:golang/github.com/aws/aws-sdk-go-v2/service/secretsmanager@v1.35"
            )
            == "go/golang/github.com%2Faws%2Faws-sdk-go-v2%2Fservice/secretsmanager/v1.35"
        )

    def test_golang_single_segment(self) -> None:
        assert _purl_to_coordinates("pkg:golang/foo@v1.0.0") == "go/golang/-/foo/v1.0.0"

    def test_unsupported_type(self) -> None:
        assert _purl_to_coordinates("pkg:deb/debian/curl@7.88.1") is None

    def test_invalid_purl(self) -> None:
        assert _purl_to_coordinates("not-a-purl") is None

    def test_path_traversal_in_version_is_neutralised(self) -> None:
        # SECURITY (CWE-22): a crafted PURL must not introduce path separators or
        # ``..`` traversal into the fixed ClearlyDefined host path.
        coord = _purl_to_coordinates("pkg:npm/foo@1.0/../../../admin")
        assert coord is not None
        assert "/../" not in coord
        assert coord.startswith("npm/npmjs/-/foo/")
        # the malicious version segment has its separators encoded (no raw "/")
        assert coord == "npm/npmjs/-/foo/1.0%2F..%2F..%2F..%2Fadmin"

    def test_already_encoded_scope_not_double_encoded(self) -> None:
        # decode-then-encode must not turn %40 into %2540
        assert (
            _purl_to_coordinates("pkg:npm/%40angular/core@16.0.0")
            == "npm/npmjs/%40angular/core/16.0.0"
        )


class TestClassifyLicense:
    """Tests for SPDX-to-risk-category classification."""

    @pytest.mark.parametrize(
        "spdx_id,expected",
        [
            ("MIT", "permissive"),
            ("Apache-2.0", "permissive"),
            ("LGPL-3.0-only", "weak_copyleft"),
            ("MPL-2.0", "weak_copyleft"),
            ("GPL-3.0-only", "strong_copyleft"),
            ("AGPL-3.0-only", "strong_copyleft"),
            ("SSPL-1.0", "strong_copyleft"),
            ("CustomLicense-1.0", "unknown"),
        ],
    )
    def test_classify(self, spdx_id: str, expected: str) -> None:
        assert classify_license(spdx_id) == expected
