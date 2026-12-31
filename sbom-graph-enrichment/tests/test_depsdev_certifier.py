"""Unit tests for the deps.dev certifier."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import httpx
import pytest

from sbom_graph_enrichment.certifiers import depsdev
from sbom_graph_enrichment.certifiers.base import FindingKind
from sbom_graph_enrichment.certifiers.depsdev import (
    DepsDevCertifier,
    _fetch_project,
    purl_to_depsdev_params,
)


@pytest.fixture(autouse=True)
def _external_packages_only():
    """Requirement change 2026-12-30 (review finding H1): the certifier now
    asks an internal-package guard before every request, and the guard fails
    closed without a graph. These tests are about the request itself, for
    external packages, so the guard allows them; the guard has its own tests
    in ``tests/test_depsdev_internal_guard.py``."""
    guard = MagicMock()
    guard.refuses.return_value = False
    with patch.object(depsdev, "get_internal_guard", return_value=guard):
        yield


def _mock_response(
    status_code: int, json_data: dict | list | None = None
) -> httpx.Response:
    request = httpx.Request("GET", "https://test.example.com")
    return httpx.Response(status_code, json=json_data, request=request)


class TestPurlToDepsdevParams:
    """Tests for PURL-to-deps.dev system mapping."""

    def test_maven(self) -> None:
        result = purl_to_depsdev_params("pkg:maven/org.apache/commons@3.12.0")
        assert result == {
            "system": "MAVEN",
            "package": "org.apache:commons",
            "version": "3.12.0",
        }

    # Requirement change (2026-12-30, docs/design/dependency-freshness-upstream.md
    # §4.2): the mapping now wraps the model's strict purl parsing. The tests
    # below used a "-" placeholder namespace that is not part of the purl
    # spec and that the model rejects (or reads as a scope), so they use
    # spec purls; a scope is returned decoded ("@angular/core", encoded once
    # by the caller, not "%40angular/core", which was encoded twice); NuGet
    # names are lowercase and PyPI names PEP 503, as deps.dev canonicalises
    # them; and a Go module path is the purl's namespace plus name, not one
    # "%2F"-encoded segment (the model rejects a decoded "/" in a segment).
    def test_npm_unscoped(self) -> None:
        result = purl_to_depsdev_params("pkg:npm/lodash@4.17.21")
        assert result == {"system": "NPM", "package": "lodash", "version": "4.17.21"}

    def test_npm_scoped(self) -> None:
        result = purl_to_depsdev_params("pkg:npm/%40angular/core@16.0.0")
        assert result == {
            "system": "NPM",
            "package": "@angular/core",
            "version": "16.0.0",
        }

    def test_pypi(self) -> None:
        result = purl_to_depsdev_params("pkg:pypi/requests@2.31.0")
        assert result == {"system": "PYPI", "package": "requests", "version": "2.31.0"}

    def test_nuget(self) -> None:
        result = purl_to_depsdev_params("pkg:nuget/Newtonsoft.Json@13.0.1")
        assert result == {
            "system": "NUGET",
            "package": "newtonsoft.json",
            "version": "13.0.1",
        }

    def test_cargo(self) -> None:
        result = purl_to_depsdev_params("pkg:cargo/serde@1.0.0")
        assert result == {"system": "CARGO", "package": "serde", "version": "1.0.0"}

    def test_golang(self) -> None:
        result = purl_to_depsdev_params("pkg:golang/github.com/org/repo@v1.0.0")
        assert result == {
            "system": "GO",
            "package": "github.com/org/repo",
            "version": "v1.0.0",
        }

    def test_unsupported_type(self) -> None:
        assert purl_to_depsdev_params("pkg:deb/debian/curl@7.88.1") is None

    def test_invalid_purl(self) -> None:
        assert purl_to_depsdev_params("not-a-purl") is None


class TestPurlToDepsdevParamsDefects:
    """The §4.2 defects (docs/design/dependency-freshness-upstream.md).

    ``purl_to_depsdev_params`` now wraps the model's purl parsing
    (``sbom_graph_model.upstream_key.parse_upstream_purl``), so the certifier
    and the upstream task name a package the same way.
    """

    def test_qualifiers_not_in_version(self) -> None:
        result = purl_to_depsdev_params(
            "pkg:maven/org.apache/commons@3.12.0?type=jar&classifier=sources"
        )
        assert result is not None
        assert result["version"] == "3.12.0"

    def test_subpath_not_in_version(self) -> None:
        result = purl_to_depsdev_params("pkg:golang/github.com/org/repo@v1.0.0#sub/dir")
        assert result is not None
        assert result["version"] == "v1.0.0"

    def test_scope_decoded_before_encoding(self) -> None:
        result = purl_to_depsdev_params("pkg:npm/%40babel/core@7.0.0")
        assert result is not None
        assert result["package"] == "@babel/core"

    def test_gem_is_rubygems(self) -> None:
        result = purl_to_depsdev_params("pkg:gem/rails@8.0.1")
        assert result == {"system": "RUBYGEMS", "package": "rails", "version": "8.0.1"}

    def test_type_is_case_insensitive(self) -> None:
        result = purl_to_depsdev_params("pkg:NPM/lodash@4.17.21")
        assert result is not None
        assert result["system"] == "NPM"

    def test_versionless_purl_names_the_package(self) -> None:
        result = purl_to_depsdev_params("pkg:npm/lodash")
        assert result == {"system": "NPM", "package": "lodash", "version": None}

    def test_pypi_name_is_pep503(self) -> None:
        result = purl_to_depsdev_params("pkg:pypi/Zope.Interface@5.0")
        assert result is not None
        assert result["package"] == "zope-interface"

    def test_version_percent_decoded(self) -> None:
        result = purl_to_depsdev_params("pkg:maven/g/a@1.0%2Bbuild")
        assert result is not None
        assert result["version"] == "1.0+build"

    def test_dot_segments_rejected(self) -> None:
        for purl in (
            "pkg:npm/./x@1.0",
            "pkg:npm/../x@1.0",
            "pkg:npm/%2E%2E@1.0",
            "pkg:npm/@1.0",
            "pkg:maven/g/..@1.0",
        ):
            assert purl_to_depsdev_params(purl) is None, purl

    def test_private_registry_rejected(self) -> None:
        assert (
            purl_to_depsdev_params(
                "pkg:npm/internal-lib@1.0?repository_url=https://npm.corp.example"
            )
            is None
        )


class TestDepsDevCertifier:
    """Tests for the DepsDevCertifier."""

    def test_name(self) -> None:
        assert DepsDevCertifier().name == "depsdev"

    @patch("sbom_graph_enrichment.certifiers.depsdev._bucket")
    def test_enrich_returns_finding(self, mock_bucket: MagicMock) -> None:
        version_response = {
            "versionKey": {"system": "NPM", "name": "lodash", "version": "4.17.21"},
            "publishedAt": "2021-02-20T00:00:00Z",
            "isDefault": True,
            "licenses": ["MIT"],
            "advisoryKeys": [{"id": "GHSA-xxx"}],
            "links": [],
        }
        mock_resp = _mock_response(200, version_response)
        mock_client = MagicMock(spec=httpx.Client)
        mock_client.get.return_value = mock_resp

        certifier = DepsDevCertifier()
        findings = certifier.enrich("pkg:npm/-/lodash@4.17.21", client=mock_client)

        assert len(findings) == 1
        assert findings[0].kind == FindingKind.DEPSDEV
        assert findings[0].source == "depsdev"
        assert findings[0].data["advisory_count"] == 1
        assert findings[0].data["published_at"] == "2021-02-20T00:00:00Z"

    @patch("sbom_graph_enrichment.certifiers.depsdev._bucket")
    def test_enrich_with_project_data(self, mock_bucket: MagicMock) -> None:
        version_response = {
            "versionKey": {"system": "NPM", "name": "express", "version": "4.18.2"},
            "publishedAt": "2022-10-08T00:00:00Z",
            "isDefault": False,
            "licenses": ["MIT"],
            "advisoryKeys": [],
            "links": [
                {"label": "SOURCE_REPO", "url": "https://github.com/expressjs/express"},
            ],
        }
        project_response = {
            "projectKey": {"id": "github.com/expressjs/express"},
            "scorecardV2": {
                "overallScore": 7.2,
                "checks": [
                    {"name": "Maintained", "score": 10},
                    {"name": "Code-Review", "score": 6},
                ],
            },
            "openSsfFuzz": {"fuzzed": True},
        }
        mock_client = MagicMock(spec=httpx.Client)
        mock_client.get.side_effect = [
            _mock_response(200, version_response),
            _mock_response(200, project_response),
        ]

        certifier = DepsDevCertifier()
        findings = certifier.enrich("pkg:npm/-/express@4.18.2", client=mock_client)

        assert len(findings) == 1
        assert findings[0].data["scorecard_overall"] == 7.2
        assert findings[0].data["scorecard_checks"]["Maintained"] == 10

    @patch("sbom_graph_enrichment.certifiers.depsdev._bucket")
    def test_enrich_404_returns_empty(self, mock_bucket: MagicMock) -> None:
        mock_resp = _mock_response(404)
        mock_client = MagicMock(spec=httpx.Client)
        mock_client.get.return_value = mock_resp

        certifier = DepsDevCertifier()
        findings = certifier.enrich("pkg:npm/-/nonexistent@0.0.1", client=mock_client)

        assert findings == []

    def test_enrich_unsupported_type(self) -> None:
        mock_client = MagicMock(spec=httpx.Client)

        certifier = DepsDevCertifier()
        findings = certifier.enrich("pkg:deb/debian/curl@7.88.1", client=mock_client)

        assert findings == []
        mock_client.get.assert_not_called()

    @patch("sbom_graph_enrichment.certifiers.depsdev._bucket")
    def test_enrich_project_fetch_http_error_continues(
        self, mock_bucket: MagicMock
    ) -> None:
        version_response = {
            "versionKey": {"system": "NPM", "name": "x", "version": "1.0"},
            "publishedAt": "2020-01-01T00:00:00Z",
            "licenses": [],
            "advisoryKeys": [],
            "links": [
                {"label": "SOURCE_REPO", "url": "https://github.com/owner/repo"},
            ],
        }
        mock_client = MagicMock(spec=httpx.Client)
        mock_client.get.side_effect = [
            _mock_response(200, version_response),
            httpx.HTTPError("Connection failed"),
        ]

        certifier = DepsDevCertifier()
        findings = certifier.enrich("pkg:npm/-/x@1.0", client=mock_client)

        assert len(findings) == 1
        assert "scorecard_overall" not in findings[0].data


class TestFetchProject:
    """Tests for _fetch_project helper."""

    def test_http_error_returns_none(self) -> None:
        version_data = {
            "links": [
                {"label": "SOURCE_REPO", "url": "https://github.com/a/b"},
            ],
        }
        mock_client = MagicMock(spec=httpx.Client)
        mock_client.get.side_effect = httpx.HTTPError("timeout")

        with patch("sbom_graph_enrichment.certifiers.depsdev._bucket"):
            result = _fetch_project(version_data, mock_client)

        assert result is None


class TestEnrichUsesDecodedPurl:
    """The certifier builds its GetVersion URL from the decoded purl (§4.2)."""

    @patch("sbom_graph_enrichment.certifiers.depsdev._bucket")
    def test_scoped_name_encoded_once(self, mock_bucket: MagicMock) -> None:
        mock_client = MagicMock(spec=httpx.Client)
        mock_client.get.return_value = _mock_response(404)
        DepsDevCertifier().enrich(
            "pkg:npm/%40babel/core@7.0.0?foo=bar", client=mock_client
        )
        url = mock_client.get.call_args.args[0]
        assert url == (
            "https://api.deps.dev/v3/systems/NPM/packages/%40babel%2Fcore"
            "/versions/7.0.0"
        )

    def test_versionless_purl_makes_no_version_call(self) -> None:
        mock_client = MagicMock(spec=httpx.Client)
        assert DepsDevCertifier().enrich("pkg:npm/lodash", client=mock_client) == []
        mock_client.get.assert_not_called()
