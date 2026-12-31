"""The Scorecard certifier must receive a repository URL inside ``enrich_package``.

Bug (2026-12-30): ``enrich_package`` built every certifier with ``cls()``, so
``ScorecardCertifier`` always had ``repo_url=None`` and returned no findings
for any package. Scorecard data reached trust scores only indirectly, through
deps.dev's project data.

Requirement: the repository URL comes only from deps.dev (the ``source_repo``
certifier in the same run, or a ``FROM_REPO`` edge it persisted earlier). The
SBOM's own VCS claim (``HAS_SOURCE``) is never used: any authenticated user can
set it (root threat model T5), and trusting it would let a package borrow
another project's Scorecard rating.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from sbom_graph_enrichment.certifiers.base import Finding, FindingKind
from sbom_graph_enrichment.certifiers.scorecard import (
    SCORECARD_API_URL,
    ScorecardCertifier,
)
from sbom_graph_enrichment.tasks import enrich_package

# Requirement change 2026-12-30 (certifier review, item 1): requests are made
# only for packages the internal-package guard allows, and the guard fails
# closed without a graph; these tests are about external packages. See
# conftest.external_packages_only and tests/test_internal_never_sent.py.
pytestmark = pytest.mark.usefixtures("external_packages_only")

PURL = "pkg:npm/foo@1.0"
SCORECARD_BODY = {
    "score": 7.5,
    "checks": [{"name": "Code-Review", "score": 8}],
    "repo": {"name": "github.com/owner/repo", "commit": "abc"},
}


def _scorecard_response() -> MagicMock:
    resp = MagicMock()
    resp.status_code = 200
    resp.json.return_value = SCORECARD_BODY
    return resp


def _source_repo_certifier(url: str | None) -> MagicMock:
    certifier = MagicMock()
    certifier.enrich.return_value = (
        []
        if url is None
        else [
            Finding(
                kind=FindingKind.SOURCE_REPO,
                source="depsdev",
                package_url=PURL,
                data={"repo_url": url, "repo_host": "github.com"},
            )
        ]
    )
    return certifier


def _run(
    sources: list[str], certifiers: dict, persistence: MagicMock, client: MagicMock
):
    with (
        patch("sbom_graph_enrichment.tasks.get_http_client", return_value=client),
        patch("sbom_graph_enrichment.tasks.get_persistence", return_value=persistence),
        patch("sbom_graph_enrichment.tasks._TRUST_SCORE_ENABLED", True),
        patch("sbom_graph_enrichment.tasks.compute_trust_score") as trust,
        patch("sbom_graph_enrichment.certifiers.scorecard._bucket"),
        patch.dict("sbom_graph_enrichment.tasks._CERTIFIERS", certifiers, clear=True),
    ):
        result = enrich_package.apply(args=[PURL], kwargs={"sources": sources}).get()
    return result, trust


def _persistence(from_repo_rows: list[dict] | None = None) -> MagicMock:
    persistence = MagicMock()
    persistence.run_query.return_value.result_set = from_repo_rows or []
    return persistence


def _scorecard_calls(client: MagicMock) -> list[str]:
    return [
        c.args[0] for c in client.get.call_args_list if SCORECARD_API_URL in c.args[0]
    ]


class TestScorecardGetsRepoUrl:
    def test_uses_repo_found_by_source_repo_in_same_run(self) -> None:
        # Scorecard is listed first on purpose: it must still run after source_repo.
        client = MagicMock()
        client.get.return_value = _scorecard_response()
        certifiers = {
            "scorecard": ScorecardCertifier,
            "source_repo": MagicMock(
                return_value=_source_repo_certifier("https://github.com/owner/repo")
            ),
        }

        _, trust = _run(
            ["scorecard", "source_repo"], certifiers, _persistence(), client
        )

        assert _scorecard_calls(client) == [f"{SCORECARD_API_URL}/owner/repo"]
        findings = trust.delay.call_args.args[1]
        assert any(f["kind"] == FindingKind.SCORECARD.value for f in findings)

    def test_falls_back_to_persisted_from_repo_edge(self) -> None:
        client = MagicMock()
        client.get.return_value = _scorecard_response()
        persistence = _persistence([{"url": "https://github.com/acme/lib"}])

        _run(["scorecard"], {"scorecard": ScorecardCertifier}, persistence, client)

        assert _scorecard_calls(client) == [f"{SCORECARD_API_URL}/acme/lib"]
        lookup = persistence.run_query.call_args_list[0]
        query = lookup.kwargs.get("query") or lookup.args[0]
        assert "FROM_REPO" in query
        assert "HAS_SOURCE" not in query
        assert (lookup.kwargs.get("params") or lookup.args[1]) == {"purl": PURL}

    def test_no_known_repo_makes_no_scorecard_request(self) -> None:
        client = MagicMock()
        certifiers = {
            "scorecard": ScorecardCertifier,
            "source_repo": MagicMock(return_value=_source_repo_certifier(None)),
        }

        result, _ = _run(
            ["scorecard", "source_repo"], certifiers, _persistence(), client
        )

        assert _scorecard_calls(client) == []
        assert result["purl"] == PURL

    def test_non_github_repo_is_skipped(self) -> None:
        client = MagicMock()
        certifiers = {
            "scorecard": ScorecardCertifier,
            "source_repo": MagicMock(
                return_value=_source_repo_certifier("https://gitlab.com/owner/repo")
            ),
        }

        _run(["scorecard", "source_repo"], certifiers, _persistence(), client)

        assert _scorecard_calls(client) == []


class TestScorecardUrlEncoding:
    def test_owner_and_repo_are_path_encoded(self) -> None:
        # The owner pattern allows any character but "/", so "?" or "#" must
        # not be able to turn into a query string or fragment.
        client = MagicMock()
        client.get.return_value = _scorecard_response()
        with patch("sbom_graph_enrichment.certifiers.scorecard._bucket"):
            ScorecardCertifier(repo_url="https://github.com/own?er/repo").enrich(
                PURL, client=client
            )

        assert client.get.call_args.args[0] == f"{SCORECARD_API_URL}/own%3Fer/repo"
