"""Repository URLs from deps.dev in their stored form (review L1, 2026-12-31).

Requirement (decision F2): ``SourceRepository.url`` is an indexed key, so the
URL deps.dev returns is normalised (``coerce_identity``: ASCII whitespace
stripped, a number becomes text, another type is refused) before the host
allow-list check and before it is written; a blank or refused URL is not
written. ``urlparse`` ignores leading whitespace, so a padded URL passed the
allow-list check and was stored padded, where the index cannot find it.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from sbom_graph_enrichment.certifiers.base import Finding, FindingKind
from sbom_graph_enrichment.certifiers.source_repo import _extract_source_repo_url
from sbom_graph_enrichment.tasks import _persist_source_repo


def _finding(url):
    return Finding(
        kind=FindingKind.SOURCE_REPO,
        source="depsdev",
        package_url=" pkg:npm/foo@1.0\n",
        data={"repo_url": url, "repo_host": "github.com"},
    )


class TestExtract:
    def test_padded_url_is_returned_stripped(self) -> None:
        links = [{"label": "SOURCE_REPO", "url": " https://github.com/o/r\n"}]
        assert _extract_source_repo_url(links) == "https://github.com/o/r"

    @pytest.mark.parametrize("bad", [["https://github.com/o/r"], {"u": 1}, True])
    def test_non_text_url_is_skipped(self, bad) -> None:
        links = [
            {"label": "SOURCE_REPO", "url": bad},
            {"label": "SOURCE_REPO", "url": "https://gitlab.com/o/r"},
        ]
        assert _extract_source_repo_url(links) == "https://gitlab.com/o/r"

    def test_padded_disallowed_host_is_still_refused(self) -> None:
        links = [{"label": "SOURCE_REPO", "url": "  https://evil.example/o/r"}]
        assert _extract_source_repo_url(links) is None


class TestPersist:
    def test_url_and_purl_are_stored_stripped(self) -> None:
        persistence = MagicMock()
        _persist_source_repo(persistence, _finding("\thttps://github.com/o/r "))
        params = persistence.run_query.call_args.kwargs["params"]
        assert params["repo_url"] == "https://github.com/o/r"
        assert params["purl"] == "pkg:npm/foo@1.0"

    @pytest.mark.parametrize("bad", ["", "  ", ["https://github.com/o/r"], None])
    def test_blank_or_non_text_url_is_not_written(self, bad) -> None:
        persistence = MagicMock()
        _persist_source_repo(persistence, _finding(bad))
        persistence.run_query.assert_not_called()
