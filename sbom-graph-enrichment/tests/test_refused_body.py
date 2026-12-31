"""An over-cap answer from one certifier does not fail the whole package.

Requirement (2026-12-30, certifier review residual 2): ``ResponseBodyRefused``
(a body over ``bounded_http.MAX_BODY_BYTES`` or a refused content coding) is
not transient: retrying gets the same answer. Before, it was retried like any
HTTP error, the task failed, ``last_enriched_at`` was never written, and the
package was re-dispatched and failed again every cycle, with nothing stored
from the certifiers that did answer. Now the refusing certifier's outcome is
recorded (``enrichment_refused`` on the package's Version nodes), the other
certifiers' findings are kept, ``last_enriched_at`` is stamped, so the
package is asked again only after the normal staleness interval, and the
task is not retried.
"""

from __future__ import annotations

import gzip
import os
import uuid
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest

from sbom_graph_enrichment import tasks
from sbom_graph_enrichment.bounded_http import ResponseBodyRefused, bounded_client
from sbom_graph_enrichment.certifiers import (
    depsdev,
    eol,
    ossindex,
    osv,
    scorecard,
    source_repo,
)
from sbom_graph_enrichment.certifiers.base import Finding, FindingKind

pytestmark = pytest.mark.usefixtures("external_packages_only")

PURL = "pkg:npm/lodash@4.17.21"


def _cls(result=None, exc=None) -> MagicMock:
    cls = MagicMock()
    if exc is not None:
        cls.return_value.enrich.side_effect = exc
    else:
        cls.return_value.enrich.return_value = result or []
    return cls


def _license() -> list[Finding]:
    return [
        Finding(
            kind=FindingKind.LICENSE,
            source="clearlydefined",
            package_url=PURL,
            data={"spdx_id": "MIT", "name": "MIT"},
        )
    ]


def _stamp_params(persistence: MagicMock) -> dict[str, Any]:
    calls = [
        c
        for c in persistence.run_query.call_args_list
        if "last_enriched_at" in c.kwargs.get("query", "")
    ]
    assert len(calls) == 1
    return calls[0].kwargs["params"]


class TestUnit:
    def _run(self, certifiers: dict[str, MagicMock]):
        persistence = MagicMock()
        persistence.run_query.return_value = MagicMock(result_set=[])
        with (
            patch.object(tasks, "get_http_client", return_value=MagicMock()),
            patch.object(tasks, "get_persistence", return_value=persistence),
            patch.object(tasks, "_TRUST_SCORE_ENABLED", False),
            patch.dict(tasks._CERTIFIERS, certifiers, clear=True),
            patch.object(tasks.enrich_package, "retry") as retry,
        ):
            result = tasks.enrich_package.apply(
                args=[PURL], kwargs={"sources": list(certifiers)}
            ).get()
        return result, persistence, retry

    def test_refused_certifier_is_recorded_and_others_kept(self) -> None:
        refused = ResponseBodyRefused("response body refused: too large")
        result, persistence, retry = self._run(
            {"osv": _cls(exc=refused), "clearlydefined": _cls(_license())}
        )
        retry.assert_not_called()
        assert result["licenses"] == 1
        assert result["refused"] == ["osv"]
        persistence.create_license.assert_called_once()
        params = _stamp_params(persistence)
        assert params["refused"] == ["osv"]
        assert params["ts"]

    def test_no_refusal_clears_the_record(self) -> None:
        result, persistence, _retry = self._run({"clearlydefined": _cls(_license())})
        assert "refused" not in result
        assert _stamp_params(persistence)["refused"] is None

    def test_other_http_errors_still_retry(self) -> None:
        persistence = MagicMock()
        boom = httpx.ConnectError("down")
        with (
            patch.object(tasks, "get_http_client", return_value=MagicMock()),
            patch.object(tasks, "get_persistence", return_value=persistence),
            patch.dict(tasks._CERTIFIERS, {"osv": _cls(exc=boom)}, clear=True),
            patch.object(
                tasks.enrich_package, "retry", side_effect=RuntimeError("retry")
            ) as retry,
            pytest.raises(RuntimeError, match="retry"),
        ):
            tasks.enrich_package.apply(args=[PURL], kwargs={"sources": ["osv"]}).get()
        retry.assert_called_once()


HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))


class _Raw(httpx.SyncByteStream):
    def __init__(self, data: bytes) -> None:
        self._data = data

    def __iter__(self):
        yield self._data


@pytest.mark.skipif(not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set")
class TestRealGraph:
    def test_bomb_from_osv_keeps_other_results(self) -> None:
        from sbom_graph_model import Persistence

        p = Persistence(
            host=HOST or "",
            port=PORT,
            graph_name=f"test_refused_{uuid.uuid4().hex[:12]}",
            password=os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", ""),
            ssl=False,
        )
        bomb = gzip.compress(b"\0" * (64 * 1024 * 1024))

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "api.osv.dev":
                return httpx.Response(
                    200, stream=_Raw(bomb), headers={"content-encoding": "gzip"}
                )
            if request.url.host == "api.clearlydefined.io":
                return httpx.Response(200, json={"licensed": {"declared": "MIT"}})
            return httpx.Response(404)

        try:
            p.run_query(
                "CREATE (:Version:Library {name: '4.17.21', project_name: 'lodash', "
                "package_url: $p})",
                {"p": PURL},
            )
            with (
                bounded_client(transport=httpx.MockTransport(handler)) as client,
                patch.object(tasks, "get_http_client", return_value=client),
                patch.object(tasks, "get_persistence", return_value=p),
                patch.object(tasks, "_TRUST_SCORE_ENABLED", False),
                patch.object(osv, "_bucket"),
                patch.object(scorecard, "_bucket"),
                patch.object(ossindex, "_bucket"),
                patch.object(depsdev, "_bucket"),
                patch.object(eol, "_bucket"),
                patch.object(source_repo, "_bucket"),
            ):
                result = tasks.enrich_package.apply(
                    args=[PURL], kwargs={"sources": ["osv", "clearlydefined"]}
                ).get()
            assert result["refused"] == ["osv"]
            assert result["licenses"] == 1
            row = p.run_query(
                "MATCH (v:Version {package_url: $p}) "
                "OPTIONAL MATCH (v)-[]->(l:License) "
                "RETURN v.last_enriched_at AS t, v.enrichment_refused AS r, "
                "count(l) AS licences",
                {"p": PURL},
            ).result_set[0]
            assert row["t"] is not None
            assert row["r"] == ["osv"]
            assert row["licences"] == 1
        finally:
            p.graph.delete()
            p.close()
