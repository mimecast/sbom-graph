"""No certifier sends an internal package to an external service.

Requirement (2026-12-30, review of the enrichment certifiers): only the
deps.dev certifier asked :class:`~sbom_graph_enrichment.upstream.internal_guard.InternalGuard`
before a request; ``enrich_all_packages`` dispatched every purl and
``enrich_package`` gave it to OSV, ClearlyDefined, OSS Index, OpenSSF
Scorecard, endoflife.date and the deps.dev source-repository lookup. Now:

- ``enrich_all_packages`` dispatches no internal purl (counted, not logged);
- ``enrich_package`` refuses an internal purl before any certifier runs, and
  records nothing (no ``last_enriched_at``, no trust score) that would say it
  was checked;
- every outbound certifier, and OSS Index's batch call, refuses one itself.

"Internal" is the guard's rule: a prefix rule in any canonical spelling, a
node with that purl that is internal-labelled or matches a rule (an SPDX
supplier group), or a purl whose ``upstream_key`` an internal node's purl
also has. The guard fails closed. Every HTTP client here records requests.
"""

from __future__ import annotations

import logging
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest
from sbom_graph_model import Persistence, Project

from sbom_graph_enrichment import tasks
from sbom_graph_enrichment.certifiers import (
    depsdev,
    eol,
    ossindex,
    osv,
    scorecard,
    source_repo,
)
from sbom_graph_enrichment.certifiers.depsdev import DepsDevCertifier
from sbom_graph_enrichment.certifiers.eol import EOLCertifier
from sbom_graph_enrichment.certifiers.license import LicenseCertifier
from sbom_graph_enrichment.certifiers.ossindex import OSSIndexCertifier, enrich_batch
from sbom_graph_enrichment.certifiers.osv import OSVCertifier
from sbom_graph_enrichment.certifiers.scorecard import ScorecardCertifier
from sbom_graph_enrichment.certifiers.source_repo import SourceRepoCertifier
from sbom_graph_enrichment.upstream.internal_guard import (
    INTERNAL_PURLS_QUERY,
    PURL_NODES_QUERY,
    PURLS_NODES_QUERY,
    InternalGuard,
)

RULES = Persistence.parse_internal_prefixes("purl:pkg:npm/@acme/,group:Acme Corp")

#: An internal node's purl; its key is the twin's key (PEP 503).
INTERNAL_NODE_PURL = "pkg:pypi/acme-tool@1.0"
#: An SPDX node whose group is the supplier's name, not the purl namespace.
SUPPLIER_PURL = "pkg:maven/org.example/secret-d@1.0"

INTERNAL_PURLS = [
    pytest.param("pkg:npm/%40acme/secret-a@1.0.0", id="npm-%40-scope"),
    pytest.param("pkg:npm/acme/secret-b@1.0.0", id="scope-without-@"),
    pytest.param("pkg:NPM/@acme/secret-c@1.0.0", id="upper-case-type"),
    pytest.param(SUPPLIER_PURL, id="spdx-supplier-group"),
    pytest.param("pkg:pypi/Acme.Tool@2.0", id="internal-key-twin"),
]
EXTERNAL_PURL = "pkg:npm/lodash@4.17.21"


def _is_internal(group: str, name: str, purl: str | None) -> bool:
    p = Persistence.__new__(Persistence)
    p.internal_prefixes = RULES
    project = Project()
    project.group, project.name, project.purl = group or None, name or None, purl
    return p.is_internal(project)


def _run_query(query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
    if query == INTERNAL_PURLS_QUERY:
        return [{"id": 1, "purl": INTERNAL_NODE_PURL}]
    if query == PURL_NODES_QUERY:
        if params["purl"] == SUPPLIER_PURL:
            return [{"grp": "Acme Corp", "project": "secret-d", "internal": False}]
        return []
    if query == PURLS_NODES_QUERY:
        return [{"purl": SUPPLIER_PURL, "nodes": [["Acme Corp", "secret-d", False]]}][
            : int(SUPPLIER_PURL in params["purls"])
        ]
    raise AssertionError(query)


def _guard() -> InternalGuard:
    return InternalGuard(lambda: (_run_query, "INTERNAL", _is_internal, True))


def _handler(sent: list[str]):
    """200 with a body each service's parser accepts; records every URL."""

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        host = request.url.host
        if host in ("ossindex.sonatype.org", "endoflife.date"):
            return httpx.Response(200, json=[])
        return httpx.Response(200, json={})

    return handler


def _certifiers():
    return [
        pytest.param(OSVCertifier, id="osv"),
        pytest.param(LicenseCertifier, id="clearlydefined"),
        pytest.param(OSSIndexCertifier, id="ossindex"),
        pytest.param(
            lambda: ScorecardCertifier(repo_url="https://github.com/acme/secret"),
            id="scorecard",
        ),
        pytest.param(DepsDevCertifier, id="depsdev"),
        pytest.param(EOLCertifier, id="eol"),
        pytest.param(SourceRepoCertifier, id="source_repo"),
    ]


@pytest.fixture(autouse=True)
def _no_rate_limit():
    with (
        patch.object(osv, "_bucket"),
        patch.object(scorecard, "_bucket"),
        patch.object(ossindex, "_bucket"),
        patch.object(depsdev, "_bucket"),
        patch.object(eol, "_bucket"),
        patch.object(source_repo, "_bucket"),
    ):
        yield


@pytest.fixture
def guard():
    with patch.object(depsdev, "get_internal_guard", return_value=_guard()):
        yield


@pytest.mark.usefixtures("guard")
class TestEachCertifierRefuses:
    @pytest.mark.parametrize("make", _certifiers())
    @pytest.mark.parametrize("purl", INTERNAL_PURLS)
    def test_internal_purl_makes_no_request(self, make, purl, caplog) -> None:
        caplog.set_level(logging.DEBUG)
        sent: list[str] = []
        with httpx.Client(transport=httpx.MockTransport(_handler(sent))) as client:
            assert make().enrich(purl, client=client) == []
        assert sent == []
        assert "secret" not in caplog.text and "Tool" not in caplog.text

    @pytest.mark.parametrize("make", _certifiers())
    def test_external_purl_is_still_sent(self, make) -> None:
        sent: list[str] = []
        with httpx.Client(transport=httpx.MockTransport(_handler(sent))) as client:
            make().enrich(EXTERNAL_PURL, client=client)
        assert sent, "an external package must still be looked up"

    def test_ossindex_batch_drops_internal_purls(self) -> None:
        bodies: list[bytes] = []

        def handler(request: httpx.Request) -> httpx.Response:
            bodies.append(request.content)
            return httpx.Response(200, json=[])

        purls = [p.values[0] for p in INTERNAL_PURLS] + [EXTERNAL_PURL]
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            enrich_batch(purls, client=client)
        assert len(bodies) == 1
        assert b"lodash" in bodies[0]
        assert b"acme" not in bodies[0].lower() and b"secret" not in bodies[0]

    def test_ossindex_batch_of_only_internal_sends_nothing(self) -> None:
        sent: list[str] = []
        purls = [p.values[0] for p in INTERNAL_PURLS]
        with httpx.Client(transport=httpx.MockTransport(_handler(sent))) as client:
            assert enrich_batch(purls, client=client) == []
        assert sent == []


class TestFailsClosed:
    @pytest.mark.parametrize("make", _certifiers())
    def test_unloadable_guard_sends_nothing(self, make) -> None:
        def load():
            raise ConnectionError("graph down")

        sent: list[str] = []
        with (
            patch.object(
                depsdev, "get_internal_guard", return_value=InternalGuard(load)
            ),
            httpx.Client(transport=httpx.MockTransport(_handler(sent))) as client,
        ):
            assert make().enrich(EXTERNAL_PURL, client=client) == []
        assert sent == []


def _recording_client(sent: list[str]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(_handler(sent)))


@pytest.mark.usefixtures("guard")
class TestEnrichPackageDispatch:
    @pytest.mark.parametrize("purl", INTERNAL_PURLS)
    def test_internal_purl_runs_no_certifier(self, purl, caplog) -> None:
        caplog.set_level(logging.DEBUG)
        sent: list[str] = []
        persistence = MagicMock()
        certifiers = {name: MagicMock() for name in tasks._CERTIFIERS}
        with (
            patch.object(
                tasks, "get_http_client", return_value=_recording_client(sent)
            ),
            patch.object(tasks, "get_persistence", return_value=persistence),
            patch.dict(tasks._CERTIFIERS, certifiers),
            patch.object(tasks.compute_trust_score, "delay") as trust,
        ):
            result = tasks.enrich_package.apply(args=[purl]).get()
        assert result == {"skipped_internal": True}
        for cls in certifiers.values():
            cls.assert_not_called()
        assert sent == []
        # Nothing that says the package was checked.
        persistence.run_query.assert_not_called()
        trust.assert_not_called()
        assert purl not in caplog.text

    def test_internal_purl_with_real_certifiers_sends_nothing(self) -> None:
        sent: list[str] = []
        with (
            patch.object(
                tasks, "get_http_client", return_value=_recording_client(sent)
            ),
            patch.object(tasks, "get_persistence", return_value=MagicMock()),
        ):
            for param in INTERNAL_PURLS:
                tasks.enrich_package.apply(args=[param.values[0]]).get()
        assert sent == []

    def test_external_purl_runs_every_certifier(self) -> None:
        persistence = MagicMock()
        persistence.run_query.return_value = MagicMock(result_set=[])
        certifiers = {}
        for name in tasks._CERTIFIERS:
            cls = MagicMock()
            cls.return_value.enrich.return_value = []
            certifiers[name] = cls
        with (
            patch.object(tasks, "get_http_client", return_value=MagicMock()),
            patch.object(tasks, "get_persistence", return_value=persistence),
            patch.dict(tasks._CERTIFIERS, certifiers),
        ):
            result = tasks.enrich_package.apply(args=[EXTERNAL_PURL]).get()
        assert result["purl"] == EXTERNAL_PURL
        for cls in certifiers.values():
            cls.return_value.enrich.assert_called_once()


@pytest.mark.usefixtures("guard")
class TestEnrichAllPackagesDispatch:
    def _run(self, force: bool) -> tuple[dict[str, Any], MagicMock, MagicMock]:
        purls = sorted([p.values[0] for p in INTERNAL_PURLS] + [EXTERNAL_PURL])
        persistence = MagicMock()

        def run_query(query: str, params: dict[str, Any]):
            if "RETURN purl" in query:
                return MagicMock(result_set=[{"purl": p} for p in purls])
            return MagicMock(result_set=[])

        persistence.run_query.side_effect = lambda query, params: run_query(
            query, params
        )
        with (
            patch.object(tasks, "get_persistence", return_value=persistence),
            patch.object(tasks, "_enrichment_queue_depth", return_value=0),
            patch.object(tasks.enrich_package, "delay") as delay,
        ):
            result = tasks.enrich_all_packages.apply(kwargs={"force": force}).get()
        return result, delay, persistence

    @pytest.mark.parametrize("force", [False, True])
    def test_only_external_purls_dispatched(self, force, caplog) -> None:
        caplog.set_level(logging.DEBUG)
        result, delay, persistence = self._run(force)
        assert [c.args[0] for c in delay.call_args_list] == [EXTERNAL_PURL]
        assert result["dispatched"] == 1
        assert result["skipped_internal"] == len(INTERNAL_PURLS)
        for param in INTERNAL_PURLS:
            assert param.values[0] not in caplog.text
        for c in persistence.run_query.call_args_list:
            queued = (c.kwargs.get("params") or {}).get("purls")
            if queued is not None:
                assert queued == [EXTERNAL_PURL]


def test_backfill_clears_every_stored_upstream_field() -> None:
    """The model's back-fill clears the fields this worker stores (item 4).

    ``sbom_graph_model`` cannot import the enrichment worker, so it keeps its
    own list; this fails if the two drift.
    """
    from sbom_graph_model.persistence import UPSTREAM_LOOKUP_FIELDS

    from sbom_graph_enrichment.upstream.fields import FIELDS

    assert set(UPSTREAM_LOOKUP_FIELDS) == set(FIELDS)


class TestBatchedRefusal:
    """InternalGuard.refused gives the same answers as refuses (residual 3)."""

    def test_same_answers_as_one_by_one(self) -> None:
        purls = [p.values[0] for p in INTERNAL_PURLS] + [EXTERNAL_PURL]
        guard = _guard()
        assert guard.refused(purls) == {p for p in purls if guard.refuses(p)}
        assert EXTERNAL_PURL not in guard.refused(purls)

    def test_unreadable_batch_refuses_all_of_it(self) -> None:
        def run_query(query, params):
            if query == INTERNAL_PURLS_QUERY:
                return []
            raise ConnectionError("graph down")

        guard = InternalGuard(lambda: (run_query, "INTERNAL", _is_internal, True))
        assert guard.refused([EXTERNAL_PURL]) == {EXTERNAL_PURL}

    def test_unloaded_guard_refuses_all(self) -> None:
        def load():
            raise ConnectionError("graph down")

        assert InternalGuard(load).refused([EXTERNAL_PURL]) == {EXTERNAL_PURL}
