"""The deps.dev certifier never asks about an internal package (finding H1).

Requirement (2026-12-30, independent review H1, High): the deps.dev
certifier shares ``parse_upstream_purl`` with the upstream refresh, so it
must apply the same rule: no request for a purl whose canonical key an
internal-labelled node has, whose node is internal-labelled or matches a
prefix rule in any spelling, or when the rules cannot be read (fail closed).
Before the fix the certifier had no internal check at all.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest
from sbom_graph_model import Persistence, Project

from sbom_graph_enrichment.certifiers import depsdev
from sbom_graph_enrichment.certifiers.depsdev import DepsDevCertifier
from sbom_graph_enrichment.upstream import internal_guard
from sbom_graph_enrichment.upstream.internal_guard import (
    INTERNAL_PURLS_QUERY,
    PURL_NODES_QUERY,
    InternalGuard,
)

RULES = Persistence.parse_internal_prefixes(
    "purl:pkg:npm/@acme/,group:com.acme,purl:pkg:maven/com.acme/"
)


def _is_internal(group: str, name: str, purl: str | None) -> bool:
    with patch("sbom_graph_model.persistence.FalkorDB"):
        p = Persistence("h", 1, "g", "", ssl=False, internal_prefixes=RULES)
    project = Project()
    project.group, project.name, project.purl = group or None, name or None, purl
    return p.is_internal(project)


def _graph(internal_purls: list[str], purl_nodes: dict[str, list[dict]]):
    def run_query(query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        if query == INTERNAL_PURLS_QUERY:
            return [{"id": i, "purl": p} for i, p in enumerate(internal_purls)]
        if query == PURL_NODES_QUERY:
            return purl_nodes.get(params["purl"], [])
        raise AssertionError(query)

    return run_query


def _guard(internal_purls=(), purl_nodes=None, complete=True, is_internal=_is_internal):
    run_query = _graph(list(internal_purls), purl_nodes or {})
    return InternalGuard(lambda: (run_query, "INTERNAL", is_internal, complete))


class TestInternalGuard:
    @pytest.mark.parametrize(
        "purl",
        [
            "pkg:npm/%40acme/secret-a@1.0.0",
            "pkg:npm/acme/secret-b@1.0.0",
            "pkg:NPM/@acme/secret-c@1.0.0",
            "pkg:Maven/com.acme/secret-d@1.0",
        ],
    )
    def test_prefix_rule_spellings_refused(self, purl):
        assert _guard().refuses(purl)

    def test_supplier_group_rule_refused_via_node(self):
        rules = Persistence.parse_internal_prefixes("group:Acme Corp")

        def is_internal(group, name, purl):
            return any(group.startswith(p) for f, p in rules if f == "group")

        nodes = {"pkg:maven/org.x/y@1": [{"grp": "Acme Corp", "project": "y"}]}
        assert _guard(purl_nodes=nodes, is_internal=is_internal).refuses(
            "pkg:maven/org.x/y@1"
        )

    def test_internal_key_refused_without_rules(self):
        guard = _guard(
            internal_purls=["pkg:maven/com.acme/secret-lib@2.0"],
            is_internal=lambda *_: False,
        )
        assert guard.refuses("pkg:maven/com.acme/secret-lib@1.0")

    def test_internal_labelled_node_refused(self):
        nodes = {"pkg:npm/x@1": [{"grp": "", "project": "x", "internal": True}]}
        assert _guard(purl_nodes=nodes, is_internal=lambda *_: False).refuses(
            "pkg:npm/x@1"
        )

    def test_external_allowed(self):
        assert not _guard().refuses("pkg:npm/%40babel/core@7.0.0")

    def test_incomplete_rules_refuse_everything(self):
        assert _guard(complete=False).refuses("pkg:npm/%40babel/core@7.0.0")

    def test_load_failure_refuses_everything(self):
        def load():
            raise RuntimeError("down")

        assert InternalGuard(load).refuses("pkg:npm/lodash@4.17.21")

    def test_node_read_failure_refuses(self):
        def run_query(query, params):
            if query == INTERNAL_PURLS_QUERY:
                return []
            raise RuntimeError("down")

        guard = InternalGuard(lambda: (run_query, "INTERNAL", lambda *_: False, True))
        assert guard.refuses("pkg:npm/lodash@4.17.21")

    def test_reloads_after_ttl(self):
        now = [0.0]
        loads = []

        def load():
            loads.append(1)
            return _graph([], {}), "INTERNAL", (lambda *_: False), True

        guard = InternalGuard(load, clock=lambda: now[0])
        guard.refuses("pkg:npm/a@1")
        guard.refuses("pkg:npm/a@1")
        now[0] = internal_guard.GUARD_TTL_SECONDS + 1
        guard.refuses("pkg:npm/a@1")
        assert len(loads) == 2

    def test_internal_keys_are_paged(self):
        pages = []

        def run_query(query, params):
            pages.append(params["after"])
            start = params["after"] + 1
            if start >= 2_500:
                return []
            end = min(start + params["limit"], 2_500)
            return [{"id": i, "purl": f"pkg:npm/p{i}@1"} for i in range(start, end)]

        keys = internal_guard.internal_upstream_keys(run_query, "INTERNAL")
        assert len(keys) == 2_500 and pages == [-1, 999, 1999]


class TestCertifierUsesGuard:
    def test_refused_purl_makes_no_request(self):
        sent = []
        client = httpx.Client(
            transport=httpx.MockTransport(
                lambda r: (sent.append(str(r.url)), httpx.Response(404))[1]
            )
        )
        with patch.object(depsdev, "get_internal_guard", return_value=_guard()):
            assert (
                DepsDevCertifier().enrich("pkg:npm/acme/secret-b@1.0.0", client=client)
                == []
            )
        assert sent == []

    def test_allowed_purl_is_requested(self):
        client = MagicMock()
        client.get.return_value = MagicMock(status_code=404)
        with (
            patch.object(depsdev, "get_internal_guard", return_value=_guard()),
            patch.object(depsdev, "_bucket"),
        ):
            DepsDevCertifier().enrich("pkg:npm/%40babel/core@7.0.0", client=client)
        client.get.assert_called_once()

    def test_default_guard_fails_closed_without_falkordb(self, monkeypatch):
        monkeypatch.setattr(depsdev, "_guard", None)
        with patch(
            "sbom_graph_enrichment.certifiers.depsdev.get_persistence",
            side_effect=RuntimeError("FALKORDB_PASSWORD is empty"),
        ):
            assert depsdev.get_internal_guard().refuses("pkg:npm/lodash@4.17.21")
        monkeypatch.setattr(depsdev, "_guard", None)

    def test_default_guard_uses_overlay_and_label(self, monkeypatch):
        monkeypatch.setattr(depsdev, "_guard", None)
        monkeypatch.setenv("FALKORDB_INTERNAL_LABEL", "ACME_INTERNAL")
        persistence = MagicMock()
        persistence.is_internal.return_value = False
        persistence.run_query.return_value = MagicMock(result_set=[])
        with (
            patch.object(depsdev, "get_persistence", return_value=persistence),
            patch.object(
                depsdev, "apply_internal_prefix_overlay", return_value=True
            ) as ov,
        ):
            assert not depsdev.get_internal_guard().refuses("pkg:npm/lodash@4.17.21")
        ov.assert_called_once_with(persistence)
        labels = {
            c.args[1]["internal_label"] for c in persistence.run_query.call_args_list
        }
        assert labels == {"ACME_INTERNAL"}
        monkeypatch.setattr(depsdev, "_guard", None)
