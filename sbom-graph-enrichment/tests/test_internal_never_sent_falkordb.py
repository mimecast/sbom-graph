"""No certifier sends an internal package anywhere: real FalkorDB, real guard.

The same requirement as ``tests/test_internal_never_sent.py`` (certifier
review 2026-12-30, item 1), end to end: the graph holds the internal
packages in every spelling the review listed, the guard is the worker's own
(``depsdev._load_guard``: ``INTERNAL_PREFIXES``, the admin overlay, the
internal label), and every certifier's HTTP goes to an ``httpx.MockTransport``
that records each request.

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set.
"""

from __future__ import annotations

import os
import uuid
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from sbom_graph_model import Persistence

from sbom_graph_enrichment import tasks
from sbom_graph_enrichment.bounded_http import bounded_client
from sbom_graph_enrichment.certifiers import (
    depsdev,
    eol,
    ossindex,
    osv,
    scorecard,
    source_repo,
)

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
pytestmark = pytest.mark.skipif(
    not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set"
)

ENV_RULES = "purl:pkg:npm/@acme/"
OVERLAY_RULES = "group:Acme Corp"

# (project_group, project_name, package_url, internal-labelled)
INTERNAL_NODES = [
    ("@acme", "secret-a", "pkg:npm/%40acme/secret-a@1.0.0", False),
    ("acme", "secret-b", "pkg:npm/acme/secret-b@1.0.0", False),
    ("@acme", "secret-c", "pkg:NPM/@acme/secret-c@1.0.0", False),
    # SPDX: the group is the supplier, not the purl's namespace.
    ("Acme Corp", "secret-d", "pkg:maven/org.example/secret-d@1.0", False),
    # Internal-labelled by an earlier ingest; no rule names it.
    ("tools", "acme-tool", "pkg:pypi/acme-tool@1.0", True),
    # Its twin: the same deps.dev name, spelled another way, unlabelled.
    ("tools", "Acme.Tool", "pkg:pypi/Acme.Tool@2.0", False),
]
EXTERNAL = ("", "lodash", "pkg:npm/lodash@4.17.21")
INTERNAL_WORDS = ("secret", "acme", "Acme")


@pytest.fixture
def persistence(monkeypatch):
    p = Persistence(
        host=HOST or "localhost",
        port=PORT,
        graph_name=f"test_cert_guard_{uuid.uuid4().hex[:12]}",
        password=PASSWORD,
        ssl=False,
    )
    p.create_indexes()
    p.set_internal_prefixes_overlay_raw(OVERLAY_RULES)
    for group, name, purl, labelled in INTERNAL_NODES:
        label = ":INTERNAL" if labelled else ""
        p.run_query(
            f"CREATE (:Version:Library{label} {{name: '1', project_group: $g, "
            "project_name: $n, package_url: $p})",
            {"g": group, "n": name, "p": purl},
        )
    p.run_query(
        "CREATE (:Version:Library {name: '4.17.21', project_name: $n, "
        "package_url: $p})",
        {"n": EXTERNAL[1], "p": EXTERNAL[2]},
    )
    monkeypatch.setenv("INTERNAL_PREFIXES", ENV_RULES)
    monkeypatch.setenv("FALKORDB_INTERNAL_LABEL", "INTERNAL")
    monkeypatch.setattr(depsdev, "_guard", None)
    with (
        patch.object(depsdev, "get_persistence", return_value=p),
        patch.object(tasks, "get_persistence", return_value=p),
        patch.object(tasks, "_TRUST_SCORE_ENABLED", False),
        patch.object(osv, "_bucket"),
        patch.object(scorecard, "_bucket"),
        patch.object(ossindex, "_bucket"),
        patch.object(depsdev, "_bucket"),
        patch.object(eol, "_bucket"),
        patch.object(source_repo, "_bucket"),
    ):
        yield p
    monkeypatch.setattr(depsdev, "_guard", None)
    try:
        p.graph.delete()
    finally:
        p.close()


def _recording_client(sent: list[httpx.Request]) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        if request.url.host in ("ossindex.sonatype.org", "endoflife.date"):
            return httpx.Response(200, json=[])
        return httpx.Response(200, json={})

    return bounded_client(transport=httpx.MockTransport(handler))


def _leaks(sent: list[httpx.Request]) -> list[str]:
    out = []
    for request in sent:
        text = str(request.url) + request.content.decode(errors="replace")
        if any(word in text for word in INTERNAL_WORDS):
            out.append(text)
    return out


def _enriched_at(p: Persistence, purl: str) -> Any:
    rows = p.run_query(
        "MATCH (v:Version {package_url: $p}) RETURN v.last_enriched_at AS t",
        {"p": purl},
    ).result_set
    return rows[0]["t"]


class TestEnrichPackage:
    @pytest.mark.parametrize("node", INTERNAL_NODES, ids=lambda n: n[2])
    def test_internal_spelling_sends_nothing(self, persistence, node) -> None:
        sent: list[httpx.Request] = []
        with patch.object(
            tasks, "get_http_client", return_value=_recording_client(sent)
        ):
            result = tasks.enrich_package.apply(args=[node[2]]).get()
        assert result == {"skipped_internal": True}
        assert sent == []
        assert _enriched_at(persistence, node[2]) is None

    def test_external_is_sent_to_every_service(self, persistence) -> None:
        sent: list[httpx.Request] = []
        with patch.object(
            tasks, "get_http_client", return_value=_recording_client(sent)
        ):
            result = tasks.enrich_package.apply(args=[EXTERNAL[2]]).get()
        assert result["purl"] == EXTERNAL[2]
        hosts = {r.url.host for r in sent}
        # Scorecard needs a deps.dev repository, which this answer has not.
        assert {
            "api.osv.dev",
            "api.clearlydefined.io",
            "ossindex.sonatype.org",
            "api.deps.dev",
            "endoflife.date",
        } <= hosts
        assert _leaks(sent) == []
        assert _enriched_at(persistence, EXTERNAL[2]) is not None


class TestEnrichAllPackages:
    @pytest.mark.parametrize("force", [False, True])
    def test_dispatches_only_the_external_package(self, persistence, force) -> None:
        with (
            patch.object(tasks, "_enrichment_queue_depth", return_value=0),
            patch.object(tasks.enrich_package, "delay") as delay,
        ):
            result = tasks.enrich_all_packages.apply(kwargs={"force": force}).get()
        assert [c.args[0] for c in delay.call_args_list] == [EXTERNAL[2]]
        assert result["skipped_internal"] == len(INTERNAL_NODES)
        queued = persistence.run_query(
            "MATCH (v:Version) WHERE v.enrichment_queued_at IS NOT NULL "
            "RETURN v.package_url AS p"
        ).result_set
        assert [r["p"] for r in queued] == ([] if force else [EXTERNAL[2]])

    def test_unreadable_rules_dispatch_nothing(self, persistence) -> None:
        with (
            patch.object(depsdev, "apply_internal_prefix_overlay", return_value=False),
            patch.object(tasks, "_enrichment_queue_depth", return_value=0),
            patch.object(tasks.enrich_package, "delay") as delay,
        ):
            result = tasks.enrich_all_packages.apply().get()
        delay.assert_not_called()
        assert result["dispatched"] == 0
