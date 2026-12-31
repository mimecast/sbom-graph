"""No internal package name reaches deps.dev, however it is spelled (H1).

Requirement (2026-12-30, independent review H1, High;
``docs/design/dependency-freshness-upstream.md`` §4.1, §6): the upstream
refresh never sends a key that an internal package maps to. "Internal"
means: a prefix rule names it in any canonical spelling (finding (a), in
the model's ``Persistence.is_internal``), or any internal-labelled node's
``package_url`` gives the same ``upstream_key`` (finding (b)), not only an
internal node with the same ``(project_group, project_name)``.

These are the reviewer's probes (p1, p2) as tests, against a real FalkorDB,
with deps.dev replaced by an ``httpx.MockTransport`` that records every
request. Before the fix, every case below was sent.

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from sbom_graph_model import Persistence, Project
from sbom_graph_model.upstream_key import upstream_key_for_purl

from sbom_graph_enrichment.upstream import refresh

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
pytestmark = pytest.mark.skipif(
    not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set"
)

RULES = "purl:pkg:npm/@acme/,group:com.acme,purl:pkg:maven/com.acme/"
NOW = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)


@pytest.fixture
def persistence():
    p = Persistence(
        host=HOST or "localhost",
        port=PORT,
        graph_name=f"test_h1_{uuid.uuid4().hex[:12]}",
        password=PASSWORD,
        ssl=False,
        internal_prefixes=Persistence.parse_internal_prefixes(RULES),
    )
    p.create_indexes()
    yield p
    try:
        p.graph.delete()
    finally:
        p.close()


def _is_internal(p: Persistence):
    # As tasks.refresh_upstream_latest wires it.
    def is_internal(group: str, name: str, purl: str | None) -> bool:
        project = Project()
        project.group, project.name, project.purl = group or None, name or None, purl
        return p.is_internal(project)

    return is_internal


def _run(p: Persistence, rules: bool = True) -> tuple[dict[str, Any], list[str]]:
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(404)

    def run_query(query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        return p.run_query(query, params).result_set  # type: ignore[arg-type]

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        stats = refresh.run_refresh(
            run_query,
            client,
            settings=refresh.Settings(),
            internal_label="INTERNAL",
            enabled=True,
            now=NOW,
            is_internal=_is_internal(p) if rules else None,
        )
    return stats, sent


def _consumer(p: Persistence) -> None:
    p.run_query(
        "CREATE (:Version:INTERNAL:Application {name: '1', project_name: 'app', "
        "project_group: 'com.acme', latest_internal_direct_count: 1})"
    )


def _external(p: Persistence, group: str | None, name: str, purl: str, keyed=True):
    p.run_query(
        "CREATE (:Version:Library {name: '1.0.0', project_name: $n, "
        "project_group: $g, package_url: $p, upstream_key: $k, "
        "latest_internal_direct_count: 1})",
        {
            "n": name,
            "g": group,
            "p": purl,
            "k": upstream_key_for_purl(purl) if keyed else None,
        },
    )


P1_CASES = [
    ("@acme", "secret-a", "pkg:npm/%40acme/secret-a@1.0.0"),
    ("acme", "secret-b", "pkg:npm/acme/secret-b@1.0.0"),
    ("@acme", "secret-c", "pkg:NPM/@acme/secret-c@1.0.0"),
    ("Acme Corp", "secret-d", "pkg:Maven/com.acme/secret-d@1.0"),
]


def test_probe_p1_prefix_rule_spellings_are_not_sent(persistence):
    _consumer(persistence)
    for group, name, purl in P1_CASES:
        _external(persistence, group, name, purl)
    stats, sent = _run(persistence)
    assert sent == []
    assert stats["calls"] == 0 and stats["skipped_internal"] == len(P1_CASES)


def test_probe_p2_internal_twin_with_supplier_group_is_not_sent(persistence):
    # The probe's rules: the group only.
    persistence.internal_prefixes = Persistence.parse_internal_prefixes(
        "group:com.acme"
    )
    # The internal library from its own SBOM, labelled INTERNAL.
    persistence.run_query(
        "CREATE (:Version:INTERNAL:Library {name: '2.0', project_name: 'secret-lib', "
        "project_group: 'com.acme', package_url: 'pkg:maven/com.acme/secret-lib@2.0'})"
    )
    _consumer(persistence)
    _external(
        persistence, "Acme Corp", "secret-lib", "pkg:maven/com.acme/secret-lib@1.0"
    )
    _stats, sent = _run(persistence)
    assert sent == []


@pytest.mark.parametrize(
    ("internal_purl", "external_group", "external_purl"),
    [
        (
            "pkg:maven/com.acme/secret-lib@2.0",
            "Acme Corp",
            "pkg:maven/com.acme/secret-lib@1.0",
        ),
        ("pkg:npm/@acme/x@2.0.0", None, "pkg:npm/%40acme/x@1.0.0"),
        ("pkg:npm/@acme/x@2.0.0", "acme", "pkg:NPM/acme/x@1.0.0"),
        ("pkg:pypi/Acme_Secret@2.0", None, "pkg:pypi/acme-secret@1.0"),
    ],
)
def test_any_internal_node_with_the_key_blocks_it_without_rules(
    persistence, internal_purl, external_group, external_purl
):
    """(b): the internal label alone, no prefix rules, different coordinates."""
    persistence.run_query(
        "CREATE (:Version:INTERNAL:Library {name: '2.0', project_name: 'other-name', "
        "project_group: 'other-group', package_url: $p})",
        {"p": internal_purl},
    )
    _consumer(persistence)
    _external(persistence, external_group, "whatever", external_purl)
    stats, sent = _run(persistence, rules=False)
    assert sent == []
    assert stats["skipped_internal"] == 1


def test_configured_internal_label_counts(persistence):
    persistence.run_query(
        "CREATE (:Version:ACME_INTERNAL:Library {name: '2.0', project_name: 'x', "
        "package_url: 'pkg:npm/@acme/x@2.0.0'})"
    )
    _consumer(persistence)
    _external(persistence, None, "x", "pkg:npm/%40acme/x@1.0.0")
    sent: list[str] = []

    def run_query(query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        return persistence.run_query(query, params).result_set  # type: ignore[arg-type]

    with httpx.Client(
        transport=httpx.MockTransport(
            lambda r: (sent.append(str(r.url)), httpx.Response(404))[1]
        )
    ) as client:
        refresh.run_refresh(
            run_query,
            client,
            settings=refresh.Settings(),
            internal_label="ACME_INTERNAL",
            enabled=True,
            now=NOW,
        )
    assert sent == []


def test_backfill_does_not_key_an_internal_key(persistence):
    persistence.run_query(
        "CREATE (:Version:INTERNAL:Library {name: '2.0', project_name: 'x', "
        "package_url: 'pkg:npm/@acme/x@2.0.0'})"
    )
    _consumer(persistence)
    _external(persistence, None, "x", "pkg:npm/%40acme/x@1.0.0", keyed=False)
    _stats, sent = _run(persistence, rules=False)
    assert sent == []
    rows = persistence.run_query(
        "MATCH (v:Version {package_url: 'pkg:npm/%40acme/x@1.0.0'}) "
        "RETURN v.upstream_key AS k, v.upstream_status AS s"
    ).result_set
    assert rows == [{"k": None, "s": "unsupported"}]


def test_external_package_is_still_sent(persistence):
    _consumer(persistence)
    _external(persistence, "@babel", "core", "pkg:npm/%40babel/core@7.0.0")
    stats, sent = _run(persistence)
    assert len(sent) == 1 and "%40babel%2Fcore" in sent[0]
    assert stats["calls"] == 1
