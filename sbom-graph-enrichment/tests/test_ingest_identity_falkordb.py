"""The worker's ingest path keeps licence classes and one node per identity.

Requirements (2026-12-30 contained fixes, leads L4, L7, L8; the model's
``tests/test_ingest_identity_falkordb.py`` covers the rules in detail). These
run the async worker's own code path, ``ingest_tasks.process_cyclonedx``,
against a real FalkorDB:

- an SBOM ingest never resets a classified ``License.risk_category`` (L4);
- internal nodes carry the configured ``FALKORDB_INTERNAL_LABEL`` (L7);
- a package that is the root of its own SBOM and a component of another, or
  that the worker and the API's synchronous path disagree about being
  internal, is one ``Version`` node (L8), and an internal node has no
  ``upstream_key``.

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set, e.g.:

    docker run -d --rm --name fresh-enrich -p 127.0.0.1:16625:6379 \\
        falkordb/falkordb-server:v4.24.1
    SBOM_GRAPH_TEST_FALKORDB_HOST=127.0.0.1 SBOM_GRAPH_TEST_FALKORDB_PORT=16625 \\
        .venv-ci/bin/python -m pytest tests/test_ingest_identity_falkordb.py
"""

import os
import uuid

import pytest
from sbom_graph_model.persistence import Persistence

from sbom_graph_enrichment import ingest_tasks

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
pytestmark = pytest.mark.skipif(
    not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set"
)


def _connect(graph, prefixes=None):
    return Persistence(
        host=HOST or "",
        port=PORT,
        graph_name=graph,
        password=PASSWORD,
        ssl=False,
        internal_prefixes=prefixes,
    )


@pytest.fixture
def graph_name():
    return f"test_worker_identity_{uuid.uuid4().hex[:10]}"


@pytest.fixture
def p(graph_name):
    per = _connect(graph_name, [("group", "com.acme")])
    yield per
    try:
        per.graph.delete()
    finally:
        per.close()


def _comp(ref, name, version, group=None, purl=None, licenses=None):
    c = {"bom-ref": ref, "type": "library", "name": name, "version": version}
    if group:
        c["group"] = group
    if purl:
        c["purl"] = purl
    if licenses:
        c["licenses"] = [{"license": {"id": lid}} for lid in licenses]
    return c


def _sbom(root_name, components, deps, root_group=None, root_purl=None):
    root = {
        "bom-ref": "root",
        "type": "application",
        "name": root_name,
        "version": "1.0.0" if root_purl is None else root_purl.rsplit("@", 1)[1],
    }
    if root_group:
        root["group"] = root_group
    if root_purl:
        root["purl"] = root_purl
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"component": root},
        "components": components,
        "dependencies": deps,
    }


def _ingest(per, doc, app_id="a"):
    return ingest_tasks.process_cyclonedx(
        per, str(uuid.uuid4()), doc, app_id, app_id, None, "api_upload"
    )


def _rows(per, query, params=None):
    return per.run_query(query, params=params or {}).result_set


def test_l4_ingest_keeps_licence_classification(p):
    p.create_license(spdx_id="GPL-3.0-only", risk_category="strong_copyleft")
    lib = _comp("lib", "x", "1.0.0", purl="pkg:npm/x@1.0.0", licenses=["GPL-3.0-only"])
    _ingest(p, _sbom("any-app", [lib], [{"ref": "root", "dependsOn": ["lib"]}]))
    rows = _rows(
        p, "MATCH (l:License {spdx_id: 'GPL-3.0-only'}) RETURN l.risk_category AS r"
    )
    assert rows == [{"r": "strong_copyleft"}]


def test_l7_configured_internal_label(p, monkeypatch):
    monkeypatch.setenv("FALKORDB_INTERNAL_LABEL", "ACME_INTERNAL")
    purl = "pkg:maven/com.acme/acme-lib@1.0.0"
    _ingest(
        p,
        _sbom(
            "acme-svc",
            [_comp("l", "acme-lib", "1.0.0", group="com.acme", purl=purl)],
            [{"ref": "root", "dependsOn": ["l"]}],
            root_group="com.acme",
        ),
    )
    rows = _rows(p, "MATCH (v:Version:ACME_INTERNAL) RETURN count(v) AS n")
    assert rows == [{"n": 2}]


def test_l8_root_and_component_are_one_node(p):
    purl = "pkg:npm/shared-lib@3.0.0"
    _ingest(
        p,
        _sbom(
            "shared-lib",
            [_comp("d", "dep", "1.0.0", purl="pkg:npm/dep@1.0.0")],
            [{"ref": "root", "dependsOn": ["d"]}],
            root_purl=purl,
        ),
        "lib-team",
    )
    _ingest(
        p,
        _sbom(
            "app2",
            [_comp("s", "shared-lib", "3.0.0", purl=purl)],
            [{"ref": "root", "dependsOn": ["s"]}],
            root_purl="pkg:npm/app2@1.0.0",
        ),
        "b",
    )
    rows = _rows(
        p, "MATCH (v:Version {package_url: $p}) RETURN labels(v) AS l", {"p": purl}
    )
    assert len(rows) == 1
    assert "Application" in rows[0]["l"] and "Library" not in rows[0]["l"]
    # The consumer's edge and the library's own dependency meet at one node.
    path = _rows(
        p,
        "MATCH (:Version {project_name: 'app2'})-[:DEPENDENCY_VERSION]->"
        "(:Version {package_url: $p})-[:DEPENDENCY_VERSION]->(d) "
        "RETURN d.project_name AS d",
        {"p": purl},
    )
    assert path == [{"d": "dep"}]


def test_l8_internal_status_split_is_one_node(graph_name):
    purl = "pkg:maven/org.partner/plib@1.0.0"
    c = _comp("s", "plib", "1.0.0", group="org.partner", purl=purl)
    worker = _connect(graph_name, [("group", "com.acme")])  # env only
    api_sync = _connect(graph_name, [("group", "com.acme"), ("group", "org.partner")])
    try:
        _ingest(
            worker,
            _sbom(
                "a1",
                [c],
                [{"ref": "root", "dependsOn": ["s"]}],
                root_purl="pkg:npm/a1@1",
            ),
        )
        _ingest(
            api_sync,
            _sbom(
                "a2",
                [c],
                [{"ref": "root", "dependsOn": ["s"]}],
                root_purl="pkg:npm/a2@1",
            ),
            "b",
        )
        rows = _rows(
            worker,
            "MATCH (v:Version {package_url: $p}) RETURN labels(v) AS l, v.upstream_key AS k",
            {"p": purl},
        )
        assert len(rows) == 1
        assert "INTERNAL" in rows[0]["l"] and rows[0]["k"] is None
    finally:
        worker.graph.delete()
        worker.close()
        api_sync.close()
