"""The API's internal-package guard on a real graph (trust-check's source).

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set.
"""

from __future__ import annotations

import os
import uuid
from types import SimpleNamespace

import pytest
from sbom_graph_model import Persistence
from sbom_graph_model.internal_guard import InternalGuard

from sbom_graph_api.services import internal_packages

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
pytestmark = pytest.mark.skipif(not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set")


@pytest.fixture
def guard(monkeypatch):
    p = Persistence(
        host=HOST or "localhost",
        port=PORT,
        graph_name=f"test_api_guard_{uuid.uuid4().hex[:12]}",
        password=PASSWORD,
        ssl=False,
    )
    p.create_indexes()
    p.run_query(
        "CREATE (:Version:Library:INTERNAL {name: '1.0', project_group: 'tools',"
        " project_name: 'acme-tool', package_url: 'pkg:pypi/acme-tool@1.0'})"
    )
    p.run_query(
        "CREATE (:Version:Library {name: '4.17.21', project_group: '',"
        " project_name: 'lodash', package_url: 'pkg:npm/lodash@4.17.21'})"
    )
    monkeypatch.setenv("INTERNAL_PREFIXES", "purl:pkg:npm/@acme/")
    monkeypatch.setattr(internal_packages, "_persistence", p)
    monkeypatch.setattr(
        internal_packages,
        "get_config",
        lambda: SimpleNamespace(falkordb=SimpleNamespace(internal_label="INTERNAL")),
    )
    try:
        yield InternalGuard(internal_packages._load), p
    finally:
        p.graph.delete()


def test_internal_label_and_rules_in_any_spelling(guard) -> None:
    g, _ = guard
    assert g.ready()
    assert g.refuses("pkg:pypi/acme-tool@1.0")  # internal-labelled node
    assert g.refuses("pkg:pypi/Acme.Tool@2.0")  # its twin under another spelling
    assert g.refuses("pkg:npm/%40acme/secret@1.0.0")  # prefix rule, encoded scope
    assert g.refuses("pkg:NPM/@acme/secret@1.0.0")  # prefix rule, upper-case type
    assert not g.refuses("pkg:npm/lodash@4.17.21")


def test_malformed_overlay_is_not_ready(guard) -> None:
    g, p = guard
    # Written directly: the admin setter refuses a malformed overlay, but one
    # stored by an older release or by hand must still fail closed.
    p.run_query(
        "MERGE (c:SbomGraphConfig {graph_config_id: '__sbom_graph__'})"
        " SET c.internal_prefixes_overlay = 'not-a-rule'"
    )
    assert not g.ready()
    assert g.refuses("pkg:npm/lodash@4.17.21")  # fails closed
