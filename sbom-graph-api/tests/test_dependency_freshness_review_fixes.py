"""Fixes from the independent review of the freshness report (2026-12-30).

* L3: two libraries with the same group, name and version in different
  ecosystems (npm ``foo@1.0.0`` and PyPI ``foo@1.0.0``) are two rows, not one
  merged row that hides one ecosystem's status.
* M2: an export page anchors its keyset cursor on the consumer before the
  dependency expansion, so later pages do not recompute the whole aggregate.

The FalkorDB case is skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sbom_graph_model import Persistence

from sbom_graph_api.services.dependency_freshness import (
    FreshnessQuery,
    row_count_query,
    row_keyset_query,
    row_page_query,
)
from tests.test_dependency_freshness_integration import _service

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
NOW = datetime.now(UTC)
FRESH = (NOW - timedelta(hours=1)).isoformat()


class TestKeysetAnchoredBeforeExpansion:
    def test_cursor_filters_consumers_before_the_dependency_match(self) -> None:
        text = row_keyset_query("INTERNAL")
        anchor = text.index("cid >= $after_c")
        assert anchor < text.index("MATCH (c)-[:DEPENDENCY_VERSION]->(d:Version)")

    @pytest.mark.parametrize("build", [row_page_query, row_count_query])
    def test_same_anchor_is_harmless_for_offset_reads(self, build) -> None:
        # Offset pages and counts pass after_c = -1, so the anchor keeps every consumer.
        assert "cid >= $after_c" in build("INTERNAL")


@pytest.mark.skipif(not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set")
def test_same_name_in_two_ecosystems_gives_two_rows() -> None:
    graph = f"test_freshness_eco_{uuid.uuid4().hex}"
    p = Persistence(host=HOST or "", port=PORT, graph_name=graph, password=PASSWORD, ssl=False)
    try:
        up = {"upstream_status": "ok", "upstream_checked_at": FRESH, "upstream_source": "deps.dev"}
        p.run_query(
            "CREATE (a:Version:Application:INTERNAL {project_group: 'com.acme',"
            " project_name: 'app', name: '1.0.0', package_url: 'pkg:maven/com.acme/app@1.0.0'})"
            " CREATE (n:Version:Library {project_group: '', project_name: 'foo', name: '1.0.0',"
            " package_url: 'pkg:npm/foo@1.0.0', upstream_key: 'NPM:foo'}) SET n += $up,"
            " n.upstream_relation = 'behind', n.upstream_gap = 'major',"
            " n.upstream_releases_behind = 3"
            " CREATE (y:Version:Library {project_group: '', project_name: 'foo', name: '1.0.0',"
            " package_url: 'pkg:pypi/foo@1.0.0', upstream_key: 'PYPI:foo'}) SET y += $up,"
            " y.upstream_relation = 'equal', y.upstream_gap = 'none'"
            " CREATE (a)-[:DEPENDENCY_VERSION]->(n) CREATE (a)-[:DEPENDENCY_VERSION]->(y)",
            {"up": up},
        )
        p.refresh_all_version_flags()
        rows = (
            _service(graph)
            .dependency_freshness_reader()
            .rows(FreshnessQuery(now=NOW, version_scope="latest"), 0, 100)
        )
        keys = sorted((r["library_key"], r["status"]) for r in rows)
        assert keys == [("NPM:foo", "behind"), ("PYPI:foo", "on_latest")]
    finally:
        p.graph.delete()
