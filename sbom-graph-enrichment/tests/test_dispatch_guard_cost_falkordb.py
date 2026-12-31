"""Cost of the internal-package guard at dispatch (certifier review residual 3).

``enrich_all_packages`` asks the guard about every eligible purl. Root
AGENTS.md "Performance": measure it on a real graph, steady state (a few
hundred stale purls) and ``force=True`` over 20,000 purls, with a loose
upper bound. Numbers are in ``tasks.enrich_all_packages``'s docstring.

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set.
"""

from __future__ import annotations

import os
import time
import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest
from sbom_graph_model import Persistence

from sbom_graph_enrichment import tasks
from sbom_graph_enrichment.certifiers import depsdev

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
pytestmark = pytest.mark.skipif(
    not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set"
)

TOTAL = 20_000
STALE = 500


@pytest.fixture
def graph(monkeypatch):
    p = Persistence(
        host=HOST or "",
        port=PORT,
        graph_name=f"test_dispatch_cost_{uuid.uuid4().hex[:12]}",
        password=os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", ""),
        ssl=False,
    )
    p.create_indexes()
    fresh = datetime.now(UTC).isoformat()
    old = (datetime.now(UTC) - timedelta(days=30)).isoformat()
    # One in ten internal by rule; STALE purls not enriched recently.
    p.run_query(
        "UNWIND range(0, $n - 1) AS i "
        "CREATE (:Version:Library {name: '1.0.0', project_name: 'p' + toString(i), "
        "package_url: CASE WHEN i % 10 = 0 "
        "THEN 'pkg:npm/%40acme/p' + toString(i) + '@1.0.0' "
        "ELSE 'pkg:npm/p' + toString(i) + '@1.0.0' END, "
        "last_enriched_at: CASE WHEN i < $stale THEN $old ELSE $fresh END})",
        {"n": TOTAL, "stale": STALE, "old": old, "fresh": fresh},
    )
    monkeypatch.setenv("INTERNAL_PREFIXES", "purl:pkg:npm/@acme/")
    monkeypatch.setattr(depsdev, "_guard", None)
    with patch.object(depsdev, "get_persistence", return_value=p):
        yield p
    monkeypatch.setattr(depsdev, "_guard", None)
    try:
        p.graph.delete()
    finally:
        p.close()


def _dispatch(p: Persistence, force: bool) -> tuple[dict, float]:
    with (
        patch.object(tasks, "get_persistence", return_value=p),
        patch.object(tasks, "_enrichment_queue_depth", return_value=0),
        patch.object(tasks.enrich_package, "delay"),
    ):
        start = time.perf_counter()
        result = tasks.enrich_all_packages.apply(kwargs={"force": force}).get()
        return result, time.perf_counter() - start


def test_steady_state(graph) -> None:
    result, elapsed = _dispatch(graph, force=False)
    assert result["skipped_internal"] == STALE // 10
    assert result["dispatched"] == STALE - STALE // 10
    print(f"\nsteady state ({STALE} stale): {elapsed:.3f} s")
    assert elapsed < 10


def test_force_over_twenty_thousand(graph) -> None:
    result, elapsed = _dispatch(graph, force=True)
    assert result["skipped_internal"] == TOTAL // 10
    assert result["dispatched"] == TOTAL - TOTAL // 10
    print(f"\nforce ({TOTAL}): {elapsed:.3f} s")
    assert elapsed < 60
