"""find_version_by_purl returns the same node every time (review Info,
2026-12-31).

Since decision F1 a purl can be carried by several package versions (a
no-group twin and a grouped one), and ``LIMIT 1`` without an order picked
either. The oldest node (lowest id) is now returned.
"""

from __future__ import annotations

import os
import uuid

import pytest

from sbom_graph_api.config import FalkorDBConfig
from sbom_graph_api.services.falkordb_service import FalkorDBService

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PURL = "pkg:npm/left-pad@1.3.0"


def test_query_orders_before_limiting() -> None:
    svc = FalkorDBService.__new__(FalkorDBService)
    seen: list[str] = []
    svc.execute_query = lambda q, p=None: seen.append(q) or []  # type: ignore[method-assign]
    svc.find_version_by_purl(PURL)
    assert "ORDER BY id(v)" in seen[0]
    assert seen[0].index("ORDER BY") < seen[0].index("LIMIT 1")


@pytest.mark.skipif(not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set")
def test_oldest_twin_is_returned_every_time() -> None:
    svc = FalkorDBService(
        FalkorDBConfig(
            host=HOST or "",
            port=PORT,
            password=None,
            graph_name=f"test_find_by_purl_{uuid.uuid4().hex}",
            socket_timeout=10.0,
            socket_connect_timeout=5.0,
            internal_label="INTERNAL",
            ssl=False,
            ssl_ca_certs=None,
        )
    )
    try:
        svc.execute_write(
            "CREATE (:Version {package_url: $p, name: '1.3.0', project_name: 'left-pad',"
            " project_group: 'acme'})",
            {"p": PURL},
        )
        svc.execute_write(
            "CREATE (:Version {package_url: $p, name: '1.3.0', project_name: 'left-pad'})",
            {"p": PURL},
        )
        answers = {svc.find_version_by_purl(PURL)["project_group"] for _ in range(20)}
        assert answers == {"acme"}
    finally:
        svc.db.select_graph(svc.config.graph_name).delete()
