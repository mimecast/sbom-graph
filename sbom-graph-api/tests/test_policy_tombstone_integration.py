"""Policy annotation tombstones against a real FalkorDB (E2, R1).

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set, e.g.:

    docker run -d --rm -p 6390:6379 falkordb/falkordb-server:v4.24.1
    SBOM_GRAPH_TEST_FALKORDB_HOST=127.0.0.1 SBOM_GRAPH_TEST_FALKORDB_PORT=6390 \\
        uv run pytest tests/test_policy_tombstone_integration.py

Each test uses its own throwaway graph and deletes it afterwards.
"""

import os
import uuid

import pytest

from sbom_graph_api.config import FalkorDBConfig
from sbom_graph_api.services.falkordb_service import FalkorDBService

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
pytestmark = pytest.mark.skipif(not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set")
PURL = "pkg:maven/org.apache.commons/commons-text@1.9"


@pytest.fixture
def service():
    svc = FalkorDBService(
        FalkorDBConfig(
            host=HOST or "",
            port=int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379")),
            password=os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", ""),
            graph_name=f"test_tombstone_{uuid.uuid4().hex}",
            socket_timeout=10.0,
            socket_connect_timeout=5.0,
            internal_label="INTERNAL",
            ssl=False,
            ssl_ca_certs=None,
        )
    )
    svc.execute_write(
        "CREATE (:Version {package_url: $purl, project_name: 'commons-text', name: '1.9'})",
        {"purl": PURL},
    )
    yield svc
    svc.graph.delete()


def _ban(service: FalkorDBService, created_by: str = "sec") -> str:
    result = service.add_policy_annotation(PURL, "bad", "CVE-2022-42889", created_by)
    assert result is not None
    return result["annotation_id"]


def test_non_owner_write_changes_nothing(service) -> None:
    aid = _ban(service)
    assert service.delete_policy_annotation(aid, "dev", is_admin=False) == []
    assert service.check_policy(PURL)["status"] == "fail"


def test_owner_delete_tombstones_and_gate_passes(service) -> None:
    aid = _ban(service)
    assert service.get_policy_annotation_owner(aid) == "sec"
    rows = service.delete_policy_annotation(aid, "sec", is_admin=False)
    assert rows == [{"annotation_id": aid, "type": "bad", "created_by": "sec", "purl": PURL}]
    assert service.check_policy(PURL)["status"] == "pass"
    assert service.get_policy_annotation_owner(aid) is None
    assert service.get_policy_annotations() == []
    tomb = service.execute_query(
        """
        MATCH (v:Version)-[:HAD_POLICY]->(a:DeletedPolicyAnnotation {annotation_id: $id})
        RETURN a.type, a.justification, a.created_by, a.deleted_by, a.deleted_at,
               a.package_url, v.package_url, labels(a)
        """,
        {"id": aid},
    )
    t_type, just, created_by, deleted_by, deleted_at, t_purl, v_purl, labels = tomb[0]
    assert (t_type, just, created_by, deleted_by) == ("bad", "CVE-2022-42889", "sec", "sec")
    assert deleted_at and t_purl == PURL == v_purl
    assert labels == ["DeletedPolicyAnnotation"]


def test_admin_deletes_anyones(service) -> None:
    aid = _ban(service, created_by="sec")
    assert service.delete_policy_annotation(aid, "boss", is_admin=True)
    assert service.check_policy(PURL)["status"] == "pass"


def test_second_delete_finds_nothing(service) -> None:
    aid = _ban(service)
    assert service.delete_policy_annotation(aid, "sec", is_admin=False)
    assert service.delete_policy_annotation(aid, "sec", is_admin=True) == []


def test_admin_page_remove_tombstones_all_on_purl(service) -> None:
    _ban(service, "sec")
    _ban(service, "other")
    rows = service.remove_policy_annotation(PURL, "boss")
    assert {r["created_by"] for r in rows} == {"sec", "other"}
    assert service.check_policy(PURL)["status"] == "pass"
    count = service.execute_query(
        "MATCH (a:DeletedPolicyAnnotation {deleted_by: 'boss'}) RETURN count(a)"
    )
    assert count[0][0] == 2
