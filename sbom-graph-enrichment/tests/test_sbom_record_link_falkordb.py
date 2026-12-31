"""The SBOM-record link reaches only the ingested occurrence (review M1).

Requirement (2026-12-31, decision F1 applied to ``PRODUCED_BY_SBOM``): an
SBOM's record is linked to the exact Version of each occurrence it holds,
by the whole identity, never to another group's node that shares the purl.
Before, the link was by purl alone, so an SBOM with a no-group
``left-pad@1.3.0`` also linked the ``acme`` group's node.

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set, e.g.:

    SBOM_GRAPH_TEST_FALKORDB_HOST=127.0.0.1 SBOM_GRAPH_TEST_FALKORDB_PORT=16650 \\
        .venv-ci/bin/python -m pytest tests/test_sbom_record_link_falkordb.py
"""

from __future__ import annotations

import os
import uuid

import pytest
from sbom_graph_model import Persistence
from sbom_graph_model.model import Project, Version

from sbom_graph_enrichment.ingest_tasks import process_cyclonedx

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
pytestmark = pytest.mark.skipif(
    not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set"
)

PURL = "pkg:npm/left-pad@1.3.0"


@pytest.fixture
def persistence():
    p = Persistence(
        host=HOST or "",
        port=PORT,
        graph_name=f"test_record_link_{uuid.uuid4().hex[:12]}",
        password=PASSWORD,
        ssl=False,
    )
    p.create_indexes()
    yield p
    try:
        p.graph.delete()
    finally:
        p.close()


def test_record_links_only_the_exact_node(persistence):
    twin = Version()
    twin.version = "1.3.0"
    twin.scan_id = "s0"
    twin.project = Project()
    twin.project.name = "left-pad"
    twin.project.group = "acme"
    twin.project.purl = PURL
    persistence.create_project_version(twin)
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {
                "bom-ref": "root",
                "type": "application",
                "name": "app",
                "version": "1.0",
                "purl": "pkg:npm/app@1.0",
            }
        },
        "components": [
            {
                "bom-ref": "lp",
                "type": "library",
                "name": "left-pad",
                "version": "1.3.0",
                "purl": PURL,
            }
        ],
        "dependencies": [{"ref": "root", "dependsOn": ["lp"]}],
    }
    process_cyclonedx(persistence, "r1", sbom, "a", "app", None)
    rows = persistence.run_query(
        "MATCH (v:Version)-[:PRODUCED_BY_SBOM]->(:SBOMRecord {record_id: 'r1'}) "
        "RETURN v.project_name AS n, v.project_group AS g ORDER BY n"
    ).result_set
    assert rows == [{"n": "app", "g": None}, {"n": "left-pad", "g": None}]
