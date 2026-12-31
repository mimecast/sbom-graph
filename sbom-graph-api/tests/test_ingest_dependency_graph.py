"""SBOMRecord dependency-graph fields on the synchronous API ingest path.

Requirement: docs/design/dependency-freshness-upstream.md §4.5 ("Direct is
approximate") and §7 item 6: ``POST /ingest/{cyclonedx,spdx}?sync=true``
passes the processor's ``dependency_graph`` to ``create_sbom_record``, for
CycloneDX with a full, a partial and no ``dependencies`` section, and for
SPDX with ``DEPENDS_ON`` and with only ``DESCRIBES`` / ``CONTAINS``. The real
processors run; only Persistence is mocked. The worker path is tested in
``sbom-graph-enrichment/tests/test_ingest_dependency_graph.py``.
"""

from unittest.mock import MagicMock, patch

import pytest
from sbom_graph_model.model import SbomDependencyGraph


def _cdx(dependencies):
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {
                "bom-ref": "root",
                "name": "portal",
                "group": "com.acme",
                "version": "3.1.0",
                "type": "application",
                "purl": "pkg:maven/com.acme/portal@3.1.0",
            }
        },
        "components": [
            {"bom-ref": "a", "name": "a", "version": "1", "purl": "pkg:npm/a@1"},
            {"bom-ref": "b", "name": "b", "version": "1", "purl": "pkg:npm/b@1"},
        ],
    }
    if dependencies is not None:
        doc["dependencies"] = dependencies
    return doc


_CDX_FULL = [{"ref": "root", "dependsOn": ["a"]}, {"ref": "a", "dependsOn": ["b"]}]
_CDX_PARTIAL = [{"ref": "root", "dependsOn": ["a"]}]


def _spdx(relationship_type):
    return {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "svc",
        "documentNamespace": "https://example.org/svc",
        "packages": [
            {"SPDXID": "SPDXRef-root", "name": "svc", "versionInfo": "2.0"},
            {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1.0"},
        ],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-root",
            },
            {
                "spdxElementId": "SPDXRef-root",
                "relationshipType": relationship_type,
                "relatedSpdxElement": "SPDXRef-a",
            },
        ],
    }


def _post(client, path, doc) -> SbomDependencyGraph:
    persistence = MagicMock()
    with patch(
        "sbom_graph_api.routes.ingest.create_ingestion_persistence",
        return_value=persistence,
    ):
        response = client.post(f"{path}?sync=true", json={"sbom": doc})
    assert response.status_code == 201
    graph = persistence.create_sbom_record.call_args.kwargs["dependency_graph"]
    assert isinstance(graph, SbomDependencyGraph)
    return graph


class TestCycloneDX:
    def test_full_section(self, client):
        graph = _post(client, "/ingest/cyclonedx", _cdx(_CDX_FULL))
        assert graph.has_dependency_graph is True
        assert graph.unlinked_count == 0
        assert graph.root_purl == "pkg:maven/com.acme/portal@3.1.0"
        assert graph.root_version == "3.1.0"

    def test_partial_section(self, client):
        graph = _post(client, "/ingest/cyclonedx", _cdx(_CDX_PARTIAL))
        assert graph.has_dependency_graph is False
        assert graph.unlinked_count == 1

    def test_no_section(self, client):
        graph = _post(client, "/ingest/cyclonedx", _cdx(None))
        assert graph.has_dependency_graph is False
        assert graph.unlinked_count == 2


class TestSPDX:
    def test_depends_on(self, client):
        graph = _post(client, "/ingest/spdx", _spdx("DEPENDS_ON"))
        assert graph.has_dependency_graph is True
        assert graph.root_project_name == "svc"

    @pytest.mark.parametrize("relationship", ["CONTAINS", "DESCRIBES"])
    def test_describes_or_contains_only(self, client, relationship):
        graph = _post(client, "/ingest/spdx", _spdx(relationship))
        assert graph.has_dependency_graph is False
