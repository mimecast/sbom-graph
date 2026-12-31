"""SBOMRecord dependency-graph fields on the worker ingest path.

Requirement: docs/design/dependency-freshness-upstream.md §4.5 ("Direct is
approximate") and §7 item 6: the worker's ``process_cyclonedx`` and
``process_spdx`` pass the processor's ``dependency_graph`` to
``create_sbom_record``, for CycloneDX with a full, a partial and no
``dependencies`` section, and for SPDX with ``DEPENDS_ON`` and with only
``DESCRIBES`` / ``CONTAINS``. The real processors run; only Persistence is
mocked. The same cases for the synchronous API path are in
``sbom-graph-api/tests/test_ingest_dependency_graph.py``.
"""

from unittest.mock import MagicMock

import pytest
from sbom_graph_model.model import SbomDependencyGraph

from sbom_graph_enrichment.ingest_tasks import process_cyclonedx, process_spdx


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


def _graph(persistence: MagicMock) -> SbomDependencyGraph:
    graph = persistence.create_sbom_record.call_args.kwargs["dependency_graph"]
    assert isinstance(graph, SbomDependencyGraph)
    return graph


def _run_cdx(doc) -> SbomDependencyGraph:
    persistence = MagicMock()
    process_cyclonedx(
        persistence=persistence,
        record_id="r1",
        sbom=doc,
        app_id="aid",
        public_app_id="portal",
        project_url=None,
    )
    return _graph(persistence)


def _run_spdx(doc) -> SbomDependencyGraph:
    persistence = MagicMock()
    process_spdx(
        persistence=persistence,
        record_id="r2",
        sbom=doc,
        app_id="aid",
        public_app_id="svc",
        project_url=None,
    )
    return _graph(persistence)


class TestCycloneDX:
    def test_full_section(self):
        graph = _run_cdx(_cdx(_CDX_FULL))
        assert graph.has_dependency_graph is True
        assert graph.unlinked_count == 0
        assert graph.root_purl == "pkg:maven/com.acme/portal@3.1.0"
        assert (
            graph.root_project_group,
            graph.root_project_name,
            graph.root_version,
        ) == (
            "com.acme",
            "portal",
            "3.1.0",
        )

    def test_partial_section(self):
        graph = _run_cdx(_cdx(_CDX_PARTIAL))
        assert graph.has_dependency_graph is False
        assert graph.unlinked_count == 1

    def test_no_section(self):
        graph = _run_cdx(_cdx(None))
        assert graph.has_dependency_graph is False
        assert graph.unlinked_count == 2


class TestSPDX:
    def test_depends_on(self):
        graph = _run_spdx(_spdx("DEPENDS_ON"))
        assert graph.has_dependency_graph is True
        assert graph.root_project_name == "svc"
        assert graph.root_version == "2.0"

    @pytest.mark.parametrize("relationship", ["CONTAINS", "DESCRIBES"])
    def test_describes_or_contains_only(self, relationship):
        graph = _run_spdx(_spdx(relationship))
        assert graph.has_dependency_graph is False
        assert graph.unlinked_count == 0
