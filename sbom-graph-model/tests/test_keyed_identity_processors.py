"""The processors and the VEX reader build keys in their stored form.

Requirement (maintainer decision F2, Brett Crawley, 2026-12-31): a defect id,
licence id or repository URL read from a document is normalised
(``identity_text.normalise_identity``) where it is built, so the same key is
used for the node and for every edge to it, and a blank one is no key.
Persistence normalises again at write and lookup
(``tests/test_keyed_identity_falkordb.py``).
"""

from unittest.mock import MagicMock

import pytest

from sbom_graph_model.cyclonedx.processor import CycloneDXProcessor
from sbom_graph_model.spdx.processor import SPDXProcessor
from sbom_graph_model.vex import VexProcessor


class TestCycloneDX:
    def test_defect_id_is_stripped(self):
        defect = CycloneDXProcessor.parse_defect_from_cyclone_dx(
            {"id": " CVE-2026-0001\n"}
        )
        assert defect is not None and defect.id == "CVE-2026-0001"

    @pytest.mark.parametrize("blank", ["", " ", "\t\n"])
    def test_blank_defect_id_is_skipped(self, blank):
        assert CycloneDXProcessor.parse_defect_from_cyclone_dx({"id": blank}) is None

    def test_licence_id_is_stripped(self):
        [lic] = CycloneDXProcessor.parse_licenses_from_component(
            {"licenses": [{"license": {"id": " MIT\t"}}]}
        )
        assert lic.spdx_id == "MIT"

    def test_blank_licence_is_skipped(self):
        component = {"licenses": [{"license": {"id": " ", "name": "\t"}}]}
        assert CycloneDXProcessor.parse_licenses_from_component(component) == []

    def test_vcs_url_is_stripped(self):
        component = {
            "externalReferences": [
                {"type": "vcs", "url": " "},
                {"type": "vcs", "url": " https://example.org/r\n"},
            ]
        }
        url = CycloneDXProcessor.extract_vcs_url_from_component(component)
        assert url == "https://example.org/r"

    def test_padded_vulnerability_links_its_component(self):
        persistence = MagicMock()
        doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {
                "component": {
                    "bom-ref": "root",
                    "type": "application",
                    "name": "app",
                    "version": "1.0",
                }
            },
            "components": [
                {"bom-ref": "lib", "type": "library", "name": "lib", "version": "1"}
            ],
            "vulnerabilities": [{"id": " CVE-2026-0001 ", "affects": [{"ref": "lib"}]}],
        }
        CycloneDXProcessor(persistence).process_cyclone_dx_json("a", "a", None, doc)
        [call] = persistence.create_version_defect.call_args_list
        assert call.kwargs["version_defect"].defect.id == "CVE-2026-0001"


class TestSPDX:
    def test_vulnerability_id_is_stripped_and_linked(self):
        persistence = MagicMock()
        doc = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "doc",
            "documentNamespace": "https://example.org/spdx/doc",
            "packages": [
                {"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1"},
            ],
            "relationships": [
                {
                    "spdxElementId": "SPDXRef-DOCUMENT",
                    "relationshipType": "DESCRIBES",
                    "relatedSpdxElement": "SPDXRef-app",
                }
            ],
            "vulnerabilities": [
                {"id": "\tCVE-2026-0002 ", "affects": [{"ref": "SPDXRef-app"}]},
                {"id": "  ", "affects": [{"ref": "SPDXRef-app"}]},
            ],
        }
        SPDXProcessor(persistence).process_spdx_json("a", "a", None, doc)
        [defect_call] = persistence.create_defect.call_args_list
        assert defect_call.kwargs["defect"].id == "CVE-2026-0002"
        [link] = persistence.create_version_defect.call_args_list
        assert link.kwargs["version_defect"].defect.id == "CVE-2026-0002"

    def test_vcs_url_is_stripped(self):
        package = {"downloadLocation": " https://example.org/r.git\n"}
        url = SPDXProcessor._extract_vcs_url_from_package(package)
        assert url == "https://example.org/r.git"


class TestVex:
    def test_padded_vulnerability_id_is_linked_stripped(self):
        persistence = MagicMock()
        doc = {
            "@id": "doc-1",
            "statements": [
                {
                    "status": "not_affected",
                    "vulnerability": {"@id": " CVE-2024-12345\n"},
                    "products": [" pkg:npm/lib@1.0 "],
                }
            ],
        }
        result = VexProcessor(persistence).process_vex_document(doc)
        assert result["linked_vulnerabilities"] == 1
        call = persistence.link_vex_to_defect.call_args
        assert call.kwargs["defect_id"] == "CVE-2024-12345"
        link = persistence.link_vex_to_version.call_args
        assert link.kwargs["purl"] == "pkg:npm/lib@1.0"
