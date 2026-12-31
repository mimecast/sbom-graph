"""Identity and key values of the wrong JSON type (review M2, 2026-12-31).

Requirement: the processors and the VEX reader accept a string, turn a number
into its text, and refuse any other type (bool, list, map) with a warning
that names the type only, never the value. A component with such an identity
value (name, group, version, purl) is skipped, since dropping the field would
give it another package's identity; the root makes the document invalid. A
licence, repository URL or vulnerability id of such a type is skipped alone.
"""

from unittest.mock import MagicMock

import pytest

from sbom_graph_model.cyclonedx.processor import (
    CycloneDXProcessor,
    CycloneDXValidationError,
)
from sbom_graph_model.spdx.processor import SPDXProcessor, SPDXValidationError
from sbom_graph_model.vex import VexProcessor

SECRET = "secret-value-7f3a"


def _cdx(root, components):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"component": {"bom-ref": "root", "type": "application", **root}},
        "components": components,
    }


def _persisted(persistence):
    return [
        (
            c.kwargs["version"].project.name,
            c.kwargs["version"].project.group,
            c.kwargs["version"].version,
        )
        for c in persistence.create_project_version.call_args_list
    ]


class TestCycloneDX:
    def test_numbers_become_text(self):
        p = MagicMock()
        doc = _cdx(
            {"name": "app", "version": 2},
            [{"bom-ref": "c", "name": 5, "group": 7, "version": 1}],
        )
        CycloneDXProcessor(p).process_cyclone_dx_json("a", "a", None, doc)
        assert sorted(_persisted(p)) == [("5", "7", "1"), ("app", None, "2")]

    @pytest.mark.parametrize("field", ["name", "group", "version", "purl"])
    @pytest.mark.parametrize("bad", [[SECRET], {"k": SECRET}, True])
    def test_bad_identity_type_skips_the_component(self, field, bad, caplog):
        p = MagicMock()
        comp = {"bom-ref": "bad", "name": "x", "version": "1", field: bad}
        ok = {"bom-ref": "ok", "name": "y", "version": "1"}
        doc = _cdx({"name": "app", "version": "1"}, [comp, ok])
        CycloneDXProcessor(p).process_cyclone_dx_json("a", "a", None, doc)
        assert sorted(n for n, _, _ in _persisted(p)) == ["app", "y"]
        assert SECRET not in caplog.text
        assert "Skipping CycloneDX component" in caplog.text

    def test_bad_root_identity_is_invalid(self, caplog):
        doc = _cdx({"name": [SECRET], "version": "1"}, [])
        with pytest.raises(CycloneDXValidationError) as err:
            CycloneDXProcessor(MagicMock()).process_cyclone_dx_json("a", "a", None, doc)
        assert SECRET not in str(err.value) and SECRET not in caplog.text

    def test_bad_licence_and_vcs_types_are_skipped(self):
        comp = {
            "licenses": [
                {"license": {"id": [SECRET]}},
                {"license": {"name": {"x": 1}}},
                {"license": {"id": 1}},
            ],
            "externalReferences": [
                {"type": "vcs", "url": [SECRET]},
                {"type": "vcs", "url": "https://example.org/r"},
            ],
        }
        lics = CycloneDXProcessor.parse_licenses_from_component(comp)
        assert [lic.spdx_id for lic in lics] == ["1"]
        url = CycloneDXProcessor.extract_vcs_url_from_component(comp)
        assert url == "https://example.org/r"

    @pytest.mark.parametrize("bad", [[SECRET], True])
    def test_bad_defect_id_is_skipped(self, bad):
        assert CycloneDXProcessor.parse_defect_from_cyclone_dx({"id": bad}) is None

    def test_number_defect_id_is_text(self):
        defect = CycloneDXProcessor.parse_defect_from_cyclone_dx({"id": 42})
        assert defect is not None and defect.id == "42"


def _spdx(packages, vulns=None):
    return {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "doc",
        "documentNamespace": "https://example.org/spdx/doc",
        "packages": packages,
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-app",
            }
        ],
        "vulnerabilities": vulns or [],
    }


class TestSPDX:
    def test_numbers_become_text_and_bad_package_is_skipped(self, caplog):
        p = MagicMock()
        doc = _spdx(
            [
                {"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": 3},
                {"SPDXID": "SPDXRef-bad", "name": [SECRET], "versionInfo": "1"},
                {"SPDXID": "SPDXRef-ok", "name": 9, "versionInfo": "1"},
            ]
        )
        SPDXProcessor(p).process_spdx_json("a", "a", None, doc)
        assert sorted((n, v) for n, _, v in _persisted(p)) == [
            ("9", "1"),
            ("app", "3"),
        ]
        assert SECRET not in caplog.text

    def test_bad_purl_type_skips_the_package(self):
        p = MagicMock()
        doc = _spdx(
            [
                {"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1"},
                {"SPDXID": "SPDXRef-bad", "name": "x", "packageUrl": [SECRET]},
            ]
        )
        SPDXProcessor(p).process_spdx_json("a", "a", None, doc)
        assert [n for n, _, _ in _persisted(p)] == ["app"]

    def test_bad_root_is_invalid(self):
        doc = _spdx([{"SPDXID": "SPDXRef-app", "name": {"x": SECRET}}])
        with pytest.raises(SPDXValidationError) as err:
            SPDXProcessor(MagicMock()).process_spdx_json("a", "a", None, doc)
        assert SECRET not in str(err.value)

    def test_bad_vulnerability_id_is_skipped(self):
        p = MagicMock()
        doc = _spdx(
            [{"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1"}],
            [{"id": [SECRET]}, {"id": 12}],
        )
        SPDXProcessor(p).process_spdx_json("a", "a", None, doc)
        ids = [c.kwargs["defect"].id for c in p.create_defect.call_args_list]
        assert ids == ["12"]


class TestVex:
    @pytest.mark.parametrize("bad", [[SECRET], {"x": SECRET}, True])
    def test_bad_vulnerability_id_type_is_not_linked(self, bad, caplog):
        p = MagicMock()
        doc = {
            "@id": "doc-1",
            "statements": [{"status": "not_affected", "vulnerability": {"@id": bad}}],
        }
        result = VexProcessor(p).process_vex_document(doc)
        assert result["linked_vulnerabilities"] == 0
        p.link_vex_to_defect.assert_not_called()
        assert SECRET not in caplog.text
