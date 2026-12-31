"""Review findings M1, M2 and L2 on F1/F2 (2026-12-31), on a real FalkorDB.

Requirements:

- **M1**: an SBOM record is linked to the exact Version of each ingested
  occurrence (its whole identity, decision F1), never to another group's node
  that shares the purl.
- **M2**: identity values and keys are text. A number is stored as its
  decimal text (so ``1`` and ``"1"`` are one node); any other type is refused
  (nothing written). Both repairs skip and count a node whose stored identity
  or key is not text or a number (``invalid``), and never fail on it.
- **L2**: a component without a version is a valid identity, and the by-name
  links (licence, source, SBOM record) reach it.

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set (see
``tests/test_identity_missing_falkordb.py``).
"""

import os
import uuid

import pytest

from sbom_graph_model.cyclonedx.processor import CycloneDXProcessor
from sbom_graph_model.model import Project, Version
from sbom_graph_model.persistence import Persistence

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
        graph_name=f"test_review_{uuid.uuid4().hex[:12]}",
        password=PASSWORD,
        ssl=False,
    )
    assert p.create_indexes()["failed"] == 0
    yield p
    try:
        p.graph.delete()
    finally:
        p.close()


def _rows(p, query, params=None):
    return p.run_query(query, params=params or {}).result_set


def _version(name, version, group=None, purl=None, scan_id="s1"):
    project = Project()
    project.name = name
    project.group = group
    project.purl = purl
    v = Version()
    v.project = project
    v.version = version
    v.scan_id = scan_id
    return v


def _linked(p, rel):
    # Safety: rel is a test literal.
    return _rows(
        p,
        f"MATCH (v:Version)-[:`{rel}`]->() "
        "RETURN v.project_group AS g, v.package_url AS u, v.name AS n",
    )


def _versions(p):
    return _rows(
        p,
        "MATCH (v:Version) RETURN properties(v) AS props ORDER BY id(v)",
    )


class TestSbomRecordLinkIsExact:
    def _two_twins(self, p):
        p.create_project_version(_version("left-pad", "1.3.0", None, PURL))
        p.create_project_version(_version("left-pad", "1.3.0", "acme", PURL))
        p.create_sbom_record(
            record_id="r1", sbom_format="cyclonedx", ingested_at="t", source="cli"
        )

    def test_by_name_with_purl_links_only_the_exact_node(self, persistence):
        self._two_twins(persistence)
        persistence.link_version_to_sbom_record_by_name(
            "left-pad", None, "1.3.0", "r1", package_url=PURL
        )
        assert _linked(persistence, "PRODUCED_BY_SBOM") == [
            {"g": None, "u": PURL, "n": "1.3.0"}
        ]

    def test_ingest_links_only_its_own_occurrence(self, persistence):
        # The acme twin exists first; this SBOM has the no-group occurrence.
        persistence.create_project_version(_version("left-pad", "1.3.0", "acme", PURL))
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
        processor = CycloneDXProcessor(persistence)
        projects, _, _ = processor.process_cyclone_dx_json("a", "a", None, doc)
        persistence.create_sbom_record(
            record_id="r1", sbom_format="cyclonedx", ingested_at="t", source="cli"
        )
        for project, version in projects.values():
            persistence.link_version_to_sbom_record_by_name(
                project.name,
                project.group,
                version.version,
                "r1",
                package_url=project.purl,
            )
        linked = sorted(
            (r["g"] or "", r["u"] or "")
            for r in _linked(persistence, "PRODUCED_BY_SBOM")
        )
        assert linked == [("", ""), ("", PURL)]


class TestNonTextIdentity:
    def test_number_version_and_name_are_text(self, persistence):
        persistence.create_project_version(_version(5, 1, None, None, "s1"))
        persistence.create_project_version(_version("5", "1", None, None, "s2"))
        [node] = _versions(persistence)
        assert node["props"]["project_name"] == "5"
        assert node["props"]["name"] == "1"
        assert sorted(node["props"]["scan_ids"]) == ["s1", "s2"]

    @pytest.mark.parametrize(
        "field", ["project_group", "package_url", "name", "project_name"]
    )
    def test_list_identity_value_is_refused(self, persistence, field, caplog):
        v = _version("lib", "1.0", "acme", "pkg:npm/lib@1.0")
        bad = ["secret-acme"]
        if field == "project_group":
            v.project.group = bad
        elif field == "package_url":
            v.project.purl = bad
        elif field == "name":
            v.version = bad
        else:
            v.project.name = bad
        persistence.create_project_version(v)
        assert _versions(persistence) == []
        assert "secret-acme" not in caplog.text

    def test_bool_link_end_is_refused(self, persistence):
        persistence.create_project_version(_version("a", "1"))
        persistence.create_project_version(_version("b", "1"))
        persistence.create_dependency(_version("a", "1"), _version("b", True))
        assert _linked(persistence, "DEPENDENCY_VERSION") == []

    def test_cyclonedx_list_group_skips_only_that_component(self, persistence):
        doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {
                "component": {
                    "bom-ref": "root",
                    "type": "application",
                    "name": "app",
                    "version": 1,
                }
            },
            "components": [
                {"bom-ref": "bad", "name": "x", "group": ["acme"], "version": "1"},
                {"bom-ref": "ok", "name": "y", "version": 2},
            ],
            "dependencies": [{"ref": "root", "dependsOn": ["bad", "ok"]}],
        }
        CycloneDXProcessor(persistence).process_cyclone_dx_json("a", "a", None, doc)
        names = sorted(
            (n["props"]["project_name"], n["props"]["name"])
            for n in _versions(persistence)
        )
        assert names == [("app", "1"), ("y", "2")]
        assert len(_linked(persistence, "DEPENDENCY_VERSION")) == 1
        # And the repairs still run on this graph.
        assert persistence.merge_duplicate_versions()["groups"] == 0


def _create(p, label, props):
    # Safety: label is a test literal.
    return _rows(
        p, f"CREATE (n:`{label}`) SET n = $props RETURN id(n) AS id", {"props": props}
    )[0]["id"]


class TestRepairsSkipInvalid:
    def test_version_repair_counts_invalid_and_continues(self, persistence):
        _create(persistence, "Version", {"name": "1", "project_name": "x"})
        _create(persistence, "Version", {"name": 1, "project_name": "x"})
        _create(
            persistence,
            "Version",
            {"name": "1", "project_name": "y", "project_group": ["acme"]},
        )
        _create(persistence, "Version", {"name": True, "project_name": "z"})
        expected = {"groups": 1, "removed": 1, "normalised": 1, "invalid": 2}
        assert persistence.merge_duplicate_versions(dry_run=True) == expected
        assert persistence.merge_duplicate_versions() == expected
        names = sorted(str(n["props"].get("name")) for n in _versions(persistence))
        # The int name became "1" and merged; the invalid nodes are left.
        assert names == ["1", "1", "True"]

    def test_keyed_repair_counts_invalid_and_continues(self, persistence):
        _create(persistence, "Defect", {"id": "7"})
        _create(persistence, "Defect", {"id": 7})
        _create(persistence, "Defect", {"id": ["CVE-1"]})
        _create(persistence, "License", {"spdx_id": False})
        summary = persistence.merge_duplicate_keyed_nodes()
        assert summary["Defect.id"] == {
            "groups": 1,
            "removed": 1,
            "normalised": 1,
            "blank": 0,
            "invalid": 1,
        }
        assert summary["License.spdx_id"]["invalid"] == 1


class TestVersionlessByNameLinks:
    def test_licence_source_and_record_reach_a_versionless_node(self, persistence):
        persistence.create_project_version(_version("lib", None, None, None))
        persistence.create_project_version(_version("lib", "1.0", None, None))
        persistence.create_license(spdx_id="MIT")
        persistence.create_source_repository(url="https://example.org/lib")
        persistence.create_sbom_record(
            record_id="r1", sbom_format="cyclonedx", ingested_at="t", source="cli"
        )
        persistence.create_version_license_by_name("lib", None, None, "MIT")
        persistence.link_version_to_source_by_name(
            "lib", None, "", "https://example.org/lib"
        )
        persistence.link_version_to_sbom_record_by_name("lib", None, None, "r1")
        for rel in ("HAS_LICENSE", "HAS_SOURCE", "PRODUCED_BY_SBOM"):
            assert _linked(persistence, rel) == [{"g": None, "u": None, "n": None}], rel

    def test_cyclonedx_versionless_component_gets_its_licence(self, persistence):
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
                {
                    "bom-ref": "nv",
                    "type": "library",
                    "name": "noversion",
                    "licenses": [{"license": {"id": "MIT"}}],
                    "externalReferences": [
                        {"type": "vcs", "url": "https://example.org/nv"}
                    ],
                }
            ],
            "dependencies": [{"ref": "root", "dependsOn": ["nv"]}],
        }
        CycloneDXProcessor(persistence).process_cyclone_dx_json("a", "a", None, doc)
        assert len(_linked(persistence, "HAS_LICENSE")) == 1
        assert len(_linked(persistence, "HAS_SOURCE")) == 1


class TestScanIdRecording:
    """A Version without a scan_id is stored, and a version-less one keeps its
    scan_ids (2026-12-31; rule 13, found while fixing review M1)."""

    def test_missing_scan_id_does_not_fail_the_write(self, persistence) -> None:
        persistence.create_project_version(_version("nosid", "1.0.0", None, None, None))
        rows = _rows(
            persistence, "MATCH (v:Version {project_name: 'nosid'}) RETURN v.scan_ids"
        )
        assert rows == [{"v.scan_ids": None}]

    def test_version_less_node_records_its_scan_ids(self, persistence) -> None:
        persistence.create_project_version(_version("nover", None, None, None, "s1"))
        persistence.create_project_version(_version("nover", None, None, None, "s2"))
        rows = _rows(
            persistence,
            "MATCH (v:Version {project_name: 'nover'}) RETURN v.name, v.scan_ids",
        )
        assert rows == [{"v.name": None, "v.scan_ids": ["s1", "s2"]}]
