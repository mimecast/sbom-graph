"""Blank and whitespace-padded identity text against a real, indexed FalkorDB.

Requirement (2026-12-30, review D3, High): a ``Version`` identity property
(``name``, ``project_name``, ``project_group``, ``package_url``) that is empty,
blank or padded with ASCII whitespace is stored and looked up in one
normalised form (``sbom_graph_model.identity_text.normalise_identity``):
stripped, and absent when nothing is left. So, on a graph with the
production indexes:

- re-ingesting a component whose ``group`` is ``""`` or ``" acme "`` keeps
  one node per identity (FalkorDB v4.24.1's index trims whitespace when it
  indexes a value but not when it looks one up, so before the fix every
  ingest made a new node);
- the dependency, licence, source, SBOM-record and defect edges and the
  ``scan_ids`` append find that node;
- an empty or blank ``project_name`` is refused: it would otherwise merge
  every unnamed component of a group into one node;
- ``merge_duplicate_versions`` normalises the identities written before and
  merges the nodes that are then equal, and its dry run counts the same.

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set, e.g.:

    docker run -d --rm --name ident-empty -p 127.0.0.1:16639:6379 \\
        falkordb/falkordb-server:v4.24.1
    SBOM_GRAPH_TEST_FALKORDB_HOST=127.0.0.1 SBOM_GRAPH_TEST_FALKORDB_PORT=16639 \\
        .venv-ci/bin/python -m pytest tests/test_identity_text_falkordb.py

Each test uses its own graph, with the indexes, and deletes it afterwards.
"""

import os
import uuid
from typing import ClassVar

import pytest

from sbom_graph_model.cyclonedx.processor import CycloneDXProcessor
from sbom_graph_model.model import Defect, Project, Version, VersionDefect
from sbom_graph_model.persistence import Persistence
from sbom_graph_model.spdx.processor import SPDXProcessor

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
pytestmark = pytest.mark.skipif(
    not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set"
)

BLANKS = ["", " ", "\t", " \n "]


@pytest.fixture
def persistence():
    p = Persistence(
        host=HOST or "",
        port=PORT,
        graph_name=f"test_ident_text_{uuid.uuid4().hex[:12]}",
        password=PASSWORD,
        ssl=False,
    )
    # The defect only shows with the indexes production creates at start-up.
    summary = p.create_indexes()
    assert summary["failed"] == 0
    yield p
    try:
        p.graph.delete()
    finally:
        p.close()


def _rows(p, query, params=None):
    return p.run_query(query, params=params or {}).result_set


def _all_versions(p, project_name):
    # A full scan with a function on the property: never served by the index,
    # so it sees every node whatever the index returns for an equality.
    return _rows(
        p,
        "MATCH (v:Version) WHERE v.project_name + '' = $n + '' "
        "RETURN id(v) AS id, properties(v) AS props ORDER BY id",
        {"n": project_name},
    )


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


def _edges(p, rel):
    # Safety: rel is a test literal.
    return _rows(p, f"MATCH ()-[r:`{rel}`]->() RETURN count(r) AS c")[0]["c"]


class TestCreateProjectVersion:
    @pytest.mark.parametrize("group", BLANKS)
    def test_blank_group_reingest_is_one_node(self, persistence, group):
        for scan in ("s1", "s2", "s3"):
            persistence.create_project_version(
                _version("lib", "1.0", group, "pkg:npm/lib@1.0", scan)
            )
        [node] = _all_versions(persistence, "lib")
        assert "project_group" not in node["props"]
        assert sorted(node["props"]["scan_ids"]) == ["s1", "s2", "s3"]

    def test_blank_group_without_purl_is_one_node(self, persistence):
        for scan in ("s1", "s2"):
            persistence.create_project_version(_version("lib", "1.0", "", None, scan))
        [node] = _all_versions(persistence, "lib")
        assert sorted(node["props"]["scan_ids"]) == ["s1", "s2"]

    def test_blank_group_is_the_same_as_none(self, persistence):
        persistence.create_project_version(_version("lib", "1.0", "", "pkg:npm/lib@1"))
        persistence.create_project_version(
            _version("lib", "1.0", None, "pkg:npm/lib@1", "s2")
        )
        assert len(_all_versions(persistence, "lib")) == 1

    @pytest.mark.parametrize("group", [" acme", "acme ", "\tacme\n"])
    def test_padded_group_is_stored_stripped(self, persistence, group):
        persistence.create_project_version(
            _version("lib", "1.0", "acme", "pkg:maven/acme/lib@1.0")
        )
        persistence.create_project_version(
            _version("lib", "1.0", group, "pkg:maven/acme/lib@1.0", "s2")
        )
        [node] = _all_versions(persistence, "lib")
        assert node["props"]["project_group"] == "acme"
        assert sorted(node["props"]["scan_ids"]) == ["s1", "s2"]

    def test_padded_names_are_stored_stripped(self, persistence):
        persistence.create_project_version(
            _version(" lib ", " 1.0\n", "acme", " pkg:npm/lib@1.0 ")
        )
        persistence.create_project_version(
            _version("lib", "1.0", "acme", "pkg:npm/lib@1.0", "s2")
        )
        [node] = _all_versions(persistence, "lib")
        props = node["props"]
        assert (props["name"], props["package_url"]) == ("1.0", "pkg:npm/lib@1.0")
        assert sorted(props["scan_ids"]) == ["s1", "s2"]

    @pytest.mark.parametrize("name", [*BLANKS, None])
    def test_blank_project_name_is_refused(self, persistence, name):
        persistence.create_project_version(
            _version(name, "1.0", "acme", "pkg:npm/x@1.0")
        )
        assert _rows(persistence, "MATCH (v:Version) RETURN count(v) AS c")[0]["c"] == 0

    def test_blank_version_is_the_same_as_missing(self, persistence):
        persistence.create_project_version(_version("lib", "", "acme", None))
        persistence.create_project_version(_version("lib", None, "acme", None, "s2"))
        [node] = _all_versions(persistence, "lib")
        assert "name" not in node["props"]


class TestEdgesFindBlankGroupNodes:
    def _pair(self, p, group):
        parent = _version("app", "1.0", group, "pkg:npm/app@1.0")
        child = _version("dep", "2.0", group, "pkg:npm/dep@2.0")
        p.create_project_version(parent)
        p.create_project_version(child)
        return parent, child

    @pytest.mark.parametrize("group", ["", "  "])
    def test_dependency(self, persistence, group):
        parent, child = self._pair(persistence, group)
        persistence.create_dependency(parent, child)
        assert _edges(persistence, "DEPENDENCY_VERSION") == 1

    def test_padded_group_dependency(self, persistence):
        parent, child = self._pair(persistence, " acme ")
        persistence.create_dependency(parent, child)
        assert _edges(persistence, "DEPENDENCY_VERSION") == 1

    def test_version_defect(self, persistence):
        _parent, child = self._pair(persistence, "")
        defect = Defect()
        defect.id = "CVE-2026-0001"
        persistence.create_defect(defect)
        link = VersionDefect()
        link.project_version = child
        link.defect = defect
        persistence.create_version_defect(link)
        assert _edges(persistence, "VERSION_DEFECT") == 1

    def test_licence_source_and_record_by_name(self, persistence):
        # Requirement moved (decision F1, 2026-12-31): the by-name links match
        # the whole identity, so a node with a purl is found only when the
        # purl is passed (was: the purl was ignored). The requirement under
        # test, a blank group finds the no-group node, is unchanged.
        purl = "pkg:npm/dep@2.0"
        self._pair(persistence, "")
        persistence.create_license(spdx_id="MIT", name="MIT", url=None)
        persistence.create_version_license_by_name(
            "dep", "", "2.0", "MIT", package_url=purl
        )
        persistence.create_source_repository(
            url="https://example.org/dep", vcs_type="git", namespace="o", name="dep"
        )
        persistence.link_version_to_source_by_name(
            "dep", " ", "2.0", "https://example.org/dep", package_url=purl
        )
        persistence.create_sbom_record(
            record_id="r1", sbom_format="cyclonedx", ingested_at="t", source="cli"
        )
        persistence.link_version_to_sbom_record_by_name(
            "dep", "", "2.0", "r1", package_url=purl
        )
        assert _edges(persistence, "HAS_LICENSE") == 1
        assert _edges(persistence, "HAS_SOURCE") == 1
        assert _edges(persistence, "PRODUCED_BY_SBOM") == 1

    def test_padded_purl_lookups(self, persistence):
        self._pair(persistence, "acme")
        persistence.create_license(spdx_id="MIT", name="MIT", url=None)
        persistence.create_version_license(" pkg:npm/dep@2.0\n", "MIT")
        assert _edges(persistence, "HAS_LICENSE") == 1
        rows = persistence.get_versions_by_purl("\tpkg:npm/dep@2.0 ")
        assert [r["project_name"] for r in rows] == ["dep"]
        assert persistence.get_versions_by_purl(" ") == []

    def test_blank_project_name_link_is_skipped(self, persistence):
        self._pair(persistence, "")
        persistence.create_license(spdx_id="MIT", name="MIT", url=None)
        persistence.create_version_license_by_name("", "", "2.0", "MIT")
        assert _edges(persistence, "HAS_LICENSE") == 0


# Every package has a purl, and a blank group is now no group. (A component
# with neither a group nor a purl gets its edge too since decision F1,
# 2026-12-31: tests/test_identity_missing_falkordb.py.)
def _cyclonedx(group):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {
                "bom-ref": "root",
                "type": "application",
                "name": "app",
                "group": group,
                "version": "1.0",
                "purl": "pkg:npm/app@1.0",
            }
        },
        "components": [
            {
                "bom-ref": "dep",
                "type": "library",
                "name": "dep",
                "group": group,
                "version": "2.0",
                "purl": "pkg:npm/dep@2.0",
                "licenses": [{"license": {"id": "MIT"}}],
            },
            {
                "bom-ref": "leaf",
                "type": "library",
                "name": "leaf",
                "group": group,
                "version": "3.0",
                "purl": "pkg:npm/leaf@3.0",
            },
        ],
        "dependencies": [
            {"ref": "root", "dependsOn": ["dep"]},
            {"ref": "dep", "dependsOn": ["leaf"]},
        ],
    }


def _spdx(supplier):
    def pkg(spdx_id, name, version, purl=None):
        p = {
            "SPDXID": spdx_id,
            "name": name,
            "versionInfo": version,
            "supplier": supplier,
            "licenseConcluded": "MIT",
        }
        if purl:
            p["externalRefs"] = [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": purl,
                }
            ]
        return p

    return {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "doc",
        "documentNamespace": "https://example.org/spdx/doc",
        "packages": [
            # Unscoped npm purls carry no namespace, so the blank supplier is
            # the only group there is.
            pkg("SPDXRef-app", "app", "1.0", "pkg:npm/app@1.0"),
            pkg("SPDXRef-dep", "dep", "2.0", "pkg:npm/dep@2.0"),
        ],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-app",
            },
            {
                "spdxElementId": "SPDXRef-app",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": "SPDXRef-dep",
            },
        ],
    }


def _version_count(p):
    return _rows(p, "MATCH (v:Version) RETURN count(v) AS c")[0]["c"]


class TestEndToEndIngest:
    @pytest.mark.parametrize("group", ["", " "])
    def test_cyclonedx_blank_group(self, persistence, group):
        for _ in range(3):
            CycloneDXProcessor(persistence).process_cyclone_dx_json(
                "app", "app", None, _cyclonedx(group)
            )
        assert _version_count(persistence) == 3
        assert _edges(persistence, "DEPENDENCY_VERSION") == 2
        assert _edges(persistence, "HAS_LICENSE") == 1
        groups = _rows(
            persistence,
            "MATCH (v:Version) WHERE v.project_group IS NOT NULL RETURN count(v) AS c",
        )
        assert groups[0]["c"] == 0

    @pytest.mark.parametrize("supplier", ["Organization: ", "Organization:  \t"])
    def test_spdx_blank_supplier(self, persistence, supplier):
        for _ in range(3):
            SPDXProcessor(persistence).process_spdx_json(
                "app", "app", None, _spdx(supplier)
            )
        assert _version_count(persistence) == 2
        assert _edges(persistence, "DEPENDENCY_VERSION") == 1


def _create(p, props):
    return _rows(
        p,
        "CREATE (v:Version:Library) SET v = $props RETURN id(v) AS id",
        {"props": props},
    )[0]["id"]


class TestMergeNormalisesIdentity:
    BASE: ClassVar[dict[str, str]] = {
        "name": "1.0",
        "project_name": "lib",
        "package_url": "pkg:npm/lib@1.0",
    }

    def _pre_fix_graph(self, p):
        # What ingest wrote before the fix: one node per ingest of group "".
        a = _create(p, {**self.BASE, "project_group": "", "scan_ids": ["s1"]})
        b = _create(p, {**self.BASE, "project_group": "", "scan_ids": ["s2"]})
        c = _create(p, {**self.BASE, "scan_ids": ["s3"]})
        d = _create(p, {**self.BASE, "project_group": " ", "scan_ids": ["s4"]})
        # A padded group and its stripped twin.
        e = _create(
            p,
            {
                "name": "2.0",
                "project_name": "x",
                "project_group": "acme ",
                "scan_ids": [],
            },
        )
        f = _create(p, {"name": "2.0", "project_name": "x", "project_group": "acme"})
        # A single blank-group node: nothing to merge, but it must be normalised.
        g = _create(p, {"name": "3.0", "project_name": "solo", "project_group": ""})
        return a, b, c, d, e, f, g

    def test_dry_run_counts_after_normalising(self, persistence):
        self._pre_fix_graph(persistence)
        before = _version_count(persistence)
        summary = persistence.merge_duplicate_versions(dry_run=True)
        assert summary == {
            "groups": 2,
            "removed": 4,
            "normalised": 5,
            "invalid": 0,
        }  # Requirement moved (review M2): "invalid" added.
        assert _version_count(persistence) == before  # nothing written

    def test_merges_blank_and_null_groups(self, persistence):
        a, *_rest, e, _f, g = self._pre_fix_graph(persistence)
        summary = persistence.merge_duplicate_versions()
        assert summary == {
            "groups": 2,
            "removed": 4,
            "normalised": 5,
            "invalid": 0,
        }  # Requirement moved (review M2): "invalid" added.
        [lib] = _all_versions(persistence, "lib")
        assert lib["id"] == a
        assert "project_group" not in lib["props"]
        assert sorted(lib["props"]["scan_ids"]) == ["s1", "s2", "s3", "s4"]
        [x] = _all_versions(persistence, "x")
        assert x["id"] == e
        assert x["props"]["project_group"] == "acme"
        [solo] = _all_versions(persistence, "solo")
        assert solo["id"] == g
        assert "project_group" not in solo["props"]

    def test_merged_nodes_are_found_by_ingest(self, persistence):
        self._pre_fix_graph(persistence)
        persistence.merge_duplicate_versions()
        persistence.create_project_version(
            _version("lib", "1.0", "", "pkg:npm/lib@1.0", "s5")
        )
        persistence.create_project_version(_version("solo", "3.0", None, None, "s6"))
        persistence.create_project_version(_version("x", "2.0", "acme", None, "s7"))
        assert len(_all_versions(persistence, "lib")) == 1
        assert len(_all_versions(persistence, "solo")) == 1
        [x] = _all_versions(persistence, "x")
        assert x["props"]["scan_ids"] == ["s7"]

    def test_idempotent(self, persistence):
        self._pre_fix_graph(persistence)
        persistence.merge_duplicate_versions()
        assert persistence.merge_duplicate_versions() == {
            "groups": 0,
            "removed": 0,
            "normalised": 0,
            # Requirement moved (review M2, 2026-12-31): "invalid" is counted too.
            "invalid": 0,
        }
