"""A missing identity field matches only a missing one, on a real FalkorDB.

Requirement (maintainer decision F1, Brett Crawley, 2026-12-31): a ``Version``
is identified by ``name``, ``project_name``, ``project_group`` and
``package_url``, and "a missing value is equal only to a missing value". Every
Version MERGE and every lookup by identity requires each field missing from
the input to be missing on the node, and each present field to be equal. So:

- a no-group, no-purl occurrence of ``left-pad@1.3.0`` is its own node, never
  merged into the ``acme`` group's node that has a purl (before the fix the
  MERGE left the null fields out of its pattern and matched that node, and
  the ``scan_ids`` append landed there too);
- two no-group, no-purl ingests are still one node;
- the dependency, defect and by-name edges find the exact node, and an end
  with no group and no purl is now linked (it was refused as ambiguous);
- ``merge_duplicate_versions`` never merges across groups.

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set, e.g.:

    docker run -d --rm --name model-f12 -p 127.0.0.1:16650:6379 \\
        falkordb/falkordb-server:v4.24.1
    SBOM_GRAPH_TEST_FALKORDB_HOST=127.0.0.1 SBOM_GRAPH_TEST_FALKORDB_PORT=16650 \\
        .venv-ci/bin/python -m pytest tests/test_identity_missing_falkordb.py

Each test uses its own graph, with the production indexes, and deletes it.
"""

import os
import threading
import uuid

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

LEFT_PAD_PURL = "pkg:npm/left-pad@1.3.0"


def _connect(graph_name: str) -> Persistence:
    return Persistence(
        host=HOST or "",
        port=PORT,
        graph_name=graph_name,
        password=PASSWORD,
        ssl=False,
    )


@pytest.fixture
def graph_name():
    return f"test_ident_missing_{uuid.uuid4().hex[:12]}"


@pytest.fixture
def persistence(graph_name):
    p = _connect(graph_name)
    # The index is what makes FalkorDB's lookups differ from a scan.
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


def _all(p, project_name):
    # A full scan with a function on the property, never served by an index.
    return _rows(
        p,
        "MATCH (v:Version) WHERE v.project_name + '' = $n + '' "
        "RETURN id(v) AS id, properties(v) AS props ORDER BY id",
        {"n": project_name},
    )


def _by_group(nodes):
    return {n["props"].get("project_group"): n for n in nodes}


def _targets(p, rel, start_name=None):
    # Safety: rel is a test literal.
    rows = _rows(
        p,
        f"MATCH (a)-[:`{rel}`]->(b) "
        "RETURN a.project_name AS a, b.project_name AS b, "
        "b.project_group AS bg, b.package_url AS bp, a.project_group AS ag, "
        "a.package_url AS ap",
    )
    if start_name is not None:
        rows = [r for r in rows if r["a"] == start_name]
    return rows


class TestLeftPadStaysSeparate:
    def test_grouped_first_then_bare(self, persistence):
        persistence.create_project_version(
            _version("left-pad", "1.3.0", "acme", LEFT_PAD_PURL, "s1")
        )
        persistence.create_project_version(
            _version("left-pad", "1.3.0", None, None, "s2")
        )
        nodes = _by_group(_all(persistence, "left-pad"))
        assert set(nodes) == {"acme", None}
        assert nodes["acme"]["props"]["scan_ids"] == ["s1"]
        assert nodes["acme"]["props"]["package_url"] == LEFT_PAD_PURL
        assert nodes[None]["props"]["scan_ids"] == ["s2"]
        assert "package_url" not in nodes[None]["props"]

    def test_bare_first_then_grouped(self, persistence):
        persistence.create_project_version(
            _version("left-pad", "1.3.0", None, None, "s1")
        )
        persistence.create_project_version(
            _version("left-pad", "1.3.0", "acme", LEFT_PAD_PURL, "s2")
        )
        nodes = _by_group(_all(persistence, "left-pad"))
        assert set(nodes) == {"acme", None}
        assert nodes[None]["props"]["scan_ids"] == ["s1"]
        assert nodes["acme"]["props"]["scan_ids"] == ["s2"]

    @pytest.mark.parametrize(
        ("first", "second"),
        [
            # group present on one side only, purl the same
            (("acme", LEFT_PAD_PURL), (None, LEFT_PAD_PURL)),
            # purl present on one side only, group the same
            (("acme", LEFT_PAD_PURL), ("acme", None)),
            (("acme", None), ("acme", LEFT_PAD_PURL)),
            ((None, None), (None, LEFT_PAD_PURL)),
        ],
    )
    def test_present_never_equals_missing(self, persistence, first, second):
        persistence.create_project_version(
            _version("left-pad", "1.3.0", *first, scan_id="s1")
        )
        persistence.create_project_version(
            _version("left-pad", "1.3.0", *second, scan_id="s2")
        )
        nodes = _all(persistence, "left-pad")
        assert len(nodes) == 2
        assert sorted(n["props"]["scan_ids"] for n in nodes) == [["s1"], ["s2"]]

    def test_missing_version_is_its_own_identity(self, persistence):
        persistence.create_project_version(_version("lib", "1.0", "acme", None, "s1"))
        persistence.create_project_version(_version("lib", None, "acme", None, "s2"))
        nodes = _all(persistence, "lib")
        assert len(nodes) == 2
        versioned = [n for n in nodes if n["props"].get("name") == "1.0"]
        assert versioned[0]["props"]["scan_ids"] == ["s1"]


class TestBareIdentityIsOneNode:
    def test_two_bare_ingests_are_one_node(self, persistence):
        for scan in ("s1", "s2"):
            persistence.create_project_version(
                _version("left-pad", "1.3.0", None, None, scan)
            )
        [node] = _all(persistence, "left-pad")
        assert sorted(node["props"]["scan_ids"]) == ["s1", "s2"]

    def test_bare_reingest_next_to_grouped_node(self, persistence):
        persistence.create_project_version(
            _version("left-pad", "1.3.0", "acme", LEFT_PAD_PURL, "s0")
        )
        for scan in ("s1", "s2", "s1"):
            persistence.create_project_version(
                _version("left-pad", "1.3.0", None, None, scan)
            )
        nodes = _by_group(_all(persistence, "left-pad"))
        assert len(nodes) == 2
        assert sorted(nodes[None]["props"]["scan_ids"]) == ["s1", "s2"]
        assert nodes["acme"]["props"]["scan_ids"] == ["s0"]

    def test_concurrent_ingests_make_one_node(self, graph_name, persistence):
        # FalkorDB runs a query that writes under the graph's write lock, so
        # the read-then-create in one query is not interleaved with another.
        errors: list[BaseException] = []

        def work(worker: int) -> None:
            p = _connect(graph_name)
            try:
                for i in range(15):
                    p.create_project_version(
                        _version("race", "1.0", None, None, f"w{worker}-{i}")
                    )
            except BaseException as exc:  # noqa: BLE001 - reported below
                errors.append(exc)
            finally:
                p.close()

        threads = [threading.Thread(target=work, args=(w,)) for w in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert errors == []
        [node] = _all(persistence, "race")
        assert len(node["props"]["scan_ids"]) == 6 * 15


class TestEdgesFindTheExactNode:
    def _graph(self, p):
        app = _version("app", "1.0", "acme", "pkg:npm/app@1.0")
        bare = _version("left-pad", "1.3.0", None, None)
        grouped = _version("left-pad", "1.3.0", "acme", LEFT_PAD_PURL)
        for v in (app, bare, grouped):
            p.create_project_version(v)
        return app, bare, grouped

    def test_bare_dependency_links_the_bare_node(self, persistence):
        app, bare, _grouped = self._graph(persistence)
        persistence.create_dependency(app, bare)
        [edge] = _targets(persistence, "DEPENDENCY_VERSION")
        assert (edge["bg"], edge["bp"]) == (None, None)

    def test_grouped_dependency_links_the_grouped_node(self, persistence):
        app, _bare, grouped = self._graph(persistence)
        persistence.create_dependency(app, grouped)
        [edge] = _targets(persistence, "DEPENDENCY_VERSION")
        assert (edge["bg"], edge["bp"]) == ("acme", LEFT_PAD_PURL)

    def test_bare_parent_links_from_the_bare_node(self, persistence):
        _app, bare, _grouped = self._graph(persistence)
        leaf = _version("leaf", "1.0", None, "pkg:npm/leaf@1.0")
        persistence.create_project_version(leaf)
        persistence.create_dependency(bare, leaf)
        [edge] = _targets(persistence, "DEPENDENCY_VERSION")
        assert (edge["a"], edge["ag"], edge["ap"]) == ("left-pad", None, None)

    def test_purl_must_be_equal_not_a_prefix(self, persistence):
        app = _version("app", "1.0", None, "pkg:npm/app@1.0")
        typed = _version("lib", "1.0", None, "pkg:maven/g/lib@1.0?type=pom")
        plain = _version("lib", "1.0", None, "pkg:maven/g/lib@1.0")
        for v in (app, typed, plain):
            persistence.create_project_version(v)
        persistence.create_dependency(app, plain)
        [edge] = _targets(persistence, "DEPENDENCY_VERSION")
        assert edge["bp"] == "pkg:maven/g/lib@1.0"

    def test_version_defect_links_the_bare_node(self, persistence):
        _app, bare, _grouped = self._graph(persistence)
        defect = Defect()
        defect.id = "CVE-2026-0001"
        persistence.create_defect(defect)
        link = VersionDefect()
        link.project_version = bare
        link.defect = defect
        persistence.create_version_defect(link)
        [edge] = _targets(persistence, "VERSION_DEFECT")
        assert (edge["a"], edge["ag"], edge["ap"]) == ("left-pad", None, None)

    def test_version_defect_by_purl_links_the_grouped_node(self, persistence):
        # The enrichment path: rows from get_versions_by_purl, then the link.
        self._graph(persistence)
        defect = Defect()
        defect.id = "CVE-2026-0002"
        persistence.create_defect(defect)
        for row in persistence.get_versions_by_purl(LEFT_PAD_PURL):
            v = _version(
                row["project_name"], row["name"], row["project_group"], LEFT_PAD_PURL
            )
            link = VersionDefect()
            link.project_version = v
            link.defect = defect
            persistence.create_version_defect(link)
        [edge] = _targets(persistence, "VERSION_DEFECT")
        assert (edge["ag"], edge["ap"]) == ("acme", LEFT_PAD_PURL)

    def test_by_name_links_without_purl_find_the_bare_node(self, persistence):
        self._graph(persistence)
        persistence.create_license(spdx_id="MIT")
        persistence.create_version_license_by_name("left-pad", None, "1.3.0", "MIT")
        persistence.create_sbom_record(
            record_id="r1", sbom_format="cyclonedx", ingested_at="t", source="cli"
        )
        persistence.link_version_to_sbom_record_by_name("left-pad", None, "1.3.0", "r1")
        persistence.create_source_repository(url="https://example.org/left-pad")
        persistence.link_version_to_source_by_name(
            "left-pad", None, "1.3.0", "https://example.org/left-pad"
        )
        for rel in ("HAS_LICENSE", "PRODUCED_BY_SBOM", "HAS_SOURCE"):
            [edge] = _targets(persistence, rel)
            assert (edge["ag"], edge["ap"]) == (None, None), rel

    def test_by_name_links_with_purl_find_the_purl_node(self, persistence):
        self._graph(persistence)
        persistence.create_license(spdx_id="MIT")
        persistence.create_version_license_by_name(
            "left-pad", "acme", "1.3.0", "MIT", package_url=LEFT_PAD_PURL
        )
        [edge] = _targets(persistence, "HAS_LICENSE")
        assert (edge["ag"], edge["ap"]) == ("acme", LEFT_PAD_PURL)
        persistence.create_version_license_by_name("left-pad", "acme", "1.3.0", "MIT")
        # No acme node without a purl: nothing more is linked.
        assert len(_targets(persistence, "HAS_LICENSE")) == 1


def _cdx(root_name, components, deps):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {
                "bom-ref": "root",
                "type": "application",
                "name": root_name,
                "version": "1.0",
                "purl": f"pkg:npm/{root_name}@1.0",
            },
            "properties": [{"name": "Scan ID", "value": f"scan-{root_name}"}],
        },
        "components": components,
        "dependencies": deps,
    }


class TestEndToEnd:
    def test_cyclonedx_bare_and_grouped_left_pad(self, persistence):
        grouped = {
            "bom-ref": "lp",
            "type": "library",
            "name": "left-pad",
            "group": "acme",
            "version": "1.3.0",
            "purl": LEFT_PAD_PURL,
            "licenses": [{"license": {"id": "MIT"}}],
        }
        bare = {
            "bom-ref": "lp",
            "type": "library",
            "name": "left-pad",
            "version": "1.3.0",
            "licenses": [{"license": {"id": "ISC"}}],
        }
        deps = [{"ref": "root", "dependsOn": ["lp"]}]
        for _ in range(2):
            CycloneDXProcessor(persistence).process_cyclone_dx_json(
                "a1", "a1", None, _cdx("app1", [grouped], deps)
            )
            CycloneDXProcessor(persistence).process_cyclone_dx_json(
                "a2", "a2", None, _cdx("app2", [bare], deps)
            )
        nodes = _by_group(_all(persistence, "left-pad"))
        assert set(nodes) == {"acme", None}
        app1_dep = _targets(persistence, "DEPENDENCY_VERSION", "app1")
        app2_dep = _targets(persistence, "DEPENDENCY_VERSION", "app2")
        assert [(e["bg"], e["bp"]) for e in app1_dep] == [("acme", LEFT_PAD_PURL)]
        assert [(e["bg"], e["bp"]) for e in app2_dep] == [(None, None)]
        licences = _rows(
            persistence,
            "MATCH (v:Version {project_name: 'left-pad'})-[:HAS_LICENSE]->(l) "
            "RETURN v.project_group AS g, l.spdx_id AS s ORDER BY s",
        )
        assert licences == [{"g": None, "s": "ISC"}, {"g": "acme", "s": "MIT"}]

    def test_spdx_bare_packages_get_their_edge(self, persistence):
        def pkg(spdx_id, name):
            return {"SPDXID": spdx_id, "name": name, "versionInfo": "1.0"}

        doc = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "doc",
            "documentNamespace": "https://example.org/spdx/doc",
            "packages": [pkg("SPDXRef-app", "app"), pkg("SPDXRef-dep", "dep")],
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
        for _ in range(2):
            SPDXProcessor(persistence).process_spdx_json("app", "app", None, doc)
        assert len(_all(persistence, "app")) == 1
        assert len(_all(persistence, "dep")) == 1
        [edge] = _targets(persistence, "DEPENDENCY_VERSION")
        assert (edge["a"], edge["b"]) == ("app", "dep")


def _create(p, props):
    return _rows(
        p,
        "CREATE (v:Version:Library) SET v = $props RETURN id(v) AS id",
        {"props": props},
    )[0]["id"]


class TestMergeNeverCrossesGroups:
    def test_bare_node_is_not_merged_into_grouped(self, persistence):
        base = {"name": "1.3.0", "project_name": "left-pad"}
        grouped = _create(
            persistence,
            {**base, "project_group": "acme", "package_url": LEFT_PAD_PURL},
        )
        bare = _create(persistence, {**base, "scan_ids": ["s1"]})
        blank = _create(persistence, {**base, "project_group": " ", "scan_ids": ["s2"]})
        purl_only = _create(persistence, {**base, "package_url": LEFT_PAD_PURL})
        other_group = _create(persistence, {**base, "project_group": "other"})
        summary = persistence.merge_duplicate_versions()
        # Only the blank group and the missing group are one identity.
        assert summary == {
            "groups": 1,
            "removed": 1,
            "normalised": 1,
            "invalid": 0,
        }  # Requirement moved (review M2): "invalid" added.
        ids = {n["id"] for n in _all(persistence, "left-pad")}
        assert ids == {grouped, min(bare, blank), purl_only, other_group}
        nodes = _by_group(_all(persistence, "left-pad"))
        assert nodes["acme"]["props"].get("scan_ids") is None
