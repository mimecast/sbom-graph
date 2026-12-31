"""Ingest-time freshness writes against a real FalkorDB.

Requirements: docs/design/dependency-freshness-upstream.md §4.1 (``upstream_key``
on external nodes, its index) and §4.5 (``SBOMRecord`` dependency-graph
fields); §7 item 9 (real FalkorDB v4.24.1) and §8 / root ``AGENTS.md``
"Performance" (the ingest cost of the new writes, with a loose bound).

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set, e.g.:

    docker run -d --rm --name fresh-model -p 127.0.0.1:16622:6379 \\
        falkordb/falkordb-server:v4.24.1
    SBOM_GRAPH_TEST_FALKORDB_HOST=127.0.0.1 SBOM_GRAPH_TEST_FALKORDB_PORT=16622 \\
        .venv-ci/bin/python -m pytest tests/test_upstream_ingest_falkordb.py

Each test uses its own graph and deletes it afterwards.

Benchmark (2026-12-30, FalkorDB v4.24.1 in Docker on a laptop, CycloneDX SBOM
of 2,000 npm components, each its own ``Version`` node, full dependency
section): see ``TestIngestCost``. ``process_cyclone_dx_json``, median of 3
runs each, over three invocations: without the key 1.81 / 1.75 / 1.88 s,
with it 1.86 / 1.77 / 1.76 s. The difference (-6 % to +3 %) is within
run-to-run noise. The key is written in the same MERGE query as the node, so
it adds no round trip. The SBOMRecord fields add six properties to the one
record write and nothing per component.
"""

import os
import statistics
import time
import uuid
from unittest.mock import patch

import pytest

from sbom_graph_model.cyclonedx.processor import CycloneDXProcessor
from sbom_graph_model.persistence import Persistence
from sbom_graph_model.spdx.processor import SPDXProcessor

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
pytestmark = pytest.mark.skipif(
    not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set"
)


def _connect(graph_name: str, internal_prefixes=None) -> Persistence:
    return Persistence(
        host=HOST or "",
        port=PORT,
        graph_name=graph_name,
        password=PASSWORD,
        ssl=False,
        internal_prefixes=internal_prefixes,
    )


@pytest.fixture
def graph_name():
    return f"test_upstream_{uuid.uuid4().hex[:12]}"


@pytest.fixture
def persistence(graph_name):
    p = _connect(graph_name, [("group", "com.acme")])
    p.create_indexes()
    yield p
    try:
        p.graph.delete()
    finally:
        p.close()


def _cdx(components, dependencies=None):
    doc = {
        "bomFormat": "CycloneDX",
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
        "components": components,
    }
    if dependencies is not None:
        doc["dependencies"] = dependencies
    return doc


def _component(ref, name, purl, group=None, version="1.0.0"):
    comp = {"bom-ref": ref, "name": name, "version": version, "purl": purl}
    if group:
        comp["group"] = group
    return comp


def _keys(persistence):
    rows = persistence.run_query(
        "MATCH (v:Version) RETURN v.project_name AS name, v.upstream_key AS key"
    ).result_set
    return {r["name"]: r["key"] for r in rows}


class TestUpstreamKey:
    def test_external_nodes_keyed_internal_and_unsupported_not(self, persistence):
        CycloneDXProcessor(persistence).process_cyclone_dx_json(
            "a",
            "portal",
            None,
            _cdx(
                [
                    _component("b", "core", "pkg:npm/%40babel/core@7.0.0", "@babel"),
                    _component(
                        "g",
                        "guava",
                        "pkg:maven/com.google.guava/guava@33.3.1-jre?type=jar",
                        "com.google.guava",
                    ),
                    _component("z", "Zope.Interface", "pkg:pypi/Zope.Interface@5.0"),
                    _component("i", "lib", "pkg:maven/com.acme/lib@2.0", "com.acme"),
                    _component("d", "curl", "pkg:deb/debian/curl@7.5"),
                    _component(
                        "p",
                        "private",
                        "pkg:npm/private@1?repository_url=https://npm.example.org",
                    ),
                ],
                [{"ref": "root", "dependsOn": ["b", "g", "z", "i", "d", "p"]}],
            ),
        )
        assert _keys(persistence) == {
            "portal": None,  # the root is internal (com.acme)
            "core": "NPM:@babel/core",
            "guava": "MAVEN:com.google.guava:guava",
            "Zope.Interface": "PYPI:zope-interface",
            "lib": None,
            "curl": None,
            "private": None,
        }

    def test_node_labelled_internal_later_is_not_keyed_on_reingest(
        self, graph_name, monkeypatch
    ):
        monkeypatch.setenv("FALKORDB_INTERNAL_LABEL", "ACME_INTERNAL")
        p = _connect(graph_name)
        try:
            doc = _cdx(
                [_component("x", "tool", "pkg:npm/acme-tool@1.0.0")],
                [{"ref": "root", "dependsOn": ["x"]}],
            )
            # A node that existed before INTERNAL_PREFIXES grew, without a key.
            p.run_query(
                "CREATE (:Version:Library:ACME_INTERNAL {name: '1.0.0', "
                "project_name: 'tool', package_url: 'pkg:npm/acme-tool@1.0.0'})"
            )
            CycloneDXProcessor(p).process_cyclone_dx_json("a", "portal", None, doc)
            assert _keys(p)["tool"] is None
            count = p.run_query(
                "MATCH (v:Version {project_name: 'tool'}) RETURN count(v) AS c"
            ).result_set[0]["c"]
            assert count == 1  # the MERGE matched the existing node
        finally:
            p.graph.delete()
            p.close()

    @pytest.mark.parametrize("source", ["deps.dev", "ingested"])
    def test_node_made_internal_at_reingest_loses_depsdev_answer(
        self, graph_name, source
    ):
        """Certifier review residual 1 (2026-12-30): as the admin back-fill,
        an ingest that makes a keyed node internal also clears the stored
        deps.dev answer (UPSTREAM_LOOKUP_FIELDS), unless it came from the
        graph (upstream_source 'ingested')."""
        from sbom_graph_model.persistence import UPSTREAM_LOOKUP_FIELDS

        doc = _cdx(
            [_component("x", "tool", "pkg:npm/%40acme/tool@1.0.0", "@acme")],
            [{"ref": "root", "dependsOn": ["x"]}],
        )
        fields = {f: f"v-{f}" for f in UPSTREAM_LOOKUP_FIELDS}
        fields["upstream_source"] = source
        external = _connect(graph_name)
        internal = _connect(graph_name, [("purl", "pkg:npm/@acme/")])
        try:
            CycloneDXProcessor(external).process_cyclone_dx_json(
                "a", "portal", None, doc
            )
            assert _keys(external)["tool"] == "NPM:@acme/tool"
            external.run_query(
                "MATCH (v:Version {project_name: 'tool'}) SET v += $f", {"f": fields}
            )
            CycloneDXProcessor(internal).process_cyclone_dx_json(
                "a", "portal", None, doc
            )
            props = internal.run_query(
                "MATCH (v:Version {project_name: 'tool'}) "
                "RETURN properties(v) AS p, 'INTERNAL' IN labels(v) AS i"
            ).result_set
            assert len(props) == 1 and props[0]["i"] is True
            assert "upstream_key" not in props[0]["p"]
            for field, value in fields.items():
                if source == "ingested":
                    assert props[0]["p"][field] == value, field
                else:
                    assert field not in props[0]["p"], field
        finally:
            internal.graph.delete()
            internal.close()
            external.close()

    def test_reingest_keeps_one_key(self, persistence):
        doc = _cdx([_component("b", "lodash", "pkg:npm/lodash@4.17.21")])
        for _ in range(2):
            CycloneDXProcessor(persistence).process_cyclone_dx_json(
                "a", "portal", None, doc
            )
        assert _keys(persistence)["lodash"] == "NPM:lodash"

    def test_index_exists(self, persistence):
        rows = persistence.run_query(
            "CALL db.indexes() YIELD label, properties RETURN label, properties"
        ).result_set
        assert any(
            r["label"] == "Version" and "upstream_key" in r["properties"] for r in rows
        )


def _record(persistence, record_id):
    rows = persistence.run_query(
        "MATCH (s:SBOMRecord {record_id: $id}) RETURN properties(s) AS p",
        params={"id": record_id},
    ).result_set
    return rows[0]["p"]


class TestSbomRecordFields:
    def test_cyclonedx_partial_section(self, persistence):
        processor = CycloneDXProcessor(persistence)
        processor.process_cyclone_dx_json(
            "a",
            "portal",
            None,
            _cdx(
                [
                    _component("a", "a", "pkg:npm/a@1"),
                    _component("b", "b", "pkg:npm/b@1"),
                ],
                [{"ref": "root", "dependsOn": ["a"]}],
            ),
        )
        persistence.create_sbom_record(
            record_id="r1",
            sbom_format="cyclonedx",
            ingested_at="2026-12-30T00:00:00Z",
            source="api_upload",
            dependency_graph=processor.dependency_graph,
        )
        props = _record(persistence, "r1")
        assert props["root_purl"] == "pkg:maven/com.acme/portal@3.1.0"
        assert props["root_project_group"] == "com.acme"
        assert props["root_project_name"] == "portal"
        assert props["root_version"] == "3.1.0"
        assert props["unlinked_count"] == 1
        assert props["has_dependency_graph"] is False

    def test_spdx_depends_on(self, persistence):
        doc = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "doc",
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
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": "SPDXRef-a",
                },
            ],
        }
        processor = SPDXProcessor(persistence)
        processor.process_spdx_json("a", "svc", None, doc)
        persistence.create_sbom_record(
            record_id="r2",
            sbom_format="spdx",
            ingested_at="2026-12-30T00:00:00Z",
            source="api_upload",
            dependency_graph=processor.dependency_graph,
        )
        props = _record(persistence, "r2")
        assert props["has_dependency_graph"] is True
        assert props["unlinked_count"] == 0
        assert props["root_project_name"] == "svc"
        assert "root_purl" not in props  # no purl: nothing guessed

    def test_record_without_graph_has_no_fields(self, persistence):
        persistence.create_sbom_record(
            record_id="r3",
            sbom_format="cyclonedx",
            ingested_at="2026-12-30T00:00:00Z",
            source="api_upload",
        )
        props = _record(persistence, "r3")
        assert "has_dependency_graph" not in props
        assert "unlinked_count" not in props


def _large_sbom(n: int) -> dict:
    components = [
        _component(f"c{i}", f"pkg-{i}", f"pkg:npm/pkg-{i}@1.{i % 10}.0")
        for i in range(n)
    ]
    # A realistic shape: the root declares 50 direct dependencies, each
    # direct dependency declares the next 39 components.
    dependencies = [{"ref": "root", "dependsOn": [f"c{i}" for i in range(50)]}]
    for d in range(50):
        dependencies.append(
            {"ref": f"c{d}", "dependsOn": [f"c{50 + d * 39 + j}" for j in range(39)]}
        )
    return _cdx(components, dependencies)


class TestIngestCost:
    """Loose bound on the ingest cost of the ``upstream_key`` write.

    The numbers are in the module docstring. The bound is deliberately loose
    (the write must not add more than half again, plus a second for noise),
    so only a real regression, such as a second query per node, fails it.
    """

    N = 2_000

    def _ingest_seconds(self, with_key: bool) -> float:
        timings = []
        for _ in range(3):
            name = f"test_upstream_bench_{uuid.uuid4().hex[:12]}"
            p = _connect(name, [("group", "com.acme")])
            try:
                p.create_indexes()
                doc = _large_sbom(self.N)
                start = time.perf_counter()
                if with_key:
                    CycloneDXProcessor(p).process_cyclone_dx_json(
                        "a", "portal", None, doc
                    )
                else:
                    with patch(
                        "sbom_graph_model.persistence.upstream_key_for_purl",
                        return_value=None,
                    ):
                        CycloneDXProcessor(p).process_cyclone_dx_json(
                            "a", "portal", None, doc
                        )
                timings.append(time.perf_counter() - start)
                if with_key:
                    keyed = p.run_query(
                        "MATCH (v:Version) WHERE v.upstream_key IS NOT NULL "
                        "RETURN count(v) AS c"
                    ).result_set[0]["c"]
                    assert keyed == self.N
            finally:
                p.graph.delete()
                p.close()
        return statistics.median(timings)

    def test_upstream_key_write_cost_is_bounded(self):
        without = self._ingest_seconds(with_key=False)
        with_key = self._ingest_seconds(with_key=True)
        print(
            f"\ningest {self.N} components: without key {without:.2f}s, "
            f"with key {with_key:.2f}s"
        )
        assert with_key <= without * 1.5 + 1.0
