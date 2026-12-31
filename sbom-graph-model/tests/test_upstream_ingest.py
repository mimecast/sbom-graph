"""Ingest-time writes for dependency freshness (mocked graph).

Requirements, docs/design/dependency-freshness-upstream.md:
- §4.1: every external ``Version`` node (not carrying the internal label) gets
  ``upstream_key`` at ingest, and ``Version.upstream_key`` is indexed;
- §4.5 "Direct is approximate": each ``SBOMRecord`` stores ``root_purl``, the
  root's version key, ``unlinked_count`` and ``has_dependency_graph``, with
  the CycloneDX and SPDX rules tested as listed in §7 item 6.

The same behaviour against a real FalkorDB is in
``test_upstream_ingest_falkordb.py``.
"""

from unittest.mock import MagicMock, patch

import pytest

from sbom_graph_model.cyclonedx.processor import CycloneDXProcessor
from sbom_graph_model.model import Project, ProjectType, SbomDependencyGraph, Version
from sbom_graph_model.persistence import Persistence
from sbom_graph_model.spdx.processor import SPDXProcessor


def _persistence(graph: MagicMock, internal_prefixes=None) -> Persistence:
    with patch("sbom_graph_model.persistence.FalkorDB") as fdb:
        fdb.return_value.select_graph.return_value = graph
        return Persistence(
            host="localhost",
            port=6379,
            graph_name="g",
            password="p",  # nosec B106 - mocked connection, no real secret
            ssl=False,
            internal_prefixes=internal_prefixes,
        )


def _version(purl, name="core", group="@babel", version="7.0.0") -> Version:
    project = Project()
    project.name = name
    project.group = group
    project.type = ProjectType.Library
    project.purl = purl
    v = Version()
    v.version = version
    v.project = project
    v.scan_id = "s1"
    return v


def _merge_call(graph: MagicMock):
    return graph.query.call_args_list[0].kwargs


# ---------------------------------------------------------------------------
# upstream_key at ingest (§4.1)
# ---------------------------------------------------------------------------


class TestUpstreamKeyAtIngest:
    def test_external_version_gets_key(self):
        graph = MagicMock()
        _persistence(graph).create_project_version(
            _version("pkg:npm/%40babel/core@7.0.0?x=1")
        )
        call = _merge_call(graph)
        assert call["params"]["upstream_key"] == "NPM:@babel/core"
        assert "n.upstream_key = $upstream_key" in call["q"]

    def test_key_written_in_the_merge_query_not_an_extra_round_trip(self):
        graph = MagicMock()
        _persistence(graph).create_project_version(_version("pkg:npm/lodash@4"))
        # MERGE plus the scan_id append, as before this change.
        assert graph.query.call_count == 2

    def test_existing_node_with_internal_label_is_not_keyed(self, monkeypatch):
        # A node labelled internal after ingest (INTERNAL_PREFIXES grew) must
        # not gain a key on re-ingest: the guard is in the query.
        monkeypatch.setenv("FALKORDB_INTERNAL_LABEL", "ACME_INTERNAL")
        graph = MagicMock()
        _persistence(graph).create_project_version(_version("pkg:npm/lodash@4"))
        q = _merge_call(graph)["q"]
        assert "NOT n:`ACME_INTERNAL`" in q
        assert "NOT n:`INTERNAL`" in q

    def test_invalid_configured_label_is_rejected(self, monkeypatch):
        monkeypatch.setenv("FALKORDB_INTERNAL_LABEL", "X`) DETACH DELETE n //")
        graph = MagicMock()
        with pytest.raises(ValueError):
            _persistence(graph).create_project_version(_version("pkg:npm/lodash@4"))

    def test_internal_version_gets_no_key(self):
        graph = MagicMock()
        _persistence(graph, [("group", "@babel")]).create_project_version(
            _version("pkg:npm/%40babel/core@7.0.0")
        )
        call = _merge_call(graph)
        assert "upstream_key" not in call["params"]
        # Requirement change 2026-12-30 (lead L8, one node per identity): an
        # internal ingest may now meet a node another path keyed as external,
        # so it removes the key ("REMOVE n.upstream_key"). The requirement
        # here is unchanged: nothing sets a key on an internal version.
        assert "SET n.upstream_key" not in call["q"]
        assert "REMOVE n.upstream_key" in call["q"]

    @pytest.mark.parametrize(
        "purl",
        [
            None,
            "",
            "pkg:deb/debian/curl@7",
            "pkg:maven/com.acme/lib@1?repository_url=https://r.acme.example",
        ],
    )
    def test_no_key_when_unsupported(self, purl):
        graph = MagicMock()
        _persistence(graph).create_project_version(_version(purl))
        call = _merge_call(graph)
        assert "upstream_key" not in call["params"]
        assert "upstream_key" not in call["q"]

    def test_key_is_a_parameter_never_query_text(self):
        graph = MagicMock()
        _persistence(graph).create_project_version(
            _version("pkg:npm/evil%27%29%20DELETE@1")
        )
        call = _merge_call(graph)
        assert "evil" not in call["q"]
        assert call["params"]["upstream_key"] == "NPM:evil') DELETE"


class TestUpstreamKeyIndex:
    def test_index_created(self):
        graph = MagicMock()
        _persistence(graph).create_indexes()
        queries = [
            c.args[0] if c.args else c.kwargs["q"] for c in graph.query.call_args_list
        ]
        assert "CREATE INDEX FOR (n:Version) ON (n.upstream_key)" in queries


# ---------------------------------------------------------------------------
# SBOMRecord dependency-graph fields (§4.5)
# ---------------------------------------------------------------------------


def _cdx(components, dependencies=None, root_purl="pkg:maven/com.acme/app@1.0"):
    doc = {
        "bomFormat": "CycloneDX",
        "metadata": {
            "component": {
                "bom-ref": "root",
                "name": "app",
                "group": "com.acme",
                "version": "1.0",
                "type": "application",
                "purl": root_purl,
            }
        },
        "components": [
            {"bom-ref": ref, "name": ref, "version": "1", "purl": f"pkg:npm/{ref}@1"}
            for ref in components
        ],
    }
    if dependencies is not None:
        doc["dependencies"] = dependencies
    return doc


def _cdx_info(doc) -> SbomDependencyGraph:
    processor = CycloneDXProcessor(persistence=MagicMock())
    processor.process_cyclone_dx_json("a", "app", None, doc)
    info = processor.dependency_graph
    assert isinstance(info, SbomDependencyGraph)
    return info


class TestCycloneDXDependencyGraph:
    def test_full_dependencies_section(self):
        info = _cdx_info(
            _cdx(
                ["a", "b"],
                [
                    {"ref": "root", "dependsOn": ["a"]},
                    {"ref": "a", "dependsOn": ["b"]},
                    {"ref": "b", "dependsOn": []},
                ],
            )
        )
        assert info == SbomDependencyGraph(
            root_purl="pkg:maven/com.acme/app@1.0",
            root_project_group="com.acme",
            root_project_name="app",
            root_version="1.0",
            unlinked_count=0,
            has_dependency_graph=True,
        )

    def test_partial_section_counts_unlinked(self):
        info = _cdx_info(_cdx(["a", "b", "c"], [{"ref": "root", "dependsOn": ["a"]}]))
        assert info.unlinked_count == 2
        assert info.has_dependency_graph is False

    def test_missing_section(self):
        info = _cdx_info(_cdx(["a", "b"]))
        assert info.unlinked_count == 2
        assert info.has_dependency_graph is False

    def test_root_without_its_own_entry(self):
        # Every component is mentioned, but the root declares nothing itself.
        info = _cdx_info(_cdx(["a", "b"], [{"ref": "a", "dependsOn": ["b"]}]))
        assert info.unlinked_count == 0
        assert info.has_dependency_graph is False

    def test_entry_without_depends_on_is_a_leaf(self):
        # CycloneDX allows an entry with no dependsOn (a leaf). Before this
        # change it raised KeyError and failed the whole ingest.
        info = _cdx_info(
            _cdx(
                ["a"],
                [{"ref": "root", "dependsOn": ["a"]}, {"ref": "a"}],
            )
        )
        assert info.unlinked_count == 0
        assert info.has_dependency_graph is True

    def test_malformed_dependency_entries_are_skipped(self):
        info = _cdx_info(
            _cdx(
                ["a"], ["junk", {"dependsOn": ["a"]}, {"ref": "root", "dependsOn": "a"}]
            )
        )
        # The root's entry has a non-list dependsOn: it still counts as the
        # root's own entry, but "a" is not mentioned, so it is unlinked.
        assert info.unlinked_count == 1
        assert info.has_dependency_graph is False

    def test_root_without_purl_or_group(self):
        doc = _cdx([], [{"ref": "root", "dependsOn": []}], root_purl=None)
        del doc["metadata"]["component"]["purl"]
        del doc["metadata"]["component"]["group"]
        info = _cdx_info(doc)
        assert info.root_purl is None
        assert info.root_project_group == ""
        assert info.has_dependency_graph is True

    def test_unlinked_still_attached_to_root(self):
        processor = CycloneDXProcessor(persistence=MagicMock())
        _, deps, _ = processor.process_cyclone_dx_json(
            "a", "app", None, _cdx(["a", "b"], [{"ref": "root", "dependsOn": ["a"]}])
        )
        assert deps["root"] == {"a", "b"}


def _spdx(relationships, packages=("root", "a", "b")):
    return {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "doc",
        "packages": [
            {
                "SPDXID": f"SPDXRef-{p}",
                "name": p,
                "versionInfo": "1.0",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": f"pkg:npm/{p}@1.0",
                    }
                ],
            }
            for p in packages
        ],
        "relationships": [
            {
                "spdxElementId": s if s == "SPDXRef-DOCUMENT" else f"SPDXRef-{s}",
                "relationshipType": t,
                "relatedSpdxElement": f"SPDXRef-{o}",
            }
            for s, t, o in relationships
        ],
    }


def _spdx_info(doc) -> SbomDependencyGraph:
    processor = SPDXProcessor(persistence=MagicMock())
    processor.process_spdx_json("a", "app", None, doc)
    info = processor.dependency_graph
    assert isinstance(info, SbomDependencyGraph)
    return info


class TestSPDXDependencyGraph:
    def test_depends_on_from_root(self):
        info = _spdx_info(
            _spdx(
                [
                    ("SPDXRef-DOCUMENT", "DESCRIBES", "root"),
                    ("root", "DEPENDS_ON", "a"),
                    ("a", "DEPENDS_ON", "b"),
                ]
            )
        )
        assert info == SbomDependencyGraph(
            root_purl="pkg:npm/root@1.0",
            root_project_group="",
            root_project_name="root",
            root_version="1.0",
            unlinked_count=0,
            has_dependency_graph=True,
        )

    def test_describes_and_contains_only(self):
        info = _spdx_info(
            _spdx(
                [
                    ("SPDXRef-DOCUMENT", "DESCRIBES", "root"),
                    ("root", "CONTAINS", "a"),
                    ("root", "CONTAINS", "b"),
                ]
            )
        )
        assert info.root_purl == "pkg:npm/root@1.0"
        assert info.unlinked_count == 0
        assert info.has_dependency_graph is False

    def test_describes_only(self):
        info = _spdx_info(_spdx([("SPDXRef-DOCUMENT", "DESCRIBES", "root")]))
        assert info.has_dependency_graph is False

    def test_depends_on_not_from_root_does_not_count(self):
        info = _spdx_info(
            _spdx(
                [
                    ("SPDXRef-DOCUMENT", "DESCRIBES", "root"),
                    ("a", "DEPENDS_ON", "b"),
                ]
            )
        )
        assert info.has_dependency_graph is False

    def test_depends_on_an_unknown_element_does_not_count(self):
        info = _spdx_info(
            _spdx(
                [
                    ("SPDXRef-DOCUMENT", "DESCRIBES", "root"),
                    ("root", "DEPENDS_ON", "missing"),
                ]
            )
        )
        assert info.has_dependency_graph is False

    def test_no_root(self):
        info = _spdx_info(_spdx([("a", "DEPENDS_ON", "b")]))
        assert info.root_purl is None
        assert info.root_project_name is None
        assert info.has_dependency_graph is False


class TestCreateSbomRecordDependencyGraph:
    def _record(self, graph, dependency_graph):
        _persistence(graph).create_sbom_record(
            record_id="r1",
            sbom_format="cyclonedx",
            ingested_at="2026-12-30T00:00:00Z",
            source="api_upload",
            dependency_graph=dependency_graph,
        )
        return graph.query.call_args.kwargs

    def test_fields_written(self):
        call = self._record(
            MagicMock(),
            SbomDependencyGraph(
                root_purl="pkg:maven/com.acme/app@1.0",
                root_project_group="com.acme",
                root_project_name="app",
                root_version="1.0",
                unlinked_count=3,
                has_dependency_graph=False,
            ),
        )
        params = call["params"]
        assert params["root_purl"] == "pkg:maven/com.acme/app@1.0"
        assert params["root_project_group"] == "com.acme"
        assert params["root_project_name"] == "app"
        assert params["root_version"] == "1.0"
        assert params["unlinked_count"] == 3
        assert params["has_dependency_graph"] is False
        for field in (
            "root_purl",
            "root_project_group",
            "root_project_name",
            "root_version",
            "unlinked_count",
            "has_dependency_graph",
        ):
            assert f"n.{field} = ${field}" in call["q"]

    def test_missing_root_values_are_not_written(self):
        call = self._record(
            MagicMock(),
            SbomDependencyGraph(
                root_purl=None,
                root_project_group="",
                root_project_name=None,
                root_version=None,
                unlinked_count=0,
                has_dependency_graph=False,
            ),
        )
        assert "root_purl" not in call["params"]
        assert "root_project_name" not in call["params"]
        assert call["params"]["has_dependency_graph"] is False

    def test_no_dependency_graph_writes_nothing_new(self):
        # Readers treat a record without has_dependency_graph as approximate;
        # nothing is guessed.
        call = self._record(MagicMock(), None)
        assert "has_dependency_graph" not in call["params"]
        assert "has_dependency_graph" not in call["q"]

    def test_non_dataclass_is_ignored(self):
        call = self._record(MagicMock(), MagicMock())
        assert "has_dependency_graph" not in call["params"]

    def test_log_names_the_sbom_format(self, caplog):
        # Found while adding the fields: the log line passed the builtin
        # ``format`` instead of the record's format.
        import logging

        with caplog.at_level(logging.INFO, logger="sbom_graph_model.persistence"):
            self._record(MagicMock(), None)
        assert any("format=cyclonedx" in m for m in caplog.messages)
