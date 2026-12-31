"""Report of suspected past mis-merges (threat model T29), on a real FalkorDB.

Requirement (maintainer request, 2026-12-31): before decision F1, ingest left
a missing identity field out of the Version MERGE pattern, so an occurrence
without a group, purl or version merged into a node of the same project that
had one. Those merges cannot be split, so a read-only report lists what the
graph still shows of them:

- a **pair**: a node and an "under-specified" node of the same project whose
  present identity fields are equal to the first one's and which lacks at
  least one field the first has (the form that merged into it before F1).
  The evidence, strongest first: a parent linked to both (``shared_parent``),
  an SBOM record linked to both (``shared_record``), or both nodes simply
  exist (``coexisting``). Identity text is compared normalised; a node whose
  identity is not text is counted ``invalid`` and skipped.
- the **SBOM records ingested before 2.0.0** (no ``has_dependency_graph``),
  and of those the ones not re-ingested since (no 2.0.0 record with the same
  ``document_hash``): re-ingesting them is the documented repair.

The report never writes to the graph.

The pre-F1 state is built with plain Cypher, since ingest can no longer make
it. Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set (see
``tests/test_identity_missing_falkordb.py``).
"""

import json
import os
import uuid

import pytest

from sbom_graph_model import report_mismerges
from sbom_graph_model.persistence import Persistence

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
pytestmark = pytest.mark.skipif(
    not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set"
)


@pytest.fixture
def persistence():
    p = Persistence(
        host=HOST or "",
        port=PORT,
        graph_name=f"test_mismerge_{uuid.uuid4().hex[:12]}",
        password=PASSWORD,
        ssl=False,
    )
    assert p.create_indexes()["failed"] == 0
    yield p
    try:
        p.graph.delete()
    finally:
        p.close()


def _version(p, project, version=None, group=None, purl=None):
    """Create one Version node as it was stored, and return its id."""
    props = {"project_name": project}
    for key, value in (
        ("name", version),
        ("project_group", group),
        ("package_url", purl),
    ):
        if value is not None:
            props[key] = value
    rows = p.run_query(
        "CREATE (v:Version) SET v = $props RETURN id(v) AS id",
        params={"props": props},
    ).result_set
    return int(rows[0]["id"])


def _depends(p, parent, child):
    p.run_query(
        "MATCH (a:Version) WHERE id(a) = $a MATCH (b:Version) WHERE id(b) = $b "
        "CREATE (a)-[:DEPENDENCY_VERSION]->(b)",
        params={"a": parent, "b": child},
    )


def _record(p, record_id, document_hash=None, new=False):
    props = {"record_id": record_id, "ingested_at": "2026-01-01T00:00:00Z"}
    props["source"] = "cli"
    if document_hash is not None:
        props["document_hash"] = document_hash
    if new:
        # Every 2.0.0 ingest writes has_dependency_graph (SbomDependencyGraph).
        props["has_dependency_graph"] = False
    p.run_query("CREATE (s:SBOMRecord) SET s = $props", params={"props": props})


def _produced_by(p, version_id, record_id):
    p.run_query(
        "MATCH (v:Version) WHERE id(v) = $v "
        "MATCH (s:SBOMRecord {record_id: $r}) CREATE (v)-[:PRODUCED_BY_SBOM]->(s)",
        params={"v": version_id, "r": record_id},
    )


def _pairs(report):
    return {
        (x["specific"]["id"], x["under_specified"]["id"]): x for x in report["pairs"]
    }


def _counts(p):
    nodes = p.run_query("MATCH (n) RETURN count(n) AS c").result_set[0]["c"]
    edges = p.run_query("MATCH ()-[r]->() RETURN count(r) AS c").result_set[0]["c"]
    return nodes, edges


class TestPairs:
    def test_a_parent_linked_to_both_is_the_strongest_evidence(self, persistence):
        specific = _version(persistence, "lodash", "4.17.21", "acme", "pkg:npm/x@1")
        under = _version(persistence, "lodash", "4.17.21")
        parent = _version(persistence, "app", "1.0", "acme", "pkg:npm/app@1.0")
        _depends(persistence, parent, specific)
        _depends(persistence, parent, under)

        report = report_mismerges.report_suspected_mismerges(persistence)

        pair = _pairs(report)[(specific, under)]
        assert pair["evidence"] == ["shared_parent", "coexisting"]
        assert pair["shared_parent_ids"] == [parent]
        assert pair["specific"]["project_group"] == "acme"
        assert pair["under_specified"]["project_group"] is None
        assert report["counts"]["pairs"] == 1
        assert report["counts"]["by_evidence"]["shared_parent"] == 1

    def test_a_record_linked_to_both_and_the_records_to_check(self, persistence):
        specific = _version(persistence, "lodash", "4.17.21", "acme")
        under = _version(persistence, "lodash", "4.17.21")
        _record(persistence, "r-shared")
        _record(persistence, "r-only-specific")
        _produced_by(persistence, specific, "r-shared")
        _produced_by(persistence, under, "r-shared")
        _produced_by(persistence, specific, "r-only-specific")

        pair = _pairs(report_mismerges.report_suspected_mismerges(persistence))[
            (specific, under)
        ]

        assert pair["evidence"] == ["shared_record", "coexisting"]
        assert pair["shared_record_ids"] == ["r-shared"]
        # The SBOMs that wrote to the specific node: one of them may have
        # described the under-specified form, so they are the ones to check.
        assert pair["specific_record_ids"] == ["r-only-specific", "r-shared"]

    def test_both_existing_is_the_weakest_evidence(self, persistence):
        specific = _version(persistence, "lodash", "4.17.21", None, "pkg:npm/l@4")
        under = _version(persistence, "lodash", "4.17.21")

        pair = _pairs(report_mismerges.report_suspected_mismerges(persistence))[
            (specific, under)
        ]

        assert pair["evidence"] == ["coexisting"]
        assert pair["missing_fields"] == ["package_url"]

    def test_a_missing_version_is_a_missing_field(self, persistence):
        # Before review L2 a missing version was left out of the pattern too.
        specific = _version(persistence, "lodash", "4.17.21", "acme")
        under = _version(persistence, "lodash", None, "acme")

        pair = _pairs(report_mismerges.report_suspected_mismerges(persistence))[
            (specific, under)
        ]

        assert pair["missing_fields"] == ["name"]

    def test_one_node_can_have_several_under_specified_forms(self, persistence):
        specific = _version(persistence, "lodash", "4.17.21", "acme", "pkg:npm/l@4")
        no_purl = _version(persistence, "lodash", "4.17.21", "acme")
        bare = _version(persistence, "lodash", "4.17.21")

        pairs = _pairs(report_mismerges.report_suspected_mismerges(persistence))

        # The bare node is also an under-specified form of the no-purl one.
        assert set(pairs) == {(specific, no_purl), (specific, bare), (no_purl, bare)}

    @pytest.mark.parametrize(
        ("first", "second"),
        [
            # Different groups: the old MERGE told them apart.
            (("lodash", "4.17.21", "acme", None), ("lodash", "4.17.21", "other", None)),
            # Different purls.
            (
                ("lodash", "4.17.21", None, "pkg:a"),
                ("lodash", "4.17.21", None, "pkg:b"),
            ),
            # Each lacks a field the other has: neither pattern matched the other.
            (("lodash", "4.17.21", "acme", None), ("lodash", "4.17.21", None, "pkg:a")),
            # Different versions.
            (("lodash", "4.17.21", "acme", None), ("lodash", "4.17.20", None, None)),
            # Different projects.
            (("lodash", "4.17.21", "acme", None), ("left-pad", "4.17.21", None, None)),
        ],
    )
    def test_nodes_the_old_merge_told_apart_are_not_a_pair(
        self, persistence, first, second
    ):
        _version(persistence, *first)
        _version(persistence, *second)

        report = report_mismerges.report_suspected_mismerges(persistence)

        assert report["pairs"] == []
        assert report["counts"]["pairs"] == 0

    def test_identity_text_is_compared_normalised(self, persistence):
        # A graph not yet repaired can still hold padded or blank text (D3).
        specific = _version(persistence, " lodash ", "4.17.21", "acme ")
        under = _version(persistence, "lodash", "4.17.21", "  ")

        pairs = _pairs(report_mismerges.report_suspected_mismerges(persistence))

        assert (specific, under) in pairs
        assert pairs[(specific, under)]["specific"]["project_group"] == "acme"

    def test_a_non_text_identity_is_counted_and_skipped(self, persistence):
        persistence.run_query(
            "CREATE (:Version {project_name: 'lodash', name: 'x', project_group: 7.5})"
        )
        persistence.run_query("CREATE (:Version {project_name: ['a'], name: 'x'})")
        _version(persistence, "lodash", "x")

        report = report_mismerges.report_suspected_mismerges(persistence)

        # 7.5 is a number, which ingest now stores as its text (review M2).
        assert report["counts"]["invalid"] == 1
        assert report["counts"]["pairs"] == 1
        assert report["counts"]["versions"] == 3

    def test_lists_are_capped_but_counts_are_not(self, persistence):
        for i in range(5):
            _version(persistence, f"p{i}", "1", "acme")
            _version(persistence, f"p{i}", "1")

        report = report_mismerges.report_suspected_mismerges(persistence, max_items=2)

        assert len(report["pairs"]) == 2
        assert report["counts"]["pairs"] == 5
        assert report["truncated"] is True

    def test_strongest_evidence_is_listed_first(self, persistence):
        weak_a = _version(persistence, "a", "1", "acme")
        weak_b = _version(persistence, "a", "1")
        strong_a = _version(persistence, "z", "1", "acme")
        strong_b = _version(persistence, "z", "1")
        parent = _version(persistence, "app", "1")
        _depends(persistence, parent, strong_a)
        _depends(persistence, parent, strong_b)

        report = report_mismerges.report_suspected_mismerges(persistence)

        order = [
            (x["specific"]["id"], x["under_specified"]["id"]) for x in report["pairs"]
        ]
        assert order == [(strong_a, strong_b), (weak_a, weak_b)]


class TestRecords:
    def test_records_from_before_2_0_and_not_reingested(self, persistence):
        _record(persistence, "old-reingested", document_hash="h1")
        _record(persistence, "new", document_hash="h1", new=True)
        _record(persistence, "old-pending", document_hash="h2")
        _record(persistence, "old-no-hash")
        _record(persistence, "new-only", document_hash="h3", new=True)

        report = report_mismerges.report_suspected_mismerges(persistence)

        assert report["counts"]["records_before_2_0"] == 3
        assert report["counts"]["records_not_reingested"] == 2
        listed = [r["record_id"] for r in report["records_not_reingested"]]
        assert listed == ["old-no-hash", "old-pending"]
        assert set(report["records_not_reingested"][0]) == {
            "record_id",
            "ingested_at",
            "source",
            "document_hash",
        }


def test_the_report_writes_nothing(persistence):
    specific = _version(persistence, "lodash", "1", "acme")
    under = _version(persistence, "lodash", "1")
    parent = _version(persistence, "app", "1")
    _depends(persistence, parent, specific)
    _depends(persistence, parent, under)
    _record(persistence, "r1")
    _produced_by(persistence, specific, "r1")
    before = _counts(persistence)

    report_mismerges.report_suspected_mismerges(persistence)

    assert _counts(persistence) == before


def test_command_line_prints_the_report(persistence, monkeypatch, capsys):
    _version(persistence, "lodash", "1", "acme")
    _version(persistence, "lodash", "1")
    monkeypatch.setattr(report_mismerges, "_persistence_from_env", lambda: persistence)
    monkeypatch.setattr(persistence, "close", lambda: None)

    assert report_mismerges.main(["--max-items", "10"]) == 0

    report = json.loads(capsys.readouterr().out)
    assert report["counts"]["pairs"] == 1
    assert report["max_items"] == 10
