"""The admin internal-label back-fill against a real FalkorDB.

Requirements (2026-12-30, certifier review, items 3 and 4):

3. ``Persistence.apply_internal_label_for_prefix_rules`` labels every node a
   rule names in any canonical spelling, as ingest
   (``Persistence.is_internal`` / ``upstream_key.matches_internal_rules``)
   does: npm ``%40`` scope, scope without ``@``, upper-case type, PEP 503
   name. Before, it compared the raw stored strings in Cypher, so those
   nodes stayed unlabelled until their next ingest.
4. A node it labels internal loses ``upstream_key`` (as ingest does), and
   the deps.dev answer stored for it (the ``upstream_*`` freshness fields),
   unless that answer came from the graph (``upstream_source =
   'ingested'``, computed for internal libraries with no external call).

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set.
"""

from __future__ import annotations

import os
import time
import uuid

import pytest

from sbom_graph_model.persistence import UPSTREAM_LOOKUP_FIELDS, Persistence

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
        graph_name=f"test_label_backfill_{uuid.uuid4().hex[:12]}",
        password=PASSWORD,
        ssl=False,
    )
    p.create_indexes()
    yield p
    try:
        p.graph.delete()
    finally:
        p.close()


def _node(p: Persistence, group, name, purl, **props) -> None:
    p.run_query(
        "CREATE (v:Version:Library {name: '1.0.0'}) "
        "SET v.project_group = $g, v.project_name = $n, v.package_url = $p, "
        "v += $props",
        {"g": group, "n": name, "p": purl, "props": props},
    )


def _row(p: Persistence, purl: str) -> dict:
    rows = p.run_query(
        "MATCH (v:Version {package_url: $p}) "
        "RETURN 'INTERNAL' IN labels(v) AS internal, properties(v) AS props",
        {"p": purl},
    ).result_set
    return rows[0]


CANONICAL_CASES = [
    # (rule, (group, name, purl)) -- the raw strings do not start with the
    # prefix; a canonical spelling does.
    (("purl", "pkg:npm/@acme/"), (None, "a", "pkg:npm/%40acme/a@1.0.0")),
    (("purl", "pkg:npm/@acme/"), ("acme", "b", "pkg:npm/acme/b@1.0.0")),
    (("purl", "pkg:npm/@acme/"), ("@acme", "c", "pkg:NPM/@acme/c@1.0.0")),
    (("group", "@acme"), (None, "d", "pkg:npm/%40acme/d@1.0.0")),
    (("name", "acme-tool"), (None, "Acme_Tool", "pkg:pypi/Acme_Tool@1.0")),
]


class TestCanonicalMatching:
    @pytest.mark.parametrize(("rule", "node"), CANONICAL_CASES)
    def test_canonical_spelling_is_labelled(self, persistence, rule, node) -> None:
        _node(persistence, *node)
        _node(persistence, None, "lodash", "pkg:npm/lodash@4.17.21")
        result = persistence.apply_internal_label_for_prefix_rules("INTERNAL", [rule])
        assert _row(persistence, node[2])["internal"] is True
        assert _row(persistence, "pkg:npm/lodash@4.17.21")["internal"] is False
        assert result["per_rule"] == [
            {"field": rule[0], "prefix": rule[1], "matched_versions": 1}
        ]

    def test_raw_matches_still_labelled(self, persistence) -> None:
        _node(persistence, "com.acme", "core", "pkg:maven/com.acme/core@1.0")
        result = persistence.apply_internal_label_for_prefix_rules(
            "INTERNAL", [("group", "com.acme"), ("name", "nothing-")]
        )
        assert _row(persistence, "pkg:maven/com.acme/core@1.0")["internal"] is True
        assert [r["matched_versions"] for r in result["per_rule"]] == [1, 0]

    def test_custom_label(self, persistence) -> None:
        _node(persistence, None, "a", "pkg:npm/%40acme/a@1.0.0")
        persistence.apply_internal_label_for_prefix_rules(
            "ACME_INTERNAL", [("purl", "pkg:npm/@acme/")]
        )
        rows = persistence.run_query(
            "MATCH (v:ACME_INTERNAL) RETURN count(v) AS c"
        ).result_set
        assert rows[0]["c"] == 1

    def test_pages_past_one_page(self, persistence, monkeypatch) -> None:
        monkeypatch.setattr(Persistence, "INTERNAL_BACKFILL_PAGE", 7)
        for i in range(30):
            _node(persistence, None, f"p{i}", f"pkg:npm/%40acme/p{i}@1.0.0")
            _node(persistence, None, f"x{i}", f"pkg:npm/x{i}@1.0.0")
        result = persistence.apply_internal_label_for_prefix_rules(
            "INTERNAL", [("purl", "pkg:npm/@acme/")]
        )
        assert result["per_rule"][0]["matched_versions"] == 30
        rows = persistence.run_query(
            "MATCH (v:Version:INTERNAL) RETURN count(v) AS c"
        ).result_set
        assert rows[0]["c"] == 30

    def test_empty_prefix_matches_nothing(self, persistence) -> None:
        _node(persistence, None, "lodash", "pkg:npm/lodash@4.17.21")
        result = persistence.apply_internal_label_for_prefix_rules(
            "INTERNAL", [("name", "")]
        )
        assert result["per_rule"][0]["matched_versions"] == 0
        assert _row(persistence, "pkg:npm/lodash@4.17.21")["internal"] is False


DEPSDEV_FIELDS = {
    "upstream_latest_version": "9.9.9",
    "upstream_latest_published_at": "2026-01-01T00:00:00+00:00",
    "upstream_relation": "behind",
    "upstream_releases_behind": 3,
    "upstream_gap": "major",
    "upstream_variant": False,
    "upstream_outdated_since": "2025-01-01T00:00:00+00:00",
    "upstream_deprecated": False,
    "upstream_package_deprecated": False,
    "upstream_source": "deps.dev",
    "upstream_status": "ok",
    "upstream_order_approximate": False,
    "upstream_checked_at": "2026-12-30T00:00:00+00:00",
}


class TestKeyRemoval:
    def test_labelled_node_loses_key_and_depsdev_answer(self, persistence) -> None:
        _node(
            persistence,
            None,
            "a",
            "pkg:npm/%40acme/a@1.0.0",
            upstream_key="NPM:@acme/a",
            **DEPSDEV_FIELDS,
        )
        persistence.apply_internal_label_for_prefix_rules(
            "INTERNAL", [("purl", "pkg:npm/@acme/")]
        )
        props = _row(persistence, "pkg:npm/%40acme/a@1.0.0")["props"]
        assert "upstream_key" not in props
        for field in UPSTREAM_LOOKUP_FIELDS:
            assert field not in props, field
        assert props["project_name"] == "a"

    def test_ingested_answer_is_kept(self, persistence) -> None:
        fields = {**DEPSDEV_FIELDS, "upstream_source": "ingested"}
        _node(persistence, None, "a", "pkg:npm/%40acme/a@1.0.0", **fields)
        persistence.apply_internal_label_for_prefix_rules(
            "INTERNAL", [("purl", "pkg:npm/@acme/")]
        )
        props = _row(persistence, "pkg:npm/%40acme/a@1.0.0")["props"]
        for field, value in fields.items():
            assert props[field] == value, field

    def test_unmatched_node_keeps_key(self, persistence) -> None:
        _node(
            persistence,
            None,
            "lodash",
            "pkg:npm/lodash@4.17.21",
            upstream_key="NPM:lodash",
            **DEPSDEV_FIELDS,
        )
        persistence.apply_internal_label_for_prefix_rules(
            "INTERNAL", [("purl", "pkg:npm/@acme/")]
        )
        props = _row(persistence, "pkg:npm/lodash@4.17.21")["props"]
        assert props["upstream_key"] == "NPM:lodash"
        assert props["upstream_latest_version"] == "9.9.9"

    def test_already_labelled_node_loses_a_leftover_key(self, persistence) -> None:
        persistence.run_query(
            "CREATE (:Version:Library:INTERNAL {name: '1', project_name: 'a', "
            "package_url: 'pkg:npm/%40acme/a@1.0.0', upstream_key: 'NPM:@acme/a'})"
        )
        persistence.apply_internal_label_for_prefix_rules(
            "INTERNAL", [("purl", "pkg:npm/@acme/")]
        )
        assert (
            "upstream_key" not in _row(persistence, "pkg:npm/%40acme/a@1.0.0")["props"]
        )


class TestCost:
    """Root AGENTS.md "Performance": loose upper bound on the back-fill."""

    def test_twenty_thousand_versions(self, persistence) -> None:
        persistence.run_query(
            "UNWIND range(0, 19999) AS i "
            "CREATE (:Version:Library {name: '1.0.0', project_name: 'p' + toString(i), "
            "package_url: CASE WHEN i % 4 = 0 "
            "THEN 'pkg:npm/%40acme/p' + toString(i) + '@1.0.0' "
            "ELSE 'pkg:npm/p' + toString(i) + '@1.0.0' END, "
            "upstream_key: 'NPM:p' + toString(i)})"
        )
        start = time.perf_counter()
        result = persistence.apply_internal_label_for_prefix_rules(
            "INTERNAL", [("purl", "pkg:npm/@acme/"), ("group", "com.acme")]
        )
        elapsed = time.perf_counter() - start
        assert result["per_rule"][0]["matched_versions"] == 5_000
        print(f"\nback-fill of 20,000 versions: {elapsed:.2f} s")
        assert elapsed < 30
