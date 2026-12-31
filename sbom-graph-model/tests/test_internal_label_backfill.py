"""The admin internal-label back-fill matches canonical spellings (no graph).

Requirement (2026-12-30, certifier review, items 3 and 4); the same cases
against a real FalkorDB are in ``test_internal_label_backfill_falkordb.py``.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from sbom_graph_model.persistence import (
    _INTERNAL_BACKFILL_LABEL_QUERY,
    _INTERNAL_BACKFILL_PAGE_QUERY,
    UPSTREAM_LOOKUP_FIELDS,
    Persistence,
)
from sbom_graph_model.upstream_key import (
    identity_forms,
    matches_internal_rules,
    rule_matches,
)

NODES = [
    {"id": 1, "grp": None, "name": "a", "purl": "pkg:npm/%40acme/a@1.0.0"},
    {"id": 2, "grp": "acme", "name": "b", "purl": "pkg:npm/acme/b@1.0.0"},
    {"id": 3, "grp": "@acme", "name": "c", "purl": "pkg:NPM/@acme/c@1.0.0"},
    {"id": 4, "grp": None, "name": "Acme_Tool", "purl": "pkg:pypi/Acme_Tool@1.0"},
    {"id": 5, "grp": None, "name": "lodash", "purl": "pkg:npm/lodash@4.17.21"},
    {"id": 6, "grp": 7, "name": None, "purl": None},  # non-text, missing
]


def _persistence(nodes: list[dict[str, Any]], page: int = 1000):
    p = Persistence.__new__(Persistence)
    p.INTERNAL_BACKFILL_PAGE = page
    labelled: list[list[int]] = []

    def run_query(query: str, params: dict[str, Any] | None = None):
        params = params or {}
        if query == _INTERNAL_BACKFILL_PAGE_QUERY:
            rows = [n for n in nodes if n["id"] > params["after"]]
            return MagicMock(result_set=rows[: params["limit"]])
        if query.startswith("UNWIND $ids"):
            labelled.append(list(params["ids"]))
            return MagicMock(result_set=[{"cnt": len(params["ids"])}])
        raise AssertionError(query)

    p.run_query = run_query  # type: ignore[method-assign]
    p._flag_rows = MagicMock(return_value=[])  # type: ignore[method-assign]
    return p, labelled


class TestBackfill:
    def test_labels_every_canonical_spelling(self) -> None:
        p, labelled = _persistence(NODES)
        result = p.apply_internal_label_for_prefix_rules(
            "INTERNAL", [("purl", "pkg:npm/@acme/"), ("name", "acme-tool")]
        )
        assert sorted(i for ids in labelled for i in ids) == [1, 2, 3, 4]
        assert [r["matched_versions"] for r in result["per_rule"]] == [3, 1]

    def test_pages(self) -> None:
        p, labelled = _persistence(NODES, page=2)
        p.apply_internal_label_for_prefix_rules(
            "INTERNAL", [("purl", "pkg:npm/@acme/")]
        )
        assert labelled == [[1, 2], [3]]

    def test_unsupported_field_refused_before_reading(self) -> None:
        p, labelled = _persistence(NODES)
        with pytest.raises(ValueError):
            p.apply_internal_label_for_prefix_rules("INTERNAL", [("version", "1")])
        assert labelled == []

    def test_bad_label_refused(self) -> None:
        p, _ = _persistence(NODES)
        with pytest.raises(ValueError):
            p.apply_internal_label_for_prefix_rules("A` SET x", [("name", "a")])

    def test_label_query_clears_key_and_lookup_fields(self) -> None:
        query = _INTERNAL_BACKFILL_LABEL_QUERY.format(label="INTERNAL")
        assert "v.upstream_key = NULL" in query
        for field in UPSTREAM_LOOKUP_FIELDS:
            assert f"v.{field} = CASE WHEN keep" in query
        # The only substitution is the label.
        assert _INTERNAL_BACKFILL_LABEL_QUERY.count("{") == 1


class TestRuleMatches:
    @pytest.mark.parametrize("node", NODES[:4])
    def test_agrees_with_matches_internal_rules(self, node) -> None:
        rules = [("purl", "pkg:npm/@acme/"), ("name", "acme-tool"), ("group", "x")]
        forms = identity_forms(node["grp"], node["name"], node["purl"])
        assert any(rule_matches(forms, f, pr) for f, pr in rules) == (
            matches_internal_rules(rules, node["grp"], node["name"], node["purl"])
        )

    def test_unknown_field_matches_nothing(self) -> None:
        assert not rule_matches(identity_forms("a", "b", None), "version", "")
