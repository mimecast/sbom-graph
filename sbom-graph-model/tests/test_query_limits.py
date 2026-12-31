"""Result-set cap backstop and paged trust-propagation reads (threat model D4).

FalkorDB cuts a result at ``RESULTSET_SIZE`` rows without an error (10,000 in
the falkordb-server image; unbounded where the Helm chart overrides the
image's arguments). Audit findings 2026-12-30:

* Backstop: ``Persistence.run_query`` must never hand back a result that may
  have been cut; it raises :class:`ResultCapReached` at the configured cap
  (``FALKORDB_RESULTSET_CAP``) unless the caller opts out.
* H1: ``get_all_trust_scores`` and ``get_dependency_graph_for_propagation``
  read everything in one query, so past 10,000 rows trust propagation
  silently treated packages as leaves. They now keyset-page by node id.

Design: ``docs/design/falkordb-query-limits.md``.
"""

from __future__ import annotations

import time
from unittest.mock import MagicMock

import pytest

from sbom_graph_model import result_cap as rc
from sbom_graph_model import version_flags as vf
from sbom_graph_model.persistence import Persistence


def _raw(rows: int) -> MagicMock:
    raw = MagicMock()
    raw.header = [[1, "x"]]
    raw.result_set = [[i] for i in range(rows)]
    return raw


def _persistence(graph: MagicMock, cap: int | None = None) -> Persistence:
    p = Persistence.__new__(Persistence)
    p.graph = graph
    if cap is not None:
        p.result_cap = cap
    return p


class TestRunQueryBackstop:
    def test_raises_at_the_cap(self):
        graph = MagicMock()
        graph.query.return_value = _raw(rc.DEFAULT_RESULT_CAP)
        with pytest.raises(rc.ResultCapReached):
            _persistence(graph).run_query("MATCH (n) RETURN n")

    def test_below_the_cap_returns_rows(self):
        graph = MagicMock()
        graph.query.return_value = _raw(rc.DEFAULT_RESULT_CAP - 1)
        result = _persistence(graph).run_query("MATCH (n) RETURN n")
        assert len(result.result_set) == rc.DEFAULT_RESULT_CAP - 1

    def test_configured_cap(self):
        graph = MagicMock()
        graph.query.return_value = _raw(50)
        with pytest.raises(rc.ResultCapReached):
            _persistence(graph, cap=50).run_query("MATCH (n) RETURN n")

    def test_opt_out(self):
        graph = MagicMock()
        graph.query.return_value = _raw(50)
        result = _persistence(graph, cap=50).run_query(
            "MATCH (n) RETURN n LIMIT 50", check_cap=False
        )
        assert len(result.result_set) == 50

    def test_keeps_the_60s_query_timeout(self):
        graph = MagicMock()
        graph.query.return_value = _raw(0)
        _persistence(graph).run_query("RETURN 1")
        assert graph.query.call_args.kwargs["timeout"] == 60000

    def test_message_has_no_query_text(self):
        graph = MagicMock()
        graph.query.return_value = _raw(5)
        with pytest.raises(rc.ResultCapReached) as info:
            _persistence(graph, cap=5).run_query("MATCH (secret) RETURN secret")
        assert "secret" not in str(info.value)

    def test_same_class_as_the_flag_modules(self):
        """The flag code's halving retry catches the backstop's exception."""
        assert vf.ResultCapReached is rc.ResultCapReached

    def test_cap_from_env(self, monkeypatch):
        monkeypatch.setenv(rc.ENV_VAR, "20000")
        assert rc.result_cap_from_env() == 20000
        monkeypatch.setenv(rc.ENV_VAR, "not-a-number")
        assert rc.result_cap_from_env() == rc.DEFAULT_RESULT_CAP
        monkeypatch.setenv(rc.ENV_VAR, "0")
        assert rc.result_cap_from_env() == rc.DEFAULT_RESULT_CAP
        monkeypatch.delenv(rc.ENV_VAR)
        assert rc.result_cap_from_env() == rc.DEFAULT_RESULT_CAP

    def test_init_reads_the_cap(self, monkeypatch):
        from unittest.mock import patch

        monkeypatch.setenv(rc.ENV_VAR, "12345")
        with patch("sbom_graph_model.persistence.FalkorDB"):
            p = Persistence(host="h", port=1, graph_name="g", password="", ssl=False)
        assert p.result_cap == 12345

    def test_page_is_below_the_default_cap(self):
        assert rc.PAGE_ROWS < rc.DEFAULT_RESULT_CAP


class _FakeGraph:
    """Serves the paged trust-propagation queries from in-memory data.

    Behaves like FalkorDB with ``RESULTSET_SIZE`` = ``cap``: any result over
    the cap is cut silently, so an unpaged read loses rows.
    """

    def __init__(self, scores: int, parents: int, cap: int = 10_000):
        self.cap = cap
        self.scores = [
            {"id": i, "purl": f"pkg:npm/s{i}@1", "direct_score": float(i % 10)}
            for i in range(scores)
        ]
        # Every parent depends on two children; ids above the scores.
        self.parents = [
            {
                "id": scores + i,
                "purl": f"pkg:npm/p{i}@1",
                "children": [f"pkg:npm/c{i}@1", f"pkg:npm/c{i + 1}@1"],
            }
            for i in range(parents)
        ]
        self.limits: list[int] = []

    def query(self, q, params=None, timeout=None):
        params = params or {}
        if "TrustScore" in q:
            rows = self._page(self.scores, params)
            header = [
                [1, c]
                for c in (
                    "id",
                    "purl",
                    "direct_score",
                    "effective_score",
                    "inherited_score",
                    "min_path_score",
                    "confidence",
                    "dep_count",
                )
            ]
            data = [
                [r["id"], r["purl"], r["direct_score"], None, None, None, None, None]
                for r in rows
            ]
        elif "DEPENDENCY_VERSION" in q:
            rows = self._page(self.parents, params)
            header = [[1, "id"], [1, "parent_purl"], [1, "child_purls"]]
            data = [[r["id"], r["purl"], r["children"]] for r in rows]
        else:
            raise AssertionError("unexpected query")
        raw = MagicMock()
        raw.header = header
        raw.result_set = data[: self.cap]
        return raw

    def _page(self, items, params):
        if "after" not in params:
            return items  # an unpaged read
        self.limits.append(params["limit"])
        after = params["after"]
        return [r for r in items if r["id"] > after][: params["limit"]]


class TestPagedTrustReads:
    def test_all_trust_scores_past_the_cap(self):
        graph = _FakeGraph(scores=12_345, parents=0)
        rows = _persistence(graph).get_all_trust_scores()
        assert len(rows) == 12_345
        assert {r["purl"] for r in rows} == {s["purl"] for s in graph.scores}
        assert graph.limits and max(graph.limits) <= rc.PAGE_ROWS

    def test_all_trust_scores_keep_their_fields(self):
        rows = _persistence(_FakeGraph(scores=2, parents=0)).get_all_trust_scores()
        assert set(rows[0]) == {
            "purl",
            "direct_score",
            "effective_score",
            "inherited_score",
            "min_path_score",
            "confidence",
            "dep_count",
        }

    def test_dependency_graph_past_the_cap(self):
        graph = _FakeGraph(scores=0, parents=10_500)
        edges = _persistence(graph).get_dependency_graph_for_propagation()
        assert len(edges) == 21_000
        pairs = {(e["parent_purl"], e["child_purl"]) for e in edges}
        assert ("pkg:npm/p10499@1", "pkg:npm/c10500@1") in pairs
        assert graph.limits and max(graph.limits) <= rc.PAGE_ROWS

    def test_dependency_graph_dedupes_pairs(self):
        """Two Version nodes with one purl (a purl split) give one pair."""
        graph = _FakeGraph(scores=0, parents=2)
        graph.parents[1]["purl"] = graph.parents[0]["purl"]
        graph.parents[1]["children"] = list(graph.parents[0]["children"])
        edges = _persistence(graph).get_dependency_graph_for_propagation()
        assert len(edges) == 2

    def test_paged_reads_are_fast(self):
        """Loose upper bound: 50,000 rows of paging overhead well under 2 s."""
        graph = _FakeGraph(scores=50_000, parents=25_000, cap=50_000)
        p = _persistence(graph)
        start = time.perf_counter()
        p.get_all_trust_scores()
        p.get_dependency_graph_for_propagation()
        assert time.perf_counter() - start < 2.0


class TestWritesReturnCounts:
    """Review finding L1: a write returning every node raised after commit."""

    def test_type_labels_return_a_count(self):
        graph = MagicMock()
        graph.query.return_value = _raw(1)
        _persistence(graph).label_projects_with_type_information()
        queries = [c.kwargs["q"] for c in graph.query.call_args_list]
        assert len(queries) == 2
        assert all("RETURN count(p)" in q for q in queries)


class TestFlagRowsUseTheConfiguredCap:
    """Review finding L4: _flag_rows compared with the constant 10,000."""

    def test_higher_configured_cap_accepts_10000_rows(self):
        graph = MagicMock()
        graph.query.return_value = _raw(rc.DEFAULT_RESULT_CAP)
        rows = _persistence(graph, cap=20_000)._flag_rows("MATCH (v) RETURN v", {})
        assert len(rows) == rc.DEFAULT_RESULT_CAP

    def test_lower_configured_cap_raises(self):
        graph = MagicMock()
        graph.query.return_value = _raw(6_000)
        with pytest.raises(rc.ResultCapReached):
            _persistence(graph, cap=6_000)._flag_rows("MATCH (v) RETURN v", {})
