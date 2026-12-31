"""FalkorDB truncates every result set at RESULTSET_SIZE (10,000 by default).

Review finding HIGH 1 (2026-12-30): row-per-edge queries silently lost rows,
so the exact backfill wrote zero counts and hid CVEs. The flag code must
never depend on a result that may have been cut, and must fail (and so
mark the flags stale) rather than write from one.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from sbom_graph_model import consumer_flags as cf
from sbom_graph_model import direct_flags as df
from sbom_graph_model import version_flags as vf
from sbom_graph_model.persistence import Persistence


def test_edges_query_returns_one_row_per_source():
    """At most one row per id in the batch, so a batch can never reach the cap."""
    assert "collect(id(b))" in cf.EDGES_FROM_QUERY
    assert cf.ID_BATCH < vf.RESULT_CAP


def test_load_edges_reads_aggregated_rows():
    rows = [{"src": 1, "dsts": [2, 3]}, {"src": 4, "dsts": [5]}]
    assert cf._load_edges(lambda q, p: rows, [1, 4]) == {1: [2, 3], 4: [5]}


def test_direct_targets_from_aggregated_rows():
    seen = []

    def run(query, params):
        if query is cf.VERSION_KEYS_QUERY:
            return [{"id": 1}]
        if query is cf.EDGES_FROM_QUERY:
            return [{"src": 1, "dsts": [7, 8]}]
        seen.extend(params["ids"])
        return [{"n": len(params["ids"])}]

    df.refresh_direct_flags(run, [("", "a")], version_keys=[("", "a", "1")])
    assert sorted(seen) == [1, 7, 8]


def test_flag_rows_raises_at_the_cap():
    p = Persistence.__new__(Persistence)
    p.run_query = MagicMock(
        return_value=MagicMock(result_set=[{"x": 1}] * vf.RESULT_CAP)
    )
    with pytest.raises(vf.ResultCapReached):
        p._flag_rows("RETURN 1", {})
    p.run_query = MagicMock(
        return_value=MagicMock(result_set=[{"x": 1}] * (vf.RESULT_CAP - 1))
    )
    assert len(p._flag_rows("RETURN 1", {})) == vf.RESULT_CAP - 1


def test_version_read_splits_a_batch_that_reaches_the_cap():
    """Many versions in one batch of projects: halve the batch, never lose versions."""
    calls = []

    def run(query, params):
        if query is vf.READ_VERSIONS_QUERY:
            keys = params["keys"]
            calls.append(len(keys))
            if len(keys) > 1:
                raise vf.ResultCapReached("cap")
            k = keys[0]
            return [
                {
                    "grp": k["grp"],
                    "name": k["name"],
                    "version": "1.0.0",
                    "ingested_at": None,
                }
            ]
        return []

    written = vf.refresh_version_flags(run, [("", "a"), ("", "b"), ("", "c")], batch=4)
    assert written == 3
    assert calls[0] == 3


def test_version_read_single_project_over_the_cap_raises():
    def run(query, params):
        raise vf.ResultCapReached("cap")

    with pytest.raises(vf.ResultCapReached):
        vf.refresh_version_flags(run, [("", "a")])


def test_backfill_does_not_write_marker_when_cut(monkeypatch):
    """A cut read fails the backfill before the marker, so the banner stays."""
    queries = []

    def run(query, params):
        queries.append(query)
        if query is vf.PROJECT_KEYS_QUERY:
            return [{"grp": "", "name": "a"}]
        if query is vf.READ_VERSIONS_QUERY:
            return [{"grp": "", "name": "a", "version": "1.0.0", "ingested_at": None}]
        return []

    def backfill():
        raise vf.ResultCapReached("cap")

    with pytest.raises(vf.ResultCapReached):
        vf.refresh_all_version_flags(run, before_marker=backfill)
    assert vf.MARKER_QUERY not in queries


def test_ingest_refresh_marks_stale_when_cut():
    p = Persistence.__new__(Persistence)
    p.refresh_version_flags = MagicMock(return_value=0)
    p.refresh_consumer_flags = MagicMock(side_effect=vf.ResultCapReached("cap"))
    p.refresh_direct_flags = MagicMock(side_effect=vf.ResultCapReached("cap"))
    marked = []
    p._flag_rows = lambda q, params: marked.append(q) or []
    p.refresh_version_flags_safely([("", "a")])
    assert marked.count(cf.MARK_STALE_QUERY) == 2
