"""Direct-dependant counts (design §9, R3): wiring and batching.

The counting itself runs in one Cypher statement; it is exercised against a
real FalkorDB by sbom-graph-api/tests/test_version_scope_integration.py.
"""

from __future__ import annotations

from unittest.mock import MagicMock

from sbom_graph_model import consumer_flags as cf
from sbom_graph_model import direct_flags as df


class Recorder:
    """Answers the id lookups; records the refresh batches."""

    def __init__(self, ids=(), edges=()):
        self.ids = list(ids)
        self.edges = list(edges)
        self.refreshed: list[list[int]] = []
        self.calls: list[str] = []

    def run(self, query, params):
        self.calls.append(query)
        if query is cf.VERSION_IDS_QUERY:
            return [{"id": i} for i in self.ids if i > params["after"]][
                : params["limit"]
            ]
        if query in (cf.VERSION_KEYS_QUERY, cf.PROJECT_VERSIONS_QUERY):
            return [{"id": i} for i in self.ids]
        if query is cf.EDGES_FROM_QUERY:
            wanted = set(params["ids"])
            # Requirement change (review finding HIGH 1, 2026-12-30): one row
            # per source with a list of targets (result-set cap).
            grouped: dict[int, list[int]] = {}
            for a, b in self.edges:
                if a in wanted:
                    grouped.setdefault(a, []).append(b)
            return [{"src": a, "dsts": d} for a, d in grouped.items()]
        if query is df.DIRECT_REFRESH_QUERY:
            assert params["internal_label"] == "INTERNAL"
            self.refreshed.append(list(params["ids"]))
            return [{"n": len(params["ids"])}]
        raise AssertionError(query[:60])


def test_backfill_refreshes_every_version_in_batches(monkeypatch):
    monkeypatch.setattr(df, "WRITE_BATCH", 2)
    rec = Recorder(ids=[1, 2, 3])
    assert df.refresh_all_direct_flags(rec.run) == 3
    assert rec.refreshed == [[1, 2], [3]]


def test_ingest_refreshes_ingested_nodes_and_their_dependencies():
    rec = Recorder(ids=[1], edges=[(1, 5), (1, 6), (7, 8)])
    written = df.refresh_direct_flags(
        rec.run, [("", "app")], version_keys=[("", "app", "1")]
    )
    assert written == 3
    assert rec.refreshed == [[1, 5, 6]]


def test_ingest_without_version_keys_uses_project_versions():
    rec = Recorder(ids=[1, 2], edges=[(2, 9)])
    df.refresh_direct_flags(rec.run, [("", "app")])
    assert cf.PROJECT_VERSIONS_QUERY in rec.calls
    assert rec.refreshed == [[1, 2, 9]]


def test_nothing_to_do():
    rec = Recorder()
    assert df.refresh_direct_flags(rec.run, [], version_keys=[]) == 0
    assert df.refresh_direct_flags(rec.run, []) == 0
    assert rec.calls == []


def test_query_reads_flags_and_label_from_parameters():
    q = df.DIRECT_REFRESH_QUERY
    assert "$internal_label IN labels(u)" in q
    assert "coalesce(u.is_latest, true)" in q
    for prop in df.DIRECT_COUNT_PROPS.values():
        assert f"v.{prop} =" in q
    for prop in df.DIRECT_SAMPLE_PROPS.values():
        assert f"v.{prop} =" in q


class TestPersistenceWiring:
    def _p(self):
        from sbom_graph_model.persistence import Persistence

        p = Persistence.__new__(Persistence)
        p.refresh_version_flags = MagicMock(return_value=0)
        p.refresh_consumer_flags = MagicMock(return_value=0)
        return p

    def test_safely_runs_direct_refresh_with_version_keys(self):
        p = self._p()
        p.refresh_direct_flags = MagicMock(return_value=0)
        p.refresh_version_flags_safely([("", "app")], [("", "app", "1")])
        p.refresh_direct_flags.assert_called_once_with(
            [("", "app")], [("", "app", "1")]
        )

    def test_direct_failure_marks_stale(self, caplog):
        p = self._p()
        p.refresh_direct_flags = MagicMock(side_effect=RuntimeError("boom"))
        calls = []
        p._flag_rows = lambda q, params: calls.append(q) or []
        p.refresh_version_flags_safely([("", "app")])
        assert calls == [cf.MARK_STALE_QUERY]
        assert any("Direct-dependant" in r.getMessage() for r in caplog.records)

    def test_backfill_runs_both(self, monkeypatch):
        p = self._p()
        p._flag_rows = MagicMock(return_value=[])
        seen = []
        monkeypatch.setattr(
            cf, "refresh_all_consumer_flags", lambda *a, **k: seen.append("c") or 4
        )
        monkeypatch.setattr(
            df, "refresh_all_direct_flags", lambda *a, **k: seen.append("d") or 4
        )
        assert p._backfill_consumer_and_direct_flags() == 4
        assert seen == ["c", "d"]
