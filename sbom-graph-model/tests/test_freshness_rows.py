"""Unit tests of the precomputed freshness-row writer (design §15).

A fake ``run_query`` stands in for FalkorDB. The real-graph tests, including
parity with the live report query and the generation swap, are in
``sbom-graph-api/tests/test_dependency_freshness_precomputed.py``.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from sbom_graph_model import freshness_rows as fr

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)


class FakeGraph:
    """Answers each writer query by its first distinctive text."""

    def __init__(
        self,
        *,
        slot: str | None = None,
        flipped_at: str | None = None,
        names: list[str] | None = None,
        rows_per_batch: int = 3,
        stored_rows: int | None = None,
        flip_ok: bool = True,
        delete_pages: list[int] | None = None,
        allocate: Any = 5,
        current_generation: Any = None,
        stored_summaries: int | None = None,
    ) -> None:
        self.slot = slot
        self.flipped_at = flipped_at
        self.names = names if names is not None else ["app-a", "app-b", "app-c"]
        self.rows_per_batch = rows_per_batch
        self.stored_rows = stored_rows
        self.flip_ok = flip_ok
        self.delete_pages = list(delete_pages or [0])
        self.allocate = allocate
        self.current_generation = current_generation
        self.stored_summaries = stored_summaries
        self.summaries = 0
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.written = 0

    def __call__(self, query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        self.calls.append((query, params))
        if query == fr.WRITER_META_QUERY:
            return [
                {
                    "slot": self.slot,
                    "flipped_at": self.flipped_at,
                    "generation": self.current_generation,
                }
            ]
        if query == fr.ALLOCATE_QUERY:
            return [{"generation": self.allocate}]
        if "DELETE n" in query:
            return [{"deleted": self.delete_pages.pop(0) if self.delete_pages else 0}]
        if "WITH DISTINCT c.project_name AS name" in query:
            after = params["after"]
            page = [n for n in self.names if n and (after is None or n > after)]
            page = page[: params["limit"]]
            return [{"name": n} for n in page]
        if "CREATE (r:FreshnessRow" in query:
            self.written += self.rows_per_batch
            return [{"rows": self.rows_per_batch}]
        if "SET r.pos_" in query:
            return [{"rows": 0}]
        if "CREATE (n:FreshnessSummary" in query:
            self.summaries += 2
            return [{"libraries": 2}]
        if "count(DISTINCT lib_key) AS libraries" in query:
            return [dict.fromkeys(fr.TOTAL_KEYS, 1)]
        if "AS fresh_min" in query:
            return [{"fresh_min": "2026-12-30T00:00:00+00:00", "stale_max": None}]
        if "SET m.slot = $slot" in query:
            # The flip checks, in the same query, that the slot still holds
            # every row and summary the run wrote.
            rows = self.written if self.stored_rows is None else self.stored_rows
            summaries = (
                self.summaries
                if self.stored_summaries is None
                else self.stored_summaries
            )
            complete = rows == params["rows"] and summaries == params["summaries"]
            return [{"generation": params["gen"]}] if self.flip_ok and complete else []
        raise AssertionError(f"unexpected query: {query[:80]}")

    def texts(self, needle: str) -> list[tuple[str, dict[str, Any]]]:
        return [(q, p) for q, p in self.calls if needle in q]


def _rebuild(graph: FakeGraph, **kwargs: Any) -> dict[str, Any]:
    kwargs.setdefault("ttl_seconds", 86400)
    kwargs.setdefault("run_seconds", 600)
    return fr.rebuild(graph, "INTERNAL", now=lambda: NOW, **kwargs)


class TestRebuild:
    def test_first_run_fills_slot_a_and_flips(self) -> None:
        graph = FakeGraph()
        result = _rebuild(graph, name_batch=2)
        assert result["status"] == "ok" and result["slot"] == "A"
        assert result["generation"] == 5
        # Three names in batches of two, plus the nameless consumers and the
        # empty or non-string names (requirement moved, review 2 L4: those
        # were dropped before).
        builds = graph.texts("CREATE (r:FreshnessRow")
        assert [p.get("names") for _, p in builds] == [
            ["app-a", "app-b"],
            ["app-c"],
            None,
            None,
        ]
        assert "c.project_name IS NULL" in builds[-2][0]
        assert "NOT coalesce(c.project_name > '', false)" in builds[-1][0]
        assert result["rows"] == 12
        flip = graph.texts("SET m.slot = $slot")[0][1]
        assert flip["slot"] == "A" and flip["gen"] == 5 and flip["rows"] == 12
        assert flip["summaries"] == 8
        assert flip["computed_at"] == NOW.isoformat()
        assert flip["totals_l"] == [1] * len(fr.TOTAL_KEYS)

    def test_build_uses_the_build_clock_for_status(self) -> None:
        graph = FakeGraph()
        _rebuild(graph, ttl_seconds=3600)
        params = graph.texts("CREATE (r:FreshnessRow")[0][1]
        assert params["stale_before"] == (NOW - timedelta(hours=3)).isoformat()
        assert params["known_bad"] == fr.KNOWN_BAD_STATUSES

    def test_writes_the_slot_that_is_not_current(self) -> None:
        graph = FakeGraph(slot="A", flipped_at=(NOW - timedelta(hours=1)).isoformat())
        assert _rebuild(graph)["slot"] == "B"
        deletes = graph.texts("DELETE n")
        assert deletes and all("FreshnessSlotB" in q for q, _ in deletes)
        assert all(p["slot"] == "B" for _, p in deletes)

    def test_clears_in_pages(self) -> None:
        graph = FakeGraph(
            slot="B",
            flipped_at=(NOW - timedelta(hours=1)).isoformat(),
            delete_pages=[fr.DELETE_BATCH, fr.DELETE_BATCH, 7],
        )
        result = _rebuild(graph)
        assert result["cleared"] == 2 * fr.DELETE_BATCH + 7
        assert len(graph.texts("DELETE n")) == 3

    def test_grace_period_after_a_flip(self) -> None:
        recent = (NOW - timedelta(seconds=fr.GRACE_SECONDS - 1)).isoformat()
        graph = FakeGraph(slot="A", flipped_at=recent)
        assert _rebuild(graph) == {"status": "grace"}
        assert not graph.texts("DELETE n")

    def test_unparseable_flip_time_does_not_block(self) -> None:
        graph = FakeGraph(slot="A", flipped_at="not a time")
        assert _rebuild(graph)["status"] == "ok"

    def test_naive_flip_time_is_utc(self) -> None:
        naive = (NOW - timedelta(seconds=10)).replace(tzinfo=None).isoformat()
        assert _rebuild(FakeGraph(slot="A", flipped_at=naive)) == {"status": "grace"}

    def test_budget_stops_before_the_flip(self) -> None:
        ticks = iter([0.0, 0.0, 1000.0])
        graph = FakeGraph()
        result = fr.rebuild(
            graph,
            "INTERNAL",
            ttl_seconds=86400,
            run_seconds=10,
            clock=lambda: next(ticks, 1000.0),
            now=lambda: NOW,
        )
        assert result == {"status": "aborted", "reason": "budget"}
        assert not graph.texts("SET m.slot = $slot")

    # Requirement moved (review 2, M1): the lost-rows check is part of the
    # flip query, so the flip is attempted and refused, and lost summaries
    # count too. Before, a separate count query ran first and the flip was
    # never sent.
    @pytest.mark.parametrize(
        "kwargs",
        [{"stored_rows": 1}, {"stored_summaries": 3}],
        ids=["rows", "summaries"],
    )
    def test_lost_rows_or_summaries_stop_the_flip(self, kwargs) -> None:
        graph = FakeGraph(current_generation=4, **kwargs)
        assert _rebuild(graph) == {"status": "aborted", "reason": "rows_lost"}
        assert len(graph.texts("SET m.slot = $slot")) == 1
        assert not hasattr(fr, "count_slot_rows_query")

    def test_newer_generation_wins(self) -> None:
        assert _rebuild(FakeGraph(flip_ok=False, current_generation=6)) == {
            "status": "aborted",
            "reason": "superseded",
        }

    def test_generation_is_allocated_before_the_delete(self) -> None:
        graph = FakeGraph(slot="A", flipped_at=(NOW - timedelta(hours=1)).isoformat())
        _rebuild(graph)
        order = [q for q, _ in graph.calls]
        assert order.index(fr.ALLOCATE_QUERY) < next(
            i for i, q in enumerate(order) if "DELETE n" in q
        )
        assert all(p["gen"] == 5 for _, p in graph.texts("DELETE n"))

    @pytest.mark.parametrize("value", [None, "7", True, 0, -3, fr.MAX_GENERATION, 2.5])
    def test_an_unusable_generation_aborts(self, value) -> None:
        graph = FakeGraph(allocate=value)
        assert _rebuild(graph) == {"status": "aborted", "reason": "bad_marker"}
        assert not graph.texts("DELETE n") and not graph.texts("SET m.slot")

    def test_name_pages(self) -> None:
        names = [f"n{i:05d}" for i in range(fr.NAME_PAGE + 2)]
        graph = FakeGraph(names=names, rows_per_batch=0)
        _rebuild(graph, name_batch=fr.NAME_PAGE)
        reads = graph.texts("WITH DISTINCT c.project_name AS name")
        # Requirement moved (review 2, L4): the first page starts at null,
        # not at '' (which skipped nothing but read as "after the empty name").
        assert [p["after"] for _, p in reads] == [None, names[fr.NAME_PAGE - 1]]

    def test_rejects_bad_arguments(self) -> None:
        with pytest.raises(ValueError):
            fr.rebuild(
                FakeGraph(), "INTERNAL) DETACH DELETE", ttl_seconds=1, run_seconds=1
            )
        with pytest.raises(ValueError):
            fr.rebuild(
                FakeGraph(), "INTERNAL", ttl_seconds=1, run_seconds=1, name_batch=0
            )


class TestQueryTexts:
    def test_labels_come_only_from_constants(self) -> None:
        with pytest.raises(ValueError):
            fr.slot_label("C")
        with pytest.raises(ValueError):
            fr.row_label("A", "X")
        with pytest.raises(ValueError):
            fr.summary_label("A) MATCH (n", "L")
        with pytest.raises(ValueError):
            fr.pos_property("latest")
        with pytest.raises(ValueError):
            fr.totals_property("")
        with pytest.raises(ValueError):
            fr.stored_status_pipeline("d")
        assert fr.row_label("B", "MA") == "FreshnessRowBMA"
        assert fr.summary_label("A", "L") == "FreshnessSummaryAL"
        assert fr.pos_property("LA") == "pos_la"
        assert fr.totals_property("M") == "totals_m"

    def test_no_upstream_version_stored_unless_listed(self) -> None:
        text = fr.build_query("INTERNAL", "A")
        assert "up_latest: CASE WHEN listed THEN d.upstream_latest_version END" in text
        assert (
            "d.upstream_status = 'ok' AND coalesce(d.upstream_relation, '') <> 'not_listed'"
            in text
        )

    def test_every_variant_label_is_set(self) -> None:
        text = fr.build_query("INTERNAL", "B")
        for variant in fr.VARIANTS.values():
            assert f"SET r:{fr.row_label('B', variant)}" in text

    def test_batches_select_names_with_in(self) -> None:
        # A string range on the indexed project_name is unreliable in
        # FalkorDB v4.24.1 (module docstring of consumer_names_query).
        assert "c.project_name IN $names" in fr.build_query("INTERNAL", "A")
        assert "project_name >=" not in fr.build_query("INTERNAL", "A")

    def test_delete_rechecks_the_marker(self) -> None:
        text = fr.delete_slot_query("A")
        assert "WHERE NOT $slot IN current" in text
        assert "MATCH (n:FreshnessSlotA)" in text
        # Only generations older than the run's own (review 2, M1).
        assert "WHERE NOT coalesce(n.gen >= $gen, false)" in text

    def test_flip_checks_rows_and_summaries_in_the_same_query(self) -> None:
        text = fr.flip_query("B")
        assert "WHERE coalesce(m.generation, 0) < $gen" in text
        assert "(r:FreshnessSlotB:FreshnessRow) WHERE r.gen = $gen" in text
        assert "WHERE stored_rows = $rows" in text
        assert "(s:FreshnessSlotB:FreshnessSummary) WHERE s.gen = $gen" in text
        assert "WHERE stored_summaries = $summaries" in text
        # The check precedes the write.
        assert text.index("stored_summaries = $summaries") < text.index("SET m.slot")
        with pytest.raises(ValueError):
            fr.flip_query("C")

    def test_names_pages_exclude_empty_and_non_string_names(self) -> None:
        text = fr.consumer_names_query("INTERNAL")
        assert "coalesce(name > '', false)" in text
        assert "$after IS NULL OR name > $after" in text
        with pytest.raises(KeyError):
            fr.build_query("INTERNAL", "A", names="everything")

    def test_summary_display_comes_from_the_stored_row(self) -> None:
        # Review 2, L3: never from the node by id (ids are reused).
        text = fr.summary_build_query("A", "L")
        assert "id(d)" not in text
        assert "min(repd) AS repd" in text
        # (lid, cid) first: unique, so the choice is deterministic (review 3).
        assert fr.STORED_DISPLAY.startswith("[r.lid, r.cid,")

    def test_stale_before_matches_the_api(self) -> None:
        assert fr.stale_before(NOW, 10) == (NOW - timedelta(seconds=30)).isoformat()

    def test_stored_pipeline_recomputes_staleness_at_read(self) -> None:
        text = fr.stored_status_pipeline()
        assert "r.up_checked_at >= $stale_before" in text
        assert "AS od_key" in text
