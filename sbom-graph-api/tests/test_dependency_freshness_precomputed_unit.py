"""Unit tests of the precomputed freshness reader and its route output (design §15).

No FalkorDB: ``execute_query`` is a fake that records the query texts. The
graph-backed parity tests are in ``tests/test_dependency_freshness_precomputed.py``.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import pytest
from sbom_graph_model import freshness_rows as fr

from sbom_graph_api.services.dependency_freshness import (
    FreshnessQuery,
    FreshnessRowsChanged,
    FreshnessSource,
    PrecomputedFreshnessReader,
    row_page_query,
    stored_row_page_query,
)
from tests.test_dependency_freshness_report import PATCH, TOTALS, _row, _service

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
TOTAL_ROW = [3, 2, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0]
BUILT = (NOW - timedelta(minutes=5)).isoformat()


def _marker(
    slot: Any = "A",
    generation: Any = 4,
    computed_at: Any = BUILT,
    label: Any = "INTERNAL",
    consistent: Any = True,
    totals_l: Any = TOTAL_ROW,
) -> list[Any]:
    return [slot, generation, computed_at, label, consistent, totals_l, TOTAL_ROW, None, []]


def _bookkeeping(query: str) -> bool:
    """The reader's own checks: marker, generation present, generation counts."""
    return (
        query == fr.META_QUERY
        or query.endswith("RETURN 1 LIMIT 1")
        or query.endswith("WHERE n.gen = $gen RETURN count(n)")
    )


class FakeExecute:
    """Answers the marker query with ``marker``; anything else with ``rows``.

    Requirement moved (review 2, L7 and M2): the reader also checks that the
    marker's slot holds its generation (answered ``present``) and, at the end
    of an export, counts the generation's nodes (answered from the marker's
    totals unless ``count`` is given).
    """

    def __init__(
        self,
        marker: list[Any] | None,
        rows: list[list[Any]] | None = None,
        *,
        present: bool = True,
        count: int | None = None,
    ):
        self.marker = marker
        self.rows = rows or []
        self.present = present
        self.count = count
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def __call__(self, query: str, params: dict[str, Any] | None = None) -> list[Any]:
        self.calls.append((query, dict(params or {})))
        if query == fr.META_QUERY:
            return [self.marker] if self.marker is not None else []
        if query.endswith("RETURN 1 LIMIT 1"):
            return [[1]] if self.present else []
        if query.endswith("WHERE n.gen = $gen RETURN count(n)"):
            if self.count is not None:
                return [[self.count]]
            return [[TOTAL_ROW[3] if "FreshnessSummary" in query else TOTAL_ROW[0]]]
        return self.rows

    def texts(self) -> list[str]:
        return [q for q, _ in self.calls if not _bookkeeping(q)]


def _stored_row(cid: int) -> list[Any]:
    """One stored row in :func:`map_row` column order (unknown, not checked)."""
    row: list[Any] = [None] * 30
    row[0], row[1], row[13], row[14] = cid, 100, "unknown", "not_checked"
    return row


def _reader(execute: FakeExecute, max_age: int = 3600) -> PrecomputedFreshnessReader:
    return PrecomputedFreshnessReader(execute, "INTERNAL", max_age, now=lambda: NOW)


def _q(**kwargs: Any) -> FreshnessQuery:
    kwargs.setdefault("version_scope", "latest")
    return FreshnessQuery(now=NOW, **kwargs)


class TestMarker:
    @pytest.mark.parametrize(
        "marker,reason",
        [
            (None, "not_built"),
            (_marker(slot=None), "not_built"),
            (_marker(slot="C"), "not_built"),
            (_marker(slot="A) MATCH (n) DETACH DELETE n //"), "not_built"),
            (_marker(generation="4"), "not_built"),
            # Review 2, L7: the generation is bounded.
            (_marker(generation=True), "not_built"),
            (_marker(generation=0), "not_built"),
            (_marker(generation=-1), "not_built"),
            (_marker(generation=2**53), "not_built"),
            (_marker(generation=4.0), "not_built"),
            (_marker(label="OTHER"), "label_mismatch"),
            (_marker(computed_at=(NOW - timedelta(hours=2)).isoformat()), "too_old"),
            (_marker(computed_at="yesterday"), "too_old"),
            (_marker(computed_at=None), "too_old"),
        ],
    )
    def test_unusable_marker_means_live(self, marker, reason) -> None:
        execute = FakeExecute(marker)
        reader = _reader(execute)
        assert reader.source(_q()).reason == reason
        reader.rows(_q(), 0, 10)
        # The live query ran, and no stored label reached a query text.
        assert execute.texts() == [row_page_query("INTERNAL")]
        assert all("Freshness" not in text for text in execute.texts())

    def test_a_generation_missing_from_its_slot_means_live(self) -> None:
        # Review 2, L7: never serve an empty report from a cleared slot.
        execute = FakeExecute(_marker(), present=False)
        reader = _reader(execute)
        source = reader.source(_q())
        assert source.reason == "empty" and source.computed_at == BUILT
        reader.rows(_q(), 0, 10)
        assert execute.texts() == [row_page_query("INTERNAL")]
        present = [(q, p) for q, p in execute.calls if q.endswith("RETURN 1 LIMIT 1")]
        assert present == [
            ("MATCH (n:FreshnessSlotA) WHERE n.gen = $gen RETURN 1 LIMIT 1", {"gen": 4})
        ]

    @pytest.mark.parametrize("value", [12345, ["x"], None])
    def test_too_old_reports_computed_at_only_as_a_string(self, value) -> None:
        # Review 2, L7: computed_at is graph data; the JSON schema says string.
        source = _reader(FakeExecute(_marker(computed_at=value))).source(_q())
        assert source.reason == "too_old" and source.computed_at is None

    @pytest.mark.parametrize(
        "totals",
        [
            ["x"] * 12,
            [True] * 12,
            [-1] * 12,
            [1.5] * 12,
            [float("nan")] * 12,
            [1] * 11,
            "1,2,3",
        ],
        ids=repr,
    )
    def test_unusable_stored_totals_are_recomputed(self, totals) -> None:
        # Review 2, L7: a non-numeric value in the marker gave a 500.
        execute = FakeExecute(_marker(totals_l=totals), rows=[TOTAL_ROW])
        result = _reader(execute).totals(_q())
        assert result["rows"] == 3
        assert "count(DISTINCT lib_key)" in execute.texts()[-1]

    def test_float_totals_from_sum_are_used(self) -> None:
        execute = FakeExecute(_marker(totals_l=[float(v) for v in TOTAL_ROW]))
        assert _reader(execute).totals(_q())["rows"] == 3
        assert execute.texts() == []

    def test_disabled_reads_no_marker(self) -> None:
        execute = FakeExecute(_marker())
        reader = _reader(execute, max_age=0)
        assert reader.source(_q()) == FreshnessSource("live", reason="disabled")
        assert not [q for q, _ in execute.calls if q == fr.META_QUERY]

    def test_unreadable_marker_means_live(self, caplog) -> None:
        def broken(query: str, params: dict[str, Any] | None = None) -> list[Any]:
            if query == fr.META_QUERY:
                raise RuntimeError("connection lost")
            return []

        reader = PrecomputedFreshnessReader(broken, "INTERNAL", 3600, now=lambda: NOW)
        assert reader.source(_q()).reason == "unreadable"
        assert "Could not read the freshness-rows marker" in caplog.text

    def test_marker_read_once_per_request(self) -> None:
        execute = FakeExecute(_marker())
        reader = _reader(execute)
        reader.rows(_q(), 0, 10)
        reader.totals(_q())
        reader.summary(_q(), 0, 10)
        assert [q for q, _ in execute.calls].count(fr.META_QUERY) == 1

    def test_marker_query_carries_the_request_cutoff(self) -> None:
        execute = FakeExecute(_marker())
        _reader(execute).source(_q(ttl_seconds=3600))
        params = execute.calls[0][1]
        assert params["stale_before"] == (NOW - timedelta(hours=3)).isoformat()
        assert params["key"] == fr.META_KEY


class TestTierChoice:
    def test_unfiltered_consistent_uses_stored_order(self) -> None:
        execute = FakeExecute(_marker())
        reader = _reader(execute)
        assert reader.source(_q()).stored_order is True
        reader.rows(_q(), 0, 10)
        assert "r.pos_l >= $offset" in execute.texts()[-1]
        assert "FreshnessRowAL" in execute.texts()[-1]
        assert reader.count_rows(_q()) == 3
        assert reader.totals(_q())["pairs"] == 2
        reader.summary(_q(), 0, 10)
        assert "FreshnessSummaryAL" in execute.texts()[-1]

    @pytest.mark.parametrize(
        "kwargs", [{"status": "behind"}, {"gap": "major"}, {"library_glob": "log4j*"}]
    )
    def test_filters_recompute_from_stored_rows(self, kwargs) -> None:
        execute = FakeExecute(_marker())
        reader = _reader(execute)
        q = _q(**kwargs)
        assert reader.source(q).stored_order is False
        reader.rows(q, 0, 10)
        assert execute.texts()[-1] == stored_row_page_query("FreshnessRowAL")
        reader.totals(q)
        assert "count(DISTINCT lib_key)" in execute.texts()[-1]

    def test_changed_staleness_recomputes(self) -> None:
        execute = FakeExecute(_marker(consistent=False))
        reader = _reader(execute)
        reader.rows(_q(), 0, 10)
        assert execute.texts()[-1] == stored_row_page_query("FreshnessRowAL")

    @pytest.mark.parametrize(
        "scope,app,label",
        [
            ("latest", True, "FreshnessRowBLA"),
            ("latest_minor", False, "FreshnessRowBM"),
            ("latest_minor", True, "FreshnessRowBMA"),
        ],
    )
    def test_variant_and_slot_pick_the_label(self, scope, app, label) -> None:
        execute = FakeExecute(_marker(slot="B", consistent=False))
        _reader(execute).rows(_q(version_scope=scope, application_only=app), 0, 10)
        assert f"MATCH (r:{label})" in execute.texts()[-1]
        assert execute.calls[-1][1]["gen"] == 4

    def test_missing_stored_totals_recompute(self) -> None:
        # The M totals are None in the fake marker.
        execute = FakeExecute(_marker(), rows=[TOTAL_ROW])
        totals = _reader(execute).totals(_q(version_scope="latest_minor"))
        assert totals["rows"] == 3
        assert "count(DISTINCT lib_key)" in execute.texts()[-1]

    def test_export_pages_follow_the_keyset(self) -> None:
        execute = FakeExecute(_marker(consistent=False))
        pages = list(_reader(execute).iter_row_pages(_q(), chunk=2))
        assert pages == []
        # The last call is the end-of-stream size check (review 2, M2), so
        # look at the keyset query before it.
        keyset = [p for q, p in execute.calls if not _bookkeeping(q)]
        assert keyset[-1]["after_c"] == -1

    @pytest.mark.parametrize(
        "method,kwargs",
        [
            ("iter_row_pages", {}),
            ("iter_summary_pages", {}),
            ("iter_summary_pages", {"status": "behind"}),
        ],
    )
    def test_an_export_that_lost_rows_raises(self, method, kwargs) -> None:
        # Review 2, M2: the end of a stream is checked against the
        # generation's size; a cleared slot fails the export.
        execute = FakeExecute(_marker(), count=0)
        with pytest.raises(FreshnessRowsChanged):
            list(getattr(_reader(execute), method)(_q(**kwargs), chunk=2))

    def test_an_export_checks_only_at_the_end(self) -> None:
        page = [_stored_row(1), _stored_row(2)]
        execute = FakeExecute(_marker(consistent=False), rows=page)
        reader = _reader(execute)
        pages = reader.iter_row_pages(_q(), chunk=2)
        next(pages)
        assert not [q for q, _ in execute.calls if q.endswith("RETURN count(n)")]

    def test_summary_export_uses_stored_summary(self) -> None:
        execute = FakeExecute(_marker())
        assert list(_reader(execute).iter_summary_pages(_q(), chunk=2)) == []
        assert "FreshnessSummaryAL" in execute.texts()[-1]
        assert "s.lib_key > $after_key" in execute.texts()[-1]


def test_stored_queries_share_the_live_status_fragments() -> None:
    # The live query and the stored-row reader use one status precedence
    # (design §15.6): the same CASE text over different variables.
    live = row_page_query("INTERNAL")
    stored = stored_row_page_query("FreshnessRowAL")
    assert (
        fr.reason_case("d.upstream_status", "d.upstream_checked_at", "d.upstream_relation") in live
    )
    assert fr.reason_case("r.up_status", "r.up_checked_at", "r.up_relation") in stored
    assert fr.STATUS_RANK_CYPHER in live and fr.STATUS_RANK_CYPHER in stored


class TestRoute:
    def test_json_names_the_source(self, client) -> None:
        service = _service()
        reader = service.dependency_freshness_report_reader.return_value
        reader.source.return_value = FreshnessSource(
            "precomputed", "2026-12-30T11:55:00+00:00", 7, None, True
        )
        with patch(PATCH, return_value=service):
            doc = json.loads(client.get("/reports/dependency-freshness?format=json").get_data())
        assert doc["precomputed"] == {
            "source": "precomputed",
            "computed_at": "2026-12-30T11:55:00+00:00",
            "generation": 7,
            "live_reason": None,
        }
        assert doc["totals"] == TOTALS

    def test_html_shows_when_rows_were_computed(self, client) -> None:
        service = _service()
        reader = service.dependency_freshness_report_reader.return_value
        reader.source.return_value = FreshnessSource("precomputed", "2026-12-30T11:55:00+00:00", 7)
        with patch(PATCH, return_value=service):
            html = client.get("/reports/dependency-freshness").data.decode()
        assert "Rows precomputed at 2026-12-30T11:55:00+00:00" in html

    def test_a_json_export_that_lost_rows_is_not_forged_complete(self, client) -> None:
        # Review 2, M2: the streaming layer's terminal error object (SEC-007).
        service = _service()
        reader = service.dependency_freshness_report_reader.return_value

        def lost(q, chunk=5000):
            # One page streamed, then the slot was cleared under the export.
            yield [_row()]
            raise FreshnessRowsChanged("precomputed rows changed during the export")

        reader.iter_row_pages.side_effect = lost
        with patch(PATCH, return_value=service):
            body = client.get("/reports/dependency-freshness?format=json").get_data().decode()
        with pytest.raises(json.JSONDecodeError):
            json.loads(body)
        assert "Export failed before completion" in body
        assert "precomputed rows changed" not in body

    def test_an_excel_export_that_lost_rows_is_a_500(self, app, client) -> None:
        app.config["PROPAGATE_EXCEPTIONS"] = False
        service = _service()
        reader = service.dependency_freshness_report_reader.return_value
        reader.iter_row_pages.side_effect = FreshnessRowsChanged("rows changed mid-export")
        with patch(PATCH, return_value=service):
            resp = client.get("/reports/dependency-freshness?format=excel")
        assert resp.status_code == 500
        assert "rows changed mid-export" not in resp.get_data(as_text=True)

    def test_html_says_when_rows_are_live(self, client) -> None:
        with patch(PATCH, return_value=_service()):
            html = client.get("/reports/dependency-freshness").data.decode()
        assert "Rows computed live for this request" in html
        assert "have not been built yet" in html
