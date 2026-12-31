"""Route and unit tests for /reports/dependency-freshness (design §4.5, §6, §7 items 7-8).

The service is mocked here; the queries run on a real FalkorDB in
tests/test_dependency_freshness_integration.py.
"""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

import pytest
from jsonschema import Draft7Validator
from openpyxl import load_workbook

from sbom_graph_api.schemas.definitions import (
    DEPENDENCY_FRESHNESS_SCHEMA,
    DEPENDENCY_FRESHNESS_V2_SCHEMA,
    SCHEMA_INDEX,
)
from sbom_graph_api.services.dependency_freshness import (
    FreshnessQuery,
    FreshnessSource,
    days_behind,
    map_row,
    split_glob,
)
from sbom_graph_api.utils.validation import validate_choice, validate_library_glob

PATCH = "sbom_graph_api.routes.reports.dependencies.get_falkordb_service"
NOW = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)


def _row(**over) -> dict:
    row = {
        "consumer_id": 1,
        "library_id": 2,
        "consumer_group": "com.acme",
        "consumer_name": "app-a",
        "consumer_version": "2.0.0",
        "consumer_purl": "pkg:maven/com.acme/app-a@2.0.0",
        "library_group": "org.apache.logging.log4j",
        "library_name": "log4j-core",
        "library_version": "2.17.0",
        "library_purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0",
        "library_key": "MAVEN:org.apache.logging.log4j:log4j-core",
        "library_internal": False,
        "upstream_key": "MAVEN:org.apache.logging.log4j:log4j-core",
        "upstream_latest_version": "2.24.0",
        "upstream_latest_published_at": None,
        "status": "behind",
        "unknown_reason": None,
        "upstream_relation": "behind",
        "gap": "minor",
        "releases_behind": 12,
        "days_behind": 1000,
        "outdated_since": "2022-01-10T00:00:00Z",
        "variant": False,
        "version_deprecated": False,
        "package_deprecated": False,
        "upstream_source": "deps.dev",
        "upstream_checked_at": "2026-12-30T11:00:00+00:00",
        "upstream_status": "ok",
        "order_approximate": False,
        "multiple_versions": True,
        "direct_approximate": False,
    }
    row.update(over)
    return row


def _summary(**over) -> dict:
    row = {
        "library_key": "MAVEN:org.apache.logging.log4j:log4j-core",
        "library_group": "org.apache.logging.log4j",
        "library_name": "log4j-core",
        "library_internal": False,
        "upstream_latest_version": "2.24.0",
        "upstream_source": "deps.dev",
        "consumers": 3,
        "behind": 2,
        "on_latest": 1,
        "behind_major": 0,
        "behind_minor": 2,
        "behind_patch": 0,
        "behind_other": 0,
        "ahead": 0,
        "deprecated": 0,
        "unknown": 0,
    }
    row.update(over)
    return row


TOTALS = {
    "rows": 1,
    "pairs": 1,
    "consumers": 1,
    "libraries": 1,
    "on_latest": 0,
    "behind_major": 0,
    "behind_minor": 1,
    "behind_patch": 0,
    "behind_other": 0,
    "ahead": 0,
    "deprecated": 0,
    "unknown": 0,
}


def _service(rows=None, summary=None, totals=None) -> MagicMock:
    rows = [_row()] if rows is None else rows
    summary = [_summary()] if summary is None else summary
    service = MagicMock()
    # Requirement moved (design §15, 2026-12-30): the route reads through
    # dependency_freshness_report_reader(), which serves precomputed rows when
    # they exist and the live reader otherwise. Both names give the same mock
    # here so the route assertions below are unchanged.
    reader = service.dependency_freshness_reader.return_value
    service.dependency_freshness_report_reader.return_value = reader
    reader.source.return_value = FreshnessSource("live", reason="not_built")
    reader.rows.return_value = rows
    reader.summary.return_value = summary
    reader.totals.return_value = dict(TOTALS if totals is None else totals)
    reader.iter_row_pages.side_effect = lambda q, chunk=5000: iter([rows] if rows else [])
    reader.iter_summary_pages.side_effect = lambda q, chunk=5000: iter([summary] if summary else [])
    return service


def _query(reader: MagicMock, method: str = "rows") -> FreshnessQuery:
    return getattr(reader, method).call_args.args[0]


# ---------------------------------------------------------------------------
# Unit: glob, days behind, row mapping, validation
# ---------------------------------------------------------------------------


class TestHelpers:
    def test_split_glob(self) -> None:
        assert split_glob(None) == ("", [], "", False)
        assert split_glob("log4j") == ("log4j", [], "", False)
        assert split_glob("log4j*") == ("log4j", [], "", True)
        assert split_glob("*a**b*c") == ("", ["a", "b"], "c", True)

    def test_days_behind_is_never_negative(self) -> None:
        assert days_behind("2026-12-20T12:00:00Z", NOW) == 10
        assert days_behind("2027-06-01T00:00:00+00:00", NOW) == 0
        assert days_behind("2026-12-29T12:00:00", NOW) == 1  # naive is UTC
        assert days_behind("not a date", NOW) is None
        assert days_behind(17, NOW) is None

    def test_stale_before_is_three_ttls(self) -> None:
        q = FreshnessQuery(version_scope="latest", ttl_seconds=3600, now=NOW)
        assert q.stale_before() == "2026-12-30T09:00:00+00:00"

    def _projected(self, **over) -> list:
        values = {
            "cid": 1,
            "lid": 2,
            "cg": "g",
            "cn": "app",
            "cv": "1",
            "cp": "p",
            "lg": "g",
            "ln": "lib",
            "lv": "1.0",
            "lp": "p",
            "key": "K",
            "internal": False,
            "latest": "99.0.0",
            "status": "unknown",
            "reason": "not_listed",
            "relation": "not_listed",
            "gap": None,
            "rb": None,
            "since": None,
            "variant": None,
            "dep": None,
            "pdep": None,
            "source": "deps.dev",
            "checked": "2026",
            "ustatus": "ok",
            "approx": None,
            "ukey": "K",
            "mv": False,
            "da": True,
            "published": "2026-01-01",
        }
        values.update(over)
        return list(values.values())

    def test_not_listed_row_never_carries_an_upstream_version(self) -> None:
        row = map_row(self._projected(), NOW)
        assert row["upstream_latest_version"] is None
        assert row["upstream_latest_published_at"] is None
        assert "99.0.0" not in json.dumps(row)

    def test_only_a_stored_true_is_true(self) -> None:
        row = map_row(self._projected(variant="true", dep=1, mv=True), NOW)
        assert row["variant"] is False and row["version_deprecated"] is False
        assert row["multiple_versions"] is True

    def test_behind_fields_only_when_behind(self) -> None:
        row = map_row(
            self._projected(
                status="behind",
                reason=None,
                relation="behind",
                gap="major",
                rb=4,
                since="2026-12-20T12:00:00Z",
                latest="2.0",
            ),
            NOW,
        )
        assert (row["gap"], row["releases_behind"], row["days_behind"]) == ("major", 4, 10)
        unknown = map_row(
            self._projected(status="unknown", reason="stale", relation="behind", gap="major", rb=4),
            NOW,
        )
        assert unknown["gap"] == "unknown" and unknown["releases_behind"] is None

    def test_validate_choice(self) -> None:
        allowed = frozenset({"any", "application"})
        assert validate_choice(None, allowed, "any") == "any"
        assert validate_choice("  ", allowed, "any") == "any"
        assert validate_choice("Application", allowed, "any") == "application"
        assert validate_choice("library", allowed, "any") is None

    @pytest.mark.parametrize("value", ["log4j*", "@babel/core", "org.apache:x", "a*b*c"])
    def test_library_glob_accepts(self, value: str) -> None:
        assert validate_library_glob(value) == value.lower()

    @pytest.mark.parametrize(
        "value", ["a b", "x'y", "a" * 201, "(a)", "a\\b", "*" * 12, "a\u202eb", ""]
    )
    def test_library_glob_refuses(self, value: str) -> None:
        assert validate_library_glob(value) is None


# ---------------------------------------------------------------------------
# Routes: latest scopes
# ---------------------------------------------------------------------------


class TestLatestScopes:
    def test_default_is_latest_any_consumer(self, client) -> None:
        service = _service()
        with patch(PATCH, return_value=service):
            resp = client.get("/reports/dependency-freshness")
        assert resp.status_code == 200
        q = _query(service.dependency_freshness_reader.return_value)
        assert q.version_scope == "latest" and q.application_only is False
        html = resp.data.decode()
        assert "log4j-core" in html and "app-a" in html
        assert "deps.dev reports" in html
        assert "Summary by library" in html

    def test_parameters_reach_the_query(self, client) -> None:
        service = _service()
        with patch(PATCH, return_value=service):
            resp = client.get(
                "/reports/dependency-freshness?scope=latest_minor&consumer_type=application"
                "&library=Log4j*&status=behind&gap=minor&page=2&page_size=25&summary_page=3"
            )
        assert resp.status_code == 200
        reader = service.dependency_freshness_reader.return_value
        q = _query(reader)
        assert (q.version_scope, q.application_only, q.library_glob, q.status, q.gap) == (
            "latest_minor",
            True,
            "log4j*",
            "behind",
            "minor",
        )
        assert reader.rows.call_args.args[1:] == (25, 25)
        assert reader.summary.call_args.args[1:] == (50, 25)

    def test_ttl_comes_from_config(self, client, monkeypatch) -> None:
        monkeypatch.setenv("UPSTREAM_LATEST_TTL", "7200")
        service = _service()
        with patch(PATCH, return_value=service):
            client.get("/reports/dependency-freshness?format=json").get_data()
        assert (
            _query(service.dependency_freshness_reader.return_value, "iter_row_pages").ttl_seconds
            == 7200
        )

    def test_invalid_ttl_falls_back_to_the_default(self, client, monkeypatch) -> None:
        # Same rule as the enrichment worker's Settings.from_env.
        monkeypatch.setenv("UPSTREAM_LATEST_TTL", "a day")
        service = _service()
        with patch(PATCH, return_value=service):
            client.get("/reports/dependency-freshness?format=json").get_data()
        reader = service.dependency_freshness_reader.return_value
        assert _query(reader, "iter_row_pages").ttl_seconds == 86400

    @pytest.mark.parametrize(
        "query",
        [
            "scope=newest",
            "consumer_type=library",
            "status=stale",
            "gap=huge",
            "library=a%20b",
            "library=x'%20OR%201=1",
        ],
    )
    def test_invalid_values_get_a_fixed_400(self, client, query: str) -> None:
        service = _service()
        with patch(PATCH, return_value=service):
            resp = client.get(f"/reports/dependency-freshness?{query}")
        assert resp.status_code == 400
        body = resp.get_json()
        assert body["error"].startswith("Invalid ")
        value = query.split("=", 1)[1]
        assert value not in body["error"]  # no request data echoed
        assert "request_id" in body
        service.dependency_freshness_reader.assert_not_called()
        service.dependency_freshness_report_reader.assert_not_called()

    def test_not_listed_upstream_version_hidden_in_html(self, client) -> None:
        # Even if a not-listed row carried a version (none is stored), the
        # page must not show it as an upgrade target (design §4.5, §6).
        row = _row(
            status="unknown",
            unknown_reason="not_listed",
            upstream_relation="not_listed",
            upstream_latest_version="99.0.0",
        )
        # The summary's own rule (a listed representative only) is tested on
        # a real graph in test_dependency_freshness_integration.py.
        with patch(PATCH, return_value=_service(rows=[row])):
            html = client.get("/reports/dependency-freshness").data.decode()
        assert "99.0.0" not in html
        assert "not listed upstream" in html

    def test_not_listed_hidden_in_json_and_excel(self, client) -> None:
        row = _row(
            status="unknown",
            unknown_reason="not_listed",
            upstream_relation="not_listed",
            upstream_latest_version="99.0.0",
        )
        with patch(PATCH, return_value=_service(rows=[row])):
            body = client.get("/reports/dependency-freshness?format=json").get_data()
            xlsx = client.get("/reports/dependency-freshness?format=excel").get_data()
        assert b"99.0.0" not in body
        wb = load_workbook(io.BytesIO(xlsx))
        cells = [c for ws in wb.worksheets for r in ws.iter_rows(values_only=True) for c in r]
        assert "99.0.0" not in cells

    def test_html_is_escaped_and_has_no_upstream_links(self, client) -> None:
        row = _row(
            library_name="<script>alert(1)</script>",
            upstream_latest_version='"><img src=x onerror=alert(1)>',
        )
        with patch(PATCH, return_value=_service(rows=[row])):
            html = client.get("/reports/dependency-freshness").data.decode()
        assert "<script>alert(1)</script>" not in html
        assert "<img src=x" not in html
        assert "&lt;script&gt;" in html
        assert "deps.dev/" not in html and 'href="http' not in html

    def test_json_v2_contract(self, client) -> None:
        with patch(PATCH, return_value=_service()):
            resp = client.get("/reports/dependency-freshness?format=json&library=log4j*")
        assert resp.status_code == 200
        doc = json.loads(resp.get_data())
        assert doc["report_type"] == "dependency-freshness-v2"
        assert doc["scope"] == "latest" and doc["consumer_type"] == "any"
        assert doc["filters"]["library"] == "log4j*"
        assert doc["totals"]["libraries"] == 1
        assert doc["summary"][0]["library_key"].startswith("MAVEN:")
        assert "not furthest-behind" in doc["row_order"]
        Draft7Validator(DEPENDENCY_FRESHNESS_V2_SCHEMA).validate(doc)

    def test_exports_use_the_keyset_iterator(self, client) -> None:
        service = _service()
        reader = service.dependency_freshness_reader.return_value
        with patch(PATCH, return_value=service):
            client.get("/reports/dependency-freshness?format=json").get_data()
            client.get("/reports/dependency-freshness?format=excel").get_data()
        assert reader.iter_row_pages.call_count == 2
        assert reader.iter_summary_pages.call_count == 2
        reader.rows.assert_not_called()  # no offset paging for exports
        reader.summary.assert_not_called()

    def test_exports_carry_every_row(self, client) -> None:
        pages = [[_row(consumer_id=i, library_id=j) for j in range(3)] for i in range(4)]
        service = _service()
        reader = service.dependency_freshness_reader.return_value
        reader.iter_row_pages.side_effect = lambda q, chunk=5000: iter(pages)
        with patch(PATCH, return_value=service):
            doc = json.loads(client.get("/reports/dependency-freshness?format=json").get_data())
            xlsx = client.get("/reports/dependency-freshness?format=excel").get_data()
        assert len(doc["data"]) == 12
        wb = load_workbook(io.BytesIO(xlsx))
        assert wb.worksheets[0].max_row == 13  # header + 12 rows
        titles = wb.sheetnames
        assert "Library summary" in titles
        summary_ws = wb["Library summary"]
        assert summary_ws.max_row == 2

    def test_excel_formula_from_upstream_is_text(self, client) -> None:
        evil = '=HYPERLINK("https://evil.example","x")'
        with patch(
            PATCH,
            return_value=_service(
                rows=[_row(upstream_latest_version=evil)],
                summary=[_summary(upstream_latest_version=evil)],
            ),
        ):
            xlsx = client.get("/reports/dependency-freshness?format=excel").get_data()
        wb = load_workbook(io.BytesIO(xlsx))
        found = [
            cell for ws in wb.worksheets for r in ws.iter_rows() for cell in r if cell.value == evil
        ]
        assert len(found) == 2 and all(cell.data_type == "s" for cell in found)

    def test_empty(self, client) -> None:
        with patch(
            PATCH, return_value=_service(rows=[], summary=[], totals=dict.fromkeys(TOTALS, 0))
        ):
            resp = client.get("/reports/dependency-freshness")
        assert resp.status_code == 200
        assert b"No data found" in resp.data

    def test_summary_pager_keeps_row_page(self, client) -> None:
        totals = dict(TOTALS, libraries=300, rows=500)
        with patch(PATCH, return_value=_service(totals=totals)):
            html = client.get(
                "/reports/dependency-freshness?page=2&page_size=25&summary_page=1"
            ).data.decode()
        assert "summary_page=2" in html
        assert "page=2" in html


# ---------------------------------------------------------------------------
# Routes: scope=all
# ---------------------------------------------------------------------------


def _all_row() -> dict:
    return {
        "project_group": "com.x",
        "target_project": "utils",
        "latest": "2.0.0",
        "prev": "1.0.0",
        "consumers": 4,
        "on_latest": 1,
        "on_latest_or_prev": 3,
        "stale": 1,
        "pct_stale": 25.0,
    }


class TestScopeAll:
    def _service(self) -> MagicMock:
        service = MagicMock()
        service.get_dependency_freshness.return_value = [_all_row()]
        service.count_dependency_freshness.return_value = 1
        return service

    def test_keeps_v1_contract_with_group(self, client) -> None:
        with patch(PATCH, return_value=self._service()):
            doc = json.loads(
                client.get("/reports/dependency-freshness?scope=all&format=json").get_data()
            )
        assert doc["report_type"] == "dependency-freshness"
        assert doc["data"][0]["project_group"] == "com.x"
        Draft7Validator(DEPENDENCY_FRESHNESS_SCHEMA).validate(doc)

    def test_internal_only_default_false_and_meaning(self, client) -> None:
        service = self._service()
        with patch(PATCH, return_value=service):
            client.get("/reports/dependency-freshness?scope=all")
            assert service.get_dependency_freshness.call_args.kwargs["internal_only"] is False
            client.get("/reports/dependency-freshness?scope=all&internal_only=true")
            assert service.get_dependency_freshness.call_args.kwargs["internal_only"] is True

    def test_invalid_internal_only(self, client) -> None:
        with patch(PATCH, return_value=self._service()):
            resp = client.get("/reports/dependency-freshness?scope=all&internal_only=maybe")
        assert resp.status_code == 400

    def test_html_shows_group(self, client) -> None:
        with patch(PATCH, return_value=self._service()):
            html = client.get("/reports/dependency-freshness?scope=all").data.decode()
        assert "com.x" in html and "% Stale" in html

    def test_count_is_not_the_report(self, client) -> None:
        service = self._service()
        with patch(PATCH, return_value=service):
            client.get("/reports/dependency-freshness?scope=all")
        service.count_dependency_freshness.assert_called_once()
        assert service.get_dependency_freshness.call_count == 1


def test_v2_schema_registered() -> None:
    entry = SCHEMA_INDEX["dependency-freshness-v2"]
    assert entry["schema"]["$id"] == "/schemas/dependency-freshness-v2"
    Draft7Validator.check_schema(entry["schema"])


def test_count_does_not_recompute_the_report() -> None:
    """count_dependency_freshness is one Cypher count, not a full report run."""
    from sbom_graph_api.config import FalkorDBConfig
    from sbom_graph_api.services.falkordb_service import FalkorDBService

    db_service = FalkorDBService(
        config=FalkorDBConfig(
            host="test",
            port=6379,
            password="",
            graph_name="test",
            socket_timeout=30.0,
            socket_connect_timeout=10.0,
            internal_label="INTERNAL",
            ssl=False,
            ssl_ca_certs=None,
        )
    )
    with (
        patch.object(db_service, "execute_query", return_value=[[7]]) as q,
        patch.object(db_service, "get_dependency_freshness") as get,
    ):
        assert db_service.count_dependency_freshness() == 7
    get.assert_not_called()
    assert q.call_count == 1
    assert ":DEPENDENCY_VERSION]" in q.call_args.args[0]


class TestExtraArrays:
    """stream_json_response(extra_arrays=...) used for the summary (design §4.5)."""

    @staticmethod
    def _body(resp) -> str:
        return b"".join(resp.response).decode()

    def test_extra_array_follows_data(self, app) -> None:
        from sbom_graph_api.exports.streaming import stream_json_response

        with app.test_request_context():
            resp = stream_json_response(
                {"report_type": "t"},
                iter([{"a": 1}, {"a": 2}]),
                "t.json",
                stats={"rows": 2},
                extra_arrays=[
                    ("summary", iter([{"s": 1}, {"s": 2}, {"s": 3}])),
                    ("empty", iter([])),
                ],
            )
            doc = json.loads(self._body(resp))
        assert doc["data"] == [{"a": 1}, {"a": 2}]
        assert doc["summary"] == [{"s": 1}, {"s": 2}, {"s": 3}]
        assert doc["empty"] == [] and doc["stats"] == {"rows": 2}

    def test_error_in_extra_array_is_not_forged_complete(self, app) -> None:
        from sbom_graph_api.exports.streaming import stream_json_response

        def boom():
            yield {"s": 1}
            raise RuntimeError("summary query failed")

        with app.test_request_context():
            resp = stream_json_response(
                {"report_type": "t"},
                iter([{"a": 1}]),
                "t.json",
                stats={"rows": 1},
                extra_arrays=[("summary", boom())],
            )
            body = self._body(resp)
        with pytest.raises(json.JSONDecodeError):
            json.loads(body)
        assert "Export failed before completion" in body
        assert "summary query failed" not in body

    def test_other_reports_keep_their_shape(self, app) -> None:
        from sbom_graph_api.exports.streaming import stream_json_response

        with app.test_request_context():
            doc = json.loads(
                self._body(stream_json_response({"report_type": "t"}, iter([{"a": 1}]), "t.json"))
            )
        assert set(doc) == {"report_type", "data"}
