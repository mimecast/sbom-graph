"""FalkorDB result-set cap: the API's backstop and paged traversals (threat model D4).

FalkorDB cuts a result at ``RESULTSET_SIZE`` rows without an error. Audit
2026-12-30: ``execute_query`` handed such results back as if complete, the
dependants walk read each batch with ``LIMIT 5000`` and no order (so a batch
with more edges lost an arbitrary subset, in every deployment), and streamed
JSON exports could answer 200 with a cut body. Real-FalkorDB counterparts of
these tests are in ``tests/test_query_limits_integration.py``.
Design: ``docs/design/falkordb-query-limits.md``.
"""

from __future__ import annotations

import json
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from sbom_graph_model.result_cap import DEFAULT_RESULT_CAP, PAGE_ROWS, ResultCapReached

from sbom_graph_api.config import FalkorDBConfig
from sbom_graph_api.services.falkordb_service import FalkorDBService


def _config(cap: int = DEFAULT_RESULT_CAP) -> FalkorDBConfig:
    return FalkorDBConfig(
        host="h",
        port=1,
        password=None,
        graph_name="g",
        socket_timeout=1.0,
        socket_connect_timeout=1.0,
        internal_label="INTERNAL",
        ssl=False,
        ssl_ca_certs=None,
        resultset_cap=cap,
    )


def _service_with_rows(rows: int, cap: int = DEFAULT_RESULT_CAP) -> FalkorDBService:
    service = FalkorDBService(_config(cap))
    graph = MagicMock()
    graph.ro_query.return_value = SimpleNamespace(result_set=[[i] for i in range(rows)])
    graph.query.return_value = SimpleNamespace(result_set=[[i] for i in range(rows)])
    service._db = MagicMock(select_graph=MagicMock(return_value=graph))  # noqa: SLF001
    return service


class TestExecuteQueryBackstop:
    def test_raises_at_the_cap(self):
        with pytest.raises(ResultCapReached):
            _service_with_rows(DEFAULT_RESULT_CAP).execute_query("MATCH (n) RETURN n")

    def test_below_the_cap(self):
        rows = _service_with_rows(DEFAULT_RESULT_CAP - 1).execute_query("MATCH (n) RETURN n")
        assert len(rows) == DEFAULT_RESULT_CAP - 1

    def test_configured_cap_and_opt_out(self):
        service = _service_with_rows(30, cap=30)
        with pytest.raises(ResultCapReached):
            service.execute_query("MATCH (n) RETURN n")
        assert len(service.execute_query("MATCH (n) RETURN n LIMIT 30", check_cap=False)) == 30

    def test_write_results_are_checked_too(self):
        with pytest.raises(ResultCapReached):
            _service_with_rows(30, cap=30).execute_write("MATCH (n) SET n.x = 1 RETURN n")

    def test_config_reads_the_env(self, monkeypatch):
        monkeypatch.setenv("FALKORDB_RESULTSET_CAP", "25000")
        assert FalkorDBConfig.from_env().resultset_cap == 25000
        monkeypatch.delenv("FALKORDB_RESULTSET_CAP")
        assert FalkorDBConfig.from_env().resultset_cap == DEFAULT_RESULT_CAP


class TestRouteTurnsTheCapIntoA500:
    def test_fixed_message_and_request_id(self, app, client):
        app.config["PROPAGATE_EXCEPTIONS"] = False
        service = MagicMock()
        service.compute_blast_radius.side_effect = ResultCapReached(
            "query result reached the result-set cap (10000 rows)"
        )
        with patch("sbom_graph_api.routes.api_v1.get_falkordb_service", return_value=service):
            response = client.get(
                "/api/v1/blast-radius/pkg:npm/a@1.0.0", headers={"Accept": "application/json"}
            )
        assert response.status_code == 500
        body = response.get_json()
        assert body == {"error": "Internal server error", "request_id": body["request_id"]}
        assert body["request_id"] == response.headers["X-Request-ID"]
        assert "result-set cap" not in response.get_data(as_text=True)


class TestStreamedJsonOnError:
    """A streamed export never answers 200 with a body that looks complete.

    An error before the first row fails the request before the first byte
    (a clean 500). An error after it can no longer change the status, so the
    stream ends with a terminal error object after the unclosed document:
    the body is not valid JSON (TA-014) and says why, with the request ID.
    """

    def test_error_before_the_first_row_raises_before_the_response(self, app):
        from sbom_graph_api.exports.streaming import stream_json_response

        def rows():
            raise ResultCapReached("cap")
            yield {}  # pragma: no cover

        with app.test_request_context(), pytest.raises(ResultCapReached):
            stream_json_response({"report_type": "t"}, rows(), "t.json")

    def test_error_before_the_first_row_is_a_500_from_a_route(self, app, client):
        from sbom_graph_api.exports.streaming import stream_json_response

        app.config["PROPAGATE_EXCEPTIONS"] = False

        def rows():
            raise ResultCapReached("cap")
            yield {}  # pragma: no cover

        @app.get("/_export")
        def _export():
            return stream_json_response({"report_type": "t"}, rows(), "t.json")

        response = client.get("/_export", headers={"Accept": "application/json"})
        assert response.status_code == 500
        assert response.get_json()["error"] == "Internal server error"

    def test_mid_stream_error_ends_with_a_terminal_error_object(self, app):
        from sbom_graph_api.exports.streaming import stream_json_response

        def rows():
            yield {"i": 0}
            yield {"i": 1}
            raise ResultCapReached("password=hunter2 detail")

        with app.test_request_context(headers={"X-Request-ID": "req-0001"}):
            from sbom_graph_api.logging_setup import assign_request_id

            assign_request_id()
            resp = stream_json_response({"report_type": "t"}, rows(), "t.json", stats={"T": 1})
            body = b"".join(resp.response).decode()
        with pytest.raises(json.JSONDecodeError):
            json.loads(body)
        tail = json.loads(body[body.rindex("\n") + 1 :])
        assert tail == {"error": "Export failed before completion", "request_id": "req-0001"}
        assert '"T": 1' not in body
        assert "hunter2" not in body

    def test_rows_still_stream_in_order(self, app):
        from sbom_graph_api.exports.streaming import stream_json_response

        with app.test_request_context():
            resp = stream_json_response({"a": 1}, iter([{"i": 0}, {"i": 1}]), "t.json")
            assert json.loads(b"".join(resp.response)) == {"a": 1, "data": [{"i": 0}, {"i": 1}]}
        with app.test_request_context():
            resp = stream_json_response({"a": 1}, iter([]), "t.json")
            assert json.loads(b"".join(resp.response)) == {"a": 1, "data": []}


class TestValidateLimitBelowTheCap:
    def test_max_and_default_are_below_the_cap(self):
        from sbom_graph_api.utils.validation import MAX_LIMIT, validate_limit

        assert MAX_LIMIT < DEFAULT_RESULT_CAP
        assert validate_limit(None) < DEFAULT_RESULT_CAP
        assert validate_limit(DEFAULT_RESULT_CAP) < DEFAULT_RESULT_CAP
        assert validate_limit(MAX_LIMIT) == MAX_LIMIT


# ---------------------------------------------------------------------------
# The dependants walk (H2) against a fake graph that honours $after / LIMIT.
# ---------------------------------------------------------------------------


def _node(name: str, nid: int) -> SimpleNamespace:
    return SimpleNamespace(
        id=nid, labels=["Version"], properties={"project_name": name, "name": "1.0"}
    )


class _EdgeGraph:
    """Answers the dependants/dependencies batch queries from an edge list.

    Rows are ``(src, tgt, rel_type, rid)`` ordered by edge id, honouring
    ``$after`` and ``$query_limit``; any result over ``cap`` rows is cut,
    as FalkorDB does.
    """

    def __init__(self, edges: list[tuple[str, str]], cap: int = DEFAULT_RESULT_CAP):
        names = sorted({n for e in edges for n in e})
        self.nodes = {n: _node(n, i) for i, n in enumerate(names)}
        self.edges = [(i, self.nodes[s], self.nodes[t]) for i, (s, t) in enumerate(edges)]
        self.cap = cap
        self.limits: list[int] = []
        self.fail_after: int | None = None
        self.error: Exception = ResultCapReached("cap")

    def execute_query(self, query, params=None, **_kw):
        params = params or {}
        if "LIMIT 1" in query and "$query_limit" not in query:
            return []  # find_version
        if self.fail_after is not None and params.get("after", -1) >= self.fail_after:
            raise self.error
        names = {v for k, v in params.items() if k.startswith(("tgt_proj_", "proj_"))}
        reverse = "$query_limit" in query and "tgt_proj_0" in params
        rows = []
        for rid, src, tgt in self.edges:
            node = tgt if reverse else src
            if node.properties["project_name"] in names and rid > params.get("after", -1):
                rows.append([src, tgt, "DEPENDENCY_VERSION", rid])
        limit = params.get("query_limit")
        if limit is not None:
            self.limits.append(limit)
            rows = rows[:limit]
        return rows[: self.cap]


def _walk_service(graph: _EdgeGraph) -> FalkorDBService:
    service = FalkorDBService(_config())
    service.execute_query = graph.execute_query  # type: ignore[method-assign]
    return service


class TestDependantsWalkPages:
    def test_a_batch_with_more_than_a_page_of_edges_loses_nothing(self):
        graph = _EdgeGraph([(f"app-{i}", "lib") for i in range(PAGE_ROWS * 2 + 7)])
        nodes, edges, truncated = _walk_service(graph).walk_transitive_dependants(
            "lib", "1.0", skip_scan_filter=True
        )
        assert len(edges) == PAGE_ROWS * 2 + 7
        assert len(nodes) == PAGE_ROWS * 2 + 8
        assert truncated is False
        assert max(graph.limits) <= PAGE_ROWS

    def test_a_failed_page_fails_the_walk(self):
        """A page that fails must not leave a silent hole (review finding M2:
        the old code skipped failed batches, and redis errors are not the
        builtin TimeoutError/ConnectionError it caught)."""
        from redis.exceptions import ResponseError

        graph = _EdgeGraph([(f"app-{i}", "lib") for i in range(PAGE_ROWS + 1)])
        graph.fail_after = 0  # the second page fails
        graph.error = ResponseError("Query timed out")
        with pytest.raises(ResponseError):
            _walk_service(graph).walk_transitive_dependants("lib", "1.0", skip_scan_filter=True)

    def test_walk_is_fast(self):
        """Loose upper bound: 20,000 edges of paging overhead well under 5 s."""
        graph = _EdgeGraph([(f"app-{i}", "lib") for i in range(20_000)], cap=50_000)
        start = time.perf_counter()
        _walk_service(graph).walk_transitive_dependants("lib", "1.0", skip_scan_filter=True)
        assert time.perf_counter() - start < 5.0


class TestDependenciesWalkPages:
    def test_a_batch_with_more_than_a_page_of_edges_loses_nothing(self):
        graph = _EdgeGraph([("app", f"dep-{i}") for i in range(PAGE_ROWS * 2 + 3)])
        nodes, edges, truncated = _walk_service(graph).walk_transitive_dependencies("app", "1.0")
        assert len(edges) == PAGE_ROWS * 2 + 3
        assert truncated is False
        assert max(graph.limits) <= PAGE_ROWS

    def test_a_failed_page_fails_the_walk(self):
        graph = _EdgeGraph([("app", f"dep-{i}") for i in range(PAGE_ROWS + 1)])
        graph.fail_after = 0
        with pytest.raises(ResultCapReached):
            _walk_service(graph).walk_transitive_dependencies("app", "1.0")


class TestVexBadgeUsesTheLatestStatement:
    """get_vex_statuses_for_versions picked the OLDEST statement of the worst
    defect although its comment says "recent first" (found while fixing M9):
    a later ``fixed`` statement was shown as the older ``affected``."""

    def test_latest_statement_wins(self):
        service = FalkorDBService(_config())
        rows = [
            [
                "pkg:npm/a@1",
                [
                    ["HIGH", "affected", "2026-01-01T00:00:00Z"],
                    ["HIGH", "fixed", "2026-06-01T00:00:00Z"],
                    ["LOW", "not_affected", "2026-07-01T00:00:00Z"],
                ],
            ]
        ]
        with patch.object(service, "execute_query", return_value=rows):
            assert service.get_vex_statuses_for_versions(["pkg:npm/a@1"]) == {
                "pkg:npm/a@1": "fixed"
            }

    def test_a_dated_statement_beats_an_undated_one(self):
        service = FalkorDBService(_config())
        rows = [["p", [["HIGH", "affected", None], ["HIGH", "fixed", "2026-06-01"]]]]
        with patch.object(service, "execute_query", return_value=rows):
            assert service.get_vex_statuses_for_versions(["p"]) == {"p": "fixed"}


class TestPerSeedReach:
    """Bitset reach used by get_source_repo_impact (review finding L8)."""

    reach = staticmethod(FalkorDBService._per_seed_reach)  # noqa: SLF001

    def test_diamond_counts_once(self):
        # 0 <- a, 0 <- b, a <- c, b <- c
        deps = {0: [1, 2], 1: [3], 2: [3]}
        assert self.reach([0], deps, 5) == {1: 1, 2: 1, 3: 1}

    def test_cycle_terminates(self):
        deps = {0: [1], 1: [2], 2: [1]}
        assert self.reach([0], deps, 50) == {1: 1, 2: 1}

    def test_overlapping_seeds_set_both_bits(self):
        deps = {0: [9], 1: [9], 9: [10]}
        assert self.reach([0, 1], deps, 5) == {9: 3, 10: 3}

    def test_depth_limit(self):
        deps = {0: [1], 1: [2], 2: [3]}
        assert self.reach([0], deps, 2) == {1: 1, 2: 1}

    def test_seed_reached_by_another_seed(self):
        deps = {0: [1]}
        assert self.reach([0, 1], deps, 5) == {1: 1}
