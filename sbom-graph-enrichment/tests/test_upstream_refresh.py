"""``refresh_upstream_latest``: enable rule, lock, budgets, wiring, T8.

Design: docs/design/dependency-freshness-upstream.md §4.3, §5, §6, §7 items
5 and 8. Graph semantics (selection, TTL, internal twins, writes) are tested
against a real FalkorDB in ``test_upstream_refresh_falkordb.py``; here the
graph is a fake that answers each query constant with canned rows, so the
control flow runs without a database.
"""

from __future__ import annotations

import ast
import inspect
import json
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest

from sbom_graph_enrichment import tasks
from sbom_graph_enrichment.celery_app import app
from sbom_graph_enrichment.ingest_app import INGEST_TASK_NAMES
from sbom_graph_enrichment.upstream import refresh
from sbom_graph_enrichment.upstream.fields import FIELDS
from sbom_graph_enrichment.upstream.refresh import (
    LOCK_KEY,
    LOCK_SECONDS,
    RELEASE_SCRIPT,
    RateBucket,
    Settings,
    lookup_enabled,
    run_locked,
    run_refresh,
)

REPO = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).parent / "fixtures" / "upstream"


class FakeGraph:
    """Answers the refresh module's query constants; records writes."""

    def __init__(
        self,
        keys: list[str] | None = None,
        nodes: dict[str, list[dict]] | None = None,
        twins: int = 0,
        internal_projects: list[dict] | None = None,
        project_nodes: dict[str, list[dict]] | None = None,
        backfill: list[dict] | None = None,
    ) -> None:
        self.keys = keys or []
        self.nodes = nodes or {}
        self.twins = twins
        self.internal_projects = internal_projects or []
        self.project_nodes = project_nodes or {}
        self.backfill = backfill or []
        self.calls: list[tuple[str, dict]] = []

    def writes(self, query: str) -> list[dict]:
        return [p for q, p in self.calls if q == query]

    def __call__(self, query: str, params: dict[str, Any]) -> list[dict]:
        self.calls.append((query, params))
        assert params["internal_label"]
        if query == refresh.SELECT_KEYS_QUERY:
            return [{"key": k} for k in self.keys[: params["limit"]]]
        if query == refresh.KEY_NODES_QUERY:
            rows = [
                n
                for n in self.nodes.get(params["key"], [])
                if n["id"] > params["after"]
            ]
            return rows[: params["limit"]]
        if query == refresh.INTERNAL_TWIN_QUERY:
            return [{"n": self.twins}]
        if query == refresh.SELECT_INTERNAL_QUERY:
            return self.internal_projects[: params["limit"]]
        if query == refresh.PROJECT_NODES_QUERY:
            rows = self.project_nodes.get(params["name"], [])
            return [r for r in rows if r["id"] > params["after"]][: params["limit"]]
        if query == refresh.BACKFILL_READ_QUERY:
            rows = [r for r in self.backfill if r["id"] > params["after"]]
            return rows[: params["limit"]]
        return [{"n": len(params.get("rows") or params.get("ids") or [])}]


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _bucket(clock: Clock | None = None) -> RateBucket:
    return RateBucket(6_000_000, clock=clock or Clock(), sleep=lambda s: None)


def _node(i: int, version: str, name: str = "lodash") -> dict:
    return {
        "id": i,
        "purl": f"pkg:npm/{name}@{version}",
        "name": version,
        "grp": "",
        "project": name,
        "internal": False,
    }


def _http(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def _lodash_handler(seen: list):
    body = json.loads((FIXTURES / "lodash.json").read_text())

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=body)

    return handler


def _run(graph: FakeGraph, client: httpx.Client, **kw) -> dict:
    kw.setdefault("settings", Settings())
    kw.setdefault("internal_label", "INTERNAL")
    kw.setdefault("enabled", True)
    kw.setdefault("bucket", _bucket(kw.get("clock")))
    return run_refresh(graph, client, **kw)


class TestEnableRule:
    @pytest.mark.parametrize(
        ("env", "expected"),
        [
            ({}, True),  # empty ENRICHMENT_SOURCES: every certifier, depsdev too
            ({"ENRICHMENT_SOURCES": ""}, True),
            ({"ENRICHMENT_SOURCES": '["osv","depsdev"]'}, True),
            ({"ENRICHMENT_SOURCES": '["osv","clearlydefined"]'}, False),
            (
                {"ENRICHMENT_SOURCES": '["osv"]', "UPSTREAM_LATEST_ENABLED": "true"},
                True,
            ),
            ({"UPSTREAM_LATEST_ENABLED": "false"}, False),
            (
                {
                    "ENRICHMENT_SOURCES": '["depsdev"]',
                    "UPSTREAM_LATEST_ENABLED": "False",
                },
                False,
            ),
            ({"UPSTREAM_LATEST_ENABLED": "yes"}, False),  # fail closed
            ({"UPSTREAM_LATEST_ENABLED": ""}, True),
        ],
    )
    def test_rule(self, env: dict, expected: bool) -> None:
        assert lookup_enabled(env) is expected

    def test_malformed_sources_raise(self) -> None:
        with pytest.raises(ValueError):
            lookup_enabled({"ENRICHMENT_SOURCES": '["osv",]'})


class TestSettings:
    def test_defaults(self) -> None:
        s = Settings.from_env({})
        assert (s.interval, s.ttl, s.batch, s.run_seconds) == (600, 86_400, 200, 240)
        assert (s.rate_per_minute, s.internal_batch, s.backfill) == (60, 500, 5_000)

    def test_env_values(self) -> None:
        s = Settings.from_env(
            {
                "UPSTREAM_LATEST_TTL": "3600",
                "UPSTREAM_LATEST_BATCH": "50",
                "UPSTREAM_LATEST_RATE": "30",
                "UPSTREAM_LATEST_INTERNAL_BATCH": "10",
                "UPSTREAM_LATEST_RUN_SECONDS": "100",
            }
        )
        assert (s.ttl, s.batch, s.rate_per_minute, s.internal_batch) == (
            3600,
            50,
            30,
            10,
        )
        assert s.run_seconds == 100

    # Requirement change 2026-12-30 (review finding L1): UPSTREAM_LATEST_TTL
    # follows the API's rule (sbom_graph_api.config.upstream_latest_ttl_seconds),
    # so a negative TTL now clamps to 1 s instead of giving the default; this
    # test used "-1" -> 86,400, and checks a non-integer TTL instead.
    def test_bad_values_use_defaults(self, caplog: pytest.LogCaptureFixture) -> None:
        s = Settings.from_env(
            {"UPSTREAM_LATEST_BATCH": "lots", "UPSTREAM_LATEST_TTL": "soon"}
        )
        assert (s.batch, s.ttl) == (200, 86_400)
        assert "lots" not in caplog.text and "soon" not in caplog.text

    @pytest.mark.parametrize(
        ("raw", "ttl"),
        [
            ("99999999999", 365 * 86_400),
            ("31536001", 365 * 86_400),
            ("31536000", 365 * 86_400),
            ("0", 1),
            ("-5", 1),
            ("1", 1),
            ("3600", 3600),
            ("abc", 86_400),
            ("", 86_400),
            ("  ", 86_400),
        ],
    )
    def test_ttl_follows_the_api_rule(self, raw: str, ttl: int) -> None:
        """Default 86,400; a non-integer gives it; an integer is clamped to
        [1, 365 days], as the API does (review finding L1)."""
        assert Settings.from_env({"UPSTREAM_LATEST_TTL": raw}).ttl == ttl

    def test_huge_ttl_does_not_overflow_the_cutoff(self) -> None:
        settings = Settings.from_env({"UPSTREAM_LATEST_TTL": "99999999999"})
        stats = run_refresh(
            lambda _q, _p: [],
            MagicMock(),
            settings=settings,
            internal_label="INTERNAL",
            enabled=True,
        )
        assert stats["stopped"] is None

    def test_run_seconds_capped_below_soft_limit(self) -> None:
        s = Settings.from_env({"UPSTREAM_LATEST_RUN_SECONDS": "100000"})
        assert (
            s.run_seconds < refresh.SOFT_TIME_LIMIT < refresh.TIME_LIMIT < LOCK_SECONDS
        )


class TestLock:
    def test_set_nx_ex(self) -> None:
        r = MagicMock()
        r.set.return_value = True
        assert refresh.acquire_lock(r, "run-1") is True
        r.set.assert_called_once_with(LOCK_KEY, "run-1", nx=True, ex=300)

    def test_release_is_compare_and_delete(self) -> None:
        r = MagicMock()
        r.eval.return_value = 1
        assert refresh.release_lock(r, "run-1") is True
        r.eval.assert_called_once_with(RELEASE_SCRIPT, 1, LOCK_KEY, "run-1")
        assert "redis.call('get',KEYS[1])==ARGV[1]" in RELEASE_SCRIPT

    def test_second_run_exits_while_held(self) -> None:
        r = MagicMock()
        r.set.return_value = None  # NX refused: someone holds it
        graph = FakeGraph(keys=["NPM:lodash"])
        seen: list = []
        result = run_locked(graph, _http(_lodash_handler(seen)), r, environ={})
        assert result == {"status": "locked"}
        assert graph.calls == [] and seen == []
        r.eval.assert_not_called()

    def test_lock_error_fails_closed(self) -> None:
        r = MagicMock()
        r.set.side_effect = ConnectionError("down")
        graph = FakeGraph(keys=["NPM:lodash"])
        assert run_locked(graph, MagicMock(), r, environ={}) == {"status": "lock_error"}
        assert graph.calls == []

    def test_lock_released_even_when_the_run_fails(self) -> None:
        r = MagicMock()
        r.set.return_value = True

        def broken(query: str, params: dict) -> list:
            raise RuntimeError("graph down")

        with pytest.raises(RuntimeError):
            run_locked(broken, MagicMock(), r, environ={})
        run_id = r.set.call_args.args[1]
        r.eval.assert_called_once_with(RELEASE_SCRIPT, 1, LOCK_KEY, run_id)

    def test_time_limits_below_lock(self) -> None:
        task = tasks.refresh_upstream_latest
        assert task.soft_time_limit == 270
        assert task.time_limit == 290
        assert task.time_limit < LOCK_SECONDS


class TestTaskWiring:
    def test_takes_no_arguments(self) -> None:
        assert inspect.signature(tasks.refresh_upstream_latest.run).parameters == {}
        with pytest.raises(TypeError):
            tasks.refresh_upstream_latest.apply(args=(True,), throw=True)
        with pytest.raises(TypeError):
            tasks.refresh_upstream_latest.apply(kwargs={"force": True}, throw=True)

    def test_not_on_the_ingest_worker(self) -> None:
        name = "sbom_graph_enrichment.tasks.refresh_upstream_latest"
        assert name not in INGEST_TASK_NAMES
        # In a fresh process, as the ingest worker starts: shared tasks bind to
        # every app in the process, so this test process (which imports
        # tasks.py) cannot check the ingest app's registry itself.
        code = (
            "from sbom_graph_enrichment.ingest_app import app; "
            "app.loader.import_default_modules(); "
            f"print({name!r} in app.tasks)"
        )
        out = subprocess.run(  # nosec B603 -- fixed argv, this interpreter
            [sys.executable, "-c", code], capture_output=True, text=True, check=True
        )
        assert out.stdout.strip() == "False"
        assert name in app.tasks

    def test_beat_entry(self) -> None:
        entry = app.conf.beat_schedule["refresh-upstream-latest"]
        assert entry["task"] == "sbom_graph_enrichment.tasks.refresh_upstream_latest"
        assert entry["schedule"] == 600
        assert entry["options"]["expires"] == 600
        assert entry["args"] == ()

    def test_task_runs_locked_with_broker_client(self) -> None:
        r = MagicMock()
        with (
            patch.object(tasks, "_broker_redis", return_value=r),
            patch.object(tasks, "get_persistence") as gp,
            patch.object(tasks, "get_http_client"),
            patch.object(tasks.upstream_refresh, "run_locked") as rl,
        ):
            rl.return_value = {"status": "ok"}
            assert tasks.refresh_upstream_latest.run() == {"status": "ok"}
            run_query = rl.call_args.args[0]
            gp.return_value.run_query.return_value.result_set = [{"a": 1}]
            assert run_query("RETURN 1", {}) == [{"a": 1}]
        r.close.assert_called_once()

    def test_broker_redis_uses_broker_url(self) -> None:
        with patch.object(tasks.redis.Redis, "from_url") as from_url:
            tasks._broker_redis()
        assert from_url.call_args.args[0] == tasks.BROKER_URL


class TestRun:
    def test_disabled_sends_nothing_but_internal_still_runs(self) -> None:
        graph = FakeGraph(
            keys=["NPM:lodash"], nodes={"NPM:lodash": [_node(1, "4.17.20")]}
        )
        seen: list = []
        stats = _run(graph, _http(_lodash_handler(seen)), enabled=False)
        assert seen == []
        queries = {q for q, _p in graph.calls}
        assert refresh.SELECT_KEYS_QUERY not in queries
        assert refresh.BACKFILL_READ_QUERY not in queries
        assert refresh.SELECT_INTERNAL_QUERY in queries
        assert stats["calls"] == 0

    def test_forged_message_on_disabled_deployment_sends_nothing(self) -> None:
        r = MagicMock()
        r.set.return_value = True
        graph = FakeGraph(
            keys=["NPM:lodash"], nodes={"NPM:lodash": [_node(1, "4.17.20")]}
        )
        seen: list = []
        env = {"ENRICHMENT_SOURCES": '["osv"]'}
        result = run_locked(graph, _http(_lodash_handler(seen)), r, environ=env)
        assert result["enabled"] is False
        assert seen == []

    def test_one_call_per_package_whatever_its_versions(self) -> None:
        nodes = [
            _node(i, v) for i, v in enumerate(["4.17.15", "4.17.19", "4.17.21"] * 4)
        ]
        graph = FakeGraph(keys=["NPM:lodash"], nodes={"NPM:lodash": nodes})
        seen: list = []
        stats = _run(graph, _http(_lodash_handler(seen)))
        assert len(seen) == 1
        writes = graph.writes(refresh.WRITE_EXTERNAL_QUERY)
        assert len(writes) == 1  # one UNWIND for the package
        rows = {r["id"]: r for r in writes[0]["rows"]}
        assert len(rows) == 12
        assert rows[2]["upstream_relation"] == "equal"
        assert rows[0]["upstream_releases_behind"] == 3
        assert stats["ok"] == 1

    def test_key_nodes_paged(self) -> None:
        nodes = [_node(i, "4.17.21") for i in range(refresh.NODE_PAGE + 5)]
        graph = FakeGraph(keys=["NPM:lodash"], nodes={"NPM:lodash": nodes})
        _run(graph, _http(_lodash_handler([])))
        assert len(graph.writes(refresh.KEY_NODES_QUERY)) == 2
        assert len(graph.writes(refresh.WRITE_EXTERNAL_QUERY)[0]["rows"]) == len(nodes)

    def test_404_is_cached(self) -> None:
        graph = FakeGraph(
            keys=["NPM:gone"], nodes={"NPM:gone": [_node(1, "1.0.0", "gone")]}
        )
        stats = _run(graph, _http(lambda req: httpx.Response(404)))
        row = graph.writes(refresh.WRITE_EXTERNAL_QUERY)[0]["rows"][0]
        assert row["upstream_status"] == "not_found"
        assert row["upstream_checked_at"]
        assert row["upstream_latest_version"] is None
        assert stats["not_found"] == 1

    def test_invalid_stores_status_only(self) -> None:
        graph = FakeGraph(
            keys=["NPM:lodash"], nodes={"NPM:lodash": [_node(1, "1.0.0")]}
        )
        _run(graph, _http(lambda req: httpx.Response(200, content=b"nope")))
        row = graph.writes(refresh.WRITE_EXTERNAL_QUERY)[0]["rows"][0]
        assert row["upstream_status"] == "invalid"
        assert row["upstream_relation"] is None

    def test_transient_writes_nothing(self) -> None:
        graph = FakeGraph(
            keys=["NPM:lodash"], nodes={"NPM:lodash": [_node(1, "1.0.0")]}
        )
        stats = _run(graph, _http(lambda req: httpx.Response(503)))
        assert graph.writes(refresh.WRITE_EXTERNAL_QUERY) == []
        assert stats["transient"] == 1

    def test_stops_after_five_consecutive_transient_failures(self) -> None:
        keys = [f"NPM:p{i}" for i in range(20)]
        graph = FakeGraph(
            keys=keys, nodes={k: [_node(1, "1.0.0", k[4:])] for k in keys}
        )
        seen: list = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            return httpx.Response(429)

        stats = _run(graph, _http(handler))
        assert len(seen) == 5
        assert stats["stopped"] == "transient_failures"

    def test_success_resets_transient_count(self) -> None:
        keys = [f"NPM:p{i}" for i in range(12)]
        graph = FakeGraph(
            keys=keys, nodes={k: [_node(1, "1.0.0", k[4:])] for k in keys}
        )
        count = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            count["n"] += 1
            return httpx.Response(404 if count["n"] % 4 == 0 else 503)

        stats = _run(graph, _http(handler))
        assert stats["stopped"] is None
        assert count["n"] == 12

    def test_stops_at_batch(self) -> None:
        keys = [f"NPM:p{i}" for i in range(50)]
        graph = FakeGraph(
            keys=keys, nodes={k: [_node(1, "1.0.0", k[4:])] for k in keys}
        )
        seen: list = []
        _run(
            graph,
            _http(lambda r: seen.append(r) or httpx.Response(404)),
            settings=Settings(batch=7),
        )
        assert len(seen) == 7
        select = graph.writes(refresh.SELECT_KEYS_QUERY)[0]
        assert select["limit"] == 7

    def test_stops_at_time_budget(self) -> None:
        clock = Clock()
        keys = [f"NPM:p{i}" for i in range(50)]
        graph = FakeGraph(
            keys=keys, nodes={k: [_node(1, "1.0.0", k[4:])] for k in keys}
        )
        seen: list = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            clock.now += 30.0
            return httpx.Response(404)

        stats = _run(
            graph, _http(handler), clock=clock, settings=Settings(run_seconds=100)
        )
        assert stats["stopped"] == "time"
        assert len(seen) == 4

    def test_rate_bucket_wait_past_deadline_stops(self) -> None:
        clock = Clock()
        keys = [f"NPM:p{i}" for i in range(10)]
        graph = FakeGraph(
            keys=keys, nodes={k: [_node(1, "1.0.0", k[4:])] for k in keys}
        )
        seen: list = []
        bucket = RateBucket(
            60, clock=clock, sleep=lambda s: setattr(clock, "now", clock.now + s)
        )
        stats = _run(
            graph,
            _http(lambda r: seen.append(r) or httpx.Response(404)),
            clock=clock,
            bucket=bucket,
            settings=Settings(run_seconds=3),
        )
        # 1/s: calls at t=0, 1 and 2; at t=3 the run's deadline has come.
        assert len(seen) == 3
        assert stats["stopped"] == "time"

    def test_internal_node_or_twin_never_sent(self) -> None:
        seen: list = []
        internal = dict(_node(1, "1.0.0", "corp-lib"), internal=True)
        graph = FakeGraph(
            keys=["NPM:corp-lib"],
            nodes={"NPM:corp-lib": [internal, _node(2, "1.0.0", "corp-lib")]},
        )
        _run(graph, _http(_lodash_handler(seen)))
        assert seen == []
        rows = graph.writes(refresh.WRITE_EXTERNAL_QUERY)[0]["rows"]
        assert [r["id"] for r in rows] == [2]  # the internal node is not written
        assert rows[0]["upstream_status"] == "unsupported"

        graph = FakeGraph(
            keys=["NPM:corp-lib"],
            nodes={"NPM:corp-lib": [_node(2, "1.0.0", "corp-lib")]},
            twins=1,
        )
        _run(graph, _http(_lodash_handler(seen)))
        assert seen == []
        assert graph.writes(refresh.INTERNAL_TWIN_QUERY)[0]["projects"] == [
            {"grp": "", "name": "corp-lib"}
        ]

    def test_result_cap_stops_run(self) -> None:
        from sbom_graph_model.result_cap import ResultCapReached

        def capped(query: str, params: dict) -> list:
            raise ResultCapReached("cap")

        stats = _run(capped, MagicMock())
        assert stats["stopped"] == "result_cap"

    def test_soft_time_limit_stops_run(self) -> None:
        from celery.exceptions import SoftTimeLimitExceeded

        def slow(query: str, params: dict) -> list:
            raise SoftTimeLimitExceeded()

        assert _run(slow, MagicMock())["stopped"] == "soft_time_limit"

    def test_backfill(self) -> None:
        backfill = [
            {"id": 1, "purl": "pkg:npm/%40babel/core@7.0.0"},
            {"id": 2, "purl": "pkg:deb/debian/curl@7.0"},
            {"id": 3, "purl": "pkg:npm/x@1?repository_url=https://npm.corp"},
        ]
        graph = FakeGraph(backfill=backfill)
        stats = _run(graph, MagicMock())
        assert graph.writes(refresh.BACKFILL_KEY_QUERY)[0]["rows"] == [
            {"id": 1, "key": "NPM:@babel/core"}
        ]
        assert graph.writes(refresh.BACKFILL_UNSUPPORTED_QUERY)[0]["ids"] == [2, 3]
        assert (stats["backfilled"], stats["backfill_unsupported"]) == (1, 2)

    def test_backfill_bounded(self) -> None:
        backfill = [{"id": i, "purl": f"pkg:npm/p{i}@1.0.0"} for i in range(3_500)]
        graph = FakeGraph(backfill=backfill)
        stats = _run(graph, MagicMock(), settings=Settings(backfill=2_500))
        assert stats["backfilled"] == 2_500
        assert [p["limit"] for p in graph.writes(refresh.BACKFILL_READ_QUERY)] == [
            1000,
            1000,
            500,
        ]

    def test_internal_libraries(self) -> None:
        nodes = [
            {
                "id": 1,
                "version": "1.0.0",
                "ingested_at": "2026-01-01",
                "latest_version": "2.0.0",
                "approx": False,
                "internal": True,
            },
            {
                "id": 2,
                "version": "2.0.0",
                "ingested_at": "2026-02-01",
                "latest_version": "2.0.0",
                "approx": False,
                "internal": True,
            },
            {
                "id": 3,
                "version": "2.0.0",
                "ingested_at": None,
                "latest_version": "2.0.0",
                "approx": False,
                "internal": False,
            },
            {
                "id": 4,
                "version": "",
                "ingested_at": None,
                "latest_version": "2.0.0",
                "approx": False,
                "internal": True,
            },
        ]
        graph = FakeGraph(
            internal_projects=[
                {"grp": "com.corp", "name": "lib"},
                {"grp": "", "name": "nolatest"},
            ],
            project_nodes={
                "lib": nodes,
                "nolatest": [{"id": 9, "version": "1", "internal": True}],
            },
        )
        stats = _run(graph, MagicMock(), enabled=False)
        writes = graph.writes(refresh.WRITE_INTERNAL_QUERY)
        assert len(writes) == 1  # one write per project; "nolatest" has no latest
        rows = {r["id"]: r for r in writes[0]["rows"]}
        assert set(rows) == {1, 2, 4}  # internal-labelled nodes only
        assert rows[1]["upstream_relation"] == "behind"
        assert rows[1]["upstream_source"] == "ingested"
        assert rows[2]["upstream_relation"] == "equal"
        assert rows[4]["upstream_relation"] == "unknown"
        assert stats["internal_projects"] == 1

    def test_internal_projects_bounded(self) -> None:
        graph = FakeGraph(
            internal_projects=[{"grp": "", "name": f"p{i}"} for i in range(30)]
        )
        _run(graph, MagicMock(), settings=Settings(internal_batch=9), enabled=False)
        assert graph.writes(refresh.SELECT_INTERNAL_QUERY)[0]["limit"] == 9
        assert len(graph.writes(refresh.PROJECT_NODES_QUERY)) == 9


class TestRateBucket:
    def test_spreads_calls(self) -> None:
        clock = Clock()
        slept: list[float] = []
        bucket = RateBucket(60, clock=clock, sleep=slept.append)
        assert bucket.acquire(2000.0)
        assert bucket.acquire(2000.0)
        assert slept == [1.0]

    def test_refuses_past_deadline(self) -> None:
        clock = Clock()
        bucket = RateBucket(1, clock=clock, sleep=lambda s: None)
        assert bucket.acquire(1000.5)
        assert bucket.acquire(1000.5) is False

    def test_process_bucket_follows_setting(self) -> None:
        a = refresh._bucket(Settings(rate_per_minute=60))
        assert refresh._bucket(Settings(rate_per_minute=60)) is a
        assert refresh._bucket(Settings(rate_per_minute=30)).rate == 0.5


#: The stored properties (design §4.4). The static T8 checks look for these
#: names rather than the bare ``upstream_`` prefix, because ``_propagate``
#: has an unrelated local variable, ``upstream_sum`` (the dependencies'
#: summed scores).
STORED = (*FIELDS, "upstream_key")


def _reads_upstream(text: str) -> list[str]:
    return [name for name in STORED if name in text]


class TestInformationalOnly:
    """Threat model T8: upstream data is shown, never used to decide."""

    def test_run_never_emits_finding_or_trust_score(self) -> None:
        nodes = [_node(1, "4.17.20")]
        graph = FakeGraph(keys=["NPM:lodash"], nodes={"NPM:lodash": nodes})
        r = MagicMock()
        r.set.return_value = True
        with (
            patch.object(tasks.compute_trust_score, "delay") as delay,
            patch.object(tasks.compute_trust_score, "apply_async") as apply_async,
            patch("sbom_graph_enrichment.certifiers.base.Finding") as finding,
        ):
            result = run_locked(graph, _http(_lodash_handler([])), r, environ={})
        assert result["ok"] == 1
        delay.assert_not_called()
        apply_async.assert_not_called()
        finding.assert_not_called()

    def test_upstream_package_imports_no_finding_or_trust_code(self) -> None:
        pkg = REPO / "sbom-graph-enrichment/src/sbom_graph_enrichment/upstream"
        for path in pkg.glob("*.py"):
            text = path.read_text()
            for banned in ("Finding", "compute_trust_score", "trust_score", ".delay("):
                assert banned not in text, (path.name, banned)

    def test_trust_score_and_propagation_never_read_upstream_fields(self) -> None:
        trust = REPO / (
            "sbom-graph-enrichment/src/sbom_graph_enrichment/certifiers/trust_score.py"
        )
        assert _reads_upstream(trust.read_text()) == []
        assert "upstream" not in trust.read_text()
        for fn in (tasks._propagate, tasks.propagate_effective_scores):
            assert _reads_upstream(inspect.getsource(fn)) == []
        assert _reads_upstream(inspect.getsource(tasks.compute_trust_score.run)) == []

    @pytest.mark.parametrize(
        ("relative", "functions"),
        [
            (
                "sbom-graph-api/src/sbom_graph_api/routes/api_v1.py",
                {"check_package_policy", "package_trust_check", "evaluate_patch_plan"},
            ),
            (
                "sbom-graph-api/src/sbom_graph_api/services/falkordb_service.py",
                {
                    "check_policy",
                    "evaluate_patch_plan",
                    "get_policy_violations",
                    "count_policy_violations",
                },
            ),
            (
                "sbom-graph-api/src/sbom_graph_api/routes/reports/compliance.py",
                {"policy_violations"},
            ),
        ],
    )
    def test_api_trust_and_policy_paths_never_read_upstream(
        self, relative: str, functions: set[str]
    ) -> None:
        path = REPO / relative
        source = path.read_text()
        found = set()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.FunctionDef) and node.name in functions:
                found.add(node.name)
                segment = ast.get_source_segment(source, node) or ""
                assert _reads_upstream(segment) == [], (relative, node.name)
        assert found == functions, f"functions moved: {functions - found}"
