"""The precomputed dependency-freshness rows task (design §15).

The graph work (``sbom_graph_model.freshness_rows.rebuild``) is tested in the
model package and, against a real FalkorDB, in
``sbom-graph-api/tests/test_dependency_freshness_precomputed.py``. These tests
cover the worker side: the switch, the settings, the lock and the wiring.
"""

from __future__ import annotations

import ast
import inspect
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from sbom_graph_enrichment import freshness_rows as task_module
from sbom_graph_enrichment import tasks
from sbom_graph_enrichment.celery_app import app
from sbom_graph_enrichment.freshness_rows import (
    LOCK_KEY,
    LOCK_SECONDS,
    RELEASE_SCRIPT,
    Settings,
    run_locked,
)
from sbom_graph_enrichment.ingest_app import INGEST_TASK_NAMES

TASK = "sbom_graph_enrichment.tasks.refresh_freshness_rows"


def _redis(acquired: bool = True) -> MagicMock:
    r = MagicMock()
    r.set.return_value = acquired
    r.eval.return_value = 1
    return r


class TestSettings:
    def test_defaults(self) -> None:
        s = Settings.from_env({})
        assert (s.run_seconds, s.name_batch, s.ttl, s.internal_label) == (
            600,
            100,
            86400,
            "INTERNAL",
        )

    @pytest.mark.parametrize(
        "env,field,expected",
        [
            ({"FRESHNESS_ROWS_RUN_SECONDS": "99999"}, "run_seconds", 780),
            ({"FRESHNESS_ROWS_RUN_SECONDS": "0"}, "run_seconds", 1),
            ({"FRESHNESS_ROWS_RUN_SECONDS": "soon"}, "run_seconds", 600),
            ({"FRESHNESS_ROWS_BATCH": "0"}, "name_batch", 1),
            ({"FRESHNESS_ROWS_BATCH": " 250 "}, "name_batch", 250),
            ({"UPSTREAM_LATEST_TTL": "3600"}, "ttl", 3600),
            ({"FALKORDB_INTERNAL_LABEL": "OURS"}, "internal_label", "OURS"),
        ],
    )
    def test_bounded(self, env, field, expected) -> None:
        assert getattr(Settings.from_env(env), field) == expected

    def test_bad_value_is_not_logged(self, caplog) -> None:
        Settings.from_env({"FRESHNESS_ROWS_BATCH": "s3cr3t-looking"})
        assert "FRESHNESS_ROWS_BATCH is not an integer" in caplog.text
        assert "s3cr3t-looking" not in caplog.text

    @pytest.mark.parametrize(
        "raw,expected", [(None, 600), ("", 600), ("30", 60), ("1200", 1200), ("x", 600)]
    )
    def test_interval(self, raw, expected) -> None:
        env = {} if raw is None else {"FRESHNESS_ROWS_INTERVAL": raw}
        assert task_module.interval_seconds(env) == expected

    @pytest.mark.parametrize(
        "raw,expected", [(None, True), ("true", True), ("FALSE", False), ("no", True)]
    )
    def test_enabled(self, raw, expected) -> None:
        env = {} if raw is None else {"FRESHNESS_ROWS_ENABLED": raw}
        assert task_module.enabled(env) is expected


class TestRunLocked:
    def test_disabled_takes_no_lock(self) -> None:
        r = _redis()
        assert run_locked(MagicMock(), r, {"FRESHNESS_ROWS_ENABLED": "false"}) == {
            "status": "disabled"
        }
        r.set.assert_not_called()

    def test_unsafe_label_is_refused(self) -> None:
        r = _redis()
        env = {"FALKORDB_INTERNAL_LABEL": "INTERNAL) DETACH DELETE (n"}
        assert run_locked(MagicMock(), r, env) == {"status": "invalid_label"}
        r.set.assert_not_called()

    def test_locked_skips(self) -> None:
        rq = MagicMock()
        assert run_locked(rq, _redis(acquired=False), {}) == {"status": "locked"}
        rq.assert_not_called()

    def test_lock_error_fails_closed(self) -> None:
        r = _redis()
        r.set.side_effect = ConnectionError("down")
        rq = MagicMock()
        assert run_locked(rq, r, {}) == {"status": "lock_error"}
        rq.assert_not_called()

    def test_lock_taken_and_released(self) -> None:
        r = _redis()
        with patch.object(task_module.freshness_rows, "rebuild") as rebuild:
            rebuild.return_value = {"status": "ok", "rows": 3, "seconds": 1.0}
            assert (
                run_locked(MagicMock(), r, {"UPSTREAM_LATEST_TTL": "7200"})["rows"] == 3
            )
        run_id = r.set.call_args.args[1]
        assert r.set.call_args.args[0] == LOCK_KEY
        assert r.set.call_args.kwargs == {"nx": True, "ex": LOCK_SECONDS}
        r.eval.assert_called_once_with(RELEASE_SCRIPT, 1, LOCK_KEY, run_id)
        kwargs = rebuild.call_args.kwargs
        assert kwargs["ttl_seconds"] == 7200 and kwargs["run_seconds"] == 600
        assert rebuild.call_args.args[1] == "INTERNAL"

    def test_lock_released_when_the_build_raises(self) -> None:
        r = _redis()
        with (
            patch.object(
                task_module.freshness_rows, "rebuild", side_effect=RuntimeError
            ),
            pytest.raises(RuntimeError),
        ):
            run_locked(MagicMock(), r, {})
        r.eval.assert_called_once()

    def test_release_failure_is_logged_not_raised(self, caplog) -> None:
        r = _redis()
        r.eval.side_effect = ConnectionError("down")
        with patch.object(
            task_module.freshness_rows, "rebuild", return_value={"status": "ok"}
        ):
            assert run_locked(MagicMock(), r, {}) == {"status": "ok"}
        assert "lock not released" in caplog.text

    def test_lock_key_is_covered_by_the_enrichment_acl_pattern(self) -> None:
        # ~enrichment[^-A-Za-z0-9_.]* (helm/charts/sbom-graph/templates/_falkordb-acl.tpl)
        assert LOCK_KEY.startswith("enrichment:")

    def test_time_limits_below_lock(self) -> None:
        task = tasks.refresh_freshness_rows
        assert task.soft_time_limit == 840 and task.time_limit == 870
        assert task.time_limit < LOCK_SECONDS
        assert task_module.MAX_RUN_SECONDS < task.soft_time_limit


class TestTaskWiring:
    def test_takes_no_arguments(self) -> None:
        assert inspect.signature(tasks.refresh_freshness_rows.run).parameters == {}
        with pytest.raises(TypeError):
            tasks.refresh_freshness_rows.apply(args=(True,), throw=True)

    def test_not_on_the_ingest_worker(self) -> None:
        assert TASK not in INGEST_TASK_NAMES
        code = (
            "from sbom_graph_enrichment.ingest_app import app; "
            "app.loader.import_default_modules(); "
            f"print({TASK!r} in app.tasks)"
        )
        out = subprocess.run(  # nosec B603 -- fixed argv, this interpreter
            [sys.executable, "-c", code], capture_output=True, text=True, check=True
        )
        assert out.stdout.strip() == "False"
        assert TASK in app.tasks

    def test_beat_entry(self) -> None:
        entry = app.conf.beat_schedule["refresh-freshness-rows"]
        assert entry["task"] == TASK
        assert entry["schedule"] == 600
        assert entry["options"]["expires"] == 600
        assert entry["args"] == ()

    def test_task_runs_locked_with_broker_client(self) -> None:
        r = MagicMock()
        with (
            patch.object(tasks, "_broker_redis", return_value=r),
            patch.object(tasks, "get_persistence") as gp,
            patch.object(tasks.freshness_rows, "run_locked") as rl,
        ):
            rl.return_value = {"status": "ok"}
            assert tasks.refresh_freshness_rows.run() == {"status": "ok"}
            run_query = rl.call_args.args[0]
            gp.return_value.run_query.return_value.result_set = [{"a": 1}]
            assert run_query("RETURN 1", {}) == [{"a": 1}]
        r.close.assert_called_once()

    def test_makes_no_outbound_calls(self) -> None:
        # No HTTP client in the module or the task (design §15.8).
        source = Path(task_module.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported = {
            alias.name.split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.Import | ast.ImportFrom)
            for alias in getattr(node, "names", [])
        } | {
            (node.module or "").split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
        }
        assert not imported & {"httpx", "requests", "urllib", "socket"}
        task_source = inspect.getsource(tasks.refresh_freshness_rows.run)
        assert "get_http_client" not in task_source

    def test_never_writes_findings_or_scores(self) -> None:
        # Informational only (threat model T8).
        tree = ast.parse(
            textwrap.dedent(inspect.getsource(tasks.refresh_freshness_rows.run))
        )
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {
            n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)
        }
        assert not names & {"compute_trust_score", "Finding", "delay", "apply_async"}


def test_settings_parse_never_raises() -> None:
    env: dict[str, Any] = {
        k: "garbage"
        for k in (
            "FRESHNESS_ROWS_RUN_SECONDS",
            "FRESHNESS_ROWS_BATCH",
            "UPSTREAM_LATEST_TTL",
        )
    }
    assert Settings.from_env(env) == Settings()
