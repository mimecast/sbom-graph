"""The admin internal-prefix overlay reaches the worker (threat model L7 / I-series).

Packages made internal only by the admin overlay (``SbomGraphConfig``) were
treated as external by the async ingest worker, so they got no internal label
and did get an ``upstream_key``, and the deps.dev refresh would then send their
names to deps.dev. These tests pin: the worker merges the overlay at each
ingest, and the refresh never sends a key whose nodes match a prefix rule,
labelled or not, and sends nothing external when the overlay cannot be read.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
from sbom_graph_model import Persistence

from sbom_graph_enrichment import ingest_tasks, persistence_helpers, tasks
from sbom_graph_enrichment.upstream import refresh
from sbom_graph_enrichment.upstream.refresh import RateBucket, Settings, run_refresh
from tests.test_upstream_refresh import FIXTURES, Clock, FakeGraph, _node


def _persistence(overlay: str = "", env_rules: str = "") -> Persistence:
    p = Persistence.__new__(Persistence)
    p.internal_prefixes = Persistence.parse_internal_prefixes(env_rules)
    p.get_internal_prefixes_overlay_raw = MagicMock(return_value=overlay)  # type: ignore[method-assign]
    return p


class TestApplyOverlay:
    def test_merges_env_and_overlay(self, monkeypatch) -> None:
        monkeypatch.setenv("INTERNAL_PREFIXES", "group:com.acme")
        p = _persistence(overlay="name:partner-")
        assert persistence_helpers.apply_internal_prefix_overlay(p) is True
        assert ("name", "partner-") in p.internal_prefixes
        assert ("group", "com.acme") in p.internal_prefixes

    def test_unreadable_overlay_keeps_env_rules_and_reports_failure(
        self, monkeypatch, caplog
    ) -> None:
        monkeypatch.setenv("INTERNAL_PREFIXES", "group:com.acme")
        p = _persistence()
        p.get_internal_prefixes_overlay_raw = MagicMock(  # type: ignore[method-assign]
            side_effect=ConnectionError("redis://u:hunter2@host")
        )
        assert persistence_helpers.apply_internal_prefix_overlay(p) is False
        assert p.internal_prefixes == [("group", "com.acme")]

    def test_malformed_overlay_keeps_env_rules(self, monkeypatch) -> None:
        monkeypatch.setenv("INTERNAL_PREFIXES", "group:com.acme")
        p = _persistence(overlay="nonsense")
        assert persistence_helpers.apply_internal_prefix_overlay(p) is False
        assert p.internal_prefixes == [("group", "com.acme")]


class TestIngestTasksApplyOverlay:
    def test_each_ingest_task_merges_the_overlay(self) -> None:
        cases = [
            (ingest_tasks.ingest_cyclonedx, "process_cyclonedx", {"sbom": {}}),
            (ingest_tasks.ingest_spdx, "process_spdx", {"sbom": {}}),
        ]
        for task, target, extra in cases:
            p = MagicMock()
            with (
                patch.object(ingest_tasks, "get_persistence", return_value=p),
                patch.object(ingest_tasks, "apply_internal_prefix_overlay") as ap,
                patch.object(ingest_tasks, target, return_value={"status": "ok"}),
            ):
                task.run(record_id="r", app_id="a", public_app_id="s", **extra)
            ap.assert_called_once_with(p)


def _handler(seen: list):
    body = json.loads((FIXTURES / "lodash.json").read_text())

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=body)

    return handler


def _run(graph: FakeGraph, seen: list, **kw: Any) -> dict:
    return run_refresh(
        graph,
        httpx.Client(transport=httpx.MockTransport(_handler(seen))),
        settings=Settings(),
        internal_label="INTERNAL",
        enabled=True,
        bucket=RateBucket(6_000_000, clock=Clock(), sleep=lambda s: None),
        **kw,
    )


class TestRefreshHonoursPrefixRules:
    def test_prefix_matched_key_is_never_sent(self) -> None:
        graph = FakeGraph(
            keys=["NPM:lodash"], nodes={"NPM:lodash": [_node(1, "4.0.0")]}
        )
        seen: list = []
        stats = _run(graph, seen, is_internal=lambda grp, name, purl: name == "lodash")
        assert seen == []
        assert stats["skipped_internal"] == 1

    def test_unmatched_key_is_still_sent(self) -> None:
        graph = FakeGraph(
            keys=["NPM:lodash"], nodes={"NPM:lodash": [_node(1, "4.0.0")]}
        )
        seen: list = []
        _run(graph, seen, is_internal=lambda grp, name, purl: False)
        assert len(seen) == 1

    def test_backfill_gives_prefix_matched_nodes_no_key(self) -> None:
        graph = FakeGraph(
            backfill=[
                {
                    "id": 1,
                    "purl": "pkg:npm/partner-x@1.0.0",
                    "grp": "",
                    "project": "partner-x",
                },
                {
                    "id": 2,
                    "purl": "pkg:npm/lodash@4.0.0",
                    "grp": "",
                    "project": "lodash",
                },
            ]
        )
        _run(graph, [], is_internal=lambda grp, name, purl: name.startswith("partner-"))
        keyed = [r for p in graph.writes(refresh.BACKFILL_KEY_QUERY) for r in p["rows"]]
        assert [r["id"] for r in keyed] == [2]
        unsupported = [
            i
            for p in graph.writes(refresh.BACKFILL_UNSUPPORTED_QUERY)
            for i in p["ids"]
        ]
        assert unsupported == [1]

    def test_backfill_read_returns_the_project_coordinates(self) -> None:
        assert "AS grp" in refresh.BACKFILL_READ_QUERY
        assert "AS project" in refresh.BACKFILL_READ_QUERY


class TestTaskFailsClosedWithoutOverlay:
    def _call(self, overlay_ok: bool) -> MagicMock:
        with (
            patch.object(tasks, "_broker_redis", return_value=MagicMock()),
            patch.object(tasks, "get_persistence", return_value=MagicMock()),
            patch.object(tasks, "get_http_client"),
            patch.object(
                tasks, "apply_internal_prefix_overlay", return_value=overlay_ok
            ),
            patch.object(tasks.upstream_refresh, "run_locked") as rl,
        ):
            rl.return_value = {"status": "ok"}
            tasks.refresh_upstream_latest.run()
        return rl

    def test_overlay_unreadable_disallows_external_lookups(self) -> None:
        rl = self._call(False)
        assert rl.call_args.kwargs["external_allowed"] is False
        assert callable(rl.call_args.kwargs["is_internal"])

    def test_overlay_read_allows_external_lookups(self) -> None:
        rl = self._call(True)
        assert rl.call_args.kwargs["external_allowed"] is True

    def test_run_locked_external_not_allowed_sends_nothing(self) -> None:
        graph = FakeGraph(
            keys=["NPM:lodash"], nodes={"NPM:lodash": [_node(1, "4.0.0")]}
        )
        seen: list = []
        r = MagicMock()
        r.set.return_value = True
        r.eval.return_value = 1
        refresh.run_locked(
            graph,
            httpx.Client(transport=httpx.MockTransport(_handler(seen))),
            r,
            environ={"UPSTREAM_LATEST_ENABLED": "true"},
            external_allowed=False,
            is_internal=lambda g, n, p: False,
            bucket=RateBucket(6_000_000, clock=Clock(), sleep=lambda s: None),
        )
        assert seen == []
