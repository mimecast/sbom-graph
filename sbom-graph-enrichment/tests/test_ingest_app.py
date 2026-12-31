"""The ingest worker runs only ingest tasks, with no follow-up work (T11, KC3).

The ingest queue can be written by the API and by the internet-facing release
listener.  Before this change the ingest worker ran the full Celery app, so a
message on ``ingest`` could name any registered task (for example
``sbom_graph_enrichment.tasks.compute_trust_score`` with forged findings) or
carry link / link_error / chain / chord callbacks that the worker would then
publish to the ``enrichment`` queue.  See
docs/design/e4-s2-falkordb-acl-users.md, "Ingest worker task allow-list".
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from types import SimpleNamespace

import pytest
from celery.exceptions import Ignore

from sbom_graph_enrichment import ingest_app
from sbom_graph_enrichment.ingest_app import INGEST_TASK_NAMES, refusal_reason


def _request(**overrides: object) -> SimpleNamespace:
    base = {
        "callbacks": None,
        "errbacks": None,
        "chain": None,
        "chord": None,
        "group": None,
    }
    base.update(overrides)
    return SimpleNamespace(**base)


def _registered_tasks_in_fresh_worker() -> list[str]:
    """Task names the ingest app registers in a process that imports only it, as the worker does."""
    code = (
        "import json, importlib;"
        "m = importlib.import_module('sbom_graph_enrichment.ingest_app');"
        "m.app.loader.import_default_modules(); m.app.finalize();"
        "print(json.dumps(sorted(m.app.tasks)))"
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("FALKORDB_")}
    out = subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(out.stdout.strip().splitlines()[-1])


class TestRegisteredTasks:
    def test_ingest_tasks_are_registered(self) -> None:
        names = _registered_tasks_in_fresh_worker()
        for name in INGEST_TASK_NAMES:
            assert name in names

    def test_enrichment_tasks_are_not_registered(self) -> None:
        # An unregistered task name is discarded by the worker, not executed.
        names = _registered_tasks_in_fresh_worker()
        assert not [n for n in names if n.startswith("sbom_graph_enrichment.tasks.")]

    def test_default_queue_is_ingest(self) -> None:
        assert ingest_app.app.conf.task_default_queue == "ingest"


class TestRefusalReason:
    def test_allowed_ingest_task(self) -> None:
        name = "sbom_graph_enrichment.ingest_tasks.ingest_cyclonedx"
        assert refusal_reason(name, _request(), {"source": "webhook"}) is None

    @pytest.mark.parametrize(
        "name",
        [
            "sbom_graph_enrichment.tasks.compute_trust_score",
            "celery.group",
            "celery.chord_unlock",
            "celery.chain",
            "celery.backend_cleanup",
        ],
    )
    def test_task_outside_allow_list_refused(self, name: str) -> None:
        assert refusal_reason(name, _request(), {}) is not None

    @pytest.mark.parametrize(
        "field", ["callbacks", "errbacks", "chain", "chord", "group"]
    )
    def test_follow_up_work_refused(self, field: str) -> None:
        name = "sbom_graph_enrichment.ingest_tasks.ingest_vex"
        follow_up = [{"task": "sbom_graph_enrichment.tasks.compute_trust_score"}]
        assert refusal_reason(name, _request(**{field: follow_up}), {}) is not None

    @pytest.mark.parametrize("source", ["api_upload", "webhook"])
    def test_known_sources_allowed(self, source: str) -> None:
        name = "sbom_graph_enrichment.ingest_tasks.ingest_spdx"
        assert refusal_reason(name, _request(), {"source": source}) is None

    def test_unknown_source_refused(self) -> None:
        name = "sbom_graph_enrichment.ingest_tasks.ingest_spdx"
        assert (
            refusal_reason(name, _request(), {"source": "admin-override"}) is not None
        )


class TestGuardIgnoresInsideTheTask:
    # Requirement changed (re-review, 2026-12-30): the in-task refusal must
    # raise Ignore, not Reject(requeue=False).  Celery 5.7 handles Reject by
    # calling backend.mark_as_failure, which runs the message's errbacks and
    # chord handling; Ignore acks the message and does neither.  Refusal
    # before execution is now ingest_strategy's job
    # (tests/test_ingest_worker_forgery.py).
    @pytest.fixture(autouse=True)
    def _load_ingest_tasks(self) -> None:
        # The worker imports app.conf.imports at start-up; do the same here.
        ingest_app.app.loader.import_default_modules()

    def test_forged_follow_up_is_ignored(self) -> None:
        task = ingest_app.app.tasks["sbom_graph_enrichment.ingest_tasks.ingest_vex"]
        task.push_request(
            callbacks=[{"task": "celery.group"}],
            errbacks=None,
            chain=None,
            chord=None,
            group=None,
        )
        try:
            with pytest.raises(Ignore):
                task({"@context": "x"})
        finally:
            task.pop_request()

    def test_allowed_call_reaches_the_task(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        task = ingest_app.app.tasks["sbom_graph_enrichment.ingest_tasks.ingest_sbom"]
        called = {}
        monkeypatch.setattr(
            task, "run", lambda *a, **k: called.setdefault("ok", (a, k))
        )
        task.push_request(
            callbacks=None, errbacks=None, chain=None, chord=None, group=None
        )
        try:
            task("rid", {}, "app", "app", None, "api_upload")
        finally:
            task.pop_request()
        assert called["ok"][0][-1] == "api_upload"

    def test_mismatched_arguments_are_ignored(self) -> None:
        # A forged message whose args do not fit the task's signature is
        # dropped rather than left to raise (and run failure handling).
        task = ingest_app.app.tasks["sbom_graph_enrichment.ingest_tasks.ingest_vex"]
        task.push_request(
            callbacks=None, errbacks=None, chain=None, chord=None, group=None
        )
        try:
            with pytest.raises(Ignore):
                task({}, "extra", "args", "here")
        finally:
            task.pop_request()


class _Message:
    """The two things message_refusal_reason reads from a kombu Message."""

    def __init__(self, headers: dict | None, payload: object) -> None:
        self.headers = headers
        self._payload = payload

    def decode(self) -> object:
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class TestMessageRefusalReason:
    @pytest.fixture(autouse=True)
    def _load_ingest_tasks(self) -> None:
        ingest_app.app.loader.import_default_modules()

    @pytest.fixture
    def vex(self):
        return ingest_app.app.tasks["sbom_graph_enrichment.ingest_tasks.ingest_vex"]

    def _headers(self, **extra: object) -> dict:
        return {
            "task": "sbom_graph_enrichment.ingest_tasks.ingest_vex",
            "id": "x",
            **extra,
        }

    def test_plain_ingest_message_allowed(self, vex) -> None:
        msg = _Message(self._headers(), [[{"@context": "x"}], {}, {"callbacks": None}])
        assert ingest_app.message_refusal_reason(vex, msg) is None

    @pytest.mark.parametrize(
        ("headers", "payload"),
        [
            (None, [[{}], {}, {}]),  # protocol 1: no task header
            ({"task": "celery.group"}, [[{}], {}, {}]),  # name differs from the task
            ({"group": "g-evil"}, [[{}], {}, {}]),
            ({"eta": "2026-12-30T00:00:00"}, [[{}], {}, {}]),
            ({"expires": "2026-12-30T00:00:00"}, [[{}], {}, {}]),
            ({}, ValueError("bad json")),
            ({}, {"args": []}),
            ({}, [[{}], {}, "not-a-dict"]),
            ({}, [[{}, "extra"], {}, {}]),
            ({}, ["not-a-list", {}, {}]),
            ({}, [[{}], {}, {"errbacks": [{"task": "x"}]}]),
            ({}, [[{}], {}, {"chord": {"task": "x"}}]),
        ],
    )
    def test_refused(self, vex, headers, payload) -> None:
        h = None if headers is None else {**self._headers(), **headers}
        assert ingest_app.message_refusal_reason(vex, _Message(h, payload)) is not None

    def test_consumer_drops_unknown_task_without_writing_a_result(self) -> None:
        rejected = []

        class _Msg:
            def __init__(self) -> None:
                self.headers = {
                    "task": "sbom_graph_enrichment.tasks.compute_trust_score",
                    "id": "job-1",
                }

            def reject_log_error(self, *args: object) -> None:
                rejected.append(args)

        consumer = ingest_app.IngestConsumer.__new__(ingest_app.IngestConsumer)
        consumer.connection_errors = ()
        consumer.on_unknown_task(None, _Msg(), KeyError("x"))
        assert len(rejected) == 1

    def test_ingest_tasks_do_not_track_started(self) -> None:
        for name in INGEST_TASK_NAMES:
            assert ingest_app.app.tasks[name].track_started is False
