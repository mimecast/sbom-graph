"""Real-worker tests: forged ingest-queue messages must have no side effects.

The ingest queue is writable by the internet-facing release listener
(threat model T11), so a message there is untrusted.  These tests run the
real ``sbom_graph_enrichment.ingest_app`` worker in a thread on an in-memory
broker and result backend, send the forgeries a compromised listener could
send, and check that the worker:

* publishes nothing to any queue (no errback, callback or chord follow-up);
* writes no result (not FAILURE, not STARTED) under the forged task ID,
  which the sender chooses and could set to another job's ID;
* writes no group/chord state;
* keeps running and still processes a genuine ingest task.

``scripts/verify-falkordb-acl/forge.py`` repeats these against real Redis.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterator

import pytest
from celery import _state
from celery.contrib.testing.worker import start_worker
from kombu.transport.memory import Channel

from sbom_graph_enrichment import ingest_app

APP = ingest_app.app
INGEST_VEX = "sbom_graph_enrichment.ingest_tasks.ingest_vex"
INGEST_SBOM = "sbom_graph_enrichment.ingest_tasks.ingest_sbom"
TRUST = "sbom_graph_enrichment.tasks.compute_trust_score"


def _forged_trust_signature():
    # What an attacker wants run: a trust-score rewrite on the enrichment
    # queue, with the errback's first argument (the task ID) set to a purl.
    return APP.signature(TRUST, args=[[{"score": 10.0}]], queue="enrichment")


def _queue_sizes() -> dict[str, int]:
    return {name: q.qsize() for name, q in Channel.queues.items() if q.qsize()}


@pytest.fixture(scope="module")
def worker() -> Iterator[None]:
    saved = {
        k: APP.conf.get(k)
        for k in (
            "broker_url",
            "result_backend",
            "broker_use_ssl",
            "redis_backend_use_ssl",
        )
    }
    APP.conf.update(
        broker_url="memory://",
        result_backend="cache+memory://",
        broker_use_ssl=None,
        redis_backend_use_ssl=None,
    )
    APP.loader.import_default_modules()
    vex = APP.tasks[INGEST_VEX]
    original_run = vex.run
    # A genuine ingest_vex call needs FalkorDB; the worker's behaviour, not
    # the ingest itself, is under test here.
    vex.run = lambda document: {"status": "ok", "document": document}
    # start_worker makes this app the current and default Celery app; put
    # the previous ones back afterwards, or other test modules' shared tasks
    # would resolve against the ingest app (and its guard).
    previous_current, previous_default = _state.get_current_app(), _state.default_app
    try:
        with start_worker(
            APP, pool="solo", perform_ping_check=False, queues=["ingest"]
        ):
            yield
    finally:
        vex.run = original_run
        APP.conf.update(saved)
        _state._set_current_app(previous_current)
        _state.default_app = previous_default


@pytest.fixture(autouse=True)
def _empty_queues() -> None:
    # Each test starts from empty queues, so a leftover from one test cannot
    # be blamed on the next.
    for q in Channel.queues.values():
        q.queue.clear()


def _send(name: str, args: list, **options) -> str:
    task_id = options.pop("task_id", None) or str(uuid.uuid4())
    APP.send_task(name, args=args, queue="ingest", task_id=task_id, **options)
    return task_id


def _drain(timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _queue_sizes():
            time.sleep(0.3)  # let the worker finish the last message
            return
        time.sleep(0.05)


def _stored(task_id: str):
    return APP.backend.get(APP.backend.get_key_for_task(task_id))


@pytest.mark.usefixtures("worker")
class TestForgedMessagesHaveNoSideEffects:
    @pytest.mark.parametrize(
        ("name", "args"),
        [
            (INGEST_VEX, [{"@context": "x"}]),
            ("celery.backend_cleanup", []),
            (INGEST_SBOM, ["r", {}, "a", "a", None, "evil"]),
            (TRUST, ["pkg:npm/x@1", []]),
        ],
    )
    def test_link_error_is_never_called(self, name: str, args: list) -> None:
        forged_id = "pkg:npm/left-pad@1.3.0"
        _send(name, args, task_id=forged_id, link_error=_forged_trust_signature())
        _drain()
        assert _queue_sizes() == {}
        assert _stored(forged_id) is None

    def test_link_is_never_called(self) -> None:
        tid = _send(INGEST_VEX, [{"@context": "x"}], link=_forged_trust_signature())
        _drain()
        assert _queue_sizes() == {}
        assert _stored(tid) is None

    def test_chord_and_group_write_no_state(self) -> None:
        tid = _send(
            INGEST_VEX,
            [{"@context": "x"}],
            chord=_forged_trust_signature(),
            group_id="g-evil",
        )
        _drain()
        assert _queue_sizes() == {}
        assert _stored(tid) is None
        assert APP.backend.get(APP.backend.get_key_for_group("g-evil")) is None
        assert APP.backend.get(APP.backend.get_key_for_group("g-evil") + b".j") is None

    def test_scheduled_message_refused(self) -> None:
        tid = _send(INGEST_VEX, [{"@context": "x"}], countdown=1)
        _drain()
        time.sleep(1.5)
        assert _queue_sizes() == {}
        assert _stored(tid) is None

    def test_worker_survives_and_still_ingests(self) -> None:
        _send(
            INGEST_VEX,
            [{"@context": "x"}],
            chord=_forged_trust_signature(),
            group_id="g-evil-2",
        )
        _drain()
        result = APP.AsyncResult(_send(INGEST_VEX, [{"@context": "ok"}]))
        assert result.get(timeout=10) == {
            "status": "ok",
            "document": {"@context": "ok"},
        }
