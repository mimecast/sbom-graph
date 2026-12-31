"""Celery app for the ingest worker pool: ingest tasks only, no follow-up work.

The ``ingest`` queue can be written by the API and by the internet-facing
release listener (their FalkorDB ACL users may ``LPUSH`` to it).  The ingest
worker therefore treats every message as untrusted, and refuses it *before
execution* (in the worker's task strategy, :func:`ingest_strategy`) unless:

* the task is one of :data:`INGEST_TASK_NAMES`.  This app imports only
  :mod:`sbom_graph_enrichment.ingest_tasks`, so enrichment tasks such as
  ``compute_trust_score`` are not registered at all, and Celery's built-in
  tasks (``celery.group``, ``celery.backend_cleanup`` ...), which every app
  registers, are refused by name;
* it carries no ``link``, ``link_error``, chain, chord or group, and no ETA
  or expiry: those make the worker publish follow-up tasks, write group
  state or run Celery's failure handling on the sender's behalf;
* its arguments bind to the task's signature and its ``source`` is one of
  :data:`INGEST_SOURCES`.

How a message is refused matters.  ``Reject`` or any other exception raised
while the task runs goes through ``backend.mark_as_failure``, which stores a
FAILURE result under the sender-chosen task ID and *calls the message's
errbacks and chord handling*: a refused message could still publish
``compute_trust_score`` with a forged task ID, or crash the worker on a
forged chord.  So a refused message is rejected (``requeue=False``) at
the strategy, before a ``Request`` runs: no task code, no STARTED or FAILURE
result, no errback, no chord.  Unregistered task names get the same
treatment from :class:`IngestConsumer` (Celery's default stores a FAILURE
result for them).  :class:`IngestOnlyTask` repeats the check inside the task
and raises ``Ignore`` (which stores nothing and calls nothing) in case a
message ever reaches execution another way.  ``task_track_started`` is off
here, so even an accepted message writes no STARTED state.

What this does not do: it cannot tell which producer sent a message, and the
task ID is chosen by the sender.  Both producers may write the same queue,
so the listener can still claim ``source="api_upload"``, and an accepted
ingest task sent with another job's ID overwrites that job's result.
Recording the producer reliably needs signed messages or a queue per
producer with a worker per queue (threat model T11).

Run with ``celery -A sbom_graph_enrichment.ingest_app worker -Q ingest``.
Design: docs/design/e4-s2-falkordb-acl-users.md, "Ingest worker task allow-list".
"""

from __future__ import annotations

import inspect
import logging
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

from celery import Celery, Task
from celery.exceptions import Ignore
from celery.signals import worker_process_init, worker_process_shutdown
from celery.worker.consumer import Consumer
from celery.worker.strategy import default as _default_strategy

# Broker/result URLs, TLS options and log redaction come from the shared
# module so the two worker pools cannot drift apart.
from .celery_app import app as _base_app
from .persistence_helpers import _on_worker_process_init, _on_worker_process_shutdown

logger = logging.getLogger(__name__)

#: The only tasks the ingest worker will run.
INGEST_TASK_NAMES: frozenset[str] = frozenset(
    {
        "sbom_graph_enrichment.ingest_tasks.ingest_cyclonedx",
        "sbom_graph_enrichment.ingest_tasks.ingest_spdx",
        "sbom_graph_enrichment.ingest_tasks.ingest_sbom",
        "sbom_graph_enrichment.ingest_tasks.ingest_vex",
    }
)

#: Provenance values the producers send (API: ``api_upload``; listener:
#: ``webhook``).  Producer-claimed, not authenticated; see the module docstring.
INGEST_SOURCES: frozenset[str] = frozenset({"api_upload", "webhook"})

_FOLLOW_UP_FIELDS = ("callbacks", "errbacks", "chain", "chord", "group")


def refusal_reason(name: str, request: Any, call_args: dict[str, Any]) -> str | None:
    """Return why an ingest-queue message must not run, or ``None`` if it may.

    Args:
        name: The task name from the message.
        request: The task request (``self.request``); only the follow-up
            fields are read.
        call_args: The task's arguments bound to parameter names.
    """
    if name not in INGEST_TASK_NAMES:
        return "task is not an ingest task"
    for field in _FOLLOW_UP_FIELDS:
        if getattr(request, field, None):
            return f"ingest tasks may not carry {field}"
    source = call_args.get("source")
    if source is not None and source not in INGEST_SOURCES:
        return "unknown ingest source"
    return None


def _bound_args(task: Task, args: Any, kwargs: Any) -> dict[str, Any] | None:
    """The call's arguments by parameter name, or ``None`` if they do not fit."""
    if not isinstance(args, (list, tuple)) or not isinstance(kwargs, dict):
        return None
    try:
        return dict(inspect.signature(task.run).bind(*args, **kwargs).arguments)
    except TypeError:
        return None


def message_refusal_reason(task: Task, message: Any) -> str | None:
    """Return why a broker message for ``task`` must not run, or ``None``.

    Reads only the message (headers and decoded body), so it can run before
    Celery builds a ``Request``.  Only Celery protocol 2 messages with a JSON
    body of ``[args, kwargs, embed]`` are accepted.
    """
    headers = message.headers or {}
    name = headers.get("task")
    if not isinstance(name, str):
        return "not a protocol 2 task message"
    if name not in INGEST_TASK_NAMES or name != task.name:
        return "task is not an ingest task"
    if headers.get("group") or headers.get("eta") or headers.get("expires"):
        return "ingest tasks may not carry a group, ETA or expiry"
    try:
        payload = message.decode()
    except Exception:  # noqa: BLE001 -- any decode failure is a refusal
        return "message body does not decode"
    if not (isinstance(payload, (list, tuple)) and len(payload) == 3):
        return "message body is not [args, kwargs, embed]"
    args, kwargs, embed = payload
    if embed is not None and not isinstance(embed, dict):
        return "message body is not [args, kwargs, embed]"
    call_args = _bound_args(task, args, kwargs)
    if call_args is None:
        return "arguments do not match the task"
    return refusal_reason(name, SimpleNamespace(**(embed or {})), call_args)


def _log_refusal(task_id: Any, name: Any, reason: str) -> None:
    # Task id and name only: the arguments are attacker-controlled and may
    # be large.  %r keeps a forged id or name on one log line.
    logger.warning("Refused ingest-queue message %r (%r): %s", task_id, name, reason)


def ingest_strategy(
    task: Task, app: Celery, consumer: Any, **kwargs: Any
) -> Callable[..., Any]:
    """Task strategy that refuses untrusted messages before execution.

    Wraps Celery's default strategy.  A refused message is rejected without
    requeue through the consumer's own ``reject`` callback, so it is removed
    from the broker and from kombu's ``unacked`` set, and nothing else
    happens: no result, no event handlers, no errbacks.
    """
    handler = _default_strategy(task, app, consumer, **kwargs)

    def guarded(
        message: Any, body: Any, ack: Any, reject: Any, callbacks: Any, **kw: Any
    ) -> Any:
        reason = message_refusal_reason(task, message)
        if reason is not None:
            headers = message.headers or {}
            _log_refusal(headers.get("id"), headers.get("task"), reason)
            reject(logger, consumer.connection_errors, False)
            return None
        return handler(message, body, ack, reject, callbacks, **kw)

    return guarded


class IngestConsumer(Consumer):
    """Worker consumer whose unknown-task handling writes nothing.

    Celery's default stores a FAILURE result under the message's task ID,
    which the sender chooses: a forged unregistered task could overwrite the
    status of another ingest job.
    """

    def on_unknown_task(self, body: Any, message: Any, exc: Exception) -> None:
        """Log and drop a message for a task this app does not register."""
        headers = message.headers or {}
        _log_refusal(headers.get("id"), headers.get("task"), "task is not registered")
        message.reject_log_error(logger, self.connection_errors)


class IngestOnlyTask(Task):
    """Base class for every task on the ingest app, built-ins included."""

    Strategy = "sbom_graph_enrichment.ingest_app:ingest_strategy"
    # A STARTED write would let a refused or forged message touch the result
    # of a sender-chosen task ID before any check.
    track_started = False

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        """Second check, inside the task: refuse with ``Ignore``.

        :func:`ingest_strategy` refuses before execution; this only matters
        if a message reaches execution another way.  ``Ignore`` acks the
        message and stores no result, calls no errback and runs no chord
        handling (``Reject`` and other exceptions do all three).
        """
        call_args = _bound_args(self, args, kwargs)
        if call_args is None:
            reason: str | None = "arguments do not match the task"
        else:
            reason = refusal_reason(self.name, self.request, call_args)
        if reason is not None:
            _log_refusal(self.request.id, self.name, reason)
            raise Ignore(reason)
        return super().__call__(*args, **kwargs)


app = Celery(
    "sbom_graph_enrichment_ingest", task_cls=IngestOnlyTask, set_as_current=False
)

_SHARED_SETTINGS = (
    "broker_url",
    "result_backend",
    "task_serializer",
    "accept_content",
    "result_serializer",
    "result_expires",
    "timezone",
    "enable_utc",
    "broker_connection_retry_on_startup",
    "task_acks_late",
    "worker_prefetch_multiplier",
    "broker_use_ssl",
    "redis_backend_use_ssl",
)
app.conf.update({key: _base_app.conf.get(key) for key in _SHARED_SETTINGS})
app.conf.update(
    task_default_queue="ingest",
    task_track_started=False,
    worker_consumer="sbom_graph_enrichment.ingest_app:IngestConsumer",
    # Only the ingest tasks: sbom_graph_enrichment.tasks is never imported.
    imports=("sbom_graph_enrichment.ingest_tasks",),
)

worker_process_init.connect(_on_worker_process_init)
worker_process_shutdown.connect(_on_worker_process_shutdown)
