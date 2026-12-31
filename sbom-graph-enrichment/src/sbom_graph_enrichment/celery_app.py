"""Celery application factory for the enrichment pipeline.

Configures Celery to use FalkorDB's Redis instance (database 1) as both
the broker and result backend, keeping infrastructure minimal.

**Password handling**: Celery's standard Redis transport requires the
password to be embedded in the broker URL (``redis://:pw@host/db``).
``broker_transport_options`` only supports a separate password for Redis
Sentinel deployments, which we do not use.  To prevent the credential
from leaking into logs, a :class:`_RedactSecretsFilter` is attached to
the ``celery`` and ``kombu`` loggers as defence-in-depth.
"""

import json
import logging
import os
import re
import ssl
from collections.abc import Mapping
from urllib.parse import quote

from celery import Celery
from celery.signals import worker_process_init, worker_process_shutdown
from sbom_graph_model.k8s_service_host import resolve_k8s_service_link_host
from sbom_graph_model.log_redaction import install_redaction

_redis_host_raw = os.environ.get("FALKORDB_HOST", "localhost") or "localhost"
_REDIS_HOST = resolve_k8s_service_link_host(_redis_host_raw)
_REDIS_PORT = os.environ.get("FALKORDB_PORT", "6379")
# Each component has its own Redis ACL user (docs/design/e4-s2-falkordb-acl-users.md);
# empty means Redis's ``default`` user, for local development.
_REDIS_USERNAME = os.environ.get("FALKORDB_USERNAME", "")
_REDIS_PASSWORD = os.environ.get("FALKORDB_PASSWORD", "")
_BROKER_DB = os.environ.get("CELERY_BROKER_DB", "1")
_RESULT_DB = os.environ.get("CELERY_RESULT_DB", "2")
_REDIS_SSL = os.environ.get("CELERY_REDIS_SSL", "false").lower() == "true"

_SCHEME = "rediss" if _REDIS_SSL else "redis"


def _url_auth(username: str, password: str) -> str:
    """Return the ``user:password@`` part of a Redis URL, percent-encoded.

    Percent-encoding stops a password from an operator-supplied Secret that
    contains ``@``, ``/`` or ``:`` from changing where the URL points. With
    no password the URL carries no credentials; with a password but no
    username, redis-py authenticates as ``default``.
    """
    if not password:
        return ""
    return f"{quote(username, safe='')}:{quote(password, safe='')}@"


_AUTH = _url_auth(_REDIS_USERNAME, _REDIS_PASSWORD)

BROKER_URL = f"{_SCHEME}://{_AUTH}{_REDIS_HOST}:{_REDIS_PORT}/{_BROKER_DB}"
RESULT_URL = f"{_SCHEME}://{_AUTH}{_REDIS_HOST}:{_REDIS_PORT}/{_RESULT_DB}"

app = Celery("sbom_graph_enrichment")

app.conf.update(
    broker_url=BROKER_URL,
    result_backend=RESULT_URL,
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    result_expires=86400,
    timezone="UTC",
    enable_utc=True,
    broker_connection_retry_on_startup=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_default_queue="enrichment",
)

if _REDIS_SSL:
    _ssl_opts: dict[str, object] = {"ssl_cert_reqs": ssl.CERT_REQUIRED}
    _ca_certs = os.environ.get("FALKORDB_CACERTS")
    if _ca_certs:
        _ssl_opts["ssl_ca_certs"] = _ca_certs
    _client_cert = os.environ.get("FALKORDB_CLIENT_CERT")
    _client_key = os.environ.get("FALKORDB_CLIENT_KEY")
    if _client_cert:
        _ssl_opts["ssl_certfile"] = _client_cert
    if _client_key:
        _ssl_opts["ssl_keyfile"] = _client_key
    app.conf.update(
        broker_use_ssl=_ssl_opts,
        redis_backend_use_ssl=_ssl_opts,
    )

_ENRICHMENT_INTERVAL = int(os.environ.get("ENRICHMENT_INTERVAL", "3600"))
_TRUST_SCORE_INTERVAL = int(os.environ.get("TRUST_SCORE_INTERVAL", "7200"))
_TRUST_SCORE_ENABLED = os.environ.get("TRUST_SCORE_ENABLED", "true").lower() == "true"
_CENTRALITY_REFRESH_INTERVAL = int(
    os.environ.get("CENTRALITY_REFRESH_INTERVAL", "7200"),
)
_CENTRALITY_REFRESH_ENABLED = (
    os.environ.get("CENTRALITY_REFRESH_ENABLED", "true").lower() == "true"
)
# Daily reconcile of the Version is_latest / is_latest_minor flags
# (docs/design/version-scope-filtering.md §3.2). Ingest keeps them current;
# this repairs any refresh that failed and doubles as the first-run backfill.
_VERSION_FLAGS_REFRESH_INTERVAL = int(
    os.environ.get("VERSION_FLAGS_REFRESH_INTERVAL", "86400"),
)
_VERSION_FLAGS_REFRESH_ENABLED = (
    os.environ.get("VERSION_FLAGS_REFRESH_ENABLED", "true").lower() == "true"
)

# Upstream (deps.dev) latest-release refresh
# (docs/design/dependency-freshness-upstream.md §4.3). Always scheduled: the
# task checks the enable rule itself on every run, and computes internal
# libraries' fields even with the deps.dev lookup off.


def upstream_latest_interval(environ: Mapping[str, str] | None = None) -> int:
    """``UPSTREAM_LATEST_INTERVAL`` in seconds, validated like the task's own
    settings (``upstream.refresh.Settings.from_env``): missing, blank, not an
    integer or below 1 gives 600, with a warning naming the variable only.

    Before 2026-12-30 this was ``int(...)`` at import, so a non-integer
    stopped every worker starting and 0 scheduled the task every 0 s
    (review finding L2).
    """
    env = os.environ if environ is None else environ
    raw = (env.get("UPSTREAM_LATEST_INTERVAL") or "").strip()
    if not raw:
        return 600
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if value < 1:
        logging.getLogger(__name__).warning(
            "UPSTREAM_LATEST_INTERVAL must be a positive integer; using 600"
        )
        return 600
    return value


_UPSTREAM_LATEST_INTERVAL = upstream_latest_interval()


def parse_enrichment_sources(raw: str) -> list[str] | None:
    """Parse ``ENRICHMENT_SOURCES``: a JSON array of certifier names.

    Empty or blank means every certifier (``None``), as documented. Anything
    else must be a JSON array of strings. A malformed value raises instead of
    falling back to every certifier: before 2026-12-30 a typo in a restrictive
    list (``'["osv",]'``) silently enabled all of them, sending purls to every
    third-party service. Unknown names are skipped by ``enrich_package``, which
    only ever runs fewer certifiers.

    Raises:
        ValueError: ``raw`` is set but is not a JSON array of strings. The
            message is fixed and does not echo the value.
    """
    if not raw.strip():
        return None
    try:
        value = json.loads(raw)
    except ValueError:
        value = None
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(
            "ENRICHMENT_SOURCES must be a JSON array of certifier names,"
            ' for example ["clearlydefined"]'
        )
    return value


_ENRICHMENT_SOURCES: list[str] | None = parse_enrichment_sources(
    os.environ.get("ENRICHMENT_SOURCES", "")
)

app.conf.beat_schedule = {
    "scheduled-enrichment": {
        "task": "sbom_graph_enrichment.tasks.enrich_all_packages",
        "schedule": _ENRICHMENT_INTERVAL,
        "args": (_ENRICHMENT_SOURCES,),
    },
}

if _TRUST_SCORE_ENABLED:
    app.conf.beat_schedule["propagate-effective-scores"] = {
        "task": "sbom_graph_enrichment.tasks.propagate_effective_scores",
        "schedule": _TRUST_SCORE_INTERVAL,
        "args": (),
    }

if _CENTRALITY_REFRESH_ENABLED:
    app.conf.beat_schedule["refresh-internal-centrality"] = {
        "task": "sbom_graph_enrichment.tasks.refresh_internal_centrality",
        "schedule": _CENTRALITY_REFRESH_INTERVAL,
        "args": (),
    }

if _VERSION_FLAGS_REFRESH_ENABLED:
    app.conf.beat_schedule["refresh-version-flags"] = {
        "task": "sbom_graph_enrichment.tasks.refresh_version_flags",
        "schedule": _VERSION_FLAGS_REFRESH_INTERVAL,
        "args": (),
    }

# ``expires`` drops ticks queued behind an enrichment backlog instead of
# running them back to back; the lock stops overlapping runs.
app.conf.beat_schedule["refresh-upstream-latest"] = {
    "task": "sbom_graph_enrichment.tasks.refresh_upstream_latest",
    "schedule": _UPSTREAM_LATEST_INTERVAL,
    "args": (),
    "options": {"expires": _UPSTREAM_LATEST_INTERVAL},
}

# Precomputed dependency-freshness rows (design §15). The settings helpers are
# imported next to their beat entry (the module has no Celery dependency, so
# there is no import cycle); the switch (FRESHNESS_ROWS_ENABLED) is also
# checked inside each run, since a forged message reaches the worker directly.
from .freshness_rows import enabled as _freshness_rows_enabled
from .freshness_rows import interval_seconds as _freshness_rows_interval

_FRESHNESS_ROWS_INTERVAL = _freshness_rows_interval()
if _freshness_rows_enabled():
    app.conf.beat_schedule["refresh-freshness-rows"] = {
        "task": "sbom_graph_enrichment.tasks.refresh_freshness_rows",
        "schedule": _FRESHNESS_ROWS_INTERVAL,
        "args": (),
        "options": {"expires": _FRESHNESS_ROWS_INTERVAL},
    }

# ``autodiscover_tasks`` defaults to ``related_name="tasks"`` and so only
# imports ``sbom_graph_enrichment/tasks.py``.  The asynchronous SBOM ingest
# pipeline lives in a second module, ``ingest_tasks.py``, which must be
# discovered separately or Celery will reject incoming ingest jobs with
# ``Received unregistered task of type 'sbom_graph_enrichment.ingest_tasks.*'``.
# See ``docs/ingest-pipeline.md`` for the broader rationale.
app.autodiscover_tasks(["sbom_graph_enrichment"])
app.autodiscover_tasks(["sbom_graph_enrichment"], related_name="ingest_tasks")


# ---------------------------------------------------------------------------
# Log redaction filter -- strips Redis passwords from URLs that Celery may
# emit during startup, reconnection, or error reporting.
# ---------------------------------------------------------------------------
# Matches ``redis://:pw@host:port`` and ``redis://user:pw@host:port``; the
# username (group 2) is kept so logs still say which ACL user connected.
_REDIS_URL_RE = re.compile(r"(rediss?://)([^:@/\s]*):.+@(?=[\w.-]+:\d)")


class _RedactSecretsFilter(logging.Filter):
    """Replaces ``redis://:password@host`` with ``redis://:*****@host``."""

    def filter(self, record: logging.LogRecord) -> bool:
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: (
                        _REDIS_URL_RE.sub(r"\1\2:*****@", str(v))
                        if isinstance(v, str)
                        else v
                    )
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    _REDIS_URL_RE.sub(r"\1\2:*****@", str(a))
                    if isinstance(a, str)
                    else a
                    for a in record.args
                )
        if isinstance(record.msg, str):
            record.msg = _REDIS_URL_RE.sub(r"\1\2:*****@", record.msg)
        return True


logging.getLogger("celery").addFilter(_RedactSecretsFilter())
logging.getLogger("kombu").addFilter(_RedactSecretsFilter())

# Mask secrets in every record from every logger, including exception text
# (AGENTS.md rule 10). The two filters above predate this and only cover
# Redis URLs on the celery and kombu loggers; they stay as a second layer.
install_redaction()

# Connect the worker_process_init signal so each prefork child creates
# its own Persistence (and underlying Redis connection) after the fork, and the
# worker_process_shutdown signal so those connections are closed on recycle.
from .persistence_helpers import (
    _on_worker_process_init,
    _on_worker_process_shutdown,
)

worker_process_init.connect(_on_worker_process_init)
worker_process_shutdown.connect(_on_worker_process_shutdown)
