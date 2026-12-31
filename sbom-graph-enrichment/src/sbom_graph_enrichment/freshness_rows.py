"""Rebuild the precomputed dependency-freshness rows (one run, under a lock).

Design: ``docs/design/dependency-freshness-upstream.md`` §15. The graph work
is :func:`sbom_graph_model.freshness_rows.rebuild`; this module adds what a
worker run needs around it: the enable switch, the settings, and a Redis lock
so that two runs never build at once.

* Lock: ``SET enrichment:freshness_rows:lock <run-id> NX EX 900`` in the
  broker database, released by compare-and-delete. The ``sbom-enrichment``
  ACL user's key pattern ``~enrichment[^-A-Za-z0-9_.]*`` already covers it,
  as it covers ``enrichment:upstream_latest:lock``. Residual (threat model
  D12): the ``sbom-ingest`` user shares that pattern and could hold or delete
  the lock. Holding it stops rebuilds, so the report serves older rows (with
  their ``computed_at``) and then the live query once they pass
  ``FRESHNESS_PRECOMPUTED_MAX_AGE``. Deleting it lets two runs overlap; the
  writer then refuses to flip to a table that lost rows, never deletes the
  current slot, and never flips back to an older generation.
* The task takes no arguments, so a forged queue message can only start a
  run that the lock, the grace period and the budget already bound.
* No outbound calls: the rows are computed from the graph alone.
"""

from __future__ import annotations

import logging
import os
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from sbom_graph_model import freshness_rows

logger = logging.getLogger(__name__)

#: Redis key of the run lock, in the broker database.
LOCK_KEY = "enrichment:freshness_rows:lock"
#: Lock expiry; longer than the task's hard time limit.
LOCK_SECONDS = 900
#: Celery limits of the task; both below :data:`LOCK_SECONDS`.
SOFT_TIME_LIMIT = 840
TIME_LIMIT = 870
#: Compare-and-delete: a run never deletes another run's lock.
RELEASE_SCRIPT = (
    "if redis.call('get',KEYS[1])==ARGV[1] then "
    "return redis.call('del',KEYS[1]) end return 0"
)

#: Defaults and bounds (seconds unless stated).
DEFAULT_INTERVAL = 600
DEFAULT_RUN_SECONDS = 600
#: The budget stays below the soft time limit, so a run that hits it still
#: logs and releases the lock itself.
MAX_RUN_SECONDS = SOFT_TIME_LIMIT - 60
DEFAULT_TTL = 86_400
TTL_MAX = 365 * 86_400
MAX_NAME_BATCH = 5000

RunQuery = Callable[[str, dict[str, Any]], list[dict[str, Any]]]


def _int_env(
    env: Mapping[str, str], name: str, default: int, low: int, high: int
) -> int:
    """An integer setting clamped to ``[low, high]``.

    Missing, blank or not an integer gives ``default``, with a warning that
    names the variable only (never its value).
    """
    raw = (env.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        logger.warning("%s is not an integer; using %d", name, default)
        return default
    return max(low, min(high, value))


def interval_seconds(environ: Mapping[str, str] | None = None) -> int:
    """``FRESHNESS_ROWS_INTERVAL``: seconds between runs (default 600)."""
    env = os.environ if environ is None else environ
    return _int_env(env, "FRESHNESS_ROWS_INTERVAL", DEFAULT_INTERVAL, 60, 86_400)


def enabled(environ: Mapping[str, str] | None = None) -> bool:
    """``FRESHNESS_ROWS_ENABLED``: anything but ``false`` is on (default on)."""
    env = os.environ if environ is None else environ
    return (env.get("FRESHNESS_ROWS_ENABLED") or "true").strip().lower() != "false"


@dataclass(frozen=True)
class Settings:
    """One run's settings, read from the environment on every run."""

    run_seconds: int = DEFAULT_RUN_SECONDS
    name_batch: int = freshness_rows.DEFAULT_NAME_BATCH
    ttl: int = DEFAULT_TTL
    internal_label: str = "INTERNAL"

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Settings:
        """Read ``FRESHNESS_ROWS_RUN_SECONDS``, ``FRESHNESS_ROWS_BATCH``,
        ``UPSTREAM_LATEST_TTL`` (the same TTL as the report and the upstream
        refresh) and ``FALKORDB_INTERNAL_LABEL``."""
        env = os.environ if environ is None else environ
        return cls(
            run_seconds=_int_env(
                env,
                "FRESHNESS_ROWS_RUN_SECONDS",
                DEFAULT_RUN_SECONDS,
                1,
                MAX_RUN_SECONDS,
            ),
            name_batch=_int_env(
                env,
                "FRESHNESS_ROWS_BATCH",
                freshness_rows.DEFAULT_NAME_BATCH,
                1,
                MAX_NAME_BATCH,
            ),
            ttl=_int_env(env, "UPSTREAM_LATEST_TTL", DEFAULT_TTL, 1, TTL_MAX),
            internal_label=env.get("FALKORDB_INTERNAL_LABEL") or "INTERNAL",
        )


def acquire_lock(redis_client: Any, run_id: str) -> bool:
    """``SET enrichment:freshness_rows:lock <run-id> NX EX 900``."""
    return bool(redis_client.set(LOCK_KEY, run_id, nx=True, ex=LOCK_SECONDS))


def release_lock(redis_client: Any, run_id: str) -> bool:
    """Delete the lock only if this run still holds it (compare-and-delete)."""
    return bool(redis_client.eval(RELEASE_SCRIPT, 1, LOCK_KEY, run_id))


def run_locked(
    run_query: RunQuery,
    redis_client: Any,
    environ: Mapping[str, str] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Check the switch, take the lock, rebuild, release the lock.

    Args:
        run_query: Executes a query and returns its rows as dicts.
        redis_client: Client on the broker database (for the lock).
        environ: Settings source (default ``os.environ``).
        **kwargs: Passed to :func:`sbom_graph_model.freshness_rows.rebuild`
            (tests: ``clock``, ``now``).

    Returns:
        ``{"status": "disabled" | "locked" | "lock_error" | "invalid_label"}``,
        or the result of the rebuild.
    """
    env = os.environ if environ is None else environ
    if not enabled(env):
        return {"status": "disabled"}
    settings = Settings.from_env(env)
    try:
        label = freshness_rows.checked_label(settings.internal_label)
    except ValueError:
        logger.error("FALKORDB_INTERNAL_LABEL is not a plain identifier; not rebuilt")
        return {"status": "invalid_label"}
    run_id = uuid.uuid4().hex
    try:
        acquired = acquire_lock(redis_client, run_id)
    except Exception:  # pylint: disable=broad-exception-caught
        # Fail closed: without the lock two runs could overlap.
        logger.warning("Freshness rows not rebuilt: lock unavailable", exc_info=True)
        return {"status": "lock_error"}
    if not acquired:
        logger.info("Freshness rows not rebuilt: another run holds the lock")
        return {"status": "locked"}
    try:
        result = freshness_rows.rebuild(
            run_query,
            label,
            ttl_seconds=settings.ttl,
            run_seconds=settings.run_seconds,
            name_batch=settings.name_batch,
            **kwargs,
        )
    finally:
        try:
            release_lock(redis_client, run_id)
        except Exception:  # pylint: disable=broad-exception-caught
            logger.warning(
                "Freshness rows lock not released; it expires", exc_info=True
            )
    logger.info(
        "Freshness rows: status=%s rows=%s seconds=%s",
        result.get("status"),
        result.get("rows"),
        result.get("seconds"),
    )
    return result
