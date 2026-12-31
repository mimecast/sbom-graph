"""One bounded ``refresh_upstream_latest`` run (design §4.3).

A run, under a Redis lock in the broker database:

1. **Backfill** ``upstream_key`` on up to :attr:`Settings.backfill` external
   nodes that have a ``package_url`` and neither a key nor a status, with the
   model's :func:`sbom_graph_model.upstream_key.upstream_key_for_purl`; nodes
   it rejects get ``upstream_status = "unsupported"``.
2. **Internal libraries**: up to :attr:`Settings.internal_batch` internal
   projects get the §4.4 fields from the graph (``upstream_source =
   "ingested"``), with no external call.
3. **External packages**: up to :attr:`Settings.batch` ``upstream_key``\\ s
   that an internal project's latest (or latest-minor) release uses directly
   (``latest_internal_direct_count`` or ``latest_minor_internal_direct_count``
   above 0; a missing count is *not* eligible), where any node is unchecked or
   the oldest check is older than the TTL, never-checked keys first. Each gets
   one GetPackage call and one ``UNWIND`` write.

Steps 1 and 3 run only when the lookup is enabled (:func:`lookup_enabled`,
checked here on every run, because a forged queue message reaches the worker
directly). Step 2 sends nothing anywhere, so internal libraries keep working
with the lookup off (§2 item 4).

**Never sent:** a key with any internal-labelled node, or whose
``(project_group, project_name)`` has an internal-labelled node, or that the
purl of *any* internal-labelled node maps to (read once per run, so a
different spelling or group of the same package counts, review finding H1),
or whose node matches an internal prefix rule in any canonical spelling
(``Persistence.is_internal``); such a key is marked ``unsupported`` instead,
and the backfill never sets one (§4.1, §6). The internal label is the
configured ``FALKORDB_INTERNAL_LABEL`` *and* ``INTERNAL``, the label ingest
applies, so a deployment with a custom label is never less safe.

**Budgets:** the run stops at the batch, at :attr:`Settings.run_seconds` of
wall time (each request's body read is cut at the same deadline), or after
:data:`MAX_CONSECUTIVE_TRANSIENT` transient failures in a row. Reads are
keyset-paged below the result-set cap, or LIMITed below it; a
``ResultCapReached`` stops the run with nothing written for that page.

**Writes** set every field of :data:`.fields.FIELDS` (null where it has no
value), so no stale value from an earlier answer survives. Query texts are
constants and every value is a parameter (AGENTS.md rule 9).

The data is informational only (threat model T8): nothing here creates a
certifier result or schedules a trust-score computation.

Measured 2026-12-30, FalkorDB v4.24.1 in Docker on an Apple M-series laptop
(``tests/test_upstream_refresh_falkordb.py::TestBenchmark``, three runs): on
20,000 external versions in 4,000 keys (every key eligible, none checked)
plus 2,000 internal versions in 200 projects, the external selection
aggregate (:data:`SELECT_KEYS_QUERY`, ``LIMIT 200``) took 14 ms, the
internal-project selection 10 ms and one per-package write of 5 nodes
0.6-0.7 ms. On 100,000 external versions in 20,000 keys the selection took
83 ms, far below the 1 s at which design §8 would move to a per-key due time.
Field computation for a 50,000-version package (the validation cap) took
0.08 s (npm) and 0.17 s (Maven), sort included.
"""

from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar

import httpx
from celery.exceptions import SoftTimeLimitExceeded
from sbom_graph_model.result_cap import PAGE_ROWS, ResultCapReached
from sbom_graph_model.upstream_key import (
    upstream_key_for_purl,
    upstream_version_for_purl,
)

from ..celery_app import parse_enrichment_sources
from .client import fetch_package
from .fields import (
    FIELDS,
    SOURCE_DEPSDEV,
    PackageIndex,
    empty_fields,
    internal_fields,
)
from .internal_guard import internal_upstream_keys
from .versions import MAX_VERSION_LENGTH, SUPPORTED_SYSTEMS

logger = logging.getLogger(__name__)

RunQuery = Callable[[str, dict[str, Any]], list[dict[str, Any]]]

#: Redis key of the run lock, in the broker database. The ``sbom-enrichment``
#: ACL user's key pattern ``~enrichment[^-A-Za-z0-9_.]*`` covers it.
LOCK_KEY = "enrichment:upstream_latest:lock"
#: Lock expiry; longer than the task's hard time limit.
LOCK_SECONDS = 300
#: Compare-and-delete: a run never deletes another run's lock.
RELEASE_SCRIPT = (
    "if redis.call('get',KEYS[1])==ARGV[1] then "
    "return redis.call('del',KEYS[1]) end return 0"
)
#: Celery limits of the task; both below :data:`LOCK_SECONDS`.
SOFT_TIME_LIMIT = 270
TIME_LIMIT = 290
#: Consecutive transient failures that end a run.
MAX_CONSECUTIVE_TRANSIENT = 5
#: Node ids read per key page and per internal-project page.
NODE_PAGE = 1_000
#: Backfill read page.
BACKFILL_PAGE = 1_000
#: Bounds of ``UPSTREAM_LATEST_TTL`` in seconds: the API's
#: (``sbom_graph_api.config.UPSTREAM_LATEST_TTL_MIN``/``_MAX``), so both read
#: one TTL (review finding L1).
TTL_MIN = 1
TTL_MAX = 365 * 86_400

_INTERNAL = "($internal_label IN labels(v) OR 'INTERNAL' IN labels(v))"
_SET_FIELDS = ",\n        ".join(f"v.{f} = r.{f}" for f in FIELDS)

BACKFILL_READ_QUERY = f"""
    MATCH (v:Version)
    WHERE v.package_url IS NOT NULL AND v.upstream_key IS NULL
      AND v.upstream_status IS NULL AND NOT {_INTERNAL} AND id(v) > $after
    RETURN id(v) AS id, v.package_url AS purl,
           coalesce(v.project_group, '') AS grp, v.project_name AS project
    ORDER BY id LIMIT $limit
"""

BACKFILL_KEY_QUERY = f"""
    UNWIND $rows AS r
    MATCH (v:Version) WHERE id(v) = r.id AND NOT {_INTERNAL}
    SET v.upstream_key = r.key
    RETURN count(v) AS n
"""

BACKFILL_UNSUPPORTED_QUERY = f"""
    UNWIND $ids AS i
    MATCH (v:Version) WHERE id(v) = i AND NOT {_INTERNAL}
    SET v.upstream_status = 'unsupported', v.upstream_checked_at = $now
    RETURN count(v) AS n
"""

#: One aggregate per run: the keys due, never-checked first, then oldest.
SELECT_KEYS_QUERY = """
    MATCH (v:Version)
    WHERE v.upstream_key IS NOT NULL
    WITH v.upstream_key AS key,
         max(CASE WHEN coalesce(v.latest_internal_direct_count, 0) > 0
                    OR coalesce(v.latest_minor_internal_direct_count, 0) > 0
                  THEN 1 ELSE 0 END) AS eligible,
         min(CASE WHEN v.upstream_checked_at IS NULL THEN 0 ELSE 1 END) AS all_checked,
         min(v.upstream_checked_at) AS oldest
    WHERE eligible = 1 AND (all_checked = 0 OR oldest < $cutoff)
    RETURN key
    ORDER BY all_checked, oldest, key
    LIMIT $limit
"""

KEY_NODES_QUERY = f"""
    MATCH (v:Version {{upstream_key: $key}})
    WHERE id(v) > $after
    RETURN id(v) AS id, v.package_url AS purl, v.name AS name,
           coalesce(v.project_group, '') AS grp, v.project_name AS project,
           {_INTERNAL} AS internal
    ORDER BY id LIMIT $limit
"""

#: Internal-labelled nodes sharing a project with the key's nodes.
INTERNAL_TWIN_QUERY = """
    UNWIND $projects AS p
    MATCH (u:Version {project_name: p.name})
    WHERE coalesce(u.project_group, '') = p.grp
      AND ($internal_label IN labels(u) OR 'INTERNAL' IN labels(u))
    RETURN count(u) AS n
"""

WRITE_EXTERNAL_QUERY = f"""
    UNWIND $rows AS r
    MATCH (v:Version) WHERE id(v) = r.id AND v.upstream_key = $key
      AND NOT {_INTERNAL}
    SET {_SET_FIELDS}
    RETURN count(v) AS n
"""

SELECT_INTERNAL_QUERY = f"""
    MATCH (v:Version)
    WHERE {_INTERNAL} AND v.project_name IS NOT NULL AND v.latest_version IS NOT NULL
    WITH coalesce(v.project_group, '') AS grp, v.project_name AS name,
         max(CASE WHEN coalesce(v.latest_internal_direct_count, 0) > 0
                    OR coalesce(v.latest_minor_internal_direct_count, 0) > 0
                  THEN 1 ELSE 0 END) AS eligible,
         min(CASE WHEN v.upstream_checked_at IS NULL
                    OR coalesce(v.upstream_source, '') <> 'ingested'
                    OR coalesce(v.upstream_latest_version, '') <> v.latest_version
                  THEN 0 ELSE 1 END) AS current,
         min(v.upstream_checked_at) AS oldest
    WHERE eligible = 1 AND (current = 0 OR oldest < $cutoff)
    RETURN grp, name
    ORDER BY current, oldest, grp, name
    LIMIT $limit
"""

PROJECT_NODES_QUERY = f"""
    MATCH (v:Version {{project_name: $name}})
    WHERE coalesce(v.project_group, '') = $grp AND id(v) > $after
    OPTIONAL MATCH (v)-[:PRODUCED_BY_SBOM]->(s:SBOMRecord)
    WITH v, min(s.ingested_at) AS ingested_at
    RETURN id(v) AS id, v.name AS version, ingested_at,
           v.latest_version AS latest_version,
           v.latest_approximate AS approx, {_INTERNAL} AS internal
    ORDER BY id LIMIT $limit
"""

WRITE_INTERNAL_QUERY = f"""
    UNWIND $rows AS r
    MATCH (v:Version) WHERE id(v) = r.id AND {_INTERNAL}
    SET {_SET_FIELDS}
    RETURN count(v) AS n
"""


@dataclass(frozen=True)
class Settings:
    """Task settings; defaults are the design's (§4.3)."""

    interval: int = 600
    ttl: int = 86_400
    batch: int = 200
    run_seconds: int = 240
    rate_per_minute: int = 60
    internal_batch: int = 500
    backfill: int = 5_000

    # Not a field (ClassVar): the variable for each setting.
    _ENV: ClassVar[dict[str, str]] = {
        "interval": "UPSTREAM_LATEST_INTERVAL",
        "ttl": "UPSTREAM_LATEST_TTL",
        "batch": "UPSTREAM_LATEST_BATCH",
        "run_seconds": "UPSTREAM_LATEST_RUN_SECONDS",
        "rate_per_minute": "UPSTREAM_LATEST_RATE",
        "internal_batch": "UPSTREAM_LATEST_INTERNAL_BATCH",
    }

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Settings:
        """Read the ``UPSTREAM_LATEST_*`` settings.

        A missing, non-integer or non-positive value gives the default, with a
        warning naming the variable (never its value). ``run_seconds`` is
        capped below the soft time limit, and the batch below the result-set
        page, so a setting cannot make a run outlive its lock.

        ``UPSTREAM_LATEST_TTL`` follows the API's rule instead
        (``sbom_graph_api.config.upstream_latest_ttl_seconds``), so the
        report and the task never disagree: missing, blank or not an integer
        gives 86,400; an integer is clamped to [:data:`TTL_MIN`,
        :data:`TTL_MAX`] (1 s to 365 days). Before 2026-12-30 a huge value
        made every run fail with ``OverflowError`` and 0 or a negative value
        gave 86,400 here but 1 in the API (review finding L1).
        """
        env = os.environ if environ is None else environ
        values: dict[str, int] = {}
        for field, var in cls._ENV.items():
            default = getattr(cls, field)
            raw = (env.get(var) or "").strip()
            if not raw:
                continue
            try:
                value = int(raw)
            except ValueError:
                logger.warning("%s must be an integer; using %d", var, default)
                continue
            if field == "ttl":
                values["ttl"] = max(TTL_MIN, min(TTL_MAX, value))
                continue
            if value < 1:
                logger.warning("%s must be a positive integer; using %d", var, default)
                continue
            values[field] = value
        values["run_seconds"] = min(
            values.get("run_seconds", cls.run_seconds), SOFT_TIME_LIMIT - 20
        )
        values["batch"] = min(values.get("batch", cls.batch), PAGE_ROWS)
        values["internal_batch"] = min(
            values.get("internal_batch", cls.internal_batch), PAGE_ROWS
        )
        return cls(**values)


#: ``is_internal(project_group, project_name, purl)``: the prefix rules.
IsInternal = Callable[[str, str, str | None], bool]


def _no_prefix_rules(_group: str, _name: str, _purl: str | None) -> bool:
    return False


def lookup_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """The enable rule (design §2 item 4, §11 item 1).

    ``UPSTREAM_LATEST_ENABLED=true`` enables and ``false`` disables, whatever
    the certifiers. Unset or empty: enabled exactly when ``depsdev`` is in the
    *effective* certifier set, where an empty ``ENRICHMENT_SOURCES`` means
    every certifier. Any other value disables (fail closed).

    Raises:
        ValueError: ``ENRICHMENT_SOURCES`` is malformed (the worker already
            refuses to start with it).
    """
    env = os.environ if environ is None else environ
    raw = (env.get("UPSTREAM_LATEST_ENABLED") or "").strip().lower()
    if raw == "true":
        return True
    if raw:
        if raw != "false":
            logger.warning("UPSTREAM_LATEST_ENABLED is not true or false; lookup off")
        return False
    sources = parse_enrichment_sources(env.get("ENRICHMENT_SOURCES", ""))
    return sources is None or "depsdev" in sources


def internal_label_from_env(environ: Mapping[str, str] | None = None) -> str:
    """The configured internal label (``FALKORDB_INTERNAL_LABEL``)."""
    env = os.environ if environ is None else environ
    return env.get("FALKORDB_INTERNAL_LABEL") or "INTERNAL"


def acquire_lock(redis_client: Any, run_id: str) -> bool:
    """``SET enrichment:upstream_latest:lock <run-id> NX EX 300``."""
    return bool(redis_client.set(LOCK_KEY, run_id, nx=True, ex=LOCK_SECONDS))


def release_lock(redis_client: Any, run_id: str) -> bool:
    """Delete the lock only if this run still holds it (compare-and-delete)."""
    return bool(redis_client.eval(RELEASE_SCRIPT, 1, LOCK_KEY, run_id))


class RateBucket:
    """Token bucket for this task's own deps.dev rate (design §4.3).

    One token at a time, refilled at ``per_minute / 60`` per second, so calls
    are spread evenly. :meth:`acquire` refuses a wait that would pass the
    run's deadline instead of sleeping through it.
    """

    def __init__(
        self,
        per_minute: int,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.rate = per_minute / 60.0
        self.clock = clock
        self.sleep = sleep
        self._next = 0.0
        self._lock = threading.Lock()

    def acquire(self, deadline: float) -> bool:
        """Wait for a token; ``False`` (no token taken) if past ``deadline``."""
        with self._lock:
            now = self.clock()
            start = max(now, self._next)
            if start > deadline:
                return False
            self._next = start + 1.0 / self.rate
        if start > now:
            self.sleep(start - now)
        return True


_BUCKET: RateBucket | None = None


def _bucket(settings: Settings) -> RateBucket:
    """The process's bucket (the lock means one run uses it at a time)."""
    global _BUCKET  # pylint: disable=global-statement
    if _BUCKET is None or abs(_BUCKET.rate - settings.rate_per_minute / 60.0) > 1e-9:
        _BUCKET = RateBucket(settings.rate_per_minute)
    return _BUCKET


class _Stop(Exception):
    """A budget is spent; the run ends cleanly."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class _Run:
    """State of one run."""

    run_query: RunQuery
    http_client: httpx.Client
    settings: Settings
    internal_label: str
    deadline: float
    now_iso: str
    clock: Callable[[], float]
    bucket: RateBucket
    stats: dict[str, Any]
    is_internal: IsInternal
    transient_in_a_row: int = 0
    #: The key of every internal-labelled node's purl, read once per run
    #: (review finding H1): never sent, never backfilled.
    internal_keys: set[str] = dataclass_field(default_factory=set)

    def matches_prefix_rule(self, node: dict[str, Any]) -> bool:
        """Whether ``node`` is internal by a prefix rule, labelled or not."""
        return self.is_internal(
            node.get("grp") or "", node.get("project") or "", node.get("purl")
        )

    def query(self, query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        return self.run_query(query, {"internal_label": self.internal_label, **params})

    def check_time(self) -> None:
        if self.clock() >= self.deadline:
            raise _Stop("time")


def _backfill(run: _Run) -> None:
    """Set ``upstream_key`` (or ``unsupported``) on up to the backfill bound."""
    after = -1
    remaining = run.settings.backfill
    while remaining > 0:
        run.check_time()
        rows = run.query(
            BACKFILL_READ_QUERY,
            {"after": after, "limit": min(BACKFILL_PAGE, remaining)},
        )
        if not rows:
            return
        keyed = []
        unsupported = []
        for row in rows:
            key = upstream_key_for_purl(row.get("purl") or "")
            if key is None or key in run.internal_keys or run.matches_prefix_rule(row):
                unsupported.append(row["id"])
            else:
                keyed.append({"id": row["id"], "key": key})
        if keyed:
            run.query(BACKFILL_KEY_QUERY, {"rows": keyed})
        if unsupported:
            run.query(
                BACKFILL_UNSUPPORTED_QUERY, {"ids": unsupported, "now": run.now_iso}
            )
        run.stats["backfilled"] += len(keyed)
        run.stats["backfill_unsupported"] += len(unsupported)
        remaining -= len(rows)
        after = rows[-1]["id"]
        if len(rows) < BACKFILL_PAGE:
            return


def _paged(run: _Run, query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
    """Every row of a keyset-paged read (``$after`` on ``id``)."""
    out: list[dict[str, Any]] = []
    after = -1
    while True:
        rows = run.query(query, {**params, "after": after, "limit": NODE_PAGE})
        out.extend(rows)
        if len(rows) < NODE_PAGE:
            return out
        after = rows[-1]["id"]


def _has_internal_twin(run: _Run, key: str, nodes: list[dict[str, Any]]) -> bool:
    # Any internal-labelled node whose purl gives this key, however spelled
    # and whatever its group (H1): the canonical key is the deps.dev name.
    if key in run.internal_keys:
        return True
    # A prefix rule (environment or admin overlay) counts even when the node
    # has no internal label yet, e.g. ingested before the rule was added (L7);
    # it is matched on every canonical spelling (Persistence.is_internal).
    if any(n.get("internal") or run.matches_prefix_rule(n) for n in nodes):
        return True
    projects = {
        (n.get("grp") or "", n.get("project")) for n in nodes if n.get("project")
    }
    if not projects:
        return False
    rows = run.query(
        INTERNAL_TWIN_QUERY,
        {"projects": [{"grp": g, "name": p} for g, p in sorted(projects)]},
    )
    return bool(rows and (rows[0].get("n") or 0) > 0)


def _write_external(
    run: _Run, key: str, nodes: list[dict[str, Any]], rows_for: Callable[[str], dict]
) -> None:
    rows = []
    for node in nodes:
        if node.get("internal"):
            continue
        version = upstream_version_for_purl(node.get("purl") or "", node.get("name"))
        rows.append({"id": node["id"], **rows_for(version or "")})
    if rows:
        run.query(WRITE_EXTERNAL_QUERY, {"key": key, "rows": rows})


def _refresh_key(run: _Run, key: str) -> None:
    """One package: checks, one GetPackage call, one write."""
    nodes = _paged(run, KEY_NODES_QUERY, {"key": key})
    if not nodes:
        return
    system, _sep, name = key.partition(":")
    if (
        _has_internal_twin(run, key, nodes)
        or system not in SUPPORTED_SYSTEMS
        or not name
    ):
        # §4.1: never sent. Logged by key only.
        logger.info("Upstream lookup skipped for %s: internal or unsupported", key)
        unsupported = empty_fields("unsupported", run.now_iso, None)
        _write_external(run, key, nodes, lambda _v: unsupported)
        run.stats["skipped_internal"] += 1
        return
    if not run.bucket.acquire(run.deadline):
        raise _Stop("time")
    run.stats["calls"] += 1
    result = fetch_package(
        run.http_client, system, name, deadline=run.deadline, clock=run.clock
    )
    if result.outcome == "transient":
        run.stats["transient"] += 1
        run.transient_in_a_row += 1
        if run.transient_in_a_row >= MAX_CONSECUTIVE_TRANSIENT:
            raise _Stop("transient_failures")
        return
    run.transient_in_a_row = 0
    if result.outcome == "ok" and result.package is not None:
        index = PackageIndex(result.package)
        cache: dict[str, dict[str, Any]] = {}

        def rows_for(version: str) -> dict[str, Any]:
            if version not in cache:
                if 0 < len(version) <= MAX_VERSION_LENGTH:
                    cache[version] = index.fields_for(version, run.now_iso)
                else:
                    row = empty_fields("ok", run.now_iso, SOURCE_DEPSDEV)
                    row.update(upstream_relation="unknown", upstream_gap="unknown")
                    cache[version] = row
            return cache[version]

        _write_external(run, key, nodes, rows_for)
        run.stats["ok"] += 1
        return
    status = "not_found" if result.outcome == "not_found" else "invalid"
    run.stats[status] += 1
    fixed = empty_fields(status, run.now_iso, SOURCE_DEPSDEV)
    _write_external(run, key, nodes, lambda _v: fixed)


def _refresh_external(run: _Run) -> None:
    cutoff = _cutoff(run)
    keys = run.query(SELECT_KEYS_QUERY, {"cutoff": cutoff, "limit": run.settings.batch})
    for row in keys:
        run.check_time()
        key = row.get("key")
        if isinstance(key, str) and key:
            run.stats["packages"] += 1
            _refresh_key(run, key)


def _refresh_internal(run: _Run) -> None:
    """Internal libraries: fields from the graph, one write per project."""
    projects = run.query(
        SELECT_INTERNAL_QUERY,
        {"cutoff": _cutoff(run), "limit": run.settings.internal_batch},
    )
    for project in projects:
        run.check_time()
        nodes = _paged(
            run, PROJECT_NODES_QUERY, {"grp": project["grp"], "name": project["name"]}
        )
        versions: dict[str, str | None] = {}
        latest: str | None = None
        approximate = False
        for node in nodes:
            version = node.get("version")
            if not isinstance(version, str) or not version:
                continue
            ingested = node.get("ingested_at")
            ingested = ingested if isinstance(ingested, str) else None
            previous = versions.get(version)
            if version not in versions or (
                ingested is not None and (previous is None or ingested < previous)
            ):
                versions[version] = ingested
            if latest is None and isinstance(node.get("latest_version"), str):
                latest = node["latest_version"]
                approximate = bool(node.get("approx"))
        if latest is None:
            continue
        computed = internal_fields(versions, latest, approximate, run.now_iso)
        rows = []
        for node in nodes:
            if not node.get("internal"):
                continue
            row = computed.get(node.get("version") or "")
            if row is None:
                row = empty_fields("ok", run.now_iso, "ingested")
                row.update(
                    upstream_latest_version=latest,
                    upstream_relation="unknown",
                    upstream_gap="unknown",
                    upstream_order_approximate=approximate,
                )
            rows.append({"id": node["id"], **row})
        if rows:
            run.query(WRITE_INTERNAL_QUERY, {"rows": rows})
        run.stats["internal_projects"] += 1


def _cutoff(run: _Run) -> str:
    now = datetime.fromisoformat(run.now_iso)
    return (now - timedelta(seconds=run.settings.ttl)).isoformat()


def run_refresh(
    run_query: RunQuery,
    http_client: httpx.Client,
    *,
    settings: Settings,
    internal_label: str,
    enabled: bool,
    clock: Callable[[], float] = time.monotonic,
    now: datetime | None = None,
    bucket: RateBucket | None = None,
    is_internal: IsInternal | None = None,
) -> dict[str, Any]:
    """Run the three steps under the budgets; the caller holds the lock.

    ``is_internal(group, name, purl)`` applies the internal prefix rules
    (environment and admin overlay); a match is never sent to deps.dev and
    never keyed. ``None`` means no rules beyond the internal labels.

    Returns:
        Counts per outcome and ``stopped`` (``None``, ``time``,
        ``transient_failures``, ``result_cap`` or ``soft_time_limit``).
    """
    stats: dict[str, Any] = dict.fromkeys(
        (
            "backfilled",
            "backfill_unsupported",
            "internal_projects",
            "packages",
            "calls",
            "ok",
            "not_found",
            "invalid",
            "transient",
            "skipped_internal",
        ),
        0,
    )
    stats.update(enabled=enabled, stopped=None)
    run = _Run(
        run_query=run_query,
        http_client=http_client,
        settings=settings,
        internal_label=internal_label,
        deadline=clock() + settings.run_seconds,
        now_iso=(now or datetime.now(UTC)).astimezone(UTC).isoformat(),
        clock=clock,
        bucket=bucket or _bucket(settings),
        stats=stats,
        is_internal=is_internal or _no_prefix_rules,
    )
    try:
        if enabled:
            # Before anything is keyed or sent (H1).
            run.internal_keys = internal_upstream_keys(run_query, internal_label)
            _backfill(run)
        _refresh_internal(run)
        if enabled:
            _refresh_external(run)
    except _Stop as stop:
        stats["stopped"] = stop.reason
    except ResultCapReached:
        logger.exception("Upstream refresh stopped: a read reached the result-set cap")
        stats["stopped"] = "result_cap"
    except SoftTimeLimitExceeded:
        logger.warning("Upstream refresh stopped at the soft time limit")
        stats["stopped"] = "soft_time_limit"
    return stats


def run_locked(
    run_query: RunQuery,
    http_client: httpx.Client,
    redis_client: Any,
    environ: Mapping[str, str] | None = None,
    *,
    external_allowed: bool = True,
    **kwargs: Any,
) -> dict[str, Any]:
    """Check the enable rule, take the lock, run, release the lock.

    Args:
        run_query: Executes a query and returns its rows as dicts.
        http_client: Shared ``httpx.Client``.
        redis_client: Client on the broker database (for the lock).
        environ: Settings source (default ``os.environ``).
        external_allowed: ``False`` when the internal prefix rules could not
            be read in full; deps.dev is then not called (and nothing is
            backfilled), because an internal name might not be recognised.
        **kwargs: Passed to :func:`run_refresh` (tests: clock, now, bucket).

    Returns:
        ``{"status": "locked"}`` when another run holds the lock, otherwise
        ``{"status": "ok", **stats}``.
    """
    env = os.environ if environ is None else environ
    enabled = lookup_enabled(env)
    if enabled and not external_allowed:
        # Fail closed (L7): without the full prefix rules an internal package
        # could look external, and its name would be sent to deps.dev.
        logger.warning(
            "Upstream lookup skipped this run: internal prefix rules unavailable"
        )
        enabled = False
    settings = Settings.from_env(env)
    run_id = uuid.uuid4().hex
    try:
        acquired = acquire_lock(redis_client, run_id)
    except Exception:  # pylint: disable=broad-exception-caught
        # Fail closed: without the lock two runs could overlap.
        logger.warning("Upstream refresh skipped: lock unavailable", exc_info=True)
        return {"status": "lock_error"}
    if not acquired:
        logger.info("Upstream refresh skipped: another run holds the lock")
        return {"status": "locked"}
    try:
        stats = run_refresh(
            run_query,
            http_client,
            settings=settings,
            internal_label=internal_label_from_env(env),
            enabled=enabled,
            **kwargs,
        )
    finally:
        try:
            release_lock(redis_client, run_id)
        except Exception:  # pylint: disable=broad-exception-caught
            logger.warning(
                "Upstream refresh lock not released; it expires", exc_info=True
            )
    logger.info(
        "Upstream refresh: enabled=%s packages=%d calls=%d internal=%d stopped=%s",
        stats["enabled"],
        stats["packages"],
        stats["calls"],
        stats["internal_projects"],
        stats["stopped"],
    )
    return {"status": "ok", **stats}
