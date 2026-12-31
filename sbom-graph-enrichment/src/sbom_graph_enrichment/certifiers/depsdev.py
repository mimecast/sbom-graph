"""deps.dev certifier -- project health and activity signals.

Queries the deps.dev REST API for version-level metadata and
project-level data (scorecard scores, oss-fuzz status, advisory counts).

Maps PURL types to deps.dev system identifiers and constructs the
correct API paths.  Rate-limits at 150 req/min (deps.dev is generous
but undocumented).
"""

from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any
from urllib.parse import quote, urlparse

import httpx
from sbom_graph_model import Project
from sbom_graph_model.upstream_key import parse_upstream_purl

from ..persistence_helpers import apply_internal_prefix_overlay, get_persistence
from ..upstream.internal_guard import InternalGuard, IsInternal, RunQuery
from .base import Certifier, Finding, FindingKind

logger = logging.getLogger(__name__)

DEPSDEV_API_BASE = "https://api.deps.dev/v3"
DEPSDEV_API_ALPHA = "https://api.deps.dev/v3alpha"
_RATE_LIMIT_PER_MINUTE = 150


class _TokenBucket:
    """Thread-safe token bucket for rate-limiting."""

    def __init__(self, rate: float, capacity: int) -> None:
        self._rate = rate
        self._capacity = capacity
        self._tokens = float(capacity)
        self._last = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self) -> None:
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last
            self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
            self._last = now

            if self._tokens < 1.0:
                wait = (1.0 - self._tokens) / self._rate
                time.sleep(wait)
                self._tokens = 0.0
                self._last = time.monotonic()
            else:
                self._tokens -= 1.0


_bucket = _TokenBucket(
    rate=_RATE_LIMIT_PER_MINUTE / 60.0,
    capacity=_RATE_LIMIT_PER_MINUTE,
)


def _load_guard() -> tuple[RunQuery, str, IsInternal, bool]:
    """The worker's rules (environment and admin overlay) and graph access."""
    persistence = get_persistence()
    complete = apply_internal_prefix_overlay(persistence)
    label = os.environ.get("FALKORDB_INTERNAL_LABEL") or "INTERNAL"

    def run_query(query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        return persistence.run_query(query, params).result_set  # type: ignore[arg-type]

    def is_internal(group: str, name: str, purl: str | None) -> bool:
        project = Project()
        project.group, project.name, project.purl = group or None, name or None, purl
        return persistence.is_internal(project)

    return run_query, label, is_internal, complete


_guard: InternalGuard | None = None
_guard_lock = threading.Lock()


def get_internal_guard() -> InternalGuard:
    """The per-process :class:`InternalGuard` of every outbound certifier.

    It lives here because the deps.dev certifier was the first to use it;
    the others reach it through :func:`.outbound.refuses_internal`.
    """
    global _guard  # pylint: disable=global-statement
    with _guard_lock:
        if _guard is None:
            _guard = InternalGuard(_load_guard)
        return _guard


def purl_to_depsdev_params(purl: str) -> dict[str, str | None] | None:
    """Convert a PURL to deps.dev API path parameters.

    A thin wrapper over the model's parsing
    (:func:`sbom_graph_model.upstream_key.parse_upstream_purl`), so the
    certifier and the upstream-latest task name a package the same way
    (``docs/design/dependency-freshness-upstream.md`` §4.2): qualifiers and
    subpath stripped, every segment percent-decoded once, the type
    case-insensitive, ``gem`` mapped to ``RUBYGEMS``, PyPI names PEP 503
    and NuGet names lowercase, and empty, ``.``/``..`` and ``repository_url``
    (private registry) purls rejected.

    Returns:
        A dict with ``system``, ``package`` (decoded: encode it once with
        ``quote(package, safe="")``) and ``version`` (decoded, or ``None`` for
        a versionless purl), or ``None`` if the purl is unsupported.
    """
    parsed = parse_upstream_purl(purl)
    if parsed is None:
        return None
    return {"system": parsed.system, "package": parsed.name, "version": parsed.version}


class DepsDevCertifier(Certifier):
    """Fetches package and project data from the deps.dev API."""

    @property
    def name(self) -> str:
        return "depsdev"

    def enrich(self, purl: str, *, client: httpx.Client) -> list[Finding]:
        # Review finding H1: never name an internal package to deps.dev,
        # however its SBOM spells it; fails closed. Checked before the purl
        # is parsed or logged (even at debug): it may be the internal name.
        if get_internal_guard().refuses(purl):
            logger.info(
                "deps.dev lookup skipped: internal package or rules unavailable"
            )
            return []
        params = purl_to_depsdev_params(purl)
        if params is None or params["version"] is None:
            # GetVersion needs a version; a versionless purl has nothing to ask.
            logger.debug("Unsupported or versionless PURL for deps.dev: %s", purl)
            return []

        _bucket.acquire()

        system = params["system"]
        package = quote(params["package"] or "", safe="")
        version = quote(params["version"], safe="")

        version_url = (
            f"{DEPSDEV_API_BASE}/systems/{system}/packages/{package}/versions/{version}"
        )
        resp = client.get(version_url)

        if resp.status_code == 404:
            logger.debug("deps.dev has no data for %s", purl)
            return []
        resp.raise_for_status()

        version_data = resp.json()

        project_data = _fetch_project(version_data, client)

        return _build_findings(purl, version_data, project_data)


def _fetch_project(
    version_data: dict[str, Any],
    client: httpx.Client,
) -> dict[str, Any] | None:
    """Attempt to fetch project-level data from the version's linked project."""
    links = version_data.get("links", [])
    for link in links:
        label = (link.get("label") or "").upper()
        url = link.get("url", "")
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if label in ("SOURCE_REPO", "HOMEPAGE", "REPOSITORY") and (
            host == "github.com" or host.endswith(".github.com")
        ):
            project_key = quote(url, safe="")
            project_url = f"{DEPSDEV_API_ALPHA}/projects/{project_key}"
            try:
                _bucket.acquire()
                resp = client.get(project_url)
                if resp.status_code == 200:
                    return resp.json()
            except httpx.HTTPError:
                logger.debug("Failed to fetch deps.dev project for %s", url)
    return None


def _build_findings(
    purl: str,
    version_data: dict[str, Any],
    project_data: dict[str, Any] | None,
) -> list[Finding]:
    """Combine version and project data into a single DEPSDEV finding."""
    advisory_count = len(version_data.get("advisoryKeys", []))

    data: dict[str, Any] = {
        "advisory_count": advisory_count,
        "published_at": version_data.get("publishedAt"),
        "is_default": version_data.get("isDefault", False),
        "licenses": version_data.get("licenses", []),
    }

    if project_data:
        scorecard = project_data.get("scorecardV2") or project_data.get("scorecard")
        if scorecard:
            data["scorecard_overall"] = scorecard.get("overallScore")
            data["scorecard_checks"] = {
                c.get("name", ""): c.get("score")
                for c in scorecard.get("checks", [])
                if c.get("name")
            }
        data["oss_fuzz"] = project_data.get("openSsfFuzz", {})
        data["project_key"] = project_data.get("projectKey", {}).get("id", "")

    finding = Finding(
        kind=FindingKind.DEPSDEV,
        source="depsdev",
        package_url=purl,
        data=data,
    )
    logger.info(
        "deps.dev returned %d advisories for %s (project data: %s)",
        advisory_count,
        purl,
        "yes" if project_data else "no",
    )
    return [finding]
