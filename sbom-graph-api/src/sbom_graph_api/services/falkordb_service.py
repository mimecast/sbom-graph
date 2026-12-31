"""FalkorDB service for graph database operations.

This module provides a service layer for interacting with FalkorDB,
including connection management and common query operations.

OPTIMIZATION NOTES:
- FalkorDB cuts a result set at RESULTSET_SIZE rows without an error (10,000
  in the falkordb-server image and the Helm chart's default). Traversals and
  bulk reads therefore keyset-page at PAGE_ROWS (5,000) or return one row
  per key, and execute_query raises ResultCapReached when a result reaches
  the configured cap (FALKORDB_RESULTSET_CAP), so a cut result is never used
  (threat model D4; docs/design/falkordb-query-limits.md).
- Cyclic dependencies in the graph can cause query timeouts with unbounded
  traversals.
- To address both issues, transitive queries use an iterative breadth-first
  approach that:
  1. Queries one depth level at a time
  2. Tracks visited nodes to prevent infinite cycles
  3. Uses reasonable default depth limits
"""

import fnmatch
import logging
import re
import ssl
import uuid
from collections import deque
from collections.abc import Callable, Generator, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import networkx as nx
from falkordb import FalkorDB, Graph
from redis.exceptions import ResponseError
from sbom_graph_model import LicenseRiskCategory
from sbom_graph_model.falkordb_tls import hostname_check_kwargs
from sbom_graph_model.result_cap import (
    DEFAULT_RESULT_CAP,
    PAGE_ROWS,
    check_result_cap,
)

from sbom_graph_api.config import (
    FalkorDBConfig,
    freshness_precomputed_max_age_seconds,
    get_config,
)
from sbom_graph_api.services.dependency_freshness import (
    FreshnessReader,
    PrecomputedFreshnessReader,
)
from sbom_graph_api.utils.validation import (
    ALLOWED_VERSION_SCOPES,
    VERSION_SCOPE_ALL,
    defect_id_match_prefix_for_starts_with,
    defect_id_match_uses_glob,
)
from sbom_graph_api.utils.version_scope import (
    NOT_EXPOSED_VEX,
    STATUS_PATCHED_IN_LATEST,
    STATUS_UNKNOWN,
    STATUS_VULNERABLE_IN_LATEST,
    affected_project_statuses,
    consumer_columns,
    consumer_predicate,
    consumer_status,
    consumer_summary,
    direct_columns,
    direct_status,
    direct_summary,
    flag_fields,
    in_scope,
    project_key,
    reached_project_statuses,
    scope_predicate,
    summarise_statuses,
)

logger = logging.getLogger(__name__)

# FalkorDB returns this error when a read query targets a graph key that does
# not yet exist in Redis.  An empty graph is a valid initial state for a fresh
# deployment, so callers must treat it as an empty result set rather than a
# server error.  Match on a substring to be resilient to FalkorDB version
# wording changes (the canonical message is "Invalid graph operation on empty
# key").
_EMPTY_GRAPH_ERROR_FRAGMENT = "empty key"

# Default maximum depth for transitive queries to prevent runaway traversals
# Set high enough to capture deep dependency chains (some graphs have 20+ levels)
DEFAULT_MAX_DEPTH = 50

# Maximum nodes to collect in a single transitive query to prevent memory issues
MAX_TRANSITIVE_NODES = 50000

# SemVer regex pattern - matches versions like 1.0.0, 1.2.3-alpha, 1.2.3+build, etc.
# Optionally allows 'v' prefix (e.g., v1.0.0)
# Also allows 2-part versions like 1.0 (common in some ecosystems)
# Also allows Maven-style suffixes like .RELEASE, .Final, .GA, .SNAPSHOT
# nosemgrep: regex_dos -- linear on adversarial input, see tests/test_semver_pattern_redos.py
SEMVER_PATTERN = re.compile(
    r"^v?"  # Optional 'v' prefix
    r"(0|[1-9]\d*)"  # Major version
    r"\.(0|[1-9]\d*)"  # Minor version
    r"(?:\.(0|[1-9]\d*))?"  # Optional patch version
    r"(?:-("  # Optional pre-release
    r"(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*"
    r"))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?"  # Optional build metadata
    r"(?:[.\-](?:RELEASE|FINAL|GA|SNAPSHOT))?"  # Optional Maven suffix (including SNAPSHOT)
    r"$",
    re.IGNORECASE,
)

# Default page size used when streaming a full result set page-by-page.
DB_STREAM_CHUNK = 1000


def _split_semver(version: str) -> tuple[int, int, int, str]:
    """Split a (loosely) SemVer string into (major, minor, patch, prerelease).

    Strips an optional ``v`` prefix and Maven suffixes (``.RELEASE``, ``.Final``,
    ``.GA``, ``.SNAPSHOT``) and build metadata. ``prerelease`` is the raw
    pre-release string (``""`` when absent). Missing numeric components default
    to ``0``.
    """
    v = version.lstrip("vV")
    v = re.sub(r"[.\-](?:RELEASE|FINAL|GA|SNAPSHOT)$", "", v, flags=re.IGNORECASE)
    parts = v.split("-", 1)
    version_part = parts[0].split("+")[0]
    prerelease = parts[1] if len(parts) > 1 else ""
    nums = version_part.split(".")

    def _int(index: int) -> int:
        try:
            return int(nums[index]) if len(nums) > index else 0
        except ValueError:
            return 0

    return _int(0), _int(1), _int(2), prerelease


def parse_semver(version: str) -> tuple[int, int, int, str]:
    """Parse a SemVer string into a sort-comparable tuple.

    Pre-release versions sort *below* their release (an empty pre-release maps to
    ``"~"``, which sorts after any alphanumeric pre-release identifier).
    """
    major, minor, patch, prerelease = _split_semver(version)
    return major, minor, patch, prerelease if prerelease else "~"


def iterate_pages(
    fetch_page: Callable[[int, int], list[Any]],
    chunk: int = DB_STREAM_CHUNK,
) -> Iterator[list[Any]]:
    """Yield successive pages from any offset-aware fetcher until exhausted.

    Holds at most one ``chunk`` in memory at a time, so a full export streams
    page-by-page rather than materialising the entire result set (PERF-001 /
    SEC-003). ``fetch_page(offset, limit)`` must return at most ``limit`` rows;
    a short (or empty) page signals the end.
    """
    offset = 0
    while True:
        page = fetch_page(offset, chunk)
        if not page:
            return
        yield page
        if len(page) < chunk:
            return
        offset += chunk


_SEVERITY_RANK = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}


def _severity_rank(severity: Any) -> int:
    """Sort key: CRITICAL first, then HIGH, MEDIUM, LOW, anything else."""
    return _SEVERITY_RANK.get(str(severity or "").upper(), 5)


class FalkorDBService:
    """Service for FalkorDB graph database operations."""

    def __init__(self, config: FalkorDBConfig | None = None):
        """Initialize the FalkorDB service.

        Args:
            config: FalkorDB configuration. If None, loads from environment.
        """
        self.config = config or get_config().falkordb
        self._db: FalkorDB | None = None

    @property
    def db(self) -> FalkorDB:
        """Get the FalkorDB connection (lazy initialization)."""
        if self._db is None:
            connection_kwargs: dict[str, Any] = {
                "host": self.config.host,
                "port": self.config.port,
                "socket_timeout": self.config.socket_timeout,
                "socket_connect_timeout": self.config.socket_connect_timeout,
            }
            if self.config.password:
                connection_kwargs["password"] = self.config.password
            if self.config.username:
                connection_kwargs["username"] = self.config.username
            if self.config.ssl:
                connection_kwargs["ssl"] = True
                connection_kwargs["ssl_cert_reqs"] = ssl.CERT_REQUIRED
                if self.config.ssl_ca_certs:
                    connection_kwargs["ssl_ca_certs"] = self.config.ssl_ca_certs
                if self.config.ssl_certfile:
                    connection_kwargs["ssl_certfile"] = self.config.ssl_certfile
                if self.config.ssl_keyfile:
                    connection_kwargs["ssl_keyfile"] = self.config.ssl_keyfile
                # The falkordb client defaults ssl_check_hostname=False and
                # overrides redis-py's secure default; set it from the shared
                # rule (DNS hosts verified, IPv4 literal needs mTLS; CWE-297).
                connection_kwargs.update(
                    hostname_check_kwargs(
                        self.config.host,
                        ssl=True,
                        mutual_tls=bool(self.config.ssl_certfile and self.config.ssl_keyfile),
                    )
                )
            self._db = FalkorDB(**connection_kwargs)
        return self._db

    @property
    def graph(self) -> Graph:
        """Get the graph instance."""
        return self.db.select_graph(self.config.graph_name)

    @property
    def _result_cap(self) -> int:
        """The configured result-set cap; the default if the config has none."""
        cap = getattr(self.config, "resultset_cap", None)
        return cap if isinstance(cap, int) and cap > 0 else DEFAULT_RESULT_CAP

    @property
    def internal_label(self) -> str:
        """Get the label used for internal nodes (e.g., INTERNAL)."""
        return self.config.internal_label

    def get_node_label(self, internal_only: bool = False) -> str:
        """Get the node label filter string for queries.

        Args:
            internal_only: If True, returns 'Version:{internal_label}', else 'Version'

        Returns:
            Node label string for use in Cypher queries
        """
        if internal_only:
            return f"Version:{self.internal_label}"
        return "Version"

    def version_flags_complete(self) -> bool:
        """Return True once the version-flag backfill has completed at least once.

        Reads the ``(:GraphMeta {key: 'version_flags'})`` marker written by
        ``Persistence.refresh_all_version_flags``. Before that, the latest view
        includes unflagged versions (``coalesce(flag, true)``) and responses
        say so (docs/design/version-scope-filtering.md §5). It is also
        ``False`` while ``consumers_stale`` is set: an ingest-time consumer
        refresh failed or was skipped, so a consumer count may be too low
        until the next backfill (§3.3). Any error reads as ``False``: the
        flag only adds a warning, never hides rows.
        """
        try:
            result = self.execute_query(
                "MATCH (m:GraphMeta {key: 'version_flags'})"
                " RETURN m.backfilled_at, coalesce(m.consumers_stale, false) LIMIT 1"
            )
        except Exception:  # pylint: disable=broad-exception-caught
            logger.exception("Could not read the version-flag marker")
            return False
        if not result or not result[0] or not result[0][0]:
            return False
        return not (len(result[0]) > 1 and result[0][1])

    @staticmethod
    def _page_clause(limit: int | None, offset: int = 0) -> tuple[str, dict[str, Any]]:
        """Build a parameterised ``SKIP/LIMIT`` clause for paginated list queries.

        Returns ``("", {})`` when ``limit`` is ``None`` (caller wants all rows),
        keeping back-compat for non-paginated callers. ``offset``/``limit`` are
        always passed as query parameters (never interpolated) — SEC-004.
        """
        if limit is None:
            return "", {}
        return "SKIP $offset LIMIT $limit", {"offset": int(offset), "limit": int(limit)}

    @contextmanager
    def get_graph(self) -> Generator[Graph, None, None]:
        """Context manager for graph operations."""
        yield self.graph

    def execute_query(
        self, query: str, params: dict[str, Any] | None = None, *, check_cap: bool = True
    ) -> list[Any]:
        """Execute a read-only query and return results.

        An empty graph (no nodes ever written) is treated as a valid empty
        result set rather than a server error -- a freshly-deployed instance
        with no SBOMs ingested yet must not return 500s on read endpoints.

        Args:
            query: Cypher query string
            params: Query parameters
            check_cap: Raise :class:`ResultCapReached` when the result
                reaches the result-set cap (default). Pass ``False`` only
                for a query whose own ``LIMIT`` is below the cap.

        Returns:
            List of result rows.  Returns ``[]`` when the target graph key
            does not yet exist in FalkorDB.

        Raises:
            ResultCapReached: the result has ``config.resultset_cap`` rows or
                more, so FalkorDB may have cut it without saying so (threat
                model D4; docs/design/falkordb-query-limits.md). Routes let
                it propagate to the generic 500 with the request ID.
            redis.exceptions.ResponseError: For any FalkorDB error other than
                the "empty graph key" condition (e.g. syntax errors, auth
                failures, server-side faults, ``Query timed out``).
        """
        try:
            result = self.graph.ro_query(query, params or {})
        except ResponseError as exc:
            if _EMPTY_GRAPH_ERROR_FRAGMENT in str(exc).lower():
                return []
            raise
        rows = result.result_set
        if check_cap:
            check_result_cap(len(rows or []), self._result_cap)
        return rows

    def execute_write(
        self, query: str, params: dict[str, Any] | None = None, *, check_cap: bool = True
    ) -> list[Any]:
        """Execute a write query (MERGE, CREATE, DELETE, SET) and return results.

        ``CREATE`` / ``MERGE`` against an empty graph implicitly create the
        graph key, but pure ``MATCH ... DELETE`` / ``MATCH ... SET`` queries
        will surface the same "empty graph key" error as reads do.  Treat
        that as a no-op (nothing matched, nothing changed).

        Args:
            query: Cypher query string
            params: Query parameters

        Returns:
            List of result rows.  Returns ``[]`` when the target graph key
            does not yet exist in FalkorDB.

        Raises:
            ResultCapReached: the returned rows reached the result-set cap
                (see :meth:`execute_query`; the write itself is not cut).
            redis.exceptions.ResponseError: For any FalkorDB error other than
                the "empty graph key" condition.
        """
        try:
            result = self.graph.query(query, params or {})
        except ResponseError as exc:
            if _EMPTY_GRAPH_ERROR_FRAGMENT in str(exc).lower():
                return []
            raise
        rows = result.result_set if hasattr(result, "result_set") else []
        if check_cap:
            check_result_cap(len(rows or []), self._result_cap)
        return rows

    def find_version(
        self,
        project_name: str,
        version_name: str,
        project_group: str | None = None,
    ) -> dict[str, Any] | None:
        """Find a specific version node.

        Args:
            project_name: The project name
            version_name: The version string
            project_group: Optional group for disambiguation

        Returns:
            Dict with 'properties' and 'labels' keys, or None if not found
        """
        params: dict[str, Any] = {
            "project_name": project_name,
            "version_name": version_name,
        }
        group_clause = ""
        if project_group:
            params["project_group"] = project_group
            group_clause = ", project_group: $project_group"

        query = f"""
            MATCH (v:Version {{project_name: $project_name, name: $version_name{group_clause}}})
            RETURN v
        """
        result = self.execute_query(query, params)
        if result:
            node = result[0][0]
            return {
                "properties": node.properties,
                "labels": list(node.labels),
            }
        return None

    def find_version_by_purl(self, purl: str) -> dict[str, Any] | None:
        """Resolve a purl to project_name, version_name, and project_group.

        Args:
            purl: The package URL to look up

        Returns:
            Dict with project_name, version_name, project_group, or None
        """
        query = """
            MATCH (v:Version {package_url: $purl})
            RETURN v.project_name, v.name, v.project_group
            ORDER BY id(v)
            LIMIT 1
        """
        # ORDER BY: since decision F1 several package versions can share a
        # purl (a no-group twin and a grouped one); the oldest is returned,
        # so the answer does not change between calls.
        result = self.execute_query(query, {"purl": purl})
        if result:
            return {
                "project_name": result[0][0],
                "version_name": result[0][1],
                "project_group": result[0][2],
            }
        return None

    def find_project_by_purl_prefix(self, purl_prefix: str) -> dict[str, Any] | None:
        """Resolve a versionless purl prefix to a project_name and group.

        Matches any Version node whose ``package_url`` starts with the given
        prefix.  Useful for routes that only need project-level identity.

        Args:
            purl_prefix: Purl without version, e.g. ``pkg:maven/com.acme/foo``

        Returns:
            Dict with project_name and project_group, or None
        """
        query = """
            MATCH (v:Version)
            WHERE v.package_url STARTS WITH $prefix
            RETURN DISTINCT v.project_name, v.project_group
            LIMIT 1
        """
        result = self.execute_query(query, {"prefix": purl_prefix})
        if result:
            return {
                "project_name": result[0][0],
                "project_group": result[0][1],
            }
        return None

    @staticmethod
    def _name_predicate(node_var: str, name: str | None, params: dict[str, Any]) -> str:
        """Build a case-insensitive ``project_name`` substring predicate (no keyword).

        Adds the bound ``$name`` parameter when *name* is set; returns ``""``
        otherwise. Only the hardcoded *node_var* is interpolated — the search
        term is passed as a query parameter (no injection). Use this for queries
        that already carry a ``WHERE`` (combine with ``AND``); see
        :meth:`_name_filter` for the standalone ``WHERE`` form.
        """
        if not name:
            return ""
        params["name"] = name
        return f"toLower({node_var}.project_name) CONTAINS toLower($name)"

    @staticmethod
    def _name_filter(node_var: str, name: str | None, params: dict[str, Any]) -> str:
        """Build a standalone case-insensitive ``project_name`` substring ``WHERE`` clause.

        Returns ``""`` when *name* is unset. For queries that already have a
        ``WHERE``, use :meth:`_name_predicate` and combine the result with ``AND``.
        """
        predicate = FalkorDBService._name_predicate(node_var, name, params)
        return f"WHERE {predicate}" if predicate else ""

    def _projects_where(self, name: str | None, version_scope: str, params: dict[str, Any]) -> str:
        """WHERE clause of the projects report: name filter and version scope."""
        params["version_scope"] = version_scope
        predicate = self._name_predicate("v", name, params)
        scope = scope_predicate("v")
        return f"WHERE {predicate} AND {scope}" if predicate else f"WHERE {scope}"

    def count_all_projects(
        self,
        internal_only: bool = False,
        name: str | None = None,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> int:
        """Count Version nodes for the projects report (same filter as the page query)."""
        node_label = self.get_node_label(internal_only)
        params: dict[str, Any] = {}
        where = self._projects_where(name, version_scope, params)
        result = self.execute_query(f"MATCH (v:{node_label}) {where} RETURN count(v) AS n", params)
        return int(result[0][0]) if result and result[0] and result[0][0] is not None else 0

    def count_unique_projects(
        self,
        internal_only: bool = False,
        name: str | None = None,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> int:
        """Count distinct project names (same filter as the page query)."""
        node_label = self.get_node_label(internal_only)
        params: dict[str, Any] = {}
        where = self._projects_where(name, version_scope, params)
        result = self.execute_query(
            f"MATCH (v:{node_label}) {where} RETURN count(DISTINCT [coalesce(v.project_group, ''), v.project_name]) AS n",
            params,
        )
        return int(result[0][0]) if result and result[0] and result[0][0] is not None else 0

    def get_all_projects(
        self,
        limit: int = 1000,
        internal_only: bool = False,
        offset: int = 0,
        name: str | None = None,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> list[dict[str, Any]]:
        """Get all projects with their versions and licence info.

        Args:
            limit: Maximum number of results
            internal_only: If True, only include internal-labeled nodes
            version_scope: ``all``, ``latest`` or ``latest_minor``, applied to
                the listed versions before paging (design §9, R2)

        Returns:
            List of project/version dicts with optional spdx_id and
            risk_category (aggregated from linked License nodes)
        """
        # Local import avoids a circular import with utils.purl, which imports
        # get_falkordb_service from this module at load time.
        from sbom_graph_api.utils.purl import purl_ecosystem

        node_label = self.get_node_label(internal_only)
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        where = self._projects_where(name, version_scope, params)
        query = f"""
            MATCH (v:{node_label})
            {where}
            OPTIONAL MATCH (v)-[:HAS_LICENSE]->(l:License)
            OPTIONAL MATCH (v)-[:HAS_SOURCE]->(r:SourceRepository)
            OPTIONAL MATCH (v)-[:HAS_TRUST_SCORE]->(t:TrustScore)
            WITH v.project_name AS project_name,
                 v.name AS version,
                 v.package_url AS package_url,
                 v.project_group AS project_group,
                 collect(DISTINCT l.spdx_id) AS spdx_ids,
                 collect(DISTINCT l.risk_category) AS risk_categories,
                 head(collect(DISTINCT r.url)) AS source_repo_url,
                 head(collect(t.direct_score)) AS direct_score,
                 head(collect(t.effective_score)) AS effective_score,
                 head(collect(t.confidence)) AS confidence
            RETURN project_name, version, package_url, spdx_ids,
                   risk_categories, source_repo_url,
                   direct_score, effective_score, confidence, project_group
            ORDER BY project_name, version
            SKIP $offset LIMIT $limit
        """
        result = self.execute_query(query, params)
        rows: list[dict[str, Any]] = []
        for row in result:
            spdx_ids = [x for x in (row[3] or []) if x]
            risk_cats = [x for x in (row[4] or []) if x]
            spdx_id = ", ".join(sorted(set(spdx_ids))) if spdx_ids else ""
            risk_category = self._worst_license_risk(risk_cats) if risk_cats else ""
            direct_score = row[6]
            effective_score = row[7]
            confidence = row[8]
            if isinstance(direct_score, list):
                direct_score = direct_score[0] if direct_score else None
            if isinstance(effective_score, list):
                effective_score = effective_score[0] if effective_score else None
            if isinstance(confidence, list):
                confidence = confidence[0] if confidence else None
            rows.append(
                {
                    "project_name": row[0],
                    "version": row[1],
                    "package_url": row[2],
                    "project_group": row[9],
                    "language": purl_ecosystem(row[2]),
                    "spdx_id": spdx_id,
                    "risk_category": risk_category,
                    "source_repo_url": row[5] if row[5] else None,
                    "direct_score": direct_score,
                    "effective_score": effective_score,
                    "confidence": confidence,
                }
            )
        return rows

    def _application_label(self, internal_only: bool) -> str:
        """Single source of the Application label filter (page + count parity)."""
        return f"Application:{self.internal_label}" if internal_only else "Application"

    @staticmethod
    def _scope_from_latest_only(latest_only: bool, version_scope: str | None) -> str:
        """Map the legacy ``latest_only`` flag onto a version scope.

        An explicit ``version_scope`` wins; ``latest_only=True`` means
        ``latest``; otherwise ``all`` (the historical service default).
        """
        if version_scope:
            return version_scope
        return "latest" if latest_only else VERSION_SCOPE_ALL

    def _application_where(
        self, name: str | None, version_scope: str, params: dict[str, Any]
    ) -> str:
        """WHERE clause shared by the applications page and count (parity)."""
        params["version_scope"] = version_scope
        predicates = [scope_predicate("app")]
        name_predicate = self._name_predicate("app", name, params)
        if name_predicate:
            predicates.append(name_predicate)
        return "WHERE " + " AND ".join(predicates)

    def count_all_applications(
        self,
        internal_only: bool = False,
        latest_only: bool = False,
        name: str | None = None,
        version_scope: str | None = None,
    ) -> int:
        """Count Application nodes matching the same filter as the page query.

        ``version_scope`` (``all``/``latest``/``latest_minor``) is applied in
        the query (docs/design/version-scope-filtering.md §4); ``latest_only``
        is the legacy alias for ``latest``.
        """
        scope = self._scope_from_latest_only(latest_only, version_scope)
        label_filter = self._application_label(internal_only)
        params: dict[str, Any] = {}
        where = self._application_where(name, scope, params)
        query = f"MATCH (app:{label_filter}) {where} RETURN count(app) AS n"
        result = self.execute_query(query, params)
        return int(result[0][0]) if result and result[0] and result[0][0] is not None else 0

    def count_unique_applications(
        self, internal_only: bool = False, name: str | None = None
    ) -> int:
        """Count distinct application project names (same filter as the page query)."""
        label_filter = self._application_label(internal_only)
        params: dict[str, Any] = {}
        name_clause = self._name_filter("app", name, params)
        result = self.execute_query(
            f"MATCH (app:{label_filter}) {name_clause} "
            "RETURN count(DISTINCT app.project_name) AS n",
            params,
        )
        return int(result[0][0]) if result and result[0] and result[0][0] is not None else 0

    def get_all_applications(
        self,
        limit: int = 1000,
        internal_only: bool = False,
        latest_only: bool = False,
        offset: int = 0,
        name: str | None = None,
        version_scope: str | None = None,
    ) -> list[dict[str, Any]]:
        """Get all applications with their versions.

        Applications are nodes with the 'Application' label.

        Args:
            limit: Maximum number of results
            internal_only: If True, only include internal-labeled nodes
            latest_only: Legacy alias for ``version_scope="latest"``.
            offset: Rows to skip (pagination).
            name: Optional case-insensitive project_name substring filter.
            version_scope: ``all``, ``latest`` or ``latest_minor``, applied in
                the query before ``SKIP/LIMIT`` so pages and
                :meth:`count_all_applications` agree. Replaces the old
                post-query filter that ran one extra query per project.

        Returns:
            List of application dicts with project_name, version, metadata
            and the version flags (``is_latest``, ``is_latest_minor``,
            ``latest_version``, ``latest_approximate``).
        """
        # Local import avoids a circular import with utils.purl, which imports
        # get_falkordb_service from this module at load time.
        from sbom_graph_api.utils.purl import purl_ecosystem

        # Build label filter
        if internal_only:
            label_filter = f"Application:{self.internal_label}"
        else:
            label_filter = "Application"

        scope = self._scope_from_latest_only(latest_only, version_scope)
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        where = self._application_where(name, scope, params)
        query = f"""
            MATCH (app:{label_filter})
            {where}
            OPTIONAL MATCH (app)-[:HAS_LICENSE]->(l:License)
            OPTIONAL MATCH (app)-[:HAS_TRUST_SCORE]->(t:TrustScore)
            WITH app.project_name AS project_name,
                 app.name AS version,
                 app.scan_id AS scan_id,
                 app.app_id AS app_id,
                 app.public_id AS public_id,
                 app.repo_url AS repo_url,
                 app.project_group AS project_group,
                 app.package_url AS package_url,
                 labels(app) AS labels,
                 collect(DISTINCT l.spdx_id) AS spdx_ids,
                 collect(DISTINCT l.risk_category) AS risk_categories,
                 head(collect(t.direct_score)) AS direct_score,
                 head(collect(t.effective_score)) AS effective_score,
                 head(collect(t.confidence)) AS confidence,
                 app.is_latest AS is_latest,
                 app.is_latest_minor AS is_latest_minor,
                 app.latest_version AS latest_version,
                 app.latest_approximate AS latest_approximate
            RETURN project_name, version, scan_id, app_id, public_id,
                   repo_url, labels, spdx_ids, risk_categories,
                   direct_score, effective_score, confidence,
                   project_group, package_url,
                   is_latest, is_latest_minor, latest_version, latest_approximate
            ORDER BY project_name, version
            SKIP $offset LIMIT $limit
        """
        result = self.execute_query(query, params)

        applications = []
        for row in result:
            spdx_ids = [x for x in (row[7] or []) if x]
            risk_cats = [x for x in (row[8] or []) if x]
            spdx_id = ", ".join(sorted(set(spdx_ids))) if spdx_ids else ""
            risk_category = self._worst_license_risk(risk_cats) if risk_cats else ""
            direct_score = row[9]
            effective_score = row[10]
            confidence = row[11]
            if isinstance(direct_score, list):
                direct_score = direct_score[0] if direct_score else None
            if isinstance(effective_score, list):
                effective_score = effective_score[0] if effective_score else None
            if isinstance(confidence, list):
                confidence = confidence[0] if confidence else None
            applications.append(
                {
                    "project_name": row[0],
                    "version": row[1],
                    "scan_id": row[2],
                    "app_id": row[3],
                    "public_id": row[4],
                    "repo_url": row[5],
                    "labels": row[6] if row[6] else [],
                    "is_internal": self.internal_label in (row[6] or []),
                    "project_group": row[12],
                    "package_url": row[13],
                    "language": purl_ecosystem(row[13]),
                    "spdx_id": spdx_id,
                    "risk_category": risk_category,
                    "direct_score": direct_score,
                    "effective_score": effective_score,
                    "confidence": confidence,
                    "is_latest": row[14] if len(row) > 14 else None,
                    "is_latest_minor": row[15] if len(row) > 15 else None,
                    "latest_version": row[16] if len(row) > 16 else None,
                    "latest_approximate": row[17] if len(row) > 17 else None,
                }
            )

        return applications

    def get_direct_dependants(
        self,
        project_name: str,
        version_name: str | None = None,
        internal_only: bool = False,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> list[dict[str, Any]]:
        """Get direct dependants of a project version.

        Args:
            project_name: The project name
            version_name: Optional specific version
            internal_only: If True, only include internal-labeled nodes
            version_scope: Applied to the dependant (design §9, R2)

        Returns:
            List of dependant project/version dicts
        """
        dep_label = self.get_node_label(internal_only)
        target_label = self.get_node_label(internal_only)

        if version_name:
            query = f"""
                MATCH (dep:{dep_label})-[r]->(v:{target_label}
                    {{project_name: $project_name, name: $version_name}})
                WHERE {scope_predicate("dep")}
                RETURN DISTINCT dep.project_name as dependant_project,
                       dep.name as dependant_version,
                       v.project_name as target_project,
                       v.name as target_version
                ORDER BY dep.project_name, dep.name
            """
            params = {
                "project_name": project_name,
                "version_name": version_name,
                "version_scope": version_scope,
            }
        else:
            query = f"""
                MATCH (dep:{dep_label})-[r]->(v:{target_label} {{project_name: $project_name}})
                WHERE {scope_predicate("dep")}
                RETURN DISTINCT dep.project_name as dependant_project,
                       dep.name as dependant_version,
                       v.project_name as target_project,
                       v.name as target_version
                ORDER BY dep.project_name, dep.name
            """
            params = {"project_name": project_name, "version_scope": version_scope}

        result = self.execute_query(query, params)
        return [
            {
                "dependant_project": row[0],
                "dependant_version": row[1],
                "target_project": row[2],
                "target_version": row[3],
            }
            for row in result
        ]

    def get_all_versions_of_project(
        self,
        project_name: str,
        internal_only: bool = False,
        project_group: str | None = None,
    ) -> list[str]:
        """Get all versions of a project.

        Args:
            project_name: The project name
            internal_only: If True, only include internal-labeled nodes
            project_group: Optional group for disambiguation

        Returns:
            List of version strings
        """
        node_label = self.get_node_label(internal_only)
        params: dict[str, Any] = {"project_name": project_name}
        group_clause = ""
        if project_group:
            params["project_group"] = project_group
            group_clause = ", project_group: $project_group"

        query = f"""
            MATCH (v:{node_label} {{project_name: $project_name{group_clause}}})
            RETURN v.name as version
            ORDER BY v.name
        """
        result = self.execute_query(query, params)
        return [row[0] for row in result]

    def is_project_semver_compliant(
        self, project_name: str, internal_only: bool = False
    ) -> tuple[bool, list[str]]:
        """Check if all versions of a project follow SemVer naming convention.

        Args:
            project_name: The project name to check
            internal_only: If True, only include internal-labeled nodes

        Returns:
            Tuple of (is_compliant, non_compliant_versions)
            - is_compliant: True if all versions are SemVer compliant
            - non_compliant_versions: List of versions that don't follow SemVer
        """
        versions = self.get_all_versions_of_project(project_name, internal_only)
        non_compliant = [v for v in versions if v and not SEMVER_PATTERN.match(v)]
        return (len(non_compliant) == 0, non_compliant)

    def get_latest_semver_version(
        self, project_name: str, internal_only: bool = False
    ) -> str | None:
        """Get the latest (highest) SemVer version of a project.

        Only returns a version if all versions are SemVer compliant.
        Compares versions semantically (1.10.0 > 1.9.0).

        Args:
            project_name: The project name
            internal_only: If True, only include internal-labeled nodes

        Returns:
            The latest version string, or None if:
            - No versions exist
            - Any version is not SemVer compliant
        """
        is_compliant, _ = self.is_project_semver_compliant(project_name, internal_only)
        if not is_compliant:
            return None

        versions = self.get_all_versions_of_project(project_name, internal_only)
        if not versions:
            return None

        try:
            sorted_versions = sorted(versions, key=parse_semver, reverse=True)
            return sorted_versions[0] if sorted_versions else None
        except (ValueError, IndexError):
            # If parsing fails, return None
            return None

    @staticmethod
    def _latest_and_prev(versions: list[str]) -> tuple[str | None, str | None]:
        """Rank version strings and return ``(latest, latest-1)``.

        Uses semver-aware ordering when every version is SemVer-compliant;
        otherwise falls back to descending string order, in which case the
        classification is only approximate. Empty/blank entries are ignored.

        Returns ``(None, None)`` when there are no versions; the second element
        is ``None`` when there is only one.
        """
        vs = [v for v in versions if v]
        if not vs:
            return None, None

        if all(SEMVER_PATTERN.match(v) for v in vs):
            try:
                ordered = sorted(vs, key=parse_semver, reverse=True)
            except (ValueError, IndexError):
                ordered = sorted(vs, reverse=True)
        else:
            ordered = sorted(vs, reverse=True)

        return ordered[0], (ordered[1] if len(ordered) > 1 else None)

    def get_target_version_recency(
        self, project_name: str, internal_only: bool = False
    ) -> tuple[str | None, str | None]:
        """Return the latest and previous (latest-1) versions of a project.

        Uses semver-aware ordering when every version is SemVer-compliant;
        otherwise falls back to descending string order, in which case the
        latest / latest-1 classification is only approximate.

        Args:
            project_name: The project whose versions are ranked.
            internal_only: If True, only include internal-labeled nodes.

        Returns:
            Tuple ``(latest, prev)``; either element may be ``None`` when there
            are too few versions.
        """
        return self._latest_and_prev(self.get_all_versions_of_project(project_name, internal_only))

    def get_transitive_dependencies_for_report(
        self,
        project_name: str,
        version_name: str,
        max_depth: int | None = None,
        internal_only: bool = False,
        project_group: str | None = None,
    ) -> list[dict[str, Any]]:
        """Get transitive dependencies in a flat list format suitable for reports.

        Uses the same BFS traversal as get_transitive_dependencies but returns
        a flat list with depth information instead of nodes/edges.

        Args:
            project_name: The project name
            version_name: The version string
            max_depth: Maximum depth to traverse (defaults to DEFAULT_MAX_DEPTH)
            internal_only: Only include internal-labeled nodes
            project_group: Optional group for root node disambiguation

        Returns:
            List of dicts with dependency_project, dependency_version, depth
        """
        # Use the existing transitive dependencies method
        nodes, edges = self.get_transitive_dependencies(
            project_name,
            version_name,
            max_depth,
            internal_only,
            project_group=project_group,
        )

        if not nodes:
            return []

        # Build adjacency list from edges for depth calculation
        adjacency: dict[str, list[str]] = {}
        for edge in edges:
            src = edge["source"]
            tgt = edge["target"]
            if src not in adjacency:
                adjacency[src] = []
            adjacency[src].append(tgt)

        # BFS to calculate depth from root
        root_id = f"{project_name}:{version_name}"
        depths: dict[str, int] = {root_id: 0}
        queue = [root_id]

        while queue:
            current = queue.pop(0)
            current_depth = depths[current]
            for neighbor in adjacency.get(current, []):
                if neighbor not in depths:
                    depths[neighbor] = current_depth + 1
                    queue.append(neighbor)

        # Convert to flat list, excluding the root node
        dependencies = []
        for node in nodes:
            node_id = node["id"]
            if node_id == root_id:
                continue  # Skip the source node itself

            depth = depths.get(node_id, 1)
            dependencies.append(
                {
                    "dependency_project": node["project_name"],
                    "dependency_version": node["version"],
                    "depth": depth,
                    "is_internal": self.internal_label in node.get("labels", []),
                }
            )

        # Sort by depth, then project, then version
        dependencies.sort(
            key=lambda x: (x["depth"], x["dependency_project"], x["dependency_version"])
        )
        return dependencies

    def get_transitive_dependency_purls(self, purl: str, max_depth: int | None = None) -> list[str]:
        """Get transitive dependency purls for a package identified by purl.

        Resolves purl to project/version, runs BFS, returns list of dependency
        purls (excluding the root). Returns empty list if purl not found.

        Args:
            purl: Package URL of the root package
            max_depth: Maximum traversal depth (defaults to DEFAULT_MAX_DEPTH)

        Returns:
            List of dependency purls
        """
        purls, _ = self.walk_transitive_dependency_purls(purl, max_depth=max_depth)
        return purls

    def walk_transitive_dependency_purls(
        self, purl: str, max_depth: int | None = None
    ) -> tuple[list[str], bool]:
        """Transitive dependency purls of a package, and whether the walk was cut.

        As :meth:`get_transitive_dependency_purls`, plus the ``truncated``
        flag of :meth:`walk_transitive_dependencies` (the walk stopped at
        ``max_depth`` or the node cap with a frontier left), so a caller can
        say the list may be incomplete (review finding M1 of the result-cap
        fixes, threat model D4).

        Args:
            purl: Package URL of the root package
            max_depth: Maximum traversal depth (defaults to DEFAULT_MAX_DEPTH)

        Returns:
            ``(purls, truncated)``; ``([], False)`` if the purl is unknown.
        """
        resolved = self.find_version_by_purl(purl)
        if not resolved:
            return [], False
        nodes, _, truncated = self.walk_transitive_dependencies(
            resolved["project_name"],
            resolved["version_name"],
            max_depth=max_depth,
            project_group=resolved.get("project_group"),
        )
        root_id = f"{resolved['project_name']}:{resolved['version_name']}"
        purls: list[str] = []
        seen: set[str] = set()  # list membership was O(n^2) at 10,000+ purls
        for node in nodes:
            if node["id"] == root_id:
                continue
            p = node.get("properties", {}).get("package_url")
            if p and p not in seen:
                seen.add(p)
                purls.append(p)
        return purls, truncated

    def get_transitive_dependant_purls(self, purl: str, max_depth: int | None = None) -> list[str]:
        """Get transitive dependant purls (packages that depend on this one).

        Resolves purl to project/version, runs reverse BFS, returns list of
        dependant purls (excluding the root). Returns empty list if purl not found.

        Args:
            purl: Package URL of the root package
            max_depth: Maximum traversal depth (defaults to DEFAULT_MAX_DEPTH)

        Returns:
            List of dependant purls
        """
        resolved = self.find_version_by_purl(purl)
        if not resolved:
            return []
        nodes, _ = self.get_transitive_dependants(
            resolved["project_name"],
            resolved["version_name"],
            max_depth=max_depth,
            skip_scan_filter=True,
            project_group=resolved.get("project_group"),
        )
        root_id = f"{resolved['project_name']}:{resolved['version_name']}"
        purls: list[str] = []
        for node in nodes:
            if node["id"] == root_id:
                continue
            p = node.get("properties", {}).get("package_url")
            if p and p not in purls:
                purls.append(p)
        return purls

    def get_transitive_dependants_scoped(
        self,
        purl: str,
        max_depth: int | None = None,
        internal_only: bool = False,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> list[dict[str, Any]]:
        """Transitive dependants of a purl with version flags and status.

        Same walk as :meth:`get_transitive_dependant_purls` (structural, no
        scan_id filter). The walk always crosses external nodes;
        ``internal_only`` and ``version_scope`` select the listed dependants
        after it (docs/design/version-scope-filtering.md §4).

        Returns:
            One dict per distinct dependant purl: ``purl``, ``project_name``,
            ``project_group``, ``version``, the four flag fields and
            ``latest_status``. Sorted by project then version.

        Benchmark (2026-12-30, same graph as :meth:`compute_blast_radius`;
        ``tests/test_version_scope_benchmark.py``): ≈ 100 ms for ``all`` and
        ``latest`` on v4.24.1 and v4.18.11. It was ≈ 50 ms when the walk was
        restricted to INTERNAL nodes; it now crosses external nodes (review
        finding 1).
        """
        resolved = self.find_version_by_purl(purl)
        if not resolved:
            return []
        nodes, _, truncated = self.walk_transitive_dependants(
            resolved["project_name"],
            resolved["version_name"],
            max_depth=max_depth,
            internal_only=False,  # walk everything; internal_only filters the listing
            skip_scan_filter=True,
            project_group=resolved.get("project_group"),
        )
        root_id = f"{resolved['project_name']}:{resolved['version_name']}"
        reached: dict[str, dict[str, Any]] = {}
        internal: set[str] = set()
        # Every reached node decides its project's status, including ones
        # without a purl (often the latest Application release); only the
        # listing is keyed by purl (review 2, finding 7).
        status_props: list[dict[str, Any]] = []
        for node in nodes:
            if node["id"] == root_id:
                continue
            props = node.get("properties", {}) or {}
            status_props.append(props)
            p = props.get("package_url")
            if not p or p in reached:
                continue
            reached[p] = {
                "purl": p,
                "project_name": props.get("project_name") or "",
                "project_group": props.get("project_group") or "",
                "version": props.get("name") or "",
                **flag_fields(props),
            }
            if self.internal_label in (node.get("labels") or []):
                internal.add(p)
        statuses = reached_project_statuses(status_props, truncated=truncated)
        listed = []
        for p, entry in reached.items():
            entry["latest_status"] = statuses.get(project_key(entry))
            if internal_only and p not in internal:
                continue
            if in_scope(entry, version_scope):
                listed.append(entry)
        listed.sort(key=lambda e: (e["project_group"], e["project_name"], e["version"]))
        return listed

    def _get_node_id(self, node: Any) -> str:
        """Generate a unique string ID for a node."""
        project_name = node.properties.get("project_name", "unknown")
        version = node.properties.get("name", "unknown")
        return f"{project_name}:{version}"

    def _node_to_dict(self, node: Any) -> dict[str, Any]:
        """Convert a FalkorDB node to a dictionary."""
        project_name = node.properties.get("project_name", "unknown")
        version = node.properties.get("name", "unknown")
        return {
            "id": f"{project_name}:{version}",
            "project_name": project_name,
            "version": version,
            "labels": list(node.labels),
            "properties": node.properties,
        }

    def _parse_node_id(self, node_id: str) -> tuple[str, str] | None:
        """Parse a node ID string into (project_name, version) tuple.

        Args:
            node_id: String in format "project_name:version"

        Returns:
            Tuple of (project_name, version) or None if invalid format
        """
        parts = node_id.rsplit(":", 1)
        if len(parts) == 2:
            return (parts[0], parts[1])
        return None

    def _build_node_conditions(
        self,
        node_ids: list[str],
        params: dict[str, Any],
        node_alias: str,
        param_prefix: str,
    ) -> list[str]:
        """Build WHERE clause conditions for a list of node IDs.

        Args:
            node_ids: List of node ID strings (project:version format)
            params: Dictionary to add query parameters to (modified in place)
            node_alias: The node alias in the query (e.g., 'src', 'tgt')
            param_prefix: Prefix for parameter names to avoid collisions

        Returns:
            List of condition strings for use in WHERE clause
        """
        conditions = []
        for i, node_id in enumerate(node_ids):
            parsed = self._parse_node_id(node_id)
            if parsed:
                proj, ver = parsed
                params[f"{param_prefix}_proj_{i}"] = proj
                params[f"{param_prefix}_ver_{i}"] = ver
                conditions.append(
                    f"({node_alias}.project_name = ${param_prefix}_proj_{i} "
                    f"AND {node_alias}.name = ${param_prefix}_ver_{i})"
                )
        return conditions

    def _add_edge_if_new(
        self,
        src_id: str,
        tgt_id: str,
        rel_type: str,
        edges: list[dict[str, Any]],
        seen_edges: set[tuple[str, str]],
    ) -> bool:
        """Add an edge to the edges list if not already seen.

        Args:
            src_id: Source node ID
            tgt_id: Target node ID
            rel_type: Relationship type
            edges: List to append edge to (modified in place)
            seen_edges: Set of seen edge tuples (modified in place)

        Returns:
            True if edge was added, False if it was already seen
        """
        edge_key = (src_id, tgt_id)
        if edge_key not in seen_edges:
            seen_edges.add(edge_key)
            edges.append(
                {
                    "source": src_id,
                    "target": tgt_id,
                    "type": rel_type,
                }
            )
            return True
        return False

    def _build_dependants_query(
        self, target_conditions: list[str], filter_mode: str, internal_only: bool = False
    ) -> str:
        """Build the Cypher query for one page of dependants of a batch.

        One row per edge ``(src, tgt, rel_type, rid)``, keyset-paged by the
        edge id (``$after`` / ``$query_limit``): a batch with more edges than
        one page is read page by page, never cut (audit finding H2). The text
        is built from parameter names and the configured, validated label
        only; every value is a parameter (AGENTS.md rule 9).

        Args:
            target_conditions: WHERE conditions for target nodes
            filter_mode: One of "single", "any", or "none" for scan_id filtering
            internal_only: If True, only include internal-labeled nodes

        Returns:
            Cypher query string
        """
        where_clause = " OR ".join(target_conditions)
        node_label = self.get_node_label(internal_only)

        if filter_mode == "single":
            # Application node: filter by single scan_id
            scan_filter = "AND $scan_id IN src.scan_ids"
        elif filter_mode == "any":
            # Library node: filter by ANY of the scan_ids
            # Include dependants that share at least one scan_id with root
            scan_filter = "AND ANY(sid IN $scan_ids WHERE sid IN src.scan_ids)"
        else:
            # No filtering - include all dependants
            scan_filter = ""
        return f"""
            MATCH (src:{node_label})-[r]->(tgt:{node_label})
            WHERE ({where_clause})
            {scan_filter}
            AND id(r) > $after
            RETURN src, tgt, type(r) as rel_type, id(r) AS rid
            ORDER BY rid
            LIMIT $query_limit
        """

    def _edge_pages(
        self, query: str, params: dict[str, Any], state: dict[str, Any]
    ) -> Iterator[list[Any]]:
        """Rows of an edge query keyset-paged by ``rid`` (its fourth column).

        Pages hold at most :data:`PAGE_ROWS` rows, below the result-set cap,
        and a short page is the last (audit findings H2, M8). A page that
        fails (``Query timed out``, a lost connection, ``ResultCapReached``)
        raises: the request fails with the generic 500 rather than answer
        from a walk with a hole in it. The old code skipped a failed batch
        silently.
        """
        after = -1
        while True:
            page = self.execute_query(query, {**params, "after": after, "query_limit": PAGE_ROWS})
            yield from page
            if len(page) < PAGE_ROWS:
                return
            last = list(page[-1])
            if len(last) < 4:
                # No edge id to page on: the rest cannot be read safely.
                state["truncated"] = True
                return
            after = last[3]

    def get_transitive_dependencies(
        self,
        project_name: str,
        version_name: str,
        max_depth: int | None = None,
        internal_only: bool = False,
        project_group: str | None = None,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Get transitive dependencies as nodes and edges.

        :meth:`walk_transitive_dependencies` without the ``truncated`` flag;
        a truncated walk is logged. See that method for the behaviour.
        """
        nodes, edges, truncated = self.walk_transitive_dependencies(
            project_name, version_name, max_depth, internal_only, project_group
        )
        if truncated:
            logger.warning("Transitive dependency walk was truncated (depth or node cap)")
        return nodes, edges

    def walk_transitive_dependencies(
        self,
        project_name: str,
        version_name: str,
        max_depth: int | None = None,
        internal_only: bool = False,
        project_group: str | None = None,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
        """Get transitive dependencies as nodes and edges, and whether the walk was cut.

        Uses iterative breadth-first traversal to avoid FalkorDB's node limit
        and handle cyclic dependencies gracefully.

        Filtering behavior based on root node type:
        - Application nodes (with scan_id property): Filter to include only nodes
          that have this scan_id in their scan_ids array.
        - Library nodes (with scan_ids but no scan_id): Filter to include only
          nodes that share at least one scan_id with the root (i.e., they appeared
          in at least one of the same application scans). This shows all dependencies
          that are relevant to this library version across all the apps that use it.

        Args:
            project_name: The project name
            version_name: The version string
            max_depth: Maximum depth to traverse (defaults to DEFAULT_MAX_DEPTH)
            internal_only: Only include internal-labeled nodes
            project_group: Optional group for root node disambiguation

        Each batch of 100 frontier nodes is read in keyset pages of
        :data:`PAGE_ROWS` edges ordered by edge id (audit finding M8: one
        unpaged query per batch was cut at FalkorDB's result-set cap).
        Measured 2026-12-30 on v4.24.1: 10,500 direct dependencies of one
        application in 0.4 s (``tests/test_query_limits_integration.py``).

        Returns:
            Tuple of (nodes list, edges list, truncated). ``truncated`` is
            True when the walk stopped at ``max_depth`` or the node cap with
            a frontier left. A failed batch query raises
            (:meth:`_edge_pages`).
        """
        effective_max_depth = max_depth if max_depth is not None else DEFAULT_MAX_DEPTH
        node_label = self.get_node_label(internal_only)
        state: dict[str, Any] = {"truncated": False}

        # Track visited nodes to handle cycles
        visited_ids: set[str] = set()
        nodes_dict: dict[str, dict[str, Any]] = {}
        edges: list[dict[str, Any]] = []
        seen_edges: set[tuple[str, str]] = set()

        # Start with the root node
        root_id = f"{project_name}:{version_name}"
        current_frontier: set[str] = {root_id}
        visited_ids.add(root_id)

        # Fetch root node data
        root = self.find_version(project_name, version_name, project_group)
        root_properties = root["properties"] if root else {}
        root_labels = root["labels"] if root else []

        # Determine filtering strategy based on node type:
        # - Application nodes have a single scan_id property
        # - Library nodes have scan_ids list (from all app scans that include them)
        scan_id = root_properties.get("scan_id") if root else None
        scan_ids = root_properties.get("scan_ids", []) if root else []

        # Filter mode:
        # - "single": Application node - filter by single scan_id
        # - "any": Library node - filter by ANY of the scan_ids (at least one in common)
        # - "none": No scan info available - no filtering
        if scan_id is not None:
            filter_mode = "single"
        elif scan_ids:
            filter_mode = "any"
        else:
            filter_mode = "none"

        if root:
            nodes_dict[root_id] = {
                "id": root_id,
                "project_name": project_name,
                "version": version_name,
                "labels": root_labels,
                "properties": root_properties,
            }

        # Iterative BFS - query one depth level at a time
        for _ in range(effective_max_depth):
            if not current_frontier:
                break

            # Safety check: prevent memory exhaustion
            if len(nodes_dict) >= MAX_TRANSITIVE_NODES:
                break

            # Build a query for direct dependencies of the current frontier
            # We filter by specific node IDs to avoid the 10k node limit issue
            next_frontier: set[str] = set()

            # Process frontier in batches to avoid query size limits
            frontier_list = list(current_frontier)
            batch_size = 100

            for batch_start in range(0, len(frontier_list), batch_size):
                batch = frontier_list[batch_start : batch_start + batch_size]

                # Parse batch IDs back to project_name/version pairs
                batch_conditions = []
                batch_params: dict[str, Any] = {}
                for i, node_id in enumerate(batch):
                    parts = node_id.rsplit(":", 1)
                    if len(parts) == 2:
                        proj, ver = parts
                        batch_params[f"proj_{i}"] = proj
                        batch_params[f"ver_{i}"] = ver
                        batch_conditions.append(
                            f"(src.project_name = $proj_{i} AND src.name = $ver_{i})"
                        )

                if not batch_conditions:
                    continue

                where_clause = " OR ".join(batch_conditions)

                # Build query based on filter mode
                if filter_mode == "single":
                    # Application node: filter by single scan_id
                    batch_params["scan_id"] = scan_id
                    query = f"""
                        MATCH (src:{node_label})-[r]->(tgt:{node_label})
                        WHERE ({where_clause})
                        AND $scan_id IN tgt.scan_ids
                        AND id(r) > $after
                        RETURN src, tgt, type(r) as rel_type, id(r) AS rid
                        ORDER BY rid LIMIT $query_limit
                    """
                elif filter_mode == "any":
                    # Library node: filter by ANY of the scan_ids
                    # Include targets that share at least one scan_id with root
                    # (i.e., they appeared in at least one of the same app scans)
                    batch_params["scan_ids"] = scan_ids
                    query = f"""
                        MATCH (src:{node_label})-[r]->(tgt:{node_label})
                        WHERE ({where_clause})
                        AND ANY(sid IN $scan_ids WHERE sid IN tgt.scan_ids)
                        AND id(r) > $after
                        RETURN src, tgt, type(r) as rel_type, id(r) AS rid
                        ORDER BY rid LIMIT $query_limit
                    """
                else:
                    # No filtering - include all dependencies
                    query = f"""
                        MATCH (src:{node_label})-[r]->(tgt:{node_label})
                        WHERE ({where_clause})
                        AND id(r) > $after
                        RETURN src, tgt, type(r) as rel_type, id(r) AS rid
                        ORDER BY rid LIMIT $query_limit
                    """

                # Every page of the batch (a failed page raises).
                for row in self._edge_pages(query, batch_params, state):
                    src_node, tgt_node, rel_type = row[0], row[1], row[2]

                    src_id = self._get_node_id(src_node)
                    tgt_id = self._get_node_id(tgt_node)

                    # Add source node if not already present
                    if src_id not in nodes_dict:
                        nodes_dict[src_id] = self._node_to_dict(src_node)

                    # Add target node if not already present
                    if tgt_id not in nodes_dict:
                        nodes_dict[tgt_id] = self._node_to_dict(tgt_node)

                    # Add edge if not duplicate
                    edge_key = (src_id, tgt_id)
                    if edge_key not in seen_edges:
                        seen_edges.add(edge_key)
                        edges.append(
                            {
                                "source": src_id,
                                "target": tgt_id,
                                "type": rel_type,
                            }
                        )

                    # Add to next frontier if not yet visited
                    if tgt_id not in visited_ids:
                        visited_ids.add(tgt_id)
                        next_frontier.add(tgt_id)

            current_frontier = next_frontier

        truncated = (
            bool(current_frontier)
            or len(nodes_dict) >= MAX_TRANSITIVE_NODES
            or bool(state["truncated"])
        )
        return list(nodes_dict.values()), edges, truncated

    def get_transitive_dependants(
        self,
        project_name: str,
        version_name: str,
        max_depth: int | None = None,
        internal_only: bool = False,
        skip_scan_filter: bool = False,
        project_group: str | None = None,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Get transitive dependants (reverse dependencies) as nodes and edges.

        Uses iterative breadth-first traversal with visitor pattern to:
        - Avoid FalkorDB's node limit issues
        - Handle cyclic dependencies gracefully (each node visited only once)
        - Prevent memory exhaustion from large fan-out

        Filtering behavior based on root node type (ensures dependants are actually
        using the specified version, not just any version of the project):
        - Application nodes (with scan_id property): Filter to include only
          dependant nodes that have this scan_id in their scan_ids array.
        - Library nodes (with scan_ids but no scan_id): Filter to include only
          dependant nodes that share at least one scan_id with the root (i.e.,
          they appeared in at least one of the same application scans).

        Args:
            project_name: The project name
            version_name: The version string
            max_depth: Maximum depth to traverse (defaults to DEFAULT_MAX_DEPTH)
            internal_only: If True, only include internal-labeled nodes
            skip_scan_filter: If True, skip scan_id filtering (useful for visualizations
                showing raw graph structure)
            project_group: Optional group for root node disambiguation

        Returns:
            Tuple of (nodes list, edges list)
        """
        nodes, edges, _ = self.walk_transitive_dependants(
            project_name,
            version_name,
            max_depth=max_depth,
            internal_only=internal_only,
            skip_scan_filter=skip_scan_filter,
            project_group=project_group,
        )
        return nodes, edges

    def walk_transitive_dependants(
        self,
        project_name: str,
        version_name: str,
        max_depth: int | None = None,
        internal_only: bool = False,
        skip_scan_filter: bool = False,
        project_group: str | None = None,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
        """:meth:`get_transitive_dependants` plus whether the walk was cut short.

        Returns:
            ``(nodes, edges, truncated)``. ``truncated`` is True when the walk
            stopped at ``max_depth`` or the node cap with an unexplored
            frontier left: a project's latest release may lie beyond it, so
            callers report "unknown" rather than "patched in latest release".
            A failed batch query raises (see :meth:`_edge_pages`).

        Each batch of 50 frontier nodes is read in keyset pages of
        :data:`PAGE_ROWS` edges (audit finding H2). Measured 2026-12-30 on
        v4.24.1: 10,500 direct dependants of one version in 0.5 s (three pages of about 0.15 s)
        (``tests/test_query_limits_integration.py``).
        """
        effective_max_depth = max_depth if max_depth is not None else DEFAULT_MAX_DEPTH

        # Initialize traversal state (includes scan_id filtering info)
        state = self._init_dependants_traversal_state(
            project_name, version_name, internal_only, skip_scan_filter, project_group
        )

        # Iterative BFS - traverse in reverse direction (find nodes that depend ON frontier)
        for _ in range(effective_max_depth):
            if not state["current_frontier"]:
                break
            if self._is_at_capacity(state["nodes_dict"]):
                break

            next_frontier = self._process_dependants_depth_level(state)
            state["current_frontier"] = next_frontier
            if len(next_frontier) == 0:
                break

        # A frontier left over means the depth or node cap stopped the walk.
        # It may contain nodes with no dependants (the next level would have
        # been empty); counting that as truncated only turns "patched" into
        # "unknown", never the other way round.
        truncated = (
            bool(state["current_frontier"])
            or self._is_at_capacity(state["nodes_dict"])
            or bool(state.get("truncated"))
        )
        return list(state["nodes_dict"].values()), state["edges"], truncated

    def _init_dependants_traversal_state(
        self,
        project_name: str,
        version_name: str,
        internal_only: bool = False,
        skip_scan_filter: bool = False,
        project_group: str | None = None,
    ) -> dict[str, Any]:
        """Initialize the traversal state for dependants BFS.

        Args:
            project_name: The root project name
            version_name: The root version string
            internal_only: If True, only include internal-labeled nodes
            skip_scan_filter: If True, use "none" filter mode regardless of scan data
            project_group: Optional group for root node disambiguation

        Returns:
            Dictionary containing all traversal state including scan_id filter info
        """
        root_id = f"{project_name}:{version_name}"
        visited_ids: set[str] = set[str]()
        nodes_dict: dict[str, dict[str, Any]] = {}

        # Fetch and add root node
        root = self.find_version(project_name, version_name, project_group)
        root_properties = root["properties"] if root else {}

        # Determine filtering strategy based on node type:
        # - Application nodes have a single scan_id property
        # - Library nodes have scan_ids list (from all app scans that include them)
        scan_id = root_properties.get("scan_id") if root else None
        scan_ids = root_properties.get("scan_ids", []) if root else []

        # Filter mode:
        # - "single": Application node - filter by single scan_id
        # - "any": Library node - filter by ANY of the scan_ids (at least one in common)
        # - "none": No scan info available - no filtering
        # If skip_scan_filter is True, always use "none" to show raw graph structure
        if skip_scan_filter:
            filter_mode = "none"
        elif scan_id is not None:
            filter_mode = "single"
        elif scan_ids:
            filter_mode = "any"
        else:
            filter_mode = "none"

        if root:
            nodes_dict[root_id] = {
                "id": root_id,
                "project_name": project_name,
                "version": version_name,
                "labels": root["labels"],
                "properties": root_properties,
            }

        return {
            "visited_ids": visited_ids,
            "nodes_dict": nodes_dict,
            "edges": [],
            "seen_edges": set(),
            "current_frontier": {root_id},
            "filter_mode": filter_mode,
            "scan_id": scan_id,
            "scan_ids": scan_ids,
            "internal_only": internal_only,
            "truncated": False,
        }

    def _is_at_capacity(self, nodes_dict: dict[str, Any]) -> bool:
        """Check if we've reached the maximum node capacity."""
        return len(nodes_dict) >= MAX_TRANSITIVE_NODES

    def _get_remaining_capacity(self, nodes_dict: dict[str, Any]) -> int:
        """Get the remaining capacity for nodes."""
        return MAX_TRANSITIVE_NODES - len(nodes_dict)

    def _process_dependants_depth_level(
        self,
        state: dict[str, Any],
    ) -> set[str]:
        """Process one depth level of the dependants BFS traversal.

        Args:
            state: The traversal state dictionary

        Returns:
            Set of node IDs for the next frontier
        """
        next_frontier: set[str] = set()
        frontier_list = [
            element for element in state["current_frontier"] if element not in state["visited_ids"]
        ]
        batch_size = 50

        for batch_start in range(0, len(frontier_list), batch_size):
            if self._is_at_capacity(state["nodes_dict"]):
                break

            batch = frontier_list[batch_start : batch_start + batch_size]
            batch_frontier = self._process_dependants_batch(batch, state)
            next_frontier.update(batch_frontier)

        return next_frontier

    def _process_dependants_batch(
        self,
        batch: list[str],
        state: dict[str, Any],
    ) -> set[str]:
        """Process a single batch of nodes for dependants traversal.

        Args:
            batch: List of node IDs to find dependants for
            state: The traversal state dictionary

        Returns:
            Set of newly discovered node IDs for next frontier
        """
        batch_frontier: set[str] = set()
        batch_params: dict[str, Any] = {}

        # Build target conditions
        target_conditions = self._build_node_conditions(batch, batch_params, "tgt", "tgt")
        if not target_conditions:
            return batch_frontier

        # Add scan_id filtering parameters based on filter mode
        filter_mode = state.get("filter_mode", "none")
        internal_only = state.get("internal_only", False)
        if filter_mode == "single":
            batch_params["scan_id"] = state.get("scan_id")
        elif filter_mode == "any":
            batch_params["scan_ids"] = state.get("scan_ids", [])

        # Every page of the batch (audit finding H2: one LIMIT 5000 query
        # with no ORDER BY lost an arbitrary subset of a wider batch).
        query = self._build_dependants_query(target_conditions, filter_mode, internal_only)

        # Use set to deduplicate results by (src_id, tgt_id) pair
        seen_in_batch: set[tuple[str, str]] = set()

        for row in self._edge_pages(query, batch_params, state):
            if self._is_at_capacity(state["nodes_dict"]):
                break

            src_node, tgt_node, rel_type = row[0], row[1], row[2]
            src_id = self._get_node_id(src_node)
            tgt_id = self._get_node_id(tgt_node)
            # Skip duplicates within this batch
            edge_key = (src_id, tgt_id)
            if edge_key in seen_in_batch:
                continue
            seen_in_batch.add(edge_key)

            # Skip if source already visited (visitor pattern)
            if src_id in state["visited_ids"]:
                # Still record the edge
                if src_id != tgt_id:
                    self._add_edge_if_new(
                        src_id, tgt_id, rel_type, state["edges"], state["seen_edges"]
                    )
                continue

            # Process new node
            new_node = self._process_new_dependant(
                src_node, tgt_node, src_id, tgt_id, rel_type, state
            )
            batch_frontier.add(new_node)

        return batch_frontier

    def _process_new_dependant(
        self,
        src_node: Any,
        tgt_node: Any,
        src_id: str,
        tgt_id: str,
        rel_type: str,
        state: dict[str, Any],
    ) -> str:
        """Process a newly discovered dependant node.

        Args:
            src_node: The source (dependant) node from query
            tgt_node: The target node from query
            src_id: Source node ID
            tgt_id: Target node ID
            rel_type: Relationship type
            state: The traversal state dictionary

        Returns:
            The source node ID (for adding to frontier)
        """
        # Mark as visited
        state["visited_ids"].add(tgt_id)

        # Add nodes
        state["nodes_dict"][src_id] = self._node_to_dict(src_node)
        if tgt_id not in state["nodes_dict"]:
            state["nodes_dict"][tgt_id] = self._node_to_dict(tgt_node)

        # Add edge
        self._add_edge_if_new(src_id, tgt_id, rel_type, state["edges"], state["seen_edges"])

        return src_id

    def get_dependants_with_partitions_and_paths(
        self,
        project_name: str,
        version_name: str,
        max_depth: int | None = None,
        internal_only: bool = False,
        longest_only: bool = True,
        project_group: str | None = None,
        name: str | None = None,
        version_scope: str = VERSION_SCOPE_ALL,
        with_paths: bool = True,
    ) -> dict[str, Any]:
        """Get dependants with partition levels and dependency paths.

        ``with_paths=False`` skips the simple-path enumeration (the costly
        part) for callers that only need partitions and statuses, such as
        :meth:`get_vulnerability_dependants`; ``paths`` is then empty and
        ``max_path_edges`` equals the partition. ``stats.truncated`` says
        whether the walk stopped at ``max_depth`` or the node cap; statuses
        are then "unknown" rather than "patched in latest release".

        For each dependant, calculates:
        - Partition level (longest path from target - for vulnerability prioritization)
        - Dependency paths (longest only by default, or all paths up to 50)

        Args:
            project_name: The project name
            version_name: The version string
            max_depth: Maximum depth to traverse
            internal_only: If True, only include internal-labeled nodes
            longest_only: If True (default), only include the longest path per dependant
            project_group: Optional group for root node disambiguation
            name: Optional case-insensitive substring filter on the dependant's
                project_name. Applied to the listed dependants (and the derived
                stats); the full graph is still traversed for path analysis.
            version_scope: ``all``, ``latest`` or ``latest_minor``. Selects the
                listed dependants the same way as ``name``: the walk must visit
                every version, because a project's latest release can depend on
                an old version of an intermediate library
                (docs/design/version-scope-filtering.md §4). Each dependant
                carries ``latest_status`` computed from the full walk.

        Returns:
            Dict with target info, stats, and dependants list
        """
        name_lower = name.lower() if name else None
        # Get transitive dependants. The walk always crosses external nodes:
        # an internal app can reach the target through an external package.
        # internal_only selects the listed dependants below (security review
        # 2026-12-30, finding 1).
        nodes, edges, truncated = self.walk_transitive_dependants(
            project_name,
            version_name,
            max_depth,
            False,
            project_group=project_group,
        )

        root_id = f"{project_name}:{version_name}"

        # Build NetworkX graph for path analysis
        graph: nx.DiGraph = nx.DiGraph()
        node_data = {n["id"]: n for n in nodes}

        for node in node_data.values():
            graph.add_node(node["id"])

        # Add edges (dependant -> target direction)
        for edge in edges:
            graph.add_edge(edge["source"], edge["target"])

        # Remove cycles to prevent infinite loops
        # Use efficient DFS-based back-edge removal (O(V+E)) instead of
        # nx.simple_cycles which has exponential complexity on cyclic graphs
        def remove_cycles_dfs(graph: nx.DiGraph) -> None:
            """Remove back-edges to break cycles using DFS traversal."""
            visited = set()
            rec_stack = set()
            edges_to_remove = []

            def dfs(node):
                visited.add(node)
                rec_stack.add(node)
                for successor in list(graph.successors(node)):
                    if successor not in visited:
                        dfs(successor)
                    elif successor in rec_stack:
                        # Back-edge found - this creates a cycle
                        edges_to_remove.append((node, successor))
                rec_stack.remove(node)

            for node in graph.nodes():
                if node not in visited:
                    dfs(node)

            for u, v in edges_to_remove:
                if graph.has_edge(u, v):
                    graph.remove_edge(u, v)

        try:
            # Also remove self-loops first
            self_loops = list(nx.selfloop_edges(graph))
            graph.remove_edges_from(self_loops)
            # Then remove back-edges to break cycles
            remove_cycles_dfs(graph)
        except nx.NetworkXError:
            pass  # Graph error, continue with what we have

        # Calculate partitions using LONGEST path from root to each dependant
        # Use proper DAG longest path algorithm (topological sort based)
        # Since graph has edges dependant -> target, we work on the reversed graph
        graph_reversed = graph.reverse(copy=True)

        # For DAG longest path: use topological sort and dynamic programming
        # Initialize distances from root
        partitions = dict.fromkeys(graph_reversed.nodes(), -1)
        partitions[root_id] = 0

        # Get topological order starting from root (BFS-based for nodes reachable from root)
        # Process in BFS order to ensure we process shorter paths before longer ones
        # Use BFS to get nodes in level order, then process
        visited_order: list[str] = []
        queue = deque([root_id])
        visited_for_order = {root_id}

        while queue:
            current_node = queue.popleft()
            visited_order.append(current_node)
            for successor in graph_reversed.successors(current_node):
                if successor not in visited_for_order:
                    visited_for_order.add(successor)
                    queue.append(successor)

        # Now do longest path: process each node and update successors
        # Repeat until no changes (handles the DAG properly)
        changed = True
        iterations = 0
        max_iterations = len(graph_reversed.nodes()) + 1

        while changed and iterations < max_iterations:
            changed = False
            iterations += 1
            for current_node in visited_order:
                if partitions[current_node] < 0:
                    continue
                for successor in graph_reversed.successors(current_node):
                    new_dist = partitions[current_node] + 1
                    if new_dist > partitions[successor]:
                        partitions[successor] = new_dist
                        changed = True

        # Per-project status from every reachable dependant, before the scope
        # selects which ones are listed.
        statuses = reached_project_statuses(
            (
                data.get("properties") or {}
                for node_id, data in node_data.items()
                if node_id != root_id and partitions.get(node_id, -1) >= 0
            ),
            truncated=truncated,
        )

        # Build dependants list with partition and paths
        dependants_list = []
        max_partition = 0
        unique_projects = set()
        hidden_by_scope = 0

        for node_id, data in node_data.items():
            if node_id == root_id:
                continue  # Skip the target itself

            partition = partitions.get(node_id, -1)
            if partition < 0:
                continue  # Not reachable

            if name_lower and name_lower not in data.get("project_name", "").lower():
                continue  # Doesn't match the name filter

            if internal_only and self.internal_label not in (data.get("labels") or []):
                continue  # External node: walked through, not listed

            props = data.get("properties") or {}
            if not in_scope(props, version_scope):
                hidden_by_scope += 1
                continue  # Older release; skipped before the costly path search

            max_partition = max(max_partition, partition)
            unique_projects.add(data.get("project_name", ""))

            # Find paths from dependant to target
            # The partition value is the longest path length, so use it as cutoff
            paths = []
            max_path_edges = 0 if with_paths else partition
            if with_paths:
                try:
                    # Use partition as the cutoff - this is the known longest path length
                    # Add small buffer in case of rounding/edge cases
                    path_cutoff = partition + 2
                    all_paths = nx.all_simple_paths(graph, node_id, root_id, cutoff=path_cutoff)
                    # Collect paths, sort by length descending (longest first)
                    raw_paths = list(all_paths)
                    raw_paths.sort(key=len, reverse=True)

                    if raw_paths:
                        max_path_edges = len(raw_paths[0]) - 1  # Longest path edges

                        if longest_only:
                            # Only include paths with the maximum length (the longest paths)
                            longest_len = len(raw_paths[0])
                            for path in raw_paths:
                                if len(path) < longest_len:
                                    break  # Sorted descending, so stop when shorter
                                path_str = [
                                    f"{node_data.get(p, {}).get('project_name', p)}@"
                                    f"{node_data.get(p, {}).get('version', '')}"
                                    for p in path
                                ]
                                paths.append(path_str)
                        else:
                            # Include up to 50 paths (longest first)
                            for path in raw_paths[:50]:
                                path_str = [
                                    f"{node_data.get(p, {}).get('project_name', p)}@"
                                    f"{node_data.get(p, {}).get('version', '')}"
                                    for p in path
                                ]
                                paths.append(path_str)
                except nx.NetworkXError:
                    pass

            dependants_list.append(
                {
                    "id": node_id,
                    "project_name": data.get("project_name", ""),
                    "version": data.get("version", ""),
                    "partition": partition,
                    "max_path_edges": max_path_edges,
                    "labels": data.get("labels", []),
                    "paths": paths,
                    "path_count": len(paths),
                    "project_group": props.get("project_group") or "",
                    **flag_fields(props),
                    "latest_status": statuses.get(project_key(props)),
                }
            )

        # Sort by partition, then project name
        dependants_list.sort(key=lambda x: (x["partition"], x["project_name"], x["version"]))

        # Get target info
        root_data = node_data.get(root_id, {})

        return {
            "target": {
                "project_name": project_name,
                "version": version_name,
                "labels": root_data.get("labels", []),
            },
            "stats": {
                "total_dependants": len(dependants_list),
                "max_partition": max_partition,
                "unique_projects": len(unique_projects),
                "version_scope": version_scope,
                "hidden_by_scope": hidden_by_scope,
                "truncated": truncated,
            },
            "dependants": dependants_list,
        }

    def find_cycles(self, max_cycle_length: int = 5) -> list[list[dict[str, Any]]]:
        """Find dependency cycles in the graph.

        Cycles are problematic as they can cause infinite loops in traversal
        and indicate potential issues in the dependency structure.

        Args:
            max_cycle_length: Maximum cycle length to search for (default 5)
                Longer cycles are computationally expensive to find.

        Returns:
            List of cycles, where each cycle is a list of node dicts
            representing the cycle path.
        """
        cycles: list[list[dict[str, Any]]] = []

        # Find cycles up to max_cycle_length
        for length in range(2, max_cycle_length + 1):
            # Use a bounded variable-length path that returns to the start
            path_pattern = f"[*{length}]"
            query = f"""
                MATCH path = (start:Version)-{path_pattern}->(start)
                WITH start, nodes(path) as cycle_nodes
                WHERE ALL(i IN range(0, size(cycle_nodes)-2) WHERE
                    cycle_nodes[i].project_name < cycle_nodes[i+1].project_name OR
                    (cycle_nodes[i].project_name = cycle_nodes[i+1].project_name AND
                     cycle_nodes[i].name <= cycle_nodes[i+1].name))
                RETURN [n IN cycle_nodes | {{
                    project_name: n.project_name,
                    version: n.name
                }}] as cycle
                LIMIT 100
            """

            try:
                result = self.execute_query(query, {})
                for row in result:
                    cycle_path = row[0]
                    if cycle_path:
                        cycles.append(cycle_path)
            except (TimeoutError, ConnectionError, RuntimeError):
                # If query times out, we may have too many cycles or long ones
                continue

        return cycles

    def find_direct_cycles(self) -> list[dict[str, Any]]:
        """Find direct cycles (A -> B -> A) in the graph.

        These are the most common type of problematic cycles.

        Returns:
            List of dicts containing cycle information.
        """
        query = """
            MATCH (a:Version)-[r1]->(b:Version)-[r2]->(a)
            WHERE a.project_name < b.project_name OR
                  (a.project_name = b.project_name AND a.name < b.name)
            RETURN DISTINCT
                a.project_name as project_a,
                a.name as version_a,
                b.project_name as project_b,
                b.name as version_b,
                type(r1) as rel_a_to_b,
                type(r2) as rel_b_to_a
            ORDER BY a.project_name, a.name
            LIMIT 1000
        """
        result = self.execute_query(query, {})
        return [
            {
                "project_a": row[0],
                "version_a": row[1],
                "project_b": row[2],
                "version_b": row[3],
                "rel_a_to_b": row[4],
                "rel_b_to_a": row[5],
            }
            for row in result
        ]

    def find_snapshot_dependencies(
        self,
        internal_only: bool = False,
        limit: int | None = None,
        offset: int = 0,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> list[dict[str, Any]]:
        """Find all applications with SNAPSHOT dependencies.

        Args:
            internal_only: If True, only include internal-labeled nodes
            version_scope: Applied to the depending application version
                (design §9, R2)
            limit: Page size for paginated reads (``None`` returns all rows)
            offset: Number of rows to skip (paginated reads)

        Returns:
            List of dicts with application and dependency information
        """
        node_label = self.get_node_label(internal_only)
        page_clause, params = self._page_clause(limit, offset)
        params["version_scope"] = version_scope
        query = f"""
            MATCH (app:{node_label})-[r]->(dep:{node_label})
            WHERE dep.name CONTAINS 'SNAPSHOT' AND {scope_predicate("app")}
            RETURN app.project_name as application,
                   app.name as app_version,
                   dep.project_name as dependency,
                   dep.name as dep_version
            ORDER BY app.project_name, app.name
            {page_clause}
        """
        result = self.execute_query(query, params)
        return [
            {
                "application": row[0],
                "app_version": row[1],
                "dependency": row[2],
                "dep_version": row[3],
            }
            for row in result
        ]

    def count_snapshot_dependencies(
        self, internal_only: bool = False, version_scope: str = VERSION_SCOPE_ALL
    ) -> int:
        """Count SNAPSHOT dependency edges (same filter as the page query)."""
        node_label = self.get_node_label(internal_only)
        result = self.execute_query(
            f"""
            MATCH (app:{node_label})-[r]->(dep:{node_label})
            WHERE dep.name CONTAINS 'SNAPSHOT' AND {scope_predicate("app")}
            RETURN count(r) AS n
            """,
            {"version_scope": version_scope},
        )
        return int(result[0][0]) if result and result[0] and result[0][0] is not None else 0

    def find_self_dependencies(
        self, internal_only: bool = False, limit: int | None = None, offset: int = 0
    ) -> list[dict[str, Any]]:
        """Find nodes that depend on themselves.

        Args:
            internal_only: If True, only include internal-labeled nodes
            limit: Page size for paginated reads (``None`` returns all rows)
            offset: Number of rows to skip (paginated reads)

        Returns:
            List of dicts with self-dependency information
        """
        node_label = self.get_node_label(internal_only)
        page_clause, params = self._page_clause(limit, offset)
        query = f"""
            MATCH (v:{node_label})-[r]->(v)
            RETURN v.project_name as project_name,
                   v.name as version,
                   type(r) as relationship_type
            ORDER BY v.project_name, v.name
            {page_clause}
        """
        result = self.execute_query(query, params)
        return [
            {
                "project_name": row[0],
                "version": row[1],
                "relationship_type": row[2],
            }
            for row in result
        ]

    def count_snapshot_applications(self, internal_only: bool = False) -> int:
        """Count distinct applications that have SNAPSHOT dependencies."""
        node_label = self.get_node_label(internal_only)
        result = self.execute_query(
            f"""
            MATCH (app:{node_label})-[r]->(dep:{node_label})
            WHERE dep.name CONTAINS 'SNAPSHOT'
            RETURN count(DISTINCT app.project_name) AS n
            """,
            {},
        )
        return int(result[0][0]) if result and result[0] and result[0][0] is not None else 0

    def count_snapshot_dependency_versions(self, internal_only: bool = False) -> int:
        """Count distinct SNAPSHOT dependency project names."""
        node_label = self.get_node_label(internal_only)
        result = self.execute_query(
            f"""
            MATCH (app:{node_label})-[r]->(dep:{node_label})
            WHERE dep.name CONTAINS 'SNAPSHOT'
            RETURN count(DISTINCT dep.project_name) AS n
            """,
            {},
        )
        return int(result[0][0]) if result and result[0] and result[0][0] is not None else 0

    def count_self_dependencies(self, internal_only: bool = False) -> int:
        """Count self-dependency edges (same filter as the page query)."""
        node_label = self.get_node_label(internal_only)
        result = self.execute_query(f"MATCH (v:{node_label})-[r]->(v) RETURN count(r) AS n", {})
        return int(result[0][0]) if result and result[0] and result[0][0] is not None else 0

    def count_self_dependency_projects(self, internal_only: bool = False) -> int:
        """Count distinct projects that depend on themselves."""
        node_label = self.get_node_label(internal_only)
        result = self.execute_query(
            f"MATCH (v:{node_label})-[r]->(v) RETURN count(DISTINCT v.project_name) AS n", {}
        )
        return int(result[0][0]) if result and result[0] and result[0][0] is not None else 0

    def _classify_version_release(
        self, version: str, base_counts: dict[tuple[int, int, int], int]
    ) -> dict[str, Any]:
        """Classify a version's SemVer compliance and release status.

        Args:
            version: The version string to classify.
            base_counts: Map of ``(major, minor, patch)`` base → number of
                pre-release versions of the same project sharing that base. Used
                to flag suspected branch-name versioning.

        Returns:
            Dict with ``semver_compliant`` (bool), ``released`` (bool) and a
            human-readable ``reason`` (``""`` for a clean released version).
        """
        semver_compliant = bool(SEMVER_PATTERN.match(version))
        is_snapshot = "snapshot" in version.lower()

        prerelease = ""
        base: tuple[int, int, int] | None = None
        if semver_compliant:
            major, minor, patch, prerelease = _split_semver(version)
            base = (major, minor, patch)
        has_prerelease = bool(prerelease)

        # A clean release is SemVer-compliant with no pre-release/SNAPSHOT marker.
        released = semver_compliant and not (is_snapshot or has_prerelease)

        if not semver_compliant:
            reason = self._categorize_non_semver_version(version)
        elif is_snapshot:
            reason = "SNAPSHOT build (unreleased)"
        elif has_prerelease:
            if base is not None and base_counts.get(base, 0) >= 2:
                reason = "Suspected branch-name versioning"
            else:
                reason = "Pre-release (unreleased)"
        else:
            reason = ""

        return {
            "semver_compliant": semver_compliant,
            "released": released,
            "reason": reason,
        }

    def find_non_semver_versions(self, internal_only: bool = False) -> list[dict[str, Any]]:
        """Find versions that are non-SemVer *or* SemVer-but-suspect.

        Returns versions that either fail ``SEMVER_PATTERN`` or, while technically
        SemVer-compliant, are unreleased (pre-release / SNAPSHOT) or exhibit
        suspected branch-name versioning. Clean released versions are omitted.

        Common non-SemVer patterns include:
        - SNAPSHOT versions (e.g., 1.0.0-SNAPSHOT)
        - Date-based versions (e.g., 20230101)
        - Branch-based versions (e.g., feature-branch-1234)
        - Hash-based versions (e.g., abc123def)

        Args:
            internal_only: If True, only include internal-labeled nodes

        Returns:
            List of dicts with project_name, version, reason, semver_compliant,
            released, and labels.
        """
        node_label = self.get_node_label(internal_only)
        query = f"""
            MATCH (v:{node_label})
            RETURN v.project_name as project_name,
                   v.name as version,
                   labels(v) as labels
            ORDER BY v.project_name, v.name
        """
        result = self.execute_query(query, {})

        # Materialise rows and per-project pre-release base counts (for branch-
        # name detection) in a single pass over the result set.
        rows: list[tuple[Any, str, Any]] = []
        base_counts_by_project: dict[str, dict[tuple[int, int, int], int]] = {}
        for row in result:
            project_name, version, labels = row[0], row[1], row[2]
            if not version:
                continue
            rows.append((project_name, version, labels))
            if SEMVER_PATTERN.match(version):
                major, minor, patch, prerelease = _split_semver(version)
                if prerelease:
                    counts = base_counts_by_project.setdefault(project_name, {})
                    base = (major, minor, patch)
                    counts[base] = counts.get(base, 0) + 1

        suspect_versions = []
        for project_name, version, labels in rows:
            classification = self._classify_version_release(
                version, base_counts_by_project.get(project_name, {})
            )
            # Clean released SemVer versions are not suspect — skip them.
            if classification["semver_compliant"] and classification["released"]:
                continue
            suspect_versions.append(
                {
                    "project_name": project_name,
                    "version": version,
                    "reason": classification["reason"],
                    "semver_compliant": classification["semver_compliant"],
                    "released": classification["released"],
                    "labels": labels,
                }
            )

        return suspect_versions

    def count_duplicate_version_nodes(self) -> int:
        """Count (project_name, name) groups with duplicate or split nodes.

        A group qualifies when it spans more than one distinct
        (project_group, package_url) coordinate (a provenance split) or when any
        single coordinate is backed by more than one node (a genuine duplicate).

        Returns:
            The number of qualifying groups (same filter as the page query).
        """
        query = """
            MATCH (v:Version)
            WITH v.project_name AS project_name, v.name AS version,
                 v.project_group AS project_group, v.package_url AS package_url,
                 count(*) AS node_count
            WITH project_name, version,
                 count(*) AS distinct_coordinates,
                 max(node_count) AS max_combo_count
            WHERE distinct_coordinates > 1 OR max_combo_count > 1
            RETURN count(*) AS n
        """
        result = self.execute_query(query, {})
        return int(result[0][0]) if result and result[0] and result[0][0] is not None else 0

    def get_duplicate_node_stats(self) -> dict[str, int]:
        """Return duplicate/provenance-split KPI counters in one aggregation.

        Promotes the Phase 3b diagnostic to a trendable data-quality KPI: the
        total number of flagged ``(project_name, version)`` groups plus the
        breakdown by kind. ``provenance_splits`` and ``genuine_duplicates``
        overlap by design — a group that is both is counted in each.

        Returns:
            Dict with ``affected_groups``, ``provenance_splits`` and
            ``genuine_duplicates`` counts (all ``0`` on an empty graph).
        """
        query = """
            MATCH (v:Version)
            WITH v.project_name AS project_name, v.name AS version,
                 v.project_group AS project_group, v.package_url AS package_url,
                 count(*) AS node_count
            WITH project_name, version,
                 count(*) AS distinct_coordinates,
                 max(node_count) AS max_combo_count
            WHERE distinct_coordinates > 1 OR max_combo_count > 1
            RETURN count(*) AS affected_groups,
                   sum(CASE WHEN distinct_coordinates > 1 THEN 1 ELSE 0 END)
                       AS provenance_splits,
                   sum(CASE WHEN max_combo_count > 1 THEN 1 ELSE 0 END)
                       AS genuine_duplicates
        """
        result = self.execute_query(query, {})
        if not result or result[0] is None or result[0][0] is None:
            return {"affected_groups": 0, "provenance_splits": 0, "genuine_duplicates": 0}
        row = result[0]
        return {
            "affected_groups": int(row[0]),
            "provenance_splits": int(row[1]) if row[1] is not None else 0,
            "genuine_duplicates": int(row[2]) if row[2] is not None else 0,
        }

    def find_duplicate_version_nodes(
        self, limit: int = 1000, offset: int = 0
    ) -> list[dict[str, Any]]:
        """Find Version nodes that duplicate or split on provenance.

        Groups Version nodes by ``(project_name, name)`` and surfaces groups
        that either:

        - span multiple distinct ``(project_group, package_url)`` coordinates
          (**provenance splits** — expected once purl is part of node identity,
          but worth monitoring), or
        - have more than one node for a single coordinate (**genuine
          duplicates** — same project_name/name/project_group/package_url with
          ``count > 1``, which should not happen).

        Args:
            limit: Maximum number of groups to return.
            offset: Number of groups to skip (pagination).

        Returns:
            List of group dicts with coordinate/duplicate diagnostics.
        """
        query = """
            MATCH (v:Version)
            WITH v.project_name AS project_name, v.name AS version,
                 v.project_group AS project_group, v.package_url AS package_url,
                 count(*) AS node_count
            WITH project_name, version,
                 collect({
                     project_group: project_group,
                     package_url: package_url,
                     node_count: node_count
                 }) AS combos,
                 sum(node_count) AS total_nodes,
                 max(node_count) AS max_combo_count
            WHERE size(combos) > 1 OR max_combo_count > 1
            RETURN project_name, version, combos, total_nodes,
                   size(combos) AS distinct_coordinates, max_combo_count
            ORDER BY project_name, version
            SKIP $offset LIMIT $limit
        """
        result = self.execute_query(query, {"limit": limit, "offset": offset})

        rows: list[dict[str, Any]] = []
        for row in result:
            combos = row[2] or []
            groups = sorted({(c.get("project_group") or "") for c in combos})
            purls = sorted({(c.get("package_url") or "") for c in combos})
            distinct_coordinates = int(row[4]) if row[4] is not None else len(combos)
            max_combo_count = int(row[5]) if row[5] is not None else 1
            is_genuine_duplicate = max_combo_count > 1
            is_provenance_split = distinct_coordinates > 1
            if is_genuine_duplicate and is_provenance_split:
                classification = "Duplicate + provenance split"
            elif is_genuine_duplicate:
                classification = "Genuine duplicate"
            else:
                classification = "Provenance split"
            rows.append(
                {
                    "project_name": row[0],
                    "version": row[1],
                    "distinct_coordinates": distinct_coordinates,
                    "total_nodes": int(row[3]) if row[3] is not None else 0,
                    "max_node_count": max_combo_count,
                    "is_genuine_duplicate": is_genuine_duplicate,
                    "is_provenance_split": is_provenance_split,
                    "classification": classification,
                    "project_groups": groups,
                    "package_urls": purls,
                }
            )
        return rows

    # ------------------------------------------------------------------
    # Phase 7 reporting-gap reports
    # ------------------------------------------------------------------

    def get_purl_coverage(self, internal_only: bool = False) -> dict[str, int]:
        """Return purl-identity coverage counters over Version nodes.

        Reports how many Version nodes carry a non-empty ``package_url`` (and
        therefore participate in the Phase 3a purl node identity) versus the
        total — the fraction still sitting in the name/project_name/
        project_group fallback bucket is ``total - with_purl``.

        Args:
            internal_only: If True, only count internal-labeled nodes.

        Returns:
            Dict with ``total``, ``with_purl`` and ``without_purl`` counts.
        """
        node_label = self.get_node_label(internal_only)
        query = f"""
            MATCH (v:{node_label})
            RETURN count(v) AS total,
                   sum(CASE WHEN v.package_url IS NOT NULL AND v.package_url <> ''
                            THEN 1 ELSE 0 END) AS with_purl
        """
        result = self.execute_query(query, {})
        if not result or result[0] is None or result[0][0] is None:
            return {"total": 0, "with_purl": 0, "without_purl": 0}
        total = int(result[0][0])
        with_purl = int(result[0][1]) if result[0][1] is not None else 0
        return {
            "total": total,
            "with_purl": with_purl,
            "without_purl": total - with_purl,
        }

    def get_ecosystem_breakdown(
        self, internal_only: bool = False, limit: int | None = None, offset: int = 0
    ) -> list[dict[str, Any]]:
        """Aggregate Version nodes per purl ecosystem (package type).

        The package type is extracted from ``package_url`` in-query (a grouped
        aggregation, so raw rows are never materialised) and mapped to a
        language/ecosystem label in Python. Nodes with no/invalid purl fall into
        an ``(none)`` bucket labelled ``Unknown``.

        Args:
            internal_only: If True, only include internal-labeled nodes.
            limit: Max rows to return (``None`` = all); ecosystems are few.
            offset: Rows to skip (pagination).

        Returns:
            List of dicts: ``ecosystem`` (purl type), ``language`` (label),
            ``components``, ``projects``, ``pct`` (share of components).
        """
        # Local import: purl.py imports get_falkordb_service at module top, so a
        # top-level import here would be circular (mirrors get_all_projects).
        from sbom_graph_api.utils.purl import ecosystem_label

        node_label = self.get_node_label(internal_only)
        query = f"""
            MATCH (v:{node_label})
            WITH CASE
                     WHEN v.package_url IS NOT NULL AND v.package_url STARTS WITH 'pkg:'
                     THEN toLower(split(split(v.package_url, 'pkg:')[1], '/')[0])
                     ELSE ''
                 END AS ptype, v
            WITH ptype, count(v) AS components, count(DISTINCT v.project_name) AS projects
            RETURN ptype, components, projects
        """
        result = self.execute_query(query, {})

        raw: list[tuple[str, int, int]] = []
        total_components = 0
        for row in result:
            ptype = row[0] or ""
            components = int(row[1]) if row[1] is not None else 0
            projects = int(row[2]) if row[2] is not None else 0
            raw.append((ptype, components, projects))
            total_components += components

        rows: list[dict[str, Any]] = []
        for ptype, components, projects in raw:
            pct = round(components / total_components * 100, 1) if total_components else 0.0
            rows.append(
                {
                    "ecosystem": ptype or "(none)",
                    "language": ecosystem_label(ptype) or "Unknown",
                    "components": components,
                    "projects": projects,
                    "pct": pct,
                }
            )
        rows.sort(key=lambda r: (-r["components"], r["language"]))

        if limit is not None:
            return rows[offset : offset + limit]
        return rows

    def count_ecosystems(self, internal_only: bool = False) -> int:
        """Count distinct purl ecosystems (see :meth:`get_ecosystem_breakdown`)."""
        return len(self.get_ecosystem_breakdown(internal_only=internal_only))

    def get_unreleased_in_production(
        self,
        internal_only: bool = False,
        limit: int | None = None,
        offset: int = 0,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> list[dict[str, Any]]:
        """Find applications depending on unreleased dependency versions.

        Joins the Phase 4 ``released = False`` classification (SNAPSHOT /
        pre-release / branch-name / non-SemVer) back to the dependants that
        consume those versions, so the result is consumer-centric: which apps
        ship against a version that is not a clean release.

        Args:
            internal_only: If True, only include internal-labeled nodes.
            limit: Max rows to return (``None`` = all); ``offset`` to skip.
            offset: Rows to skip (pagination).
            version_scope: Applied to the depending application version
                (design §9, R2).

        Returns:
            List of dicts: ``application``, ``application_version``,
            ``dependency``, ``dependency_version``, ``reason``.
        """
        suspects = [
            s for s in self.find_non_semver_versions(internal_only) if not s.get("released", True)
        ]
        if not suspects:
            return []

        reason_by_key = {(s["project_name"], s["version"]): s["reason"] for s in suspects}
        target_projects = sorted({s["project_name"] for s in suspects})

        node_label = self.get_node_label(internal_only)
        query = f"""
            MATCH (dep:{node_label})-[r]->(v:{node_label})
            WHERE v.project_name IN $projects AND {scope_predicate("dep")}
            RETURN DISTINCT dep.project_name AS application,
                   dep.name AS application_version,
                   v.project_name AS dependency,
                   v.name AS dependency_version
            ORDER BY dep.project_name, dep.name, v.project_name, v.name
        """
        result = self.execute_query(
            query, {"projects": target_projects, "version_scope": version_scope}
        )

        rows: list[dict[str, Any]] = []
        for row in result:
            key = (row[2], row[3])
            reason = reason_by_key.get(key)
            if reason is None:
                # Edge points at a released version of a project that also has
                # unreleased versions — not the one we're flagging.
                continue
            rows.append(
                {
                    "application": row[0],
                    "application_version": row[1],
                    "dependency": row[2],
                    "dependency_version": row[3],
                    "reason": reason,
                }
            )

        if limit is not None:
            return rows[offset : offset + limit]
        return rows

    def count_unreleased_in_production(
        self, internal_only: bool = False, version_scope: str = VERSION_SCOPE_ALL
    ) -> int:
        """Count application→unreleased-dependency edges (see sibling method)."""
        return len(
            self.get_unreleased_in_production(
                internal_only=internal_only, version_scope=version_scope
            )
        )

    def get_dependency_freshness(
        self, internal_only: bool = False, limit: int | None = None, offset: int = 0
    ) -> list[dict[str, Any]]:
        """Fleet-wide dependency freshness (``scope=all``): latest / latest-1 / stale.

        For every dependency library with at least one consumer, rank its
        versions (semver-aware) to find latest / latest-1, then classify each
        consuming edge and aggregate. A library is a ``(project_group,
        project_name)`` pair, so same-named libraries in different groups stay
        apart, and only ``DEPENDENCY_VERSION`` edges count (design
        ``dependency-freshness-upstream.md`` §1, §4.5). Ordered by fan-in
        (consumer count), then name and group, in Cypher, so a page reads only
        its own libraries' versions. Libraries with no consumers are omitted.

        Args:
            internal_only: If True, both ends must carry the internal label.
            limit: Max rows to return (``None`` = all, read in pages of
                ``DB_STREAM_CHUNK``); ``offset`` to skip.
            offset: Rows to skip (pagination).

        Returns:
            List of dicts: ``project_group``, ``target_project``, ``latest``,
            ``prev``, ``consumers``, ``on_latest``, ``on_latest_or_prev``,
            ``stale``, ``pct_stale``.
        """
        if limit is None:
            return [
                row
                for page in iterate_pages(
                    lambda off, lim: self.get_dependency_freshness(internal_only, lim, off)
                )
                for row in page
            ]
        node_label = self.get_node_label(internal_only)
        consumer_rows = self.execute_query(
            f"""
            MATCH (dep:{node_label})-[:DEPENDENCY_VERSION]->(v:{node_label})
            WITH coalesce(v.project_group, '') AS grp, v.project_name AS lib,
                 v.name AS target_version, count(DISTINCT dep) AS consumers
            WITH grp, lib, sum(consumers) AS total, collect([target_version, consumers]) AS edges
            RETURN grp, lib, total, edges
            ORDER BY total DESC, lib ASC, grp ASC
            SKIP $offset LIMIT $limit
            """,
            {"offset": int(offset), "limit": int(limit)},
        )
        if not consumer_rows:
            return []

        # Every version of each library on this page, to establish the true
        # latest / latest-1 (the latest version may itself have no consumers).
        keys = [[row[0], row[1]] for row in consumer_rows]
        versions_by_lib: dict[tuple[str, str], list[str]] = {}
        for row in self.execute_query(
            f"""
            UNWIND $keys AS k
            MATCH (v:{node_label} {{project_name: k[1]}})
            WHERE coalesce(v.project_group, '') = k[0]
            RETURN k[0], k[1], collect(DISTINCT v.name)
            """,
            {"keys": keys},
        ):
            versions_by_lib[(row[0], row[1])] = [v for v in (row[2] or []) if v]

        rows: list[dict[str, Any]] = []
        for grp, lib, _total, raw_edges in consumer_rows:
            edges = [(e[0], int(e[1] or 0)) for e in (raw_edges or [])]
            latest, prev = self._latest_and_prev(versions_by_lib.get((grp, lib), []))
            total_consumers = sum(c for _, c in edges)
            on_latest = sum(c for tv, c in edges if latest is not None and tv == latest)
            on_prev = sum(c for tv, c in edges if prev is not None and tv == prev)
            on_latest_or_prev = on_latest + on_prev
            stale = total_consumers - on_latest_or_prev
            pct_stale = round(stale / total_consumers * 100, 1) if total_consumers else 0.0
            rows.append(
                {
                    "project_group": grp or "",
                    "target_project": lib or "",
                    "latest": latest or "",
                    "prev": prev or "",
                    "consumers": total_consumers,
                    "on_latest": on_latest,
                    "on_latest_or_prev": on_latest_or_prev,
                    "stale": stale,
                    "pct_stale": pct_stale,
                }
            )
        return rows

    def count_dependency_freshness(self, internal_only: bool = False) -> int:
        """Count libraries (group and name) with at least one consumer, in Cypher."""
        node_label = self.get_node_label(internal_only)
        rows = self.execute_query(
            f"""
            MATCH (:{node_label})-[:DEPENDENCY_VERSION]->(v:{node_label})
            WITH DISTINCT coalesce(v.project_group, '') AS grp, v.project_name AS lib
            RETURN count(*)
            """,
            {},
        )
        return int(rows[0][0] or 0) if rows else 0

    def dependency_freshness_reader(self) -> FreshnessReader:
        """Queries of the latest-scope dependency-freshness report (design §4.5).

        See :mod:`sbom_graph_api.services.dependency_freshness`.
        """
        return FreshnessReader(self.execute_query, self.internal_label)

    def dependency_freshness_report_reader(self) -> PrecomputedFreshnessReader:
        """The report's reader: precomputed rows if usable, else the live query.

        Create one per request (it reads the precomputed marker once). Design
        §15; see :class:`~sbom_graph_api.services.dependency_freshness.PrecomputedFreshnessReader`.
        """
        return PrecomputedFreshnessReader(
            self.execute_query,
            self.internal_label,
            freshness_precomputed_max_age_seconds(),
        )

    def _categorize_non_semver_version(self, version: str) -> str:
        """Categorize why a version doesn't follow SemVer.

        Args:
            version: The version string to categorize

        Returns:
            A description of the version pattern
        """
        version_lower = version.lower()

        # Note: SNAPSHOT and release qualifier suffixes (.RELEASE, .Final, .GA) are now
        # considered valid in SEMVER_PATTERN, so versions with those suffixes and a valid
        # SemVer base won't reach this function. If they do reach here, the issue is with
        # the base version, not the suffix.

        if "rc" in version_lower or "release-candidate" in version_lower:
            return "Release candidate"
        if "beta" in version_lower:
            return "Beta version"
        if "alpha" in version_lower:
            return "Alpha version"
        if version_lower.startswith("dev") or "-dev" in version_lower:
            return "Development version"
        if re.match(r"^\d{8}$", version):
            return "Date-based version (YYYYMMDD)"
        if re.match(r"^\d{6}$", version):
            return "Date-based version (YYMMDD)"
        if re.match(r"^[a-f0-9]{7,40}$", version_lower):
            return "Git commit hash"
        if re.match(r"^(main|master|develop|feature|release|hotfix)[-_]", version_lower):
            return "Branch-based version"
        if re.match(r"^\d+$", version):
            return "Single number version"
        if not re.search(r"\d", version):
            return "No numeric component"

        return "Non-standard format"

    def get_applications_by_scan_ids(self, scan_ids: list[str]) -> list[dict[str, Any]]:
        """Find Application nodes by their scan_id property.

        Args:
            scan_ids: List of scan IDs to search for

        Returns:
            List of dicts with application information
        """
        if not scan_ids:
            return []

        query = """
            MATCH (app:Application)
            WHERE app.scan_id IN $scan_ids
            RETURN app.project_name as project_name,
                   app.name as version,
                   app.scan_id as scan_id
            ORDER BY app.project_name, app.name
        """
        result = self.execute_query(query, {"scan_ids": scan_ids})
        return [
            {
                "project_name": row[0],
                "version": row[1],
                "scan_id": row[2],
            }
            for row in result
        ]

    def find_multi_version_dependency_sources(
        self,
        project_name: str,
        version_name: str,
        max_depth: int | None = None,
        internal_only: bool = False,
        project_group: str | None = None,
    ) -> dict[str, Any]:
        """Find dependencies with multiple versions and trace their sources.

        For a given project version, this method:
        1. Gets all transitive dependencies
        2. Identifies dependencies that have multiple versions
        3. For each multi-version dependency, finds which applications
           contributed each version by intersecting scan_ids

        Args:
            project_name: The project name
            version_name: The version string
            max_depth: Maximum depth to traverse (defaults to DEFAULT_MAX_DEPTH)
            internal_only: Only include internal-labeled nodes
            project_group: Optional group for root node disambiguation

        Returns:
            Dict with:
                - target: The target project info
                - multi_version_dependencies: List of dependencies with multiple
                  versions and their contributing applications
        """
        # Get the target project's scan_ids
        root = self.find_version(project_name, version_name, project_group)
        if not root:
            return {
                "target": None,
                "multi_version_dependencies": [],
            }

        root_properties = root["properties"]
        target_scan_ids = set(root_properties.get("scan_ids", []))

        # Get all transitive dependencies using the standard method which applies
        # proper scan_id filtering (ANY for library nodes, single for Application nodes)
        # This ensures all returned dependencies share at least one scan_id with the root
        nodes, _ = self.get_transitive_dependencies(
            project_name,
            version_name,
            max_depth,
            internal_only,
            project_group=project_group,
        )

        # Group dependencies by project_name
        deps_by_project: dict[str, list[dict[str, Any]]] = {}
        for node in nodes:
            dep_project: str = node.get("project_name", "unknown")
            # Skip the root node itself
            if dep_project == project_name and node.get("version") == version_name:
                continue
            if dep_project not in deps_by_project:
                deps_by_project[dep_project] = []
            deps_by_project[dep_project].append(node)

        # Find dependencies with multiple versions
        multi_version_deps: list[dict[str, Any]] = []
        for dep_project, versions in deps_by_project.items():
            if len(versions) > 1:
                # Multiple versions of this dependency
                version_sources: list[dict[str, Any]] = []
                for ver_node in versions:
                    dep_scan_ids = set(ver_node.get("properties", {}).get("scan_ids", []))
                    # Find intersection with target's scan_ids
                    common_scan_ids = list(target_scan_ids & dep_scan_ids)

                    # Get applications that have these scan_ids
                    contributing_apps = self.get_applications_by_scan_ids(common_scan_ids)

                    version_sources.append(
                        {
                            "version": ver_node.get("version", ""),
                            "scan_ids_intersection": common_scan_ids,
                            "contributing_applications": contributing_apps,
                        }
                    )

                # Sort versions
                version_sources.sort(key=lambda x: str(x.get("version", "")))

                multi_version_deps.append(
                    {
                        "dependency_project": dep_project,
                        "version_count": len(versions),
                        "versions": version_sources,
                    }
                )

        # Sort by dependency project name
        multi_version_deps.sort(key=lambda x: str(x.get("dependency_project", "")))

        return {
            "target": {
                "project_name": project_name,
                "version": version_name,
                "scan_ids_count": len(target_scan_ids),
            },
            "multi_version_dependencies": multi_version_deps,
        }

    def get_library_version_usage(
        self,
        project_name: str,
        internal_only: bool = False,
        name: str | None = None,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> dict[str, Any]:
        """Get usage statistics for all versions of a library across the org.

        This method answers the question: "Who uses what version of this library?"
        For a given library (project_name), it finds all versions and lists which
        applications/projects depend on each version.

        Use case: Understanding library adoption patterns, identifying which teams
        need to upgrade when a vulnerability is found in a specific version.

        Args:
            project_name: The library/project name to analyze
            internal_only: Only include internal-labeled dependants
            name: Optional case-insensitive substring filter on the dependant's
                project_name. Versions with no matching dependant are dropped and
                per-version / total counts are recomputed from the matches.
            version_scope: ``all``, ``latest`` or ``latest_minor``, applied to
                the *dependants* (the projects being reported); every version
                of the library is still listed (design §9, R2). Each
                dependant carries its version flags.

        Returns:
            Dict with:
                - library: The library being analyzed
                - total_versions: Number of distinct versions found
                - total_dependants: Total count of direct dependants across all versions
                - versions: List of version info with dependants for each
        """
        internal_label = self.config.internal_label
        name_lower = name.lower() if name else None

        # Constant text; the label, internal_only and scope are parameters
        # (AGENTS.md rule 9).
        query = f"""
            MATCH (v:Version {{project_name: $project_name}})
            OPTIONAL MATCH (dependant:Version)-[:DEPENDENCY_VERSION]->(v)
            WHERE dependant IS NULL OR (dependant.project_name <> $project_name
              AND (NOT $internal_only OR $internal_label IN labels(dependant))
              AND {scope_predicate("dependant")})
            WITH v, collect(DISTINCT dependant) as dependants
            RETURN v.name as version,
                   v.project_group as project_group,
                   labels(v) as labels,
                   size(dependants) as dependant_count,
                   [d IN dependants WHERE d IS NOT NULL |
                    {{project_name: d.project_name,
                      version: d.name,
                      project_group: d.project_group,
                      is_latest: d.is_latest,
                      is_latest_minor: d.is_latest_minor,
                      labels: labels(d)}}] as dependants
            ORDER BY v.name DESC
        """

        # Through execute_query, so the result-set backstop applies.
        result = self.execute_query(
            query,
            {
                "project_name": project_name,
                "internal_only": internal_only,
                "internal_label": internal_label,
                "version_scope": version_scope,
            },
        )

        versions: list[dict[str, Any]] = []
        total_dependants = 0

        for row in result:
            version_name = row[0]
            project_group = row[1]
            labels = row[2] if row[2] else []
            dependant_count = row[3]
            dependants_raw = row[4] if row[4] else []

            is_internal = internal_label in labels

            # Process dependants
            dependants_list: list[dict[str, Any]] = []
            for dep in dependants_raw:
                if dep:
                    dep_labels = dep.get("labels", [])
                    dependants_list.append(
                        {
                            "project_name": dep.get("project_name", ""),
                            "version": dep.get("version", ""),
                            "project_group": dep.get("project_group", ""),
                            "is_internal": internal_label in dep_labels,
                            "is_latest": dep.get("is_latest"),
                            "is_latest_minor": dep.get("is_latest_minor"),
                        }
                    )

            # Sort dependants by project name
            dependants_list.sort(key=lambda x: (x["project_name"], x["version"]))

            if name_lower is not None:
                dependants_list = [
                    d for d in dependants_list if name_lower in d["project_name"].lower()
                ]
                if not dependants_list:
                    continue  # No dependant matches the name filter
                dependant_count = len(dependants_list)

            versions.append(
                {
                    "version": version_name,
                    "project_group": project_group,
                    "is_internal": is_internal,
                    "dependant_count": dependant_count,
                    "dependants": dependants_list,
                }
            )

            total_dependants += dependant_count

        return {
            "library": {
                "project_name": project_name,
                "total_versions": len(versions),
            },
            "total_dependants": total_dependants,
            "versions": versions,
        }

    def _get_transitive_dependencies_unfiltered(
        self,
        project_name: str,
        version_name: str,
        max_depth: int | None = None,
        internal_only: bool = False,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Get transitive dependencies without scan_id filtering.

        This is similar to get_transitive_dependencies but never filters by
        scan_id, allowing us to see all dependencies from all contributing scans.

        Args:
            project_name: The project name
            version_name: The version string
            max_depth: Maximum depth to traverse (defaults to DEFAULT_MAX_DEPTH)
            internal_only: Only include internal-labeled nodes

        Returns:
            Tuple of (nodes list, edges list)
        """
        effective_max_depth = max_depth if max_depth is not None else DEFAULT_MAX_DEPTH
        node_label = self.get_node_label(internal_only)
        state: dict[str, Any] = {"truncated": False}

        # Track visited nodes to handle cycles
        visited_ids: set[str] = set()
        nodes_dict: dict[str, dict[str, Any]] = {}
        edges: list[dict[str, Any]] = []
        seen_edges: set[tuple[str, str]] = set()

        # Start with the root node
        root_id = f"{project_name}:{version_name}"
        current_frontier: set[str] = {root_id}
        visited_ids.add(root_id)

        # Fetch root node data
        root = self.find_version(project_name, version_name)
        root_properties = root["properties"] if root else {}
        root_labels = root["labels"] if root else []

        if root:
            nodes_dict[root_id] = {
                "id": root_id,
                "project_name": project_name,
                "version": version_name,
                "labels": root_labels,
                "properties": root_properties,
            }

        # Iterative BFS - query one depth level at a time
        for _ in range(effective_max_depth):
            if not current_frontier:
                break

            # Safety check: prevent memory exhaustion
            if len(nodes_dict) >= MAX_TRANSITIVE_NODES:
                break

            next_frontier: set[str] = set()

            # Process frontier in batches to avoid query size limits
            frontier_list = list(current_frontier)
            batch_size = 100

            for batch_start in range(0, len(frontier_list), batch_size):
                batch = frontier_list[batch_start : batch_start + batch_size]

                # Parse batch IDs back to project_name/version pairs
                batch_conditions = []
                batch_params: dict[str, Any] = {}
                for i, node_id in enumerate(batch):
                    parts = node_id.rsplit(":", 1)
                    if len(parts) == 2:
                        proj, ver = parts
                        batch_params[f"proj_{i}"] = proj
                        batch_params[f"ver_{i}"] = ver
                        batch_conditions.append(
                            f"(src.project_name = $proj_{i} AND src.name = $ver_{i})"
                        )

                if not batch_conditions:
                    continue

                where_clause = " OR ".join(batch_conditions)

                # Query for direct dependencies only (depth 1) - no scan_id filter
                query = f"""
                    MATCH (src:{node_label})-[r]->(tgt:{node_label})
                    WHERE ({where_clause}) AND id(r) > $after
                    RETURN src, tgt, type(r) as rel_type, id(r) AS rid
                    ORDER BY rid LIMIT $query_limit
                """

                # Keyset-paged like walk_transitive_dependencies (audit M8).
                for row in self._edge_pages(query, batch_params, state):
                    src_node, tgt_node, rel_type = row[0], row[1], row[2]

                    src_id = self._get_node_id(src_node)
                    tgt_id = self._get_node_id(tgt_node)

                    # Add source node if not already present
                    if src_id not in nodes_dict:
                        nodes_dict[src_id] = self._node_to_dict(src_node)

                    # Add target node if not already present
                    if tgt_id not in nodes_dict:
                        nodes_dict[tgt_id] = self._node_to_dict(tgt_node)

                    # Add edge if not duplicate
                    edge_key = (src_id, tgt_id)
                    if edge_key not in seen_edges:
                        seen_edges.add(edge_key)
                        edges.append(
                            {
                                "source": src_id,
                                "target": tgt_id,
                                "type": rel_type,
                            }
                        )

                    # Add to next frontier if not yet visited
                    if tgt_id not in visited_ids:
                        visited_ids.add(tgt_id)
                        next_frontier.add(tgt_id)

            current_frontier = next_frontier

        if state["truncated"]:
            logger.warning("Unfiltered dependency walk could not page a batch")
        return list(nodes_dict.values()), edges

    @staticmethod
    def _filter_vulnerabilities_defect_glob(
        items: list[dict[str, Any]],
        pattern: str,
    ) -> list[dict[str, Any]]:
        """Case-insensitive fnmatch on ``defect_id`` (FalkorDB has no ``=~``)."""
        pat = pattern.strip().lower()
        return [
            v for v in items if fnmatch.fnmatch((v.get("defect_id") or "").strip().lower(), pat)
        ]

    #: Severity ordering shared by the vulnerability report queries.
    #: Rows per page when the whole vulnerability list is needed.
    _VULN_FETCH_PAGE = 5000

    _SEVERITY_ORDER = """
                CASE d.severity
                    WHEN 'CRITICAL' THEN 1
                    WHEN 'critical' THEN 1
                    WHEN 'HIGH' THEN 2
                    WHEN 'high' THEN 2
                    WHEN 'MEDIUM' THEN 3
                    WHEN 'medium' THEN 3
                    WHEN 'LOW' THEN 4
                    WHEN 'low' THEN 4
                    ELSE 5
                END,
                COALESCE(d.cvss_score, d.cvss) DESC,
                id(d)"""

    def _vulnerability_defect_filter(
        self, defect_id_match: str | None, params: dict[str, Any]
    ) -> tuple[str, bool]:
        """Return ``(WHERE clause on d, use_glob_postfilter)`` for defect_id_match."""
        if not defect_id_match:
            return "", False
        if defect_id_match_uses_glob(defect_id_match):
            return "", True
        params["defect_id_prefix"] = defect_id_match_prefix_for_starts_with(defect_id_match)
        return (
            "            WHERE toLower(toString(COALESCE(d.defect_id, d.id, '')))"
            " STARTS WITH $defect_id_prefix\n",
            False,
        )

    def _vulnerability_rows_query(self, where_d: str, page_clause: str) -> str:
        """Vulnerability report query: one row per defect.

        ``version_scope`` and ``internal_only`` (both parameters) select
        defects by the applications that *consume* an affected version
        (:func:`~sbom_graph_api.utils.version_scope.consumer_predicate`;
        maintainer decision 2026-12-30). Every affected version is collected
        with a ``listed`` flag, so the per-project status (is the vulnerable
        project's own latest release affected?) still sees all of them, and a
        defect is returned when at least one version is listed. Each version
        carries its flags, consumer counts and its own VEX statements, so the
        statuses need no extra query (docs/design/version-scope-filtering.md
        §4).
        """
        return f"""
            MATCH (v:Version)-[:VERSION_DEFECT]->(d:Defect)
            OPTIONAL MATCH (v)-[:HAS_VEX]->(s:VexStatement)-[:REFERS_TO]->(d)
            WITH d, v, collect({{status: s.status, timestamp: s.timestamp}}) AS v_vex
            WITH d,
                 collect(DISTINCT {{
                     project_name: v.project_name,
                     version: v.name,
                     project_group: v.project_group,
                     is_latest: v.is_latest,
                     is_latest_minor: v.is_latest_minor,
                     latest_version: v.latest_version,
                     latest_approximate: v.latest_approximate,
                     listed: {consumer_predicate("v")},
                     {consumer_columns("v")},
                     {direct_columns("v")},
                     vex: v_vex
                 }}) AS entries
            WHERE any(e IN entries WHERE e.listed)
            WITH d, entries,
                 reduce(acc = [], e IN [x IN entries WHERE x.listed] | acc + e.vex)
                     AS vex_statements
{where_d}            RETURN COALESCE(d.defect_id, d.id) AS defect_id,
                   COALESCE(d.title, d.description) AS title,
                   d.description AS description,
                   d.severity AS severity,
                   COALESCE(d.cvss_score, d.cvss) AS cvss_score,
                   d.cwe_id AS cwe_id,
                   d.published_date AS published_date,
                   d.last_enriched_at AS last_enriched_at,
                   d.aliases AS aliases,
                   d.enrichment_source AS enrichment_source,
                   entries,
                   vex_statements
            ORDER BY {self._SEVERITY_ORDER}
            {page_clause}
        """

    def _vulnerability_row_to_dict(self, row: list[Any]) -> dict[str, Any]:
        """Convert a :meth:`_vulnerability_rows_query` row to the report dict.

        ``affected_versions`` lists the versions in scope (consumed by an
        application in scope). ``project_status`` uses every affected version.
        ``consumer_status`` says whether a latest application release still
        ships an exposed affected version, explained by ``consuming_apps``.
        """
        everything: list[dict[str, Any]] = []
        for entry in row[10] or []:
            if not isinstance(entry, dict):
                continue
            item = {k: v for k, v in entry.items() if k != "vex"}
            item["vex_status"] = self._latest_vex_status(entry.get("vex") or [])
            everything.append(item)
        affected = [
            {k: v for k, v in e.items() if k != "listed"} for e in everything if e.get("listed")
        ]
        project_status = affected_project_statuses(everything)
        counts = summarise_statuses(project_status)
        return {
            "defect_id": row[0],
            "title": row[1],
            "description": row[2],
            "severity": row[3],
            "cvss_score": row[4],
            "cwe_id": row[5],
            "published_date": row[6],
            "last_enriched_at": row[7],
            "aliases": row[8] or [],
            "enrichment_source": row[9],
            "affected_versions": affected,
            "vex_status": self._latest_vex_status(row[11] or []),
            "project_status": project_status,
            "vulnerable_in_latest_count": counts["vulnerable_in_latest"],
            "patched_in_latest_count": counts["patched_in_latest"],
            "consumer_status": consumer_status(everything),
            **consumer_summary(affected),
            "direct_status": direct_status(everything),
            **direct_summary(affected),
        }

    def get_all_vulnerabilities(
        self,
        internal_only: bool = False,
        defect_id_match: str | None = None,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> list[dict[str, Any]]:
        """Get all vulnerabilities with their affected versions and VEX status.

        Args:
            internal_only: If True, only include vulnerabilities affecting
                          internal-labeled nodes
            defect_id_match: Optional validated prefix or ``*``-glob filter
                (matched case-insensitively against defect id / primary id).
            version_scope: ``all``, ``latest`` or ``latest_minor``; applied to
                the affected versions inside the query. A defect with no
                affected version in scope is not returned.

        Returns:
            List of vulnerability dicts with severity, affected versions (with
            version flags and per-version VEX status), vex_status, and
            ``project_status`` (one entry per affected project).
        """
        query_params: dict[str, Any] = {
            "version_scope": version_scope,
            "internal_only": internal_only,
        }
        where_d, use_glob = self._vulnerability_defect_filter(defect_id_match, query_params)
        # Paged below FalkorDB's result-set cap (10,000 rows by default), which
        # would otherwise cut the list silently (review finding HIGH 1). The
        # order ends in id(d), so pages neither overlap nor skip.
        page_clause, _ = self._page_clause(self._VULN_FETCH_PAGE, 0)
        query = self._vulnerability_rows_query(where_d, page_clause)
        vulnerabilities: list[dict[str, Any]] = []
        offset = 0
        while True:
            page = self.execute_query(
                query, {**query_params, "offset": offset, "limit": self._VULN_FETCH_PAGE}
            )
            vulnerabilities.extend(self._vulnerability_row_to_dict(row) for row in page)
            if len(page) < self._VULN_FETCH_PAGE:
                break
            offset += self._VULN_FETCH_PAGE
        if defect_id_match and use_glob:
            vulnerabilities = self._filter_vulnerabilities_defect_glob(
                vulnerabilities,
                defect_id_match,
            )
        return vulnerabilities

    def get_vulnerability_summary_stats(
        self,
        internal_only: bool = False,
        defect_id_match: str | None = None,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> dict[str, Any]:
        """Return aggregate stats (severity counts, VEX coverage) in a single query.

        Used to build the stats block on the paginated HTML report without
        fetching all row data (PERF-001). ``version_scope`` filters the
        affected versions exactly as the page query does. Measured
        2026-12-30 on v4.24.1: 10,522 defects in 0.2 s
        (``tests/test_query_limits_integration.py``).
        """
        query_params: dict[str, Any] = {
            "version_scope": version_scope,
            "internal_only": internal_only,
        }
        where_d, use_glob = self._vulnerability_defect_filter(defect_id_match, query_params)
        query = f"""
            MATCH (v:Version)-[:VERSION_DEFECT]->(d:Defect)
            WHERE {consumer_predicate("v")}
            OPTIONAL MATCH (v)-[:HAS_VEX]->(s:VexStatement)-[:REFERS_TO]->(d)
            WITH d,
                 collect(DISTINCT {{version: v.name}}) AS affected_versions,
                 collect(DISTINCT s.status) AS statuses
{where_d}            WITH toUpper(coalesce(d.severity, 'UNKNOWN')) AS severity,
                 size(affected_versions) AS affected_count,
                 size([x IN statuses WHERE x IS NOT NULL]) AS vex_count
            RETURN severity, count(*) AS defects, sum(affected_count) AS affected,
                   sum(CASE WHEN vex_count > 0 THEN 1 ELSE 0 END) AS with_vex
        """
        # Aggregated in Cypher: one row per severity (audit finding M14: one
        # row per defect was cut at the result-set cap past 10,000 defects).
        result = self.execute_query(query, query_params)

        severity_counts: dict[str, int] = {}
        total_affected = 0
        total_with_vex = 0

        for row in result:
            sev = row[0] or "UNKNOWN"
            severity_counts[sev] = severity_counts.get(sev, 0) + int(row[1] or 0)
            total_affected += int(row[2] or 0)
            total_with_vex += int(row[3] or 0)

        if defect_id_match and use_glob:
            # glob: must fall back to the full list for accurate counts
            all_vulns = self.get_all_vulnerabilities(internal_only, defect_id_match, version_scope)
            severity_counts = {}
            total_affected = 0
            total_with_vex = 0
            for v in all_vulns:
                sev = (v.get("severity") or "UNKNOWN").upper()
                severity_counts[sev] = severity_counts.get(sev, 0) + 1
                total_affected += len(v.get("affected_versions", []))
                if v.get("vex_status"):
                    total_with_vex += 1

        total = sum(severity_counts.values())
        return {
            "total": total,
            "with_vex": total_with_vex,
            "severity_counts": severity_counts,
            "total_affected": total_affected,
        }

    def get_all_vulnerabilities_paged(
        self,
        internal_only: bool = False,
        defect_id_match: str | None = None,
        vex_filter: str | None = None,
        offset: int = 0,
        limit: int | None = None,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> list[dict[str, Any]]:
        """Paged fetch of vulnerabilities with optional VEX/defect_id/scope filters.

        ``version_scope`` is a query parameter applied before ``SKIP/LIMIT``,
        and :meth:`count_all_vulnerabilities` applies the same predicate, so
        page counts stay correct (PERF-001/SEC-003, todo.md 18.2).

        Benchmark (2026-12-30, FalkorDB v4.24.1, 12,000 Version nodes:
        3,000 internal projects × 4 versions, 1,000 affected versions over
        300 defects, 33,200 edges; ``tests/test_version_scope_benchmark.py``):
        first page of 100 ≈ 31 ms (``all``) / 29 ms (``latest``); the count
        ≈ 10 ms / 7 ms. Every affected version is now collected per defect
        (so the per-project status sees all of them) and filtered by its
        precomputed consumer counts; before that change (filter on the
        vulnerable node's own flags, v4.18.11) the page took 20 / 10 ms.
        """
        query_params: dict[str, Any] = {
            "version_scope": version_scope,
            "internal_only": internal_only,
        }
        where_d, use_glob = self._vulnerability_defect_filter(defect_id_match, query_params)
        if (defect_id_match and use_glob) or vex_filter in (
            "hide_not_affected",
            "under_investigation",
        ):
            # These filters run in Python (fnmatch; the latest-VEX rule), so
            # they must run before paging or pages come back short and drift
            # from count_all_vulnerabilities, which filters the same full
            # list (review 2, finding 8). Only these filtered requests pay for
            # the full fetch.
            filtered = self._apply_vex_filter(
                self.get_all_vulnerabilities(internal_only, defect_id_match, version_scope),
                vex_filter,
            )
            if limit is None:
                return filtered[offset:]
            return filtered[offset : offset + limit]
        page_clause, page_params = self._page_clause(limit, offset)
        query_params.update(page_params)
        query = self._vulnerability_rows_query(where_d, page_clause)
        result = self.execute_query(query, query_params)
        return [self._vulnerability_row_to_dict(row) for row in result]

    @staticmethod
    def _apply_vex_filter(
        vulnerabilities: list[dict[str, Any]], vex_filter: str | None
    ) -> list[dict[str, Any]]:
        """Apply the report's VEX filter to rows (by their latest VEX status)."""
        if vex_filter == "hide_not_affected":
            return [v for v in vulnerabilities if v.get("vex_status") != "not_affected"]
        if vex_filter == "under_investigation":
            return [v for v in vulnerabilities if v.get("vex_status") == "under_investigation"]
        return vulnerabilities

    def count_all_vulnerabilities(
        self,
        internal_only: bool = False,
        defect_id_match: str | None = None,
        vex_filter: str | None = None,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> int:
        """Count vulnerabilities matching filters (PERF-001 — backs pagination).

        Applies the same ``version_scope`` predicate as the page query.
        """
        if vex_filter and vex_filter != "all":
            all_vulns = self.get_all_vulnerabilities(internal_only, defect_id_match, version_scope)
            return len(self._apply_vex_filter(all_vulns, vex_filter))

        query_params: dict[str, Any] = {
            "version_scope": version_scope,
            "internal_only": internal_only,
        }
        where_d, use_glob = self._vulnerability_defect_filter(defect_id_match, query_params)
        if defect_id_match and use_glob:
            return len(self.get_all_vulnerabilities(internal_only, defect_id_match, version_scope))

        query = f"""
            MATCH (v:Version)-[:VERSION_DEFECT]->(d:Defect)
            WHERE {consumer_predicate("v")}
            WITH DISTINCT d
{where_d}            RETURN COUNT(d) AS total
        """
        result = self.execute_query(query, query_params)
        raw = result[0][0] if result else 0
        return int(raw) if raw is not None else 0

    def _latest_vex_status(
        self,
        vex_statements: list[dict[str, Any]],
    ) -> str | None:
        """Extract status from the most recent VEX statement.

        Args:
            vex_statements: List of dicts with status and timestamp keys

        Returns:
            Status string or None if no valid statements
        """
        valid = [
            s for s in vex_statements if s and s.get("status") and isinstance(s.get("status"), str)
        ]
        if not valid:
            return None

        # Sort by timestamp descending; null timestamps go last. With
        # reverse=True the first tuple element must be HIGHER for statements
        # that have a timestamp (security review 2026-12-30, finding 3: the
        # old key put undated statements first).
        def _sort_key(s: dict[str, Any]) -> tuple[int, str]:
            ts = s.get("timestamp")
            return (1 if ts else 0, str(ts) if ts else "")

        sorted_stmts = sorted(valid, key=_sort_key, reverse=True)
        return sorted_stmts[0].get("status")

    def get_vulnerability_by_id(
        self, defect_id: str, internal_only: bool = False
    ) -> dict[str, Any] | None:
        """Get a specific vulnerability by its ID.

        Args:
            defect_id: The vulnerability ID (e.g., CVE-2021-44228)
            internal_only: If True, only include internal-labeled affected versions

        Returns:
            Vulnerability dict or None if not found
        """
        version_label = self.get_node_label(internal_only)
        query = f"""
                MATCH (d:Defect)
                WHERE d.defect_id = $defect_id OR d.id = $defect_id
                OPTIONAL MATCH (v:{version_label})-[:VERSION_DEFECT]->(d)
                RETURN COALESCE(d.defect_id, d.id) as defect_id,
                       d.title as title,
                       d.description as description,
                       d.severity as severity,
                       COALESCE(d.cvss_score, d.cvss) as cvss_score,
                       d.cwe_id as cwe_id,
                       d.published_date as published_date,
                       collect(DISTINCT {{
                           project_name: v.project_name,
                           version: v.name,
                           project_group: v.project_group
                       }}) as affected_versions
            """

        result = self.execute_query(query, {"defect_id": defect_id})

        if not result:
            return None

        row = result[0]
        # Filter out None entries from affected_versions
        affected = [v for v in (row[7] or []) if v.get("project_name")]

        return {
            "defect_id": row[0],
            "title": row[1],
            "description": row[2],
            "severity": row[3],
            "cvss_score": row[4],
            "cwe_id": row[5],
            "published_date": row[6],
            "affected_versions": affected,
        }

    #: Node columns shared by the CVE impact queries (constant text).
    _IMPACT_NODE_COLUMNS = (
        "id({n}) AS id, {n}.project_name AS project_name,"
        " {n}.project_group AS project_group, {n}.name AS version,"
        " {n}.package_url AS purl, labels({n}) AS labels,"
        " {n}.is_latest AS is_latest, {n}.is_latest_minor AS is_latest_minor,"
        " {n}.latest_version AS latest_version,"
        " {n}.latest_approximate AS latest_approximate"
    )
    #: Affected versions with their VEX statements, paged by node id (one row
    #: per version, at most ``$limit``: FalkorDB cuts results at 10,000 rows).
    #: ``WITH d`` makes the walk start at the defect, not an id-range scan of
    #: every Version (same planner behaviour as the hop query below).
    _IMPACT_AFFECTED_QUERY = (
        """
        MATCH (d:Defect) WHERE d.defect_id = $defect_id OR d.id = $defect_id
        WITH d
        MATCH (v:Version)-[:VERSION_DEFECT]->(d)
        WHERE id(v) > $after
        OPTIONAL MATCH (v)-[:HAS_VEX]->(s:VexStatement)-[:REFERS_TO]->(d)
        WITH v, collect({status: s.status, timestamp: s.timestamp}) AS vex
        RETURN """
        + _IMPACT_NODE_COLUMNS.format(n="v")
        + """, vex
        ORDER BY id LIMIT $limit"""
    )
    #: One reverse hop from a batch of node ids, one row per dependant ``u``
    #: with the batch ids it depends on (``vias``), paged by ``id(u)`` so no
    #: page reaches FalkorDB's result-set cap (review finding HIGH 1). The
    #: ``WITH v, i`` keeps the planner starting from ``v``: without it the
    #: ``id(u) > $after`` filter turns into an id-range scan of every ``u``
    #: per batch id, which timed out at 2,000 ids (measured 2026-12-30).
    _IMPACT_DEPENDANTS_QUERY = (
        """
        UNWIND $ids AS i
        MATCH (v:Version) WHERE id(v) = i
        WITH v, i
        MATCH (u:Version)-[:DEPENDENCY_VERSION]->(v)
        WHERE id(u) > $after
        WITH u, collect(i) AS vias
        RETURN """
        + _IMPACT_NODE_COLUMNS.format(n="u")
        + """, vias
        ORDER BY id LIMIT $limit"""
    )
    #: Node cap of the walk, both sections (threat model D4).
    MAX_IMPACT_NODES = 20_000
    #: Edge cap of the walk: rows for already-visited nodes cost work too.
    MAX_IMPACT_EDGES = 200_000
    _IMPACT_BATCH = 2000
    #: Rows per page; well under FalkorDB's default RESULTSET_SIZE (10,000).
    _IMPACT_PAGE = 5000
    _IMPACT_COLUMNS = (
        "id",
        "project_name",
        "project_group",
        "version",
        "purl",
        "labels",
        "is_latest",
        "is_latest_minor",
        "latest_version",
        "latest_approximate",
        "extra",
    )

    @staticmethod
    def _impact_node(row: dict[str, Any], internal_label: str) -> dict[str, Any]:
        labels = list(row.get("labels") or [])
        return {
            "project_name": row.get("project_name") or "",
            "project_group": row.get("project_group") or "",
            "version": row.get("version") or "",
            "purl": row.get("purl") or "",
            "is_internal": internal_label in labels,
            "is_application": "Application" in labels,
            "is_latest": row.get("is_latest"),
            "is_latest_minor": row.get("is_latest_minor"),
            "latest_version": row.get("latest_version"),
            "latest_approximate": row.get("latest_approximate"),
        }

    def _impact_pages(self, query: str, params: dict[str, Any]) -> Iterator[dict[str, Any]]:
        """Rows of a keyset-paged impact query (``$after`` / ``$limit`` on ``id``).

        The last column is returned as ``extra`` (``vex`` or ``vias``).
        """
        after = -1
        while True:
            page = self.execute_query(query, {**params, "after": after, "limit": self._IMPACT_PAGE})
            for row in page:
                yield dict(zip(self._IMPACT_COLUMNS, list(row), strict=False))
            if len(page) < self._IMPACT_PAGE:
                return
            after = list(page[-1])[0]

    def _impact_hop(self, ids: list[int]) -> Iterator[dict[str, Any]]:
        """Dependants of ``ids``: one row per dependant, ``extra`` = its vias."""
        for begin in range(0, len(ids), self._IMPACT_BATCH):
            yield from self._impact_pages(
                self._IMPACT_DEPENDANTS_QUERY, {"ids": ids[begin : begin + self._IMPACT_BATCH]}
            )

    def get_cve_impact(
        self,
        defect_id: str,
        version_scope: str = VERSION_SCOPE_ALL,
        internal_only: bool = False,
        max_depth: int = 25,
    ) -> dict[str, Any] | None:
        """Direct dependants and affected applications of a CVE (design §9, R3/R4).

        Args:
            defect_id: A validated defect id.
            version_scope: ``all``, ``latest`` or ``latest_minor``; filters the
                reported endpoints only (the direct dependant, the
                application). Paths may pass through older versions.
            internal_only: List only INTERNAL-labelled endpoints. The walk
                still crosses external nodes.
            max_depth: Reverse-walk depth bound for the applications section.

        Returns:
            ``None`` when the defect is unknown. Otherwise a dict with
            ``affected_versions`` (each with ``vex_status`` and ``exposed``),
            ``direct_dependants`` (each with ``via`` and ``latest_status``),
            ``affected_applications`` (each with ``path``, ``depth`` and
            ``latest_status``) and ``stats`` (``truncated``,
            ``nodes_visited``, ``edges_read``, ``max_depth``). Both sections
            take ``latest_status`` from the whole walk: a project is
            ``vulnerable_in_latest`` when its latest release reaches an
            exposed affected version by any path. A walk cut by
            ``max_depth``, :data:`MAX_IMPACT_NODES` or
            :data:`MAX_IMPACT_EDGES` sets ``truncated`` and reports projects
            without a reached latest release as ``unknown``, never
            ``patched_in_latest``.

        Every query is constant text with parameters (AGENTS.md rule 9), and
        every result is keyset-paged below FalkorDB's result-set cap.
        Measured 2026-12-30 on v4.24.1 (benchmark graph, 800+ dependants):
        about 23 ms; 10,500 dependants of one version: see
        tests/test_version_scope_benchmark.py.
        """
        label = self.internal_label
        nodes: dict[int, dict[str, Any]] = {}
        affected: list[dict[str, Any]] = []
        exposed_ids: list[int] = []
        truncated = False
        for row in self._impact_pages(self._IMPACT_AFFECTED_QUERY, {"defect_id": defect_id}):
            if len(nodes) >= self.MAX_IMPACT_NODES:
                truncated = True
                break
            node = self._impact_node(row, label)
            vex_status = self._latest_vex_status(row.get("extra") or [])
            node["vex_status"] = vex_status
            node["exposed"] = vex_status not in NOT_EXPOSED_VEX
            nodes[row["id"]] = node
            affected.append(node)
            if node["exposed"]:
                exposed_ids.append(row["id"])
        if not affected and not self.get_vulnerability_by_id(defect_id):
            return None

        def selected(node: dict[str, Any]) -> bool:
            if internal_only and not node["is_internal"]:
                return False
            return in_scope(node, version_scope)

        def label_of(node: dict[str, Any]) -> str:
            return f"{node['project_name']}@{node['version']}"

        # One bounded, multi-source reverse BFS. Level 1 is section (a);
        # every reached application is section (b). The first parent of each
        # node is kept (smallest via id), so each path is a shortest one.
        parent: dict[int, int | None] = dict.fromkeys(exposed_ids)
        depth: dict[int, int] = dict.fromkeys(exposed_ids, 0)
        direct_vias: dict[int, list[int]] = {}
        edges = 0
        frontier = sorted(set(exposed_ids))
        level = 0
        while frontier and not truncated:
            if level >= max_depth:
                # Cut off only if the next hop would reach something new.
                truncated = any(row["id"] not in parent for row in self._impact_hop(frontier))
                break
            level += 1
            nxt: list[int] = []
            for row in self._impact_hop(frontier):
                nid = row["id"]
                # A self-dependency is not a dependant (review finding LOW 7).
                vias = [v for v in row.get("extra") or [] if v != nid]
                if not vias:
                    continue
                edges += len(vias)
                if edges > self.MAX_IMPACT_EDGES:
                    truncated = True
                    break
                if level == 1:
                    direct_vias[nid] = vias
                if nid in parent:
                    continue
                if len(parent) >= self.MAX_IMPACT_NODES:
                    truncated = True
                    break
                parent[nid] = min(vias)
                depth[nid] = level
                nodes.setdefault(nid, self._impact_node(row, label))
                nxt.append(nid)
            frontier = nxt

        statuses = reached_project_statuses([nodes[i] for i in parent], truncated=truncated)

        def status_of(node: dict[str, Any]) -> str:
            return statuses.get(project_key(node), STATUS_UNKNOWN)

        public = ("vex_status", "exposed")
        direct_listed = []
        for nid, vias in direct_vias.items():
            node = nodes.get(nid)
            if node is None:
                continue
            entry = {k: v for k, v in node.items() if k not in public}
            entry["via"] = sorted({label_of(nodes[v]) for v in vias if v in nodes})
            entry["latest_status"] = status_of(node)
            if selected(entry):
                direct_listed.append(entry)

        apps = []
        for nid in parent:
            node = nodes[nid]
            if not node["is_application"]:
                continue
            path = []
            cur: int | None = nid
            while cur is not None:
                path.append(label_of(nodes[cur]))
                cur = parent[cur]
            entry = {
                **{k: v for k, v in node.items() if k not in public},
                "depth": depth[nid],
                "path": path,
                "latest_status": status_of(node),
            }
            if selected(entry):
                apps.append(entry)

        def order(n: dict[str, Any]) -> tuple[str, str, str]:
            return (n["project_group"], n["project_name"], n["version"])

        direct_listed.sort(key=order)
        apps.sort(key=order)
        affected.sort(key=order)
        return {
            "affected_versions": affected,
            "direct_dependants": direct_listed,
            "affected_applications": apps,
            "stats": {
                "affected_versions": len(affected),
                "exposed_versions": len(exposed_ids),
                "direct_dependants": len(direct_listed),
                "affected_applications": len(apps),
                "nodes_visited": len(parent),
                "edges_read": edges,
                "max_depth": max_depth,
                "truncated": truncated,
            },
        }

    def get_vulnerability_dependants(
        self,
        defect_id: str,
        max_depth: int | None = None,
        internal_only: bool = False,
        version_scope: str = VERSION_SCOPE_ALL,
        vuln: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Get all dependants affected by a vulnerability.

        For each version directly affected by the vulnerability, finds all
        transitive dependants and returns them ordered by partition (distance
        from the vulnerable library).

        Args:
            defect_id: The vulnerability ID
            max_depth: Maximum traversal depth
            internal_only: If True, only include internal-labeled nodes
            version_scope: ``all``, ``latest`` or ``latest_minor``; selects the
                listed dependants after the full walk (design §4). Every
                dependant carries ``latest_status``: ``vulnerable_in_latest``
                when its project's latest release is also exposed,
                ``patched_in_latest`` when only older releases are.
            vuln: The vulnerability as returned by
                :meth:`get_vulnerability_by_id`, when the caller already has
                it (saves a query); fetched otherwise.

        Returns:
            List of dependant dicts with partition info, ordered by partition ASC
        """
        # First, get the vulnerability and its directly affected versions
        # (callers that already hold it pass ``vuln``; review finding 7).
        if vuln is None:
            vuln = self.get_vulnerability_by_id(defect_id, internal_only=False)
        if not vuln:
            return []

        affected_versions = vuln.get("affected_versions", [])
        if not affected_versions:
            return []

        # Collect all dependants from all affected versions
        all_dependants: dict[str, dict[str, Any]] = {}
        truncated = False

        for affected in affected_versions:
            project_name = affected.get("project_name")
            version = affected.get("version")

            if not project_name or not version:
                continue

            # Get dependants with partition info for this affected version
            # Only partitions and flags are used here: skip path enumeration
            # (security review 2026-12-30, finding 7).
            result = self.get_dependants_with_partitions_and_paths(
                project_name=project_name,
                version_name=version,
                max_depth=max_depth,
                internal_only=internal_only,
                longest_only=True,
                project_group=affected.get("project_group"),
                with_paths=False,
            )
            truncated = truncated or bool(result.get("stats", {}).get("truncated"))

            dependants = result.get("dependants", [])

            for dep in dependants:
                dep_id = f"{dep['project_name']}:{dep['version']}"
                partition = dep.get("partition", 0)

                if dep_id not in all_dependants:
                    # Check if internal by looking at labels
                    labels = dep.get("labels", [])
                    is_internal = self.internal_label in labels

                    all_dependants[dep_id] = {
                        "project_name": dep["project_name"],
                        "version": dep["version"],
                        "partition": partition,
                        "is_internal": is_internal,
                        "labels": labels,
                        "project_group": dep.get("project_group") or "",
                        "is_latest": dep.get("is_latest"),
                        "is_latest_minor": dep.get("is_latest_minor"),
                        "latest_version": dep.get("latest_version"),
                        "latest_approximate": dep.get("latest_approximate"),
                        "affected_by": [
                            {
                                "project_name": project_name,
                                "version": version,
                            }
                        ],
                    }
                else:
                    # Update partition to minimum (closest path)
                    if partition < all_dependants[dep_id]["partition"]:
                        all_dependants[dep_id]["partition"] = partition
                    # Track all affected versions this dependant is exposed to
                    existing_affected = all_dependants[dep_id]["affected_by"]
                    new_affected = {"project_name": project_name, "version": version}
                    if new_affected not in existing_affected:
                        existing_affected.append(new_affected)

        statuses = reached_project_statuses(all_dependants.values(), truncated=truncated)
        listed = []
        for dep_entry in all_dependants.values():
            dep_entry["latest_status"] = statuses.get(project_key(dep_entry))
            if in_scope(dep_entry, version_scope):
                listed.append(dep_entry)

        # Sort by partition ascending (closest to vulnerability first)
        sorted_dependants = sorted(
            listed,
            key=lambda x: (x["partition"], x["project_name"], x["version"]),
        )

        return sorted_dependants

    #: Centrality modes (maintainer decision 2026-12-30). ``latest``: each
    #: internal project's latest released version. ``library``: the library as
    #: a whole, across every version.
    CENTRALITY_MODES = ("latest", "library")

    #: Same project test for a neighbour ``x`` of a node in project
    #: (``grp``, ``name``): a dependency on another release of one's own
    #: project (shading, bridges) is not a dependant and not a dependency.
    _SAME_PROJECT = "(x.project_name = name AND coalesce(x.project_group, '') = grp)"

    def _centrality_core(self, mode: str) -> str:
        """Return the shared MATCH/aggregation text for a centrality mode.

        Only ``DEPENDENCY_VERSION`` edges count: before 2026-12-30 the report
        counted every relationship, so SBOM records, licences, trust scores,
        defects, source repositories and the project node inflated both
        degrees. Neighbours are counted as distinct projects
        (``[group, name]``), so a project that depends on three versions counts
        once; ``dependant_versions`` keeps the raw count of depending versions.

        The text is constant per mode apart from the configured internal label
        (a validated config value, as everywhere in this service); no request
        data is formatted into it (AGENTS.md rule 9).

        Raises:
            ValueError: ``mode`` is not one of :data:`CENTRALITY_MODES`.
        """
        if mode not in self.CENTRALITY_MODES:
            raise ValueError("mode must be 'latest' or 'library'")
        label = self.get_node_label(True)
        same_in = self._SAME_PROJECT.replace("x.", "u.")
        same_out = self._SAME_PROJECT.replace("x.", "c.")
        in_key = (
            "count(DISTINCT CASE WHEN u IS NULL THEN NULL"
            " ELSE [coalesce(u.project_group, ''), u.project_name] END)"
        )
        out_key = (
            "count(DISTINCT CASE WHEN c IS NULL THEN NULL"
            " ELSE [coalesce(c.project_group, ''), c.project_name] END)"
        )
        if mode == "latest":
            # A node whose flags are not computed yet counts as latest, so the
            # view shows more rows, never fewer (version-scope design §5).
            return f"""
            MATCH (v:{label})
            WHERE coalesce(v.is_latest, true)
            WITH v, coalesce(v.project_group, '') AS grp, v.project_name AS name
            OPTIONAL MATCH (u:Version)-[:DEPENDENCY_VERSION]->(v)
            WHERE NOT {same_in}
            WITH v, grp, name, count(DISTINCT u) AS dependant_versions, {in_key} AS inDegree
            OPTIONAL MATCH (v)-[:DEPENDENCY_VERSION]->(c:Version)
            WHERE NOT {same_out}
            WITH v, grp, name, dependant_versions, inDegree, {out_key} AS outDegree
            WITH grp, name, v.name AS version_name, v.package_url AS purl, 1 AS versions,
                 dependant_versions, inDegree, outDegree
            """
        return f"""
            MATCH (v:{label})
            WITH coalesce(v.project_group, '') AS grp, v.project_name AS name, collect(v) AS vs
            UNWIND vs AS v
            OPTIONAL MATCH (u:Version)-[:DEPENDENCY_VERSION]->(v)
            WHERE NOT {same_in}
            WITH grp, name, vs, count(DISTINCT u) AS dependant_versions, {in_key} AS inDegree
            UNWIND vs AS v
            OPTIONAL MATCH (v)-[:DEPENDENCY_VERSION]->(c:Version)
            WHERE NOT {same_out}
            WITH grp, name, vs, dependant_versions, inDegree, {out_key} AS outDegree
            WITH grp, name, size(vs) AS versions, [x IN vs WHERE x.is_latest = true] AS lv,
                 dependant_versions, inDegree, outDegree
            WITH grp, name, versions, dependant_versions, inDegree, outDegree,
                 CASE WHEN size(lv) > 0 THEN lv[0].name ELSE NULL END AS version_name,
                 CASE WHEN size(lv) > 0 THEN lv[0].package_url ELSE NULL END AS purl
            """

    def get_internal_centrality(
        self,
        sort_by: str = "inDegree",
        sort_order: str = "desc",
        limit: int = 1000,
        mode: str = "latest",
    ) -> list[dict[str, Any]]:
        """Get dependency centrality for internal projects.

        ``inDegree`` is the number of distinct projects that depend on the
        project, ``outDegree`` the number of distinct libraries it depends on,
        and ``dependant_versions`` the number of versions that depend on it.
        Only ``DEPENDENCY_VERSION`` edges count, and edges between releases of
        the same project are ignored.

        Args:
            sort_by: ``inDegree`` (default), ``outDegree``, ``project_name`` or
                ``version_name``; anything else falls back to ``inDegree``.
            sort_order: ``asc`` or ``desc`` (default).
            limit: Maximum rows (callers validate it; at most
                ``validation.MAX_LIMIT``, below the result-set cap).
            mode: ``latest`` (default): one row per internal project for its
                latest released version, counting what depends on that
                version. ``library``: one row per internal library (group and
                name), counting dependants and dependencies across all its
                versions, so a library's importance is not split between its
                releases; ``version_name`` is then its latest release, for
                reference, and ``versions`` how many versions it has.

        Returns:
            Dicts with ``project_group``, ``project_name``, ``version_name``,
            ``purl``, ``versions``, ``inDegree``, ``outDegree`` and
            ``dependant_versions``.

        Performance (2026-12-30, FalkorDB v4.24.1, 12,000 versions and about
        33,000 dependency edges, limit 1000, medians of 5): latest 60 ms,
        library 202 ms; the stats query 54 ms / 193 ms. Bounds in
        tests/test_centrality_integration.py.

        Raises:
            ValueError: ``mode`` is not ``latest`` or ``library``.
        """
        sort_field = {
            "inDegree": "inDegree",
            "outDegree": "outDegree",
            "project_name": "name",
            "version_name": "version_name",
        }.get(sort_by, "inDegree")
        sort_direction = "DESC" if str(sort_order).lower() == "desc" else "ASC"
        query = (
            self._centrality_core(mode)
            + f"""
            RETURN grp, name, version_name, purl, versions, inDegree, outDegree,
                   dependant_versions
            ORDER BY {sort_field} {sort_direction}, name ASC, grp ASC, version_name ASC
            LIMIT $limit
            """
        )
        rows = self.execute_query(query, {"limit": int(limit)})
        return [
            {
                "project_group": row[0] or "",
                "project_name": row[1] or "",
                "version_name": row[2] or "",
                "purl": row[3] or "",
                "versions": int(row[4] or 0),
                "inDegree": int(row[5] or 0),
                "outDegree": int(row[6] or 0),
                "dependant_versions": int(row[7] or 0),
            }
            for row in rows
        ]

    def get_internal_centrality_stats(self, mode: str = "latest") -> dict[str, int]:
        """Totals and maxima over every centrality row of ``mode``.

        Computed in Cypher over the whole set, so they do not depend on the
        page size the report asked for (query-limits audit row 19).

        Returns:
            ``total``, ``total_in``, ``total_out``, ``max_in``, ``max_out``.

        Raises:
            ValueError: ``mode`` is not ``latest`` or ``library``.
        """
        query = (
            self._centrality_core(mode)
            + """
            RETURN count(*), sum(inDegree), sum(outDegree), max(inDegree), max(outDegree)
            """
        )
        rows = self.execute_query(query, {})
        row = rows[0] if rows else [0, 0, 0, 0, 0]
        keys = ("total", "total_in", "total_out", "max_in", "max_out")
        return {key: int(value or 0) for key, value in zip(keys, row, strict=True)}

    # ---- License queries ----

    @staticmethod
    def _worst_license_risk(categories: list[str]) -> str:
        """Return the highest-risk category from a list.

        Order (worst first): strong_copyleft > weak_copyleft > proprietary
        > permissive > unknown.
        """
        order = {
            "strong_copyleft": 0,
            "weak_copyleft": 1,
            "proprietary": 2,
            "permissive": 3,
            "unknown": 4,
        }
        worst = "unknown"
        worst_rank = 5
        for cat in categories:
            c = (cat or "").lower().strip()
            rank = order.get(c, 5)
            if rank < worst_rank:
                worst_rank = rank
                worst = c or "unknown"
        return worst

    def get_all_licenses(
        self,
        internal_only: bool = True,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Return all licenses with their usage counts.

        Args:
            internal_only: If True, only count versions labelled INTERNAL.
            limit: Maximum rows to return (None = all).
            offset: Row offset for pagination.

        Returns:
            List of dicts: ``{spdx_id, name, risk_category, usage_count}``.
        """
        label = f":{self.internal_label}" if internal_only else ""
        page_clause, page_params = self._page_clause(limit, offset)
        query = f"""
            MATCH (v:Version{label})-[:HAS_LICENSE]->(l:License)
            RETURN
                l.spdx_id AS spdx_id,
                l.name AS name,
                l.risk_category AS risk_category,
                COUNT(DISTINCT v) AS usage_count
            ORDER BY usage_count DESC
            {page_clause}
        """
        result = self.execute_query(query, page_params)
        return [
            {
                "spdx_id": row[0] or "",
                "name": row[1] or "",
                "risk_category": LicenseRiskCategory.from_str(row[2]),
                "usage_count": row[3] or 0,
            }
            for row in result
        ]

    def count_all_licenses(self, internal_only: bool = True) -> int:
        """Return total count of distinct licenses matching the filter."""
        label = f":{self.internal_label}" if internal_only else ""
        query = f"""
            MATCH (v:Version{label})-[:HAS_LICENSE]->(l:License)
            RETURN COUNT(DISTINCT l) AS total
        """
        result = self.execute_query(query)
        return int(result[0][0]) if result else 0

    def get_license_summary(
        self,
        project_name: str,
        version_name: str,
        project_group: str | None = None,
        max_depth: int = DEFAULT_MAX_DEPTH,
    ) -> list[dict[str, Any]]:
        """Return the license BOM for a specific project version.

        Uses iterative BFS (bounded by *max_depth*) to traverse the
        dependency tree safely, avoiding FalkorDB's entity-match limit
        and infinite loops from cyclic graphs.

        Args:
            project_name: The project name.
            version_name: The version string.
            project_group: Optional project group.
            max_depth: Maximum BFS depth for transitive dependencies.

        Returns:
            List of dicts with license and package info.
        """
        if project_group:
            root_match = (
                "MATCH (root:Version {project_name: $project_name,"
                " name: $version_name, project_group: $project_group})"
            )
            params: dict[str, Any] = {
                "project_name": project_name,
                "version_name": version_name,
                "project_group": project_group,
            }
        else:
            root_match = "MATCH (root:Version {project_name: $project_name, name: $version_name})"
            params = {
                "project_name": project_name,
                "version_name": version_name,
            }

        root_query = f"""
            {root_match}
            OPTIONAL MATCH (root)-[:HAS_LICENSE]->(l:License)
            RETURN
                root.project_group AS project_group,
                root.project_name AS dep_project_name,
                root.name AS dep_version,
                root.package_url AS purl,
                l.spdx_id AS spdx_id,
                l.name AS license_name,
                l.risk_category AS risk_category
        """
        results: list[dict[str, Any]] = []
        seen_keys: set[str] = set()
        root_result = self.execute_query(root_query, params)
        frontier_purls: set[str] = set()

        for row in root_result:
            purl = row[3] or ""
            if purl:
                frontier_purls.add(purl)
            spdx = row[4]
            if spdx:
                key = f"{purl}|{spdx}"
                if key not in seen_keys:
                    seen_keys.add(key)
                    results.append(
                        {
                            "project_group": row[0] or "",
                            "project_name": row[1] or "",
                            "version": row[2] or "",
                            "purl": purl,
                            "spdx_id": spdx or "",
                            "license_name": row[5] or "",
                            "risk_category": LicenseRiskCategory.from_str(row[6]),
                        }
                    )

        visited: set[str] = set(frontier_purls)
        for _depth in range(max_depth):
            if not frontier_purls or len(results) >= MAX_TRANSITIVE_NODES:
                break
            dep_query = """
                MATCH (parent:Version)-[:DEPENDENCY_VERSION]->(child:Version)
                WHERE parent.package_url IN $purls
                OPTIONAL MATCH (child)-[:HAS_LICENSE]->(l:License)
                RETURN
                    child.project_group AS project_group,
                    child.project_name AS dep_project_name,
                    child.name AS dep_version,
                    child.package_url AS purl,
                    l.spdx_id AS spdx_id,
                    l.name AS license_name,
                    l.risk_category AS risk_category
            """
            dep_result = self.execute_query(dep_query, {"purls": list(frontier_purls)})
            next_frontier: set[str] = set()
            for row in dep_result:
                child_purl = row[3] or ""
                if child_purl and child_purl not in visited:
                    visited.add(child_purl)
                    next_frontier.add(child_purl)
                spdx = row[4]
                if spdx:
                    key = f"{child_purl}|{spdx}"
                    if key not in seen_keys:
                        seen_keys.add(key)
                        results.append(
                            {
                                "project_group": row[0] or "",
                                "project_name": row[1] or "",
                                "version": row[2] or "",
                                "purl": child_purl,
                                "spdx_id": spdx or "",
                                "license_name": row[5] or "",
                                "risk_category": LicenseRiskCategory.from_str(row[6]),
                            }
                        )
            frontier_purls = next_frontier

        results.sort(key=lambda r: (r["risk_category"], r["project_name"]))
        return results

    def get_license_conflicts(
        self,
        internal_only: bool = True,
        max_depth: int = DEFAULT_MAX_DEPTH,
    ) -> list[dict[str, Any]]:
        """Find projects that mix strong-copyleft with permissive licenses.

        Performs a single combined BFS from *all* application purls to build
        an in-memory adjacency list and license map, then detects per-app
        conflicts via in-memory traversal.  This reduces database queries
        from ``N_apps * depth`` to ``depth + 2`` regardless of application
        count.

        Args:
            internal_only: If True, only check INTERNAL applications.
            max_depth: Maximum BFS depth for transitive dependencies.

        Returns:
            List of dicts describing conflicting license combinations.
        """
        label = f":{self.internal_label}" if internal_only else ""
        apps_query = f"""
            MATCH (app:Version:Application{label})
            RETURN app.project_group AS pg, app.project_name AS pn,
                   app.name AS vn, app.package_url AS purl
        """
        apps_result = self.execute_query(apps_query)

        app_infos: list[dict[str, str]] = []
        seed_purls: set[str] = set()
        for row in apps_result:
            purl = row[3]
            if not purl:
                continue
            app_infos.append(
                {
                    "pg": row[0] or "",
                    "pn": row[1] or "",
                    "vn": row[2] or "",
                    "purl": purl,
                }
            )
            seed_purls.add(purl)

        if not app_infos:
            return []

        # In-memory graph built by the combined BFS
        adj: dict[str, set[str]] = {}
        # purl -> set of (spdx_id, risk_category) tuples
        lic_map: dict[str, set[tuple[str, str]]] = {}

        frontier = set(seed_purls)
        visited = set(seed_purls)

        # Collect licenses on the seed nodes
        lic_query = """
            MATCH (v:Version)-[:HAS_LICENSE]->(l:License)
            WHERE v.package_url IN $purls
            RETURN v.package_url AS vpurl, l.spdx_id AS sid, l.risk_category AS rc
        """
        for row in self.execute_query(lic_query, {"purls": list(frontier)}):
            vpurl = row[0]
            if vpurl and row[1]:
                lic_map.setdefault(vpurl, set()).add((row[1], LicenseRiskCategory.from_str(row[2])))

        # Combined BFS: one query per depth level across all apps
        for _depth in range(max_depth):
            if not frontier:
                break

            dep_query = """
                MATCH (p:Version)-[:DEPENDENCY_VERSION]->(c:Version)
                WHERE p.package_url IN $purls
                OPTIONAL MATCH (c)-[:HAS_LICENSE]->(l:License)
                RETURN p.package_url AS ppurl, c.package_url AS cpurl,
                       l.spdx_id AS sid, l.risk_category AS rc
            """
            dep_result = self.execute_query(dep_query, {"purls": list(frontier)})

            next_frontier: set[str] = set()
            for row in dep_result:
                ppurl, cpurl = row[0], row[1]
                if ppurl and cpurl:
                    adj.setdefault(ppurl, set()).add(cpurl)
                if cpurl and row[2]:
                    lic_map.setdefault(cpurl, set()).add(
                        (row[2], LicenseRiskCategory.from_str(row[3]))
                    )
                if cpurl and cpurl not in visited:
                    visited.add(cpurl)
                    next_frontier.add(cpurl)

            frontier = next_frontier

            if len(visited) >= MAX_TRANSITIVE_NODES:
                break

        # Per-app in-memory traversal (zero DB calls)
        conflicts: list[dict[str, Any]] = []
        for app in app_infos:
            app_licenses: set[str] = set()
            app_categories: set[str] = set()

            stack = [app["purl"]]
            app_visited: set[str] = set()
            while stack:
                current = stack.pop()
                if current in app_visited:
                    continue
                app_visited.add(current)

                for sid, rc in lic_map.get(current, ()):
                    app_licenses.add(sid)
                    if rc:
                        app_categories.add(rc)

                for child in adj.get(current, ()):
                    if child not in app_visited:
                        stack.append(child)

            has_copyleft = LicenseRiskCategory.STRONG_COPYLEFT in app_categories
            has_permissive = LicenseRiskCategory.PERMISSIVE in app_categories
            if has_copyleft and has_permissive:
                conflicts.append(
                    {
                        "project_group": app["pg"],
                        "project_name": app["pn"],
                        "version_name": app["vn"],
                        "licenses": sorted(app_licenses),
                        "risk_categories": sorted(app_categories),
                    }
                )

        conflicts.sort(key=lambda c: c["project_name"])
        return conflicts

    # Worst-risk-category selector, expressed in Cypher over a ``cats`` list of
    # (trimmed, lower-cased) risk categories. MUST stay in sync with the
    # priority order in :meth:`_worst_license_risk`
    # (strong_copyleft > weak_copyleft > proprietary > permissive > unknown).
    _WORST_LICENSE_RISK_CASE = (
        "CASE "
        "WHEN 'strong_copyleft' IN cats THEN 'strong_copyleft' "
        "WHEN 'weak_copyleft' IN cats THEN 'weak_copyleft' "
        "WHEN 'proprietary' IN cats THEN 'proprietary' "
        "WHEN 'permissive' IN cats THEN 'permissive' "
        "ELSE 'unknown' END"
    )

    #: Risk categories in the fixed display/priority order (worst last-but-one;
    #: ``unknown`` always last). Used to seed count dicts deterministically.
    LICENSE_RISK_CATEGORIES = (
        "permissive",
        "weak_copyleft",
        "strong_copyleft",
        "proprietary",
        "unknown",
    )

    def get_license_risk_stats(self, internal_only: bool = False) -> dict[str, Any]:
        """Return licence-risk category counts/percentages without row buffering.

        Computes each package's worst risk category *in-query* and returns only
        the per-category counts and percentages (a tiny fixed-size result),
        never the package rows — so memory stays flat regardless of graph size
        (PERF: aggregate-materialization ceiling). Percentages are derived in
        Python from the small counts dict.

        Args:
            internal_only: If True, only include internal-labeled nodes.

        Returns:
            Dict with ``total_packages`` and ``categories`` (each
            ``{count, pct}``).
        """
        label = f":{self.internal_label}" if internal_only else ""
        query = f"""
            MATCH (v:Version{label})
            WHERE v.package_url IS NOT NULL
            OPTIONAL MATCH (v)-[:HAS_LICENSE]->(l:License)
            WITH v.project_name AS project_name, v.name AS version_name,
                 v.package_url AS purl,
                 collect(DISTINCT trim(toLower(l.risk_category))) AS cats
            WITH {self._WORST_LICENSE_RISK_CASE} AS worst
            RETURN worst, count(*) AS cnt
        """
        result = self.execute_query(query, {})

        counts: dict[str, int] = dict.fromkeys(self.LICENSE_RISK_CATEGORIES, 0)
        for row in result:
            key = row[0] if row[0] in counts else "unknown"
            counts[key] += int(row[1]) if row[1] is not None else 0

        total = sum(counts.values())
        categories = {
            cat: {
                "count": cnt,
                "pct": round(cnt / total * 100, 1) if total else 0.0,
            }
            for cat, cnt in counts.items()
        }
        return {"total_packages": total, "categories": categories}

    def get_license_risk_rows(
        self,
        internal_only: bool = False,
        limit: int | None = None,
        offset: int = 0,
        category: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return licence-dashboard package rows, paged and streamable.

        Each row is one package (``project_name``/``version``/``purl`` combo)
        tagged with its worst risk ``category``. Callers stream the full set
        page-by-page via :func:`iterate_pages` (JSON/Excel) or request a bounded
        per-``category`` sample (HTML drill-down) — the aggregate is never held
        in memory in one piece.

        Args:
            internal_only: If True, only include internal-labeled nodes.
            limit: Max rows to return (``None`` = all); ``offset`` to skip.
            offset: Rows to skip (pagination).
            category: Optional worst-category filter (e.g. ``strong_copyleft``).

        Returns:
            List of dicts: ``category``, ``purl``, ``project_name``,
            ``version_name``, ``spdx_id``, ``license_name``.
        """
        label = f":{self.internal_label}" if internal_only else ""
        page_clause, params = self._page_clause(limit, offset)
        where_worst = ""
        if category:
            where_worst = "WHERE worst = $category"
            params = {**params, "category": category}
        query = f"""
            MATCH (v:Version{label})
            WHERE v.package_url IS NOT NULL
            OPTIONAL MATCH (v)-[:HAS_LICENSE]->(l:License)
            WITH v.project_name AS project_name, v.name AS version_name,
                 v.package_url AS purl,
                 collect(DISTINCT l.spdx_id) AS spdx_ids,
                 collect(DISTINCT l.name) AS license_names,
                 collect(DISTINCT trim(toLower(l.risk_category))) AS cats
            WITH project_name, version_name, purl, spdx_ids, license_names,
                 {self._WORST_LICENSE_RISK_CASE} AS worst
            {where_worst}
            RETURN project_name, version_name, purl, spdx_ids, license_names, worst
            ORDER BY project_name, version_name, purl
            {page_clause}
        """
        result = self.execute_query(query, params)

        rows: list[dict[str, Any]] = []
        for row in result:
            spdx_ids = [x for x in (row[3] or []) if x]
            license_names = [x for x in (row[4] or []) if x]
            rows.append(
                {
                    "category": row[5] or "unknown",
                    "purl": row[2] or "",
                    "project_name": row[0] or "",
                    "version_name": row[1] or "",
                    "spdx_id": ", ".join(sorted(set(spdx_ids))) if spdx_ids else "",
                    "license_name": (
                        ", ".join(sorted(set(license_names))) if license_names else ""
                    ),
                }
            )
        return rows

    def count_license_risk_rows(self, internal_only: bool = False) -> int:
        """Count distinct licence-dashboard package rows (matches stats total)."""
        label = f":{self.internal_label}" if internal_only else ""
        query = f"""
            MATCH (v:Version{label})
            WHERE v.package_url IS NOT NULL
            WITH DISTINCT v.project_name AS p, v.name AS n, v.package_url AS u
            RETURN count(*) AS total
        """
        result = self.execute_query(query, {})
        return int(result[0][0]) if result and result[0] and result[0][0] is not None else 0

    def get_package_licenses(self, purl: str) -> list[dict[str, Any]]:
        """Return licenses for a specific package by purl.

        Args:
            purl: The package URL.

        Returns:
            List of license dicts.
        """
        query = """
            MATCH (v:Version {package_url: $purl})-[:HAS_LICENSE]->(l:License)
            RETURN
                l.spdx_id AS spdx_id,
                l.name AS name,
                l.risk_category AS risk_category,
                l.url AS url
        """
        result = self.execute_query(query, {"purl": purl})
        return [
            {
                "spdx_id": row[0] or "",
                "name": row[1] or "",
                "risk_category": LicenseRiskCategory.from_str(row[2]),
                "url": row[3] or "",
            }
            for row in result
        ]

    def get_vulnerability_freshness(
        self,
        internal_only: bool = False,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Return packages with enrichment freshness status.

        Each row contains the package purl, project info, and the most recent
        ``last_enriched_at`` timestamp from linked defect nodes (or null if
        never enriched).
        """
        label = f":{self.get_node_label(internal_only)}"
        page_clause, page_params = self._page_clause(limit, offset)
        query = f"""
            MATCH (v{label})
            WHERE v.package_url IS NOT NULL
            OPTIONAL MATCH (v)-[:VERSION_DEFECT]->(d:Defect)
            WITH v,
                 max(d.last_enriched_at) AS latest_enrichment
            RETURN v.project_group AS project_group,
                   v.project_name AS project_name,
                   v.name AS version_name,
                   v.package_url AS purl,
                   latest_enrichment
            ORDER BY latest_enrichment ASC
            {page_clause}
        """
        result = self.execute_query(query, page_params)
        rows = []
        for row in result:
            rows.append(
                {
                    "project_group": row[0] or "",
                    "project_name": row[1] or "",
                    "version_name": row[2] or "",
                    "purl": row[3] or "",
                    "last_enriched_at": row[4],
                }
            )
        return rows

    def count_vulnerability_freshness(self, internal_only: bool = False) -> int:
        """Return total count of packages with enrichment freshness data."""
        label = f":{self.get_node_label(internal_only)}"
        query = f"""
            MATCH (v{label})
            WHERE v.package_url IS NOT NULL
            RETURN COUNT(v) AS total
        """
        result = self.execute_query(query, {})
        return int(result[0][0]) if result else 0

    def get_enrichment_coverage(
        self,
        internal_only: bool = False,
    ) -> dict[str, Any]:
        """Return enrichment coverage statistics for all packages.

        Categorizes packages by enrichment freshness:
        - recent: last_enriched_at within 7 days
        - stale: last_enriched_at more than 7 days ago
        - never: no enrichment date

        Args:
            internal_only: If True, only include internal-labeled nodes.

        Returns:
            Dict with total, recent, stale, never counts and percentages,
            plus a packages list with per-package details.
        """
        label = f":{self.get_node_label(internal_only)}"
        query = f"""
            MATCH (v{label})
            WHERE v.package_url IS NOT NULL
            OPTIONAL MATCH (v)-[:VERSION_DEFECT]->(d:Defect)
            WITH v,
                 max(d.last_enriched_at) AS latest_enrichment
            RETURN v.project_group AS project_group,
                   v.project_name AS project_name,
                   v.name AS version_name,
                   v.package_url AS purl,
                   latest_enrichment
            ORDER BY v.project_name, v.name
        """
        result = self.execute_query(query, {})
        cutoff = datetime.now(UTC) - timedelta(days=7)
        packages: list[dict[str, Any]] = []
        recent_count = 0
        stale_count = 0
        never_count = 0

        for row in result:
            project_group = row[0] or ""
            project_name = row[1] or ""
            version_name = row[2] or ""
            purl = row[3] or ""
            last_enriched_at = row[4]

            if last_enriched_at is None:
                status = "never"
                never_count += 1
            else:
                try:
                    if isinstance(last_enriched_at, str):
                        enriched_dt = datetime.fromisoformat(
                            last_enriched_at.replace("Z", "+00:00"),
                        )
                    else:
                        enriched_dt = last_enriched_at
                    if enriched_dt >= cutoff:
                        status = "recent"
                        recent_count += 1
                    else:
                        status = "stale"
                        stale_count += 1
                except (ValueError, TypeError):
                    status = "stale"
                    stale_count += 1

            last_str = str(last_enriched_at) if last_enriched_at is not None else None
            packages.append(
                {
                    "purl": purl,
                    "project_name": project_name,
                    "version_name": version_name,
                    "project_group": project_group,
                    "last_enriched_at": last_str,
                    "status": status,
                }
            )

        total = len(packages)
        recent_pct = (recent_count / total * 100) if total > 0 else 0.0
        stale_pct = (stale_count / total * 100) if total > 0 else 0.0
        never_pct = (never_count / total * 100) if total > 0 else 0.0

        return {
            "total": total,
            "recent": recent_count,
            "stale": stale_count,
            "never": never_count,
            "recent_pct": round(recent_pct, 1),
            "stale_pct": round(stale_pct, 1),
            "never_pct": round(never_pct, 1),
            "packages": packages,
        }

    def get_vulnerability_severities_for_versions(
        self,
        purls: list[str],
    ) -> dict[str, str]:
        """Return highest severity per purl for packages with vulnerabilities.

        For each Version node with the given purl, finds related Defect nodes
        via VERSION_DEFECT and returns the highest severity.

        Args:
            purls: List of package URLs to look up.

        Returns:
            Dict mapping purl -> highest severity (CRITICAL, HIGH, MEDIUM, LOW).
        """
        if not purls:
            return {}

        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        result_map: dict[str, str] = {}

        batch_size = 500
        for i in range(0, len(purls), batch_size):
            batch = purls[i : i + batch_size]
            # One row per purl (audit finding M9: one row per (version,
            # defect) reached the cap for 500 purls and lost badges).
            query = """
                MATCH (v:Version)-[:VERSION_DEFECT]->(d:Defect)
                WHERE v.package_url IN $purls AND d.severity IS NOT NULL
                RETURN v.package_url AS purl,
                       collect(DISTINCT toUpper(d.severity)) AS severities
            """
            rows = self.execute_query(query, {"purls": batch})
            for row in rows:
                purl = row[0]
                if not purl:
                    continue
                for severity in row[1] or []:
                    if severity not in severity_order:
                        continue
                    current = result_map.get(purl)
                    if current is None or severity_order[severity] < severity_order[current]:
                        result_map[purl] = severity

        return result_map

    def get_vex_statuses_for_versions(
        self,
        purls: list[str],
    ) -> dict[str, str]:
        """Return VEX status per purl for the highest-severity linked vulnerability.

        For each Version with the given purl, finds Defects via VERSION_DEFECT
        and VexStatements via HAS_VEX/REFERS_TO. Returns the VEX status of the
        highest-severity vulnerability that has a VEX statement.

        Args:
            purls: List of package URLs to look up.

        Returns:
            Dict mapping purl -> VEX status (not_affected, affected, fixed,
            under_investigation) or empty dict if no VEX for that purl.
        """
        if not purls:
            return {}

        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        result_map: dict[str, str] = {}

        batch_size = 500
        for i in range(0, len(purls), batch_size):
            batch = purls[i : i + batch_size]
            # One row per purl with its (severity, status, timestamp)
            # candidates collected (audit finding M9).
            query = """
                MATCH (v:Version)-[:VERSION_DEFECT]->(d:Defect)
                WHERE v.package_url IN $purls
                MATCH (v)-[:HAS_VEX]->(s:VexStatement)-[:REFERS_TO]->(d)
                WHERE s.status IS NOT NULL
                RETURN v.package_url AS purl,
                       collect([d.severity, s.status, s.timestamp]) AS candidates
            """
            rows = self.execute_query(query, {"purls": batch})

            purl_candidates: dict[str, list[tuple[int, str, str | None]]] = {}
            for row in rows:
                purl = row[0]
                for raw_severity, vex_status, vex_timestamp in row[1] or []:
                    severity = (raw_severity or "").upper()
                    if not purl or not vex_status or severity not in severity_order:
                        continue
                    purl_candidates.setdefault(purl, []).append(
                        (severity_order[severity], vex_status, vex_timestamp)
                    )

            for purl, candidates in purl_candidates.items():
                # Worst severity first; within it the most recent statement
                # (an undated one counts as oldest). min() over the severity,
                # max() over the timestamp: the old single ascending sort
                # picked the OLDEST statement.
                worst = min(c[0] for c in candidates)
                best = max(
                    (c for c in candidates if c[0] == worst),
                    key=lambda c: (c[2] is not None, str(c[2]) if c[2] else ""),
                )
                result_map[purl] = best[1]

        return result_map

    def get_license_risks_for_versions(self, purls: list[str]) -> dict[str, str]:
        """Return licence risk category per purl for packages with licenses.

        For each Version node with the given purl, finds linked License
        nodes and returns the worst risk category.

        Args:
            purls: List of package URLs to look up.

        Returns:
            Dict mapping purl -> risk_category (permissive, weak_copyleft,
            strong_copyleft, proprietary, unknown).
        """
        if not purls:
            return {}

        result_map: dict[str, str] = {}
        batch_size = 500
        for i in range(0, len(purls), batch_size):
            batch = purls[i : i + batch_size]
            query = """
                MATCH (v:Version)-[:HAS_LICENSE]->(l:License)
                WHERE v.package_url IN $purls
                RETURN v.package_url AS purl,
                       collect(DISTINCT l.risk_category) AS risk_categories
            """
            rows = self.execute_query(query, {"purls": batch})
            for row in rows:
                purl = row[0]
                risk_cats = [x for x in (row[1] or []) if x]
                if not purl:
                    continue
                risk_category = self._worst_license_risk(risk_cats) if risk_cats else "unknown"
                result_map[purl] = risk_category

        return result_map

    #: Distinct child purls of a batch of parent purls, keyset-paged by the
    #: purl itself (audit finding H6).
    _CHILD_PURLS_QUERY = """
        MATCH (p:Version)-[:DEPENDENCY_VERSION]->(c:Version)
        WHERE p.package_url IN $purls AND c.package_url IS NOT NULL
        WITH DISTINCT c.package_url AS cpurl
        WHERE cpurl > $after
        RETURN cpurl ORDER BY cpurl LIMIT $limit
    """

    def _child_purls(self, purls: set[str]) -> Iterator[str]:
        """Distinct dependency purls of ``purls``: batches of 2,000, keyset pages."""
        ordered = sorted(purls)
        for begin in range(0, len(ordered), self._LEVEL_BATCH):
            batch = ordered[begin : begin + self._LEVEL_BATCH]
            after = ""
            while True:
                page = self.execute_query(
                    self._CHILD_PURLS_QUERY, {"purls": batch, "after": after, "limit": PAGE_ROWS}
                )
                for row in page:
                    yield row[0]
                if len(page) < PAGE_ROWS:
                    break
                after = page[-1][0]

    def get_package_vulnerabilities(
        self,
        purl: str,
        include_dependencies: bool = False,
        max_depth: int = DEFAULT_MAX_DEPTH,
    ) -> dict[str, Any]:
        """Return vulnerabilities for a package, optionally including transitive deps.

        Args:
            purl: The package URL.
            include_dependencies: If True, also return transitive dependency vulns.
            max_depth: Maximum traversal depth for transitive dependencies.

        Returns:
            Dict with ``package``, ``vulnerabilities``, and with
            ``include_dependencies`` also ``transitive_vulnerabilities``,
            ``transitive_count`` and ``transitive_truncated`` (the walk
            stopped at ``max_depth`` or the node cap, so the list may be
            incomplete).

        Levels are read in batches of 2,000 purls and keyset pages
        (:meth:`_child_purls`), and transitive vulnerabilities as one row per
        purl (audit finding H6). Measured 2026-12-30 on v4.24.1: 10,500
        dependencies, 10,500 defects in 2.1 s, 0.18 s per 2,000-purl batch.
        """
        direct_query = """
            MATCH (v:Version {package_url: $purl})-[:VERSION_DEFECT]->(d:Defect)
            RETURN COALESCE(d.id, d.defect_id) AS id,
                   d.severity AS severity,
                   d.cvss AS cvss,
                   d.cvss_string AS cvss_vector,
                   d.description AS description,
                   d.aliases AS aliases,
                   d.enrichment_source AS source,
                   d.last_enriched_at AS last_enriched_at
        """
        direct_result = self.execute_query(direct_query, {"purl": purl})
        direct_vulns = []
        for row in direct_result:
            direct_vulns.append(
                {
                    "id": row[0],
                    "severity": row[1],
                    "cvss": row[2],
                    "cvss_vector": row[3],
                    "description": row[4],
                    "aliases": row[5] or [],
                    "source": row[6],
                    "last_enriched_at": row[7],
                }
            )

        result: dict[str, Any] = {
            "package": purl,
            "vulnerabilities": direct_vulns,
            "count": len(direct_vulns),
        }

        if include_dependencies:
            dep_purls: set[str] = set()
            frontier = {purl}
            visited = {purl}
            capped = False

            for _depth in range(max_depth):
                if not frontier:
                    break
                next_frontier: set[str] = set()
                for cpurl in self._child_purls(frontier):
                    if len(visited) >= MAX_TRANSITIVE_NODES:  # per row (M3)
                        capped = True
                        break
                    if cpurl and cpurl not in visited:
                        visited.add(cpurl)
                        next_frontier.add(cpurl)
                        dep_purls.add(cpurl)
                frontier = next_frontier
                if len(visited) >= MAX_TRANSITIVE_NODES:
                    break

            trans_vulns: list[dict[str, Any]] = []
            if dep_purls:
                batch_size = 500
                dep_purl_list = list(dep_purls)
                for i in range(0, len(dep_purl_list), batch_size):
                    batch = dep_purl_list[i : i + batch_size]
                    # One row per purl with its defects collected (audit
                    # finding H6: one row per (version, defect) reached the
                    # cap for a batch of well-patched-but-busy packages).
                    tv_query = """
                        MATCH (v:Version)-[:VERSION_DEFECT]->(d:Defect)
                        WHERE v.package_url IN $purls
                        WITH v.package_url AS purl, d
                        WITH purl, collect(DISTINCT d) AS defects
                        RETURN purl,
                               [x IN defects | [COALESCE(x.id, x.defect_id), x.severity,
                                x.description, x.aliases, x.enrichment_source]] AS defects
                    """
                    for tv_row in self.execute_query(tv_query, {"purls": batch}):
                        for defect in tv_row[1] or []:
                            trans_vulns.append(
                                {
                                    "package": tv_row[0],
                                    "id": defect[0],
                                    "severity": defect[1],
                                    "description": defect[2],
                                    "aliases": defect[3] or [],
                                    "source": defect[4],
                                }
                            )

            result["transitive_vulnerabilities"] = trans_vulns
            result["transitive_count"] = len(trans_vulns)
            # The walk stopped at max_depth or the node cap with a frontier
            # left: the list may be incomplete (review finding M1).
            result["transitive_truncated"] = capped or bool(frontier)

        return result

    def get_policy_annotations(
        self,
        search: str | None = None,
        type_filter: str | None = None,
        internal_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Return all policy annotations, optionally filtered by search and type.

        Args:
            search: Optional substring to filter by PURL or justification.
            type_filter: Optional policy type ("bad", "good", "hold").
            internal_only: If True, only return annotations on internal packages.

        Returns:
            List of dicts with purl, annotation_type (bad/good/hold),
            justification, created_by, created_at, annotation_id, etc.
        """
        label = f":{self.get_node_label(internal_only)}"
        params: dict[str, Any] = {}

        type_clause = ""
        if type_filter:
            type_clause = "AND a.type = $type_filter"
            params["type_filter"] = type_filter

        search_clause = ""
        if search and search.strip():
            search_clause = (
                "AND (v.package_url CONTAINS $search OR a.justification CONTAINS $search)"
            )
            params["search"] = search.strip()

        query = f"""
            MATCH (v{label})-[:HAS_POLICY]->(a:PolicyAnnotation)
            WHERE v.package_url IS NOT NULL {type_clause} {search_clause}
            RETURN a.annotation_id AS annotation_id,
                   a.type AS type,
                   a.justification AS justification,
                   a.created_by AS created_by,
                   a.created_at AS created_at,
                   a.expires_at AS expires_at,
                   v.package_url AS purl,
                   v.project_name AS project_name,
                   v.name AS version_name,
                   v.project_group AS project_group
            ORDER BY a.created_at DESC
        """
        result = self.execute_query(query, params)
        annotations: list[dict[str, Any]] = []
        for row in result:
            annotations.append(
                {
                    "annotation_id": row[0],
                    "type": row[1],
                    "justification": row[2],
                    "created_by": row[3],
                    "created_at": row[4],
                    "expires_at": row[5],
                    "purl": row[6],
                    "project_name": row[7] or "",
                    "version_name": row[8] or "",
                    "project_group": row[9] or "",
                }
            )
        return annotations

    #: An annotation applies while it has no expiry or its expiry is later than
    #: ``$policy_now`` (threat model L2). New expiries are stored normalised to
    #: UTC ``+00:00`` (``routes/api_v1.py``), so they compare as strings in time
    #: order; a value from before validation that is not a date (for example
    #: "never") sorts after every digit and so keeps applying: an unreadable
    #: expiry never lifts a block.
    _ACTIVE_ANNOTATION = "(a.expires_at IS NULL OR a.expires_at > $policy_now)"

    @staticmethod
    def _policy_now() -> str:
        """The current time in the stored expiry format."""
        return datetime.now(UTC).isoformat()

    @staticmethod
    def _annotation_expired(expires_at: Any, now: datetime) -> bool:
        """Whether a stored expiry has passed; unreadable values never expire."""
        if not isinstance(expires_at, str) or not expires_at:
            return False
        try:
            when = datetime.fromisoformat(expires_at)
        except ValueError:
            return False
        if when.tzinfo is None:
            return False
        return when <= now

    def get_policy_violations(
        self,
        internal_only: bool = False,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Return all 'bad' policy annotations that are still in use.

        For each bad-annotated package, returns the count of dependant
        applications that transitively depend on it.
        """
        label = f":{self.get_node_label(internal_only)}"
        page_clause, page_params = self._page_clause(limit, offset)
        query = f"""
            MATCH (v{label})-[:HAS_POLICY]->(a:PolicyAnnotation {{type: 'bad'}})
            WHERE v.package_url IS NOT NULL AND {self._ACTIVE_ANNOTATION}
            OPTIONAL MATCH (app:Application)-[:DEPENDENCY_VERSION*1..5]->(v)
            WITH a, v, count(DISTINCT app) AS dependant_count
            RETURN a.annotation_id AS annotation_id,
                   a.justification AS justification,
                   a.created_by AS created_by,
                   a.created_at AS created_at,
                   a.expires_at AS expires_at,
                   v.package_url AS purl,
                   v.project_name AS project_name,
                   v.name AS version_name,
                   dependant_count
            ORDER BY dependant_count DESC
            {page_clause}
        """
        result = self.execute_query(query, {**page_params, "policy_now": self._policy_now()})
        violations: list[dict[str, Any]] = []
        for row in result:
            violations.append(
                {
                    "annotation_id": row[0],
                    "justification": row[1],
                    "created_by": row[2],
                    "created_at": row[3],
                    "expires_at": row[4],
                    "purl": row[5],
                    "project_name": row[6] or "",
                    "version_name": row[7] or "",
                    "dependant_count": row[8] or 0,
                }
            )
        return violations

    def count_policy_violations(self, internal_only: bool = False) -> int:
        """Return total count of 'bad' policy violation packages."""
        label = f":{self.get_node_label(internal_only)}"
        query = f"""
            MATCH (v{label})-[:HAS_POLICY]->(a:PolicyAnnotation {{type: 'bad'}})
            WHERE v.package_url IS NOT NULL AND {self._ACTIVE_ANNOTATION}
            RETURN COUNT(DISTINCT v) AS total
        """
        result = self.execute_query(query, {"policy_now": self._policy_now()})
        return int(result[0][0]) if result else 0

    def get_policy_violations_total_dependants(self, internal_only: bool = False) -> int:
        """Return SUM of dependant_count over ALL policy violations (full set)."""
        label = f":{self.get_node_label(internal_only)}"
        query = f"""
            MATCH (v{label})-[:HAS_POLICY]->(a:PolicyAnnotation {{type: 'bad'}})
            WHERE v.package_url IS NOT NULL AND {self._ACTIVE_ANNOTATION}
            WITH DISTINCT v
            OPTIONAL MATCH (app:Application)-[:DEPENDENCY_VERSION*1..5]->(v)
            WITH count(DISTINCT app) AS dependant_count
            RETURN sum(dependant_count) AS total_dependants
        """
        result = self.execute_query(query, {"policy_now": self._policy_now()})
        return int(result[0][0]) if result else 0

    def add_policy_annotation(
        self,
        purl: str,
        annotation_type: str,
        justification: str,
        created_by: str,
    ) -> dict[str, Any] | None:
        """Add a policy annotation to a package version.

        The Version node must exist. Creates a PolicyAnnotation and links
        it via HAS_POLICY.

        Args:
            purl: Package URL.
            annotation_type: One of "bad", "good", "hold".
            justification: Reason for the annotation.
            created_by: Username of the creator.

        Returns:
            Dict with purl, annotation_id, type, created_at, or None if
            the package was not found in the graph.
        """
        version_exists = self.execute_query(
            "MATCH (v:Version {package_url: $purl}) RETURN 1 LIMIT 1",
            {"purl": purl},
        )
        if not version_exists:
            return None

        annotation_id = str(uuid4())
        created_at = datetime.now(UTC).isoformat()

        self.execute_write(
            """
            MERGE (a:PolicyAnnotation {annotation_id: $annotation_id})
            ON CREATE SET
                a.type = $annotation_type,
                a.justification = $justification,
                a.created_by = $created_by,
                a.created_at = $created_at
            ON MATCH SET
                a.type = $annotation_type,
                a.justification = $justification
            """,
            {
                "annotation_id": annotation_id,
                "annotation_type": annotation_type,
                "justification": justification,
                "created_by": created_by,
                "created_at": created_at,
            },
        )

        self.execute_write(
            """
            MATCH (v:Version {package_url: $purl})
            MATCH (a:PolicyAnnotation {annotation_id: $annotation_id})
            MERGE (v)-[:HAS_POLICY]->(a)
            """,
            {"purl": purl, "annotation_id": annotation_id},
        )

        return {
            "purl": purl,
            "annotation_id": annotation_id,
            "type": annotation_type,
            "created_at": created_at,
        }

    # Deleting an annotation must never erase the record of it (finding R1):
    # the node is relabelled DeletedPolicyAnnotation and its HAS_POLICY edge
    # is replaced by HAD_POLICY.  Every reader, the policy gate included,
    # matches (:Version)-[:HAS_POLICY]->(:PolicyAnnotation), so a tombstone
    # drops out of all of them without any reader needing a filter it could
    # forget.  The tombstone keeps type, justification, created_by and
    # created_at, and gains deleted_by, deleted_at and package_url.
    _TOMBSTONE_SET = """
        DELETE r
        REMOVE a:PolicyAnnotation
        SET a:DeletedPolicyAnnotation,
            a.deleted_by = $actor,
            a.deleted_at = $deleted_at,
            a.package_url = v.package_url
        CREATE (v)-[:HAD_POLICY]->(a)
        RETURN a.annotation_id, a.type, a.created_by, v.package_url
    """

    @staticmethod
    def _tombstone_rows(rows: list[Any]) -> list[dict[str, Any]]:
        """Convert tombstone query rows to dicts for logging and responses."""
        return [
            {
                "annotation_id": row[0],
                "type": row[1],
                "created_by": row[2],
                "purl": row[3],
            }
            for row in rows
        ]

    def get_policy_annotation_owner(self, annotation_id: str) -> str | None:
        """Return ``created_by`` of a live annotation, or None if there is none.

        Args:
            annotation_id: The annotation's UUID.

        Returns:
            The creator recorded on the annotation, ``""`` when it has none,
            or None when no live annotation has this ID.
        """
        rows = self.execute_query(
            """
            MATCH (:Version)-[:HAS_POLICY]->(a:PolicyAnnotation {annotation_id: $id})
            RETURN a.created_by
            LIMIT 1
            """,
            {"id": annotation_id},
        )
        if not rows:
            return None
        return rows[0][0] or ""

    def delete_policy_annotation(
        self, annotation_id: str, actor: str, is_admin: bool
    ) -> list[dict[str, Any]]:
        """Soft-delete one annotation if the actor created it or is an admin.

        The ownership test runs inside the same write that tombstones the
        node, so it cannot be raced by a change between a check and the
        delete.  Callers distinguish "not found" from "forbidden" with
        :meth:`get_policy_annotation_owner` first.

        Args:
            annotation_id: The annotation's UUID.
            actor: Identity of the caller, recorded as ``deleted_by``.
            is_admin: Whether the caller may delete annotations they did not
                create.

        Returns:
            One dict per tombstoned annotation (annotation_id, type,
            created_by, purl); empty when nothing matched or the actor is
            not allowed.
        """
        rows = self.execute_write(
            """
            MATCH (v:Version)-[r:HAS_POLICY]->(a:PolicyAnnotation {annotation_id: $id})
            WHERE $is_admin OR a.created_by = $actor
            """
            + self._TOMBSTONE_SET,
            {
                "id": annotation_id,
                "actor": actor,
                "is_admin": bool(is_admin),
                "deleted_at": datetime.now(UTC).isoformat(),
            },
        )
        return self._tombstone_rows(rows)

    def remove_policy_annotation(self, purl: str, actor: str) -> list[dict[str, Any]]:
        """Soft-delete every live annotation on a package version.

        Used by the admin page, whose route is admin-only.  Like
        :meth:`delete_policy_annotation`, it leaves tombstones rather than
        erasing the annotations.

        Args:
            purl: Package URL.
            actor: Identity of the admin, recorded as ``deleted_by``.

        Returns:
            One dict per tombstoned annotation; empty if there were none.
        """
        rows = self.execute_write(
            """
            MATCH (v:Version {package_url: $purl})-[r:HAS_POLICY]->(a:PolicyAnnotation)
            """
            + self._TOMBSTONE_SET,
            {
                "purl": purl,
                "actor": actor,
                "deleted_at": datetime.now(UTC).isoformat(),
            },
        )
        return self._tombstone_rows(rows)

    def get_policy_annotations_for_purls(
        self,
        purls: list[str],
    ) -> dict[str, str]:
        """Return mapping of purl -> annotation type for packages with annotations.

        For packages with multiple annotations, returns the most recent
        (by created_at). For packages with multiple types, "bad" takes
        precedence over "hold" over "good".

        Args:
            purls: List of package URLs to check.

        Returns:
            Dict mapping purl to type ("bad", "good", "hold").
        """
        if not purls:
            return {}

        query = f"""
            UNWIND $purls AS purl
            MATCH (v:Version {{package_url: purl}})-[:HAS_POLICY]->(a:PolicyAnnotation)
            WHERE {self._ACTIVE_ANNOTATION}
            WITH purl, a
            ORDER BY a.created_at DESC
            WITH purl, collect(a.type) AS types
            RETURN purl,
                   CASE WHEN 'bad' IN types THEN 'bad'
                        WHEN 'hold' IN types THEN 'hold'
                        ELSE 'good' END AS type
        """
        result = self.execute_query(query, {"purls": purls, "policy_now": self._policy_now()})
        return {row[0]: row[1] for row in result}

    def check_policy(self, purl: str) -> dict[str, Any]:
        """Check the policy status for a package URL (CI/CD gate).

        Returns pass/fail/hold with all annotations. Expired annotations are
        listed with ``expired: true`` but do not decide the status (L2).

        Args:
            purl: The package URL to check.

        Returns:
            Dict with ``status`` ("pass", "fail", "hold") and ``annotations`` list.
        """
        query = """
            MATCH (v:Version {package_url: $purl})-[:HAS_POLICY]->(a:PolicyAnnotation)
            RETURN a.annotation_id AS annotation_id,
                   a.type AS type,
                   a.justification AS justification,
                   a.created_by AS created_by,
                   a.created_at AS created_at,
                   a.expires_at AS expires_at
            ORDER BY a.created_at DESC
        """
        result = self.execute_query(query, {"purl": purl})
        now = datetime.now(UTC)
        annotations = []
        for row in result:
            annotations.append(
                {
                    "annotation_id": row[0],
                    "type": row[1],
                    "justification": row[2],
                    "created_by": row[3],
                    "created_at": row[4],
                    "expires_at": row[5],
                    "expired": self._annotation_expired(row[5], now),
                }
            )

        active = [a for a in annotations if not a["expired"]]
        if any(a["type"] == "bad" for a in active):
            status = "fail"
        elif any(a["type"] == "hold" for a in active):
            status = "hold"
        else:
            status = "pass"

        return {
            "purl": purl,
            "status": status,
            "annotations": annotations,
        }

    _FLAG_COLUMNS = (
        "{v}.is_latest AS is_latest, {v}.is_latest_minor AS is_latest_minor, "
        "{v}.latest_version AS latest_version, {v}.latest_approximate AS latest_approximate"
    )

    @staticmethod
    def _flag_props(row: list[Any], first: int) -> dict[str, Any]:
        """Version-flag fields from four consecutive result columns."""
        cols = list(row[first : first + 4]) + [None] * 4
        return {
            "is_latest": cols[0],
            "is_latest_minor": cols[1],
            "latest_version": cols[2],
            "latest_approximate": cols[3],
        }

    #: Distinct parents (with a purl) of a batch of child purls, one row per
    #: parent node, keyset-paged by the parent's id (audit findings H3/H4:
    #: one unbatched, unpaged DISTINCT query per BFS level was cut at the
    #: result-set cap without the walk noticing). Columns 0-8 are those the
    #: level loops read; column 9 is the id the pages are keyed on.
    _PARENTS_OF_PURLS_QUERY = (
        """
        MATCH (parent:Version)-[:DEPENDENCY_VERSION]->(child:Version)
        WHERE child.package_url IN $purls
          AND parent.package_url IS NOT NULL
          AND id(parent) > $after
        WITH DISTINCT parent
        RETURN parent.project_name AS project_name,
               parent.name AS version,
               parent.package_url AS purl,
               parent.project_group AS project_group,
               """
        + _FLAG_COLUMNS.format(v="parent")
        + """,
               $internal_label IN labels(parent) AS is_internal,
               id(parent) AS id
        ORDER BY id LIMIT $limit
        """
    )
    #: Frontier purls per level query.
    _LEVEL_BATCH = 2000

    def _parents_of_purls(self, purls: set[str]) -> Iterator[list[Any]]:
        """Rows of :data:`_PARENTS_OF_PURLS_QUERY` for every purl in ``purls``.

        The frontier is read in batches of :data:`_LEVEL_BATCH` purls and
        each batch in keyset pages of :data:`PAGE_ROWS` parents, so no
        result can reach the cap. A parent of two batches comes back twice;
        the callers skip purls they have already visited.
        """
        ordered = sorted(purls)
        for begin in range(0, len(ordered), self._LEVEL_BATCH):
            params = {
                "purls": ordered[begin : begin + self._LEVEL_BATCH],
                "internal_label": self.internal_label,
            }
            after = -1
            while True:
                page = self.execute_query(
                    self._PARENTS_OF_PURLS_QUERY, {**params, "after": after, "limit": PAGE_ROWS}
                )
                yield from page
                if len(page) < PAGE_ROWS:
                    break
                after = list(page[-1])[9]

    def package_latest_info(self, purl: str) -> dict[str, Any] | None:
        """Version flags of the Version node for ``purl``, or None if absent.

        Returns ``project_name``, ``project_group``, ``version`` and the four
        flag fields (``is_latest``, ``is_latest_minor``, ``latest_version``,
        ``latest_approximate``).
        """
        result = self.execute_query(
            f"""
            MATCH (v:Version {{package_url: $purl}})
            RETURN v.project_name, v.project_group, v.name, {self._FLAG_COLUMNS.format(v="v")}
            LIMIT 1
            """,
            {"purl": purl},
        )
        if not result:
            return None
        row = result[0]
        return {
            "project_name": row[0],
            "project_group": row[1] or "",
            "version": row[2],
            **self._flag_props(row, 3),
        }

    def annotate_package_vulns_latest_status(self, result: dict[str, Any]) -> dict[str, Any]:
        """Add the project's latest release and per-vulnerability status.

        For ``/api/v1/package/<purl>/vulns``: a purl names one version, so
        the version scope is not a filter there. Instead each direct
        vulnerability gets ``latest_status`` (is the package's latest release
        still affected?) and the result gets ``latest_version``,
        ``is_latest`` and ``latest_approximate``. Two small queries.
        """
        info = self.package_latest_info(result.get("package", ""))
        if info is None:
            return result
        result["latest_version"] = info.get("latest_version")
        result["is_latest"] = info.get("is_latest")
        result["latest_approximate"] = info.get("latest_approximate")
        vulns = result.get("vulnerabilities") or []
        pairs = {
            (info["project_group"], info["project_name"], v["id"])
            for v in vulns
            if v.get("id") and info.get("project_name")
        }
        statuses = self.latest_defect_statuses(pairs) if pairs else {}
        for v in vulns:
            v["latest_status"] = statuses.get(
                (info["project_group"], info["project_name"], v.get("id")), STATUS_UNKNOWN
            )
        return result

    def compute_patch_plan(
        self,
        defect_id: str,
        max_depth: int = 10,
        internal_only: bool = False,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> dict[str, Any]:
        """Compute a frontier-level patch plan for a vulnerability.

        Starts from the Defect node, traverses VERSION_DEFECT to get
        affected versions (frontier level 0), then BFS outward via
        reverse DEPENDENCY_VERSION edges to compute frontier levels 1..N.
        At each level, collects affected projects and associated PointOfContact nodes.

        Args:
            defect_id: The vulnerability ID (e.g. CVE-2024-xxx).
            max_depth: Maximum BFS depth.
            internal_only: If True, list only INTERNAL-labelled dependants.
                The walk itself crosses external nodes, so an internal app
                that reaches a vulnerable external library through another
                external package is still found.
            version_scope: ``all``, ``latest`` or ``latest_minor``. The BFS
                visits every version (an app's latest release can depend on an
                old library version); the scope selects which dependants at
                levels 1..N are listed, and contacts are only fetched for
                listed packages. Level 0 (the affected versions, "the cause")
                is always listed, internal or not; its ``latest_status``
                applies VEX on the project's latest release. Dependants carry
                ``latest_status`` from the full walk, ``unknown`` when the walk
                was truncated (docs/design/version-scope-filtering.md §4).

        Returns:
            Dict with defect info, frontiers, total_affected, contacts,
            version_scope and hidden_by_scope.

        Benchmark: see ``tests/test_version_scope_benchmark.py`` (recorded on
        :meth:`compute_blast_radius`, which shares the level query). With
        10,501 affected packages (``tests/test_query_limits_integration.py``,
        v4.24.1, 2026-12-30): 2.2 s, was 14.9 s (contacts were looked up one
        purl at a time against an unindexed ``package_url``) and cut at 10,000.
        """
        defect_query = """
            MATCH (d:Defect)
            WHERE d.id = $defect_id OR d.defect_id = $defect_id
            RETURN d.id AS id, COALESCE(d.id, d.defect_id) AS defect_id,
                   d.severity AS severity, d.aliases AS aliases,
                   d.description AS description
            LIMIT 1
        """
        defect_result = self.execute_query(defect_query, {"defect_id": defect_id})
        if not defect_result:
            return {"defect": None, "frontiers": [], "total_affected": 0, "contacts": []}

        defect_row = defect_result[0]
        defect_info = {
            "id": defect_row[0] or defect_row[1],
            "severity": defect_row[2],
            "aliases": defect_row[3] or [],
            "description": defect_row[4],
        }

        # The affected versions, keyset-paged by node id (audit finding H3).
        level0_query = f"""
            MATCH (d:Defect)
            WHERE d.id = $defect_id OR d.defect_id = $defect_id
            WITH d
            MATCH (v:Version)-[:VERSION_DEFECT]->(d)
            WHERE id(v) > $after
            WITH DISTINCT v
            RETURN v.project_name AS project_name, v.name AS version,
                   v.package_url AS purl, v.project_group AS project_group,
                   {self._FLAG_COLUMNS.format(v="v")}, id(v) AS id
            ORDER BY id LIMIT $limit
        """
        level0_result: list[Any] = []
        after = -1
        while True:
            page = self.execute_query(
                level0_query, {"defect_id": defect_id, "after": after, "limit": PAGE_ROWS}
            )
            level0_result.extend(page)
            if len(page) < PAGE_ROWS:
                break
            after = list(page[-1])[8]

        frontiers: list[dict[str, Any]] = []
        all_contacts: list[dict[str, Any]] = []
        visited_purls: set[str] = set()
        current_purls: set[str] = set()
        level0_packages: list[dict[str, Any]] = []
        dependant_packages: list[dict[str, Any]] = []
        dependant_reached: list[dict[str, Any]] = []
        hidden_by_scope = 0
        hidden_external = 0
        capped = False

        for row in level0_result:
            purl = row[2]
            pkg: dict[str, Any] = {
                "project_name": row[0] or "",
                "version": row[1] or "",
                "purl": purl or "",
                "project_group": row[3] or "",
                "contacts": [],
                **self._flag_props(row, 4),
            }
            if purl:
                visited_purls.add(purl)
                current_purls.add(purl)
            level0_packages.append(pkg)

        if level0_packages:
            frontiers.append({"level": 0, "packages": level0_packages})

        for level in range(1, max_depth + 1):
            if not current_purls:
                break

            dep_result = self._parents_of_purls(current_purls)

            next_purls: set[str] = set()
            level_packages: list[dict[str, Any]] = []

            for row in dep_result:
                # Node cap checked per row, not per level: one level of a hub
                # package can be far wider than the cap (review finding M3).
                if len(visited_purls) >= MAX_TRANSITIVE_NODES:
                    capped = True
                    break
                purl = row[2]
                if purl and purl not in visited_purls:
                    visited_purls.add(purl)
                    next_purls.add(purl)
                    pkg = {
                        "project_name": row[0] or "",
                        "version": row[1] or "",
                        "purl": purl,
                        "project_group": row[3] or "",
                        **self._flag_props(row, 4),
                    }
                    dependant_reached.append(pkg)
                    if internal_only and not row[8]:
                        hidden_external += 1
                        continue
                    if not in_scope(pkg, version_scope):
                        hidden_by_scope += 1
                        continue
                    level_packages.append(pkg)
                    dependant_packages.append(pkg)

            if level_packages:
                frontiers.append({"level": level, "packages": level_packages})

            current_purls = next_purls

            if len(visited_purls) >= MAX_TRANSITIVE_NODES:
                break

        # The cause: is each affected project's latest release affected, with
        # VEX applied (one batched query; security review 2026-12-30, finding 5).
        # Contacts for every listed package in one batched query (review
        # finding 7: it was one query per package), kept in frontier order.
        listed = [pkg for frontier in frontiers for pkg in frontier["packages"]]
        contacts_by_purl = self._get_contacts_for_purls(
            [pkg["purl"] for pkg in listed if pkg.get("purl")]
        )
        for pkg in listed:
            pkg["contacts"] = contacts_by_purl.get(pkg.get("purl") or "", [])
            all_contacts.extend(pkg["contacts"])

        level0_status = self.latest_defect_statuses(
            {(*project_key(pkg), defect_id) for pkg in level0_packages if pkg["project_name"]}
        )
        for pkg in level0_packages:
            pkg["latest_status"] = level0_status.get((*project_key(pkg), defect_id), STATUS_UNKNOWN)
        # A frontier left over means the walk stopped at max_depth or the node
        # cap: a project's latest release may lie beyond it.
        truncated = bool(current_purls) or capped
        dependant_status = reached_project_statuses(dependant_reached, truncated=truncated)
        for pkg in dependant_packages:
            pkg["latest_status"] = dependant_status.get(project_key(pkg))

        seen_emails: set[str] = set()
        unique_contacts: list[dict[str, Any]] = []
        for c in all_contacts:
            if c["email"] not in seen_emails:
                seen_emails.add(c["email"])
                unique_contacts.append(c)

        total = sum(len(f["packages"]) for f in frontiers)

        return {
            "defect": defect_info,
            "frontiers": frontiers,
            "total_affected": total,
            "contacts": unique_contacts,
            "version_scope": version_scope,
            "hidden_by_scope": hidden_by_scope,
            "hidden_external": hidden_external,
            "truncated": truncated,
        }

    def _get_contacts_for_purls(self, purls: list[str]) -> dict[str, list[dict[str, Any]]]:
        """PointOfContact nodes for many package versions, 500 purls per query.

        The match starts from the (few) contacts rather than looking each
        purl up: ``Version.package_url`` has no index, so one lookup per purl
        scanned every Version. Measured 2026-12-30 on v4.24.1 (21,000
        Versions, 10,501 purls): 14 s before, see the benchmark in
        :meth:`compute_patch_plan` after.
        """
        out: dict[str, list[dict[str, Any]]] = {}
        unique = list(dict.fromkeys(purls))
        for start in range(0, len(unique), 500):
            rows = self.execute_query(
                """
                MATCH (c:PointOfContact)-[:CONTACT_FOR]->(v:Version)
                WHERE v.package_url IN $purls
                RETURN v.package_url AS purl, c.email AS email, c.team AS team,
                       c.slack_channel AS slack_channel
                """,
                {"purls": unique[start : start + 500]},
            )
            for row in rows:
                out.setdefault(row[0], []).append(
                    {"email": row[1] or "", "team": row[2] or "", "slack_channel": row[3] or ""}
                )
        return out

    def _get_contacts_for_purl(self, purl: str) -> list[dict[str, Any]]:
        """Get PointOfContact nodes linked to a package version."""
        result = self.execute_query(
            """
            MATCH (c:PointOfContact)-[:CONTACT_FOR]->(v:Version {package_url: $purl})
            RETURN c.email AS email, c.team AS team, c.slack_channel AS slack_channel
            """,
            {"purl": purl},
        )
        return [
            {"email": row[0] or "", "team": row[1] or "", "slack_channel": row[2] or ""}
            for row in result
        ]

    def compute_blast_radius(
        self,
        purl: str,
        max_depth: int = 10,
        internal_only: bool = False,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> dict[str, Any]:
        """Compute blast radius from a specific package outward through dependants.

        Args:
            purl: The package URL to analyze.
            max_depth: Maximum BFS depth.
            internal_only: If True, list only INTERNAL-labelled dependants.
                The walk crosses external nodes either way.
            version_scope: ``all``, ``latest`` or ``latest_minor``. Every
                version is walked; the scope selects which dependants are
                listed, and each listed dependant carries ``latest_status``
                (``unknown`` when the walk was truncated;
                docs/design/version-scope-filtering.md §4).

        Returns:
            Dict with package info, affected dependants by depth, total count,
            version_scope and hidden_by_scope.

        Each level is read in batches of 2,000 purls and keyset pages of
        5,000 parents (:meth:`_parents_of_purls`; audit finding H4). Measured
        2026-12-30 on v4.24.1, 21,000 Versions: 10,500 direct dependants in
        1.2 s, about 0.19 s per 2,000-purl batch (the ``IN $purls`` filter
        runs over every edge; ``Version.package_url`` has no index); it was
        1.0 s when the level was one query and silently cut at 10,000.

        Benchmark (2026-12-30, FalkorDB v4.24.1, 12,000 Version nodes,
        33,200 edges, root with 800 dependants;
        ``tests/test_version_scope_benchmark.py``): ≈ 155 ms for both
        ``all`` and ``latest`` (152 / 156 ms on v4.18.11). The scope adds no query (flags come back with
        each level), so the walk costs the same; only the listing shrinks.
        """
        frontiers: list[dict[str, Any]] = []
        visited: set[str] = {purl}
        current: set[str] = {purl}
        reached: list[dict[str, Any]] = []
        listed: list[dict[str, Any]] = []
        hidden_by_scope = 0
        hidden_external = 0
        capped = False

        for depth in range(1, max_depth + 1):
            if not current:
                break

            result = self._parents_of_purls(current)

            next_frontier: set[str] = set()
            level_packages: list[dict[str, Any]] = []

            for row in result:
                # Node cap per row (review finding M3), as in compute_patch_plan.
                if len(visited) >= MAX_TRANSITIVE_NODES:
                    capped = True
                    break
                p = row[2]
                if p and p not in visited:
                    visited.add(p)
                    next_frontier.add(p)
                    pkg = {
                        "project_name": row[0] or "",
                        "version": row[1] or "",
                        "purl": p,
                        "project_group": row[3] or "",
                        **self._flag_props(row, 4),
                    }
                    reached.append(pkg)
                    if internal_only and not row[8]:
                        hidden_external += 1
                    elif in_scope(pkg, version_scope):
                        level_packages.append(pkg)
                        listed.append(pkg)
                    else:
                        hidden_by_scope += 1

            if level_packages:
                frontiers.append({"depth": depth, "packages": level_packages})

            current = next_frontier

            if len(visited) >= MAX_TRANSITIVE_NODES:
                break

        truncated = bool(current) or capped
        statuses = reached_project_statuses(reached, truncated=truncated)
        for pkg in listed:
            pkg["latest_status"] = statuses.get(project_key(pkg))

        total = sum(len(f["packages"]) for f in frontiers)

        return {
            "package": purl,
            "frontiers": frontiers,
            "total_affected": total,
            "version_scope": version_scope,
            "hidden_by_scope": hidden_by_scope,
            "hidden_external": hidden_external,
            "truncated": truncated,
        }

    def get_blast_radius(
        self,
        defect_id: str,
        max_depth: int = 50,
        internal_only: bool = False,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> dict[str, Any]:
        """Get blast radius for a vulnerability (defect_id).

        Returns affected versions, affected applications, graph data for
        visualization, and max partition depth.

        Args:
            defect_id: The vulnerability ID (e.g. CVE-2024-xxx).
            max_depth: Maximum traversal depth.
            internal_only: If True, restrict to internal-labeled nodes.
            version_scope: Selects the listed dependants and applications
                (see :meth:`get_vulnerability_dependants`). The directly
                affected versions are always listed: they are the cause.

        Returns:
            Dict with affected_versions, affected_applications,
            graph_nodes, graph_edges, and max_partition.
        """
        vuln = self.get_vulnerability_by_id(defect_id, internal_only=False)
        if not vuln:
            return {
                "affected_versions": [],
                "affected_applications": [],
                "graph_nodes": [],
                "graph_edges": [],
                "max_partition": 0,
            }

        affected_versions = vuln.get("affected_versions", [])
        deps = self.get_vulnerability_dependants(
            defect_id=defect_id,
            max_depth=max_depth,
            internal_only=internal_only,
            version_scope=version_scope,
            vuln=vuln,
        )

        max_partition = max((d.get("partition", 0) for d in deps), default=0)
        affected_apps = [
            {
                "project_name": d["project_name"],
                "version": d["version"],
                "purl": "",
                "id": f"{d['project_name']}:{d['version']}",
                "latest_version": d.get("latest_version"),
                "latest_approximate": d.get("latest_approximate"),
                "latest_status": d.get("latest_status"),
            }
            for d in deps
            if "Application" in d.get("labels", [])
        ]

        graph_nodes: list[dict[str, Any]] = []
        graph_edges: list[dict[str, Any]] = []

        defect_node_id = f"defect:{defect_id}"
        graph_nodes.append(
            {
                "id": defect_node_id,
                "label": defect_id,
                "type": "vulnerability",
            }
        )

        for av in affected_versions:
            nid = f"{av.get('project_name', '')}:{av.get('version', '')}"
            graph_nodes.append(
                {
                    "id": nid,
                    "label": f"{av.get('project_name', '')}:{av.get('version', '')}",
                    "type": "affected",
                    "partition": 0,
                }
            )
            graph_edges.append({"source": defect_node_id, "target": nid, "type": "VERSION_DEFECT"})

        for dep in deps:
            nid = f"{dep['project_name']}:{dep['version']}"
            if not any(n.get("id") == nid for n in graph_nodes):
                dtype = "application" if "Application" in dep.get("labels", []) else "transitive"
                graph_nodes.append(
                    {
                        "id": nid,
                        "label": f"{dep['project_name']}:{dep['version']}",
                        "type": dtype,
                        "partition": dep.get("partition", 0),
                    }
                )

        return {
            "affected_versions": affected_versions,
            "affected_applications": affected_apps,
            "graph_nodes": graph_nodes,
            "graph_edges": graph_edges,
            "max_partition": max_partition,
            "version_scope": version_scope,
        }

    def get_patch_plan(
        self,
        defect_id: str,
        internal_only: bool = False,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> list[dict[str, Any]]:
        """Get patch plan as list for a vulnerability.

        Flattens compute_patch_plan frontiers into a list of items with
        priority, project_name, version_name, purl, is_direct,
        dependant_count, recommended_action.

        Args:
            defect_id: The vulnerability ID.
            internal_only: If True, restrict to internal-labeled nodes.
            version_scope: Passed to :meth:`compute_patch_plan`.

        Returns:
            List of patch plan item dicts.
        """
        result = self.compute_patch_plan(
            defect_id=defect_id,
            max_depth=50,
            internal_only=internal_only,
            version_scope=version_scope,
        )
        frontiers = result.get("frontiers", [])
        items: list[dict[str, Any]] = []
        for f in frontiers:
            level = f.get("level", 0)
            is_direct = level == 0
            priority = "high" if level == 0 else ("medium" if level == 1 else "low")
            for pkg in f.get("packages", []):
                items.append(
                    {
                        "priority": priority,
                        "project_name": pkg.get("project_name", ""),
                        "version_name": pkg.get("version", ""),
                        "purl": pkg.get("purl", ""),
                        "is_direct": is_direct,
                        "dependant_count": 0,
                        "recommended_action": "upgrade",
                        "latest_version": pkg.get("latest_version"),
                        "latest_status": pkg.get("latest_status"),
                    }
                )
        return items

    def get_vex_for_package(self, purl: str) -> list[dict[str, Any]]:
        """Return VEX statements for a package.

        Args:
            purl: The package URL.

        Returns:
            List of VEX statement dicts with linked vulnerability info.
        """
        query = """
            MATCH (v:Version {package_url: $purl})-[:HAS_VEX]->(s:VexStatement)
            OPTIONAL MATCH (s)-[:REFERS_TO]->(d:Defect)
            RETURN s.statement_id AS statement_id,
                   s.status AS status,
                   s.justification AS justification,
                   s.impact_statement AS impact_statement,
                   s.action_statement AS action_statement,
                   s.source_document AS source_document,
                   s.timestamp AS timestamp,
                   COALESCE(d.id, d.defect_id) AS vulnerability_id,
                   d.severity AS vulnerability_severity
            ORDER BY s.timestamp DESC
        """
        result = self.execute_query(query, {"purl": purl})
        statements = []
        for row in result:
            statements.append(
                {
                    "statement_id": row[0],
                    "status": row[1],
                    "justification": row[2],
                    "impact_statement": row[3],
                    "action_statement": row[4],
                    "source_document": row[5],
                    "timestamp": row[6],
                    "vulnerability_id": row[7],
                    "vulnerability_severity": row[8],
                }
            )
        return statements

    def get_vex_coverage(
        self,
        internal_only: bool = False,
    ) -> dict[str, Any]:
        """Return VEX coverage statistics.

        Counts vulnerabilities with and without VEX statements.
        """
        label = f":{self.get_node_label(internal_only)}"

        total_query = f"""
            MATCH (v{label})-[:VERSION_DEFECT]->(d:Defect)
            RETURN count(DISTINCT d) AS total_vulns
        """
        total_result = self.execute_query(total_query, {})
        total_vulns = total_result[0][0] if total_result else 0

        covered_query = f"""
            MATCH (v{label})-[:VERSION_DEFECT]->(d:Defect)
            MATCH (v)-[:HAS_VEX]->(s:VexStatement)-[:REFERS_TO]->(d)
            RETURN count(DISTINCT d) AS covered_vulns
        """
        covered_result = self.execute_query(covered_query, {})
        covered_vulns = covered_result[0][0] if covered_result else 0

        uncovered = total_vulns - covered_vulns
        pct = round((covered_vulns / total_vulns * 100), 1) if total_vulns > 0 else 0.0

        return {
            "total_vulnerabilities": total_vulns,
            "with_vex": covered_vulns,
            "without_vex": uncovered,
            "coverage_percent": pct,
        }

    # Source repository queries

    def get_all_source_repos(
        self,
        internal_only: bool = False,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Return all source repositories with linked package counts.

        Args:
            internal_only: Restrict to INTERNAL-labeled versions.
            limit: Page size for paginated reads (``None`` returns all rows).
            offset: Number of rows to skip (paginated reads).

        Returns:
            List of dicts with url, vcs_type, namespace, name, and
            package_count.
        """
        label = f":{self.get_node_label(internal_only)}"
        page_clause, params = self._page_clause(limit, offset)

        query = f"""
            MATCH (v{label})-[:HAS_SOURCE]->(r:SourceRepository)
            RETURN r.url AS url,
                   r.vcs_type AS vcs_type,
                   r.namespace AS namespace,
                   r.name AS name,
                   count(DISTINCT v) AS package_count
            ORDER BY package_count DESC
            {page_clause}
        """
        result = self.execute_query(query, params)
        repos = []
        for row in result:
            repos.append(
                {
                    "url": row[0],
                    "vcs_type": row[1],
                    "namespace": row[2],
                    "name": row[3],
                    "package_count": row[4],
                }
            )
        return repos

    def count_source_repos(self, internal_only: bool = False) -> int:
        """Count distinct source repositories (same filter as the page query)."""
        label = f":{self.get_node_label(internal_only)}"
        result = self.execute_query(
            f"MATCH (v{label})-[:HAS_SOURCE]->(r:SourceRepository) RETURN count(DISTINCT r) AS n",
            {},
        )
        return int(result[0][0]) if result and result[0] and result[0][0] is not None else 0

    def get_packages_by_source_repo(
        self, repo_url: str, version_scope: str = VERSION_SCOPE_ALL
    ) -> list[dict[str, Any]]:
        """Return the package versions built from a given repository.

        Args:
            repo_url: The canonical source repository URL.
            version_scope: ``all`` (default): every version. ``latest``: only
                each project's latest release; ``latest_minor``: the latest of
                each minor line (maintainer decision 2026-12-30). "Latest" is
                per project over all its versions, wherever they were built,
                so a project whose latest release came from another
                repository has no row here under ``latest``. A version whose
                flags are not computed yet counts as in scope.

        Returns:
            Dicts with project_name, project_group, version, purl,
            sbom_format, and ``is_latest`` / ``is_latest_minor`` (``None``
            until the flags are computed), sorted by project name, group and
            version.

        Raises:
            ValueError: ``version_scope`` is not ``all``, ``latest`` or
                ``latest_minor``.

        The read is keyset-paged by node id at :data:`PAGE_ROWS`, so a
        repository with more versions than the result-set cap is listed in
        full (query-limits design).
        """
        if version_scope not in ALLOWED_VERSION_SCOPES:
            raise ValueError("version_scope must be all, latest or latest_minor")
        query = f"""
            MATCH (v:Version)-[:HAS_SOURCE]->(r:SourceRepository {{url: $repo_url}})
            WHERE id(v) > $after AND {scope_predicate("v")}
            WITH DISTINCT v
            RETURN v.project_name, v.project_group, v.name, v.package_url,
                   v.sbom_format, v.is_latest, v.is_latest_minor, id(v) AS vid
            ORDER BY vid
            LIMIT $page
        """
        rows: list[Any] = []
        after = -1
        while True:
            page = self.execute_query(
                query,
                {
                    "repo_url": repo_url,
                    "version_scope": version_scope,
                    "after": after,
                    "page": PAGE_ROWS,
                },
            )
            rows.extend(page)
            if len(page) < PAGE_ROWS:
                break
            after = page[-1][7]
        packages = [
            {
                "project_name": row[0],
                "project_group": row[1],
                "version": row[2],
                "purl": row[3],
                "sbom_format": row[4],
                "is_latest": row[5],
                "is_latest_minor": row[6],
            }
            for row in rows
        ]
        # Same order as the old single query (project, then version), with the
        # group as a tie-break so same-named projects do not interleave.
        packages.sort(
            key=lambda p: (
                p["project_name"] or "",
                p["project_group"] or "",
                p["version"] or "",
            )
        )
        return packages

    def latest_defect_statuses(
        self, pairs: set[tuple[str, str, str]]
    ) -> dict[tuple[str, str, str], str]:
        """Is each project's latest release affected by the given defect?

        Args:
            pairs: ``(project_group or "", project_name, defect_id)`` triples.

        Returns:
            Triple -> ``vulnerable_in_latest`` (the latest version has the
            defect and its latest VEX statement is not ``not_affected``/
            ``fixed``) or ``patched_in_latest``. Projects without flags are
            absent (callers report ``unknown``). One query per 500 triples.
        """
        statuses: dict[tuple[str, str, str], str] = {}
        ordered = sorted(pairs)
        for start in range(0, len(ordered), 500):
            batch = [{"grp": g, "name": n, "defect": d} for g, n, d in ordered[start : start + 500]]
            rows = self.execute_query(
                """
                UNWIND $pairs AS p
                MATCH (lv:Version {project_name: p.name})
                WHERE coalesce(lv.project_group, '') = p.grp AND lv.is_latest = true
                OPTIONAL MATCH (lv)-[:VERSION_DEFECT]->(d:Defect)
                WHERE d.id = p.defect OR d.defect_id = p.defect
                OPTIONAL MATCH (lv)-[:HAS_VEX]->(s:VexStatement)-[:REFERS_TO]->(d)
                RETURN p.grp, p.name, p.defect, count(d) AS hits,
                       collect({status: s.status, timestamp: s.timestamp}) AS vex
                """,
                {"pairs": batch},
            )
            for row in rows:
                key = (row[0], row[1], row[2])
                vex = self._latest_vex_status(row[4] or [])
                if row[3] and vex not in NOT_EXPOSED_VEX:
                    statuses[key] = STATUS_VULNERABLE_IN_LATEST
                else:
                    statuses[key] = STATUS_PATCHED_IN_LATEST
        return statuses

    def get_vulnerabilities_by_source_repo(
        self,
        repo_url: str,
        internal_only: bool = False,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> list[dict[str, Any]]:
        """Return all vulnerabilities in packages sourced from a repository.

        Args:
            repo_url: The canonical source repository URL.
            internal_only: With ``version_scope``, selects the applications
                that must consume an affected version for it to be listed
                (:func:`~sbom_graph_api.utils.version_scope.consumer_predicate`;
                maintainer decision 2026-12-30). It does not filter the
                repository's packages by their own label.
            version_scope: ``all``, ``latest`` or ``latest_minor``.

        Returns:
            List of dicts with defect_id, severity, description,
            affected_project, affected_version, project_group, the version
            flags, ``vex_status``, ``latest_status`` (is the project's own
            latest release affected), ``consumer_status`` (does a latest
            application release ship this version), ``consuming_apps``,
            ``consuming_apps_min_count``, ``consumers_approximate``,
            ``direct_status``, ``direct_dependants``,
            ``direct_dependants_min_count`` and ``direct_counts_missing``
            (design §9, R3).

        Measured 2026-12-30 on v4.24.1: 500 versions x 21 defects (10,500
        rows) in 0.5 s (``tests/test_query_limits_integration.py``).
        """
        # One row per repository version with its defects collected, keyset-
        # paged by the version's id (audit finding H7: one row per (version,
        # defect) in one query was cut at the result-set cap). Ordered by
        # severity in Python afterwards, as the query used to.
        query = f"""
            MATCH (r:SourceRepository {{url: $repo_url}})
            WITH r
            MATCH (v:Version)-[:HAS_SOURCE]->(r)
            WHERE id(v) > $after AND {consumer_predicate("v")}
            WITH DISTINCT v
            MATCH (v)-[:VERSION_DEFECT]->(d:Defect)
            OPTIONAL MATCH (v)-[:HAS_VEX]->(s:VexStatement)-[:REFERS_TO]->(d)
            WITH v, d, collect({{status: s.status, timestamp: s.timestamp}}) AS vex
            WITH v, collect([COALESCE(d.id, d.defect_id), d.severity,
                             COALESCE(d.description, d.title), vex]) AS defects
            RETURN v.project_name AS affected_project,
                   v.name AS affected_version,
                   v.project_group AS project_group,
                   {self._FLAG_COLUMNS.format(v="v")},
                   {{{consumer_columns("v")}, {direct_columns("v")}}} AS consumers,
                   defects, id(v) AS id
            ORDER BY id LIMIT $limit
        """
        params = {
            "repo_url": repo_url,
            "version_scope": version_scope,
            "internal_only": internal_only,
        }
        vulns = []
        after = -1
        while True:
            page = self.execute_query(query, {**params, "after": after, "limit": PAGE_ROWS})
            for row in page:
                base = dict(row[7]) if isinstance(row[7], dict) else {}
                for defect_id, severity, description, vex in row[8] or []:
                    consumers = dict(base)
                    consumers["vex_status"] = self._latest_vex_status(vex or [])
                    vulns.append(
                        {
                            "defect_id": defect_id,
                            "severity": severity,
                            "description": description,
                            "affected_project": row[0],
                            "affected_version": row[1],
                            "project_group": row[2] or "",
                            **self._flag_props(row, 3),
                            "vex_status": consumers["vex_status"],
                            "consumer_status": consumer_status([consumers]),
                            **consumer_summary([consumers]),
                            "direct_status": direct_status([consumers]),
                            **direct_summary([consumers]),
                        }
                    )
            if len(page) < PAGE_ROWS:
                break
            after = list(page[-1])[9]
        vulns.sort(key=lambda v: _severity_rank(v["severity"]))
        pairs = {
            (v["project_group"], v["affected_project"], v["defect_id"])
            for v in vulns
            if v["affected_project"] and v["defect_id"]
        }
        statuses = self.latest_defect_statuses(pairs) if pairs else {}
        for v in vulns:
            v["latest_status"] = statuses.get(
                (v["project_group"], v["affected_project"], v["defect_id"]), STATUS_UNKNOWN
            )
        return vulns

    #: The repository's versions, keyset-paged by node id (same columns as
    #: the CVE impact queries; ``extra`` is unused).
    _REPO_VERSIONS_QUERY = (
        """
        MATCH (r:SourceRepository {url: $repo_url})
        WITH r
        MATCH (v:Version)-[:HAS_SOURCE]->(r)
        WHERE id(v) > $after
        WITH DISTINCT v
        RETURN """
        + _IMPACT_NODE_COLUMNS.format(n="v")
        + """, null AS extra
        ORDER BY id LIMIT $limit"""
    )

    @staticmethod
    def _per_seed_reach(
        seeds: list[int], dependants_of: dict[int, list[int]], max_depth: int
    ) -> dict[int, int]:
        """Which seeds reach each node within ``max_depth`` hops, as bitmasks.

        Bit ``i`` of ``reach[u]`` is set when ``u`` depends on ``seeds[i]``
        through 1..``max_depth`` DEPENDENCY_VERSION edges. One level-
        synchronous pass for all seeds at once: each level pushes only the
        bits that are new at a node, so the cost is about ``max_depth`` x
        edges word operations rather than one BFS per seed.
        """
        frontier = {seed: 1 << i for i, seed in enumerate(seeds)}
        reach: dict[int, int] = {}
        for _ in range(max_depth):
            pushed: dict[int, int] = {}
            for node, bits in frontier.items():
                for dependant in dependants_of.get(node, ()):
                    pushed[dependant] = pushed.get(dependant, 0) | bits
            frontier = {}
            for node, bits in pushed.items():
                new = bits & ~reach.get(node, 0)
                if new:
                    reach[node] = reach.get(node, 0) | new
                    frontier[node] = new
            if not frontier:
                break
        return reach

    def get_source_repo_impact(
        self,
        repo_url: str,
        max_depth: int = 50,
        internal_only: bool = False,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> dict[str, Any]:
        """Get the impact of a source repository on downstream consumers.

        Returns packages from this repo, their dependants (direct and
        transitive), affected applications, and graph data for visualization.

        One bounded reverse BFS seeded with the repository's versions, with
        every query keyset-paged below the result-set cap and the node and
        edge caps of :meth:`get_cve_impact` (audit finding H5: variable-length
        ``*1..50`` paths and ``count(DISTINCT)`` over them, with rows cut at
        10,000 and statuses taken from the listed rows only). Per-package
        direct and transitive counts come from the same walk
        (:meth:`_per_seed_reach`); a package does not count itself.

        Args:
            repo_url: The canonical source repository URL.
            max_depth: Maximum traversal depth for transitive dependants
                (at most 50).
            internal_only: If True, list only internal-labeled dependants and
                applications. The repository's packages and the paths are
                not filtered: an external repository's packages are the
                cause, and internal consumers reach them through external
                packages (security review 2026-12-30, finding 1).
            version_scope: ``all``, ``latest`` or ``latest_minor``, applied to
                the listed dependants and applications only; the walk visits
                every version, so an old intermediate version still connects
                a latest consumer. The repository's own packages are always
                listed.

        Returns:
            Dict with packages, dependants, affected_applications,
            graph_nodes, graph_edges, and stats. Every dependant and
            application carries ``latest_status`` from the whole walk
            (``unknown`` rather than ``patched_in_latest`` when the walk was
            truncated). ``stats`` has ``truncated``, ``nodes_visited`` and
            ``edges_read``.

        Measured 2026-12-30 on v4.24.1: 10,500 direct dependants of one
        repository version in 0.3 s
        (``tests/test_query_limits_integration.py``).
        """
        label = self.internal_label
        depth_limit = max(1, min(max_depth, 50))

        nodes: dict[int, dict[str, Any]] = {}
        seeds: list[int] = []
        for row in self._impact_pages(self._REPO_VERSIONS_QUERY, {"repo_url": repo_url}):
            nodes[row["id"]] = self._impact_node(row, label)
            seeds.append(row["id"])

        # Reverse BFS from every repository version at once (as get_cve_impact).
        dependants_of: dict[int, list[int]] = {}
        depth: dict[int, int] = dict.fromkeys(seeds, 0)
        truncated = False
        edges = 0
        frontier = sorted(seeds)
        level = 0
        while frontier and not truncated:
            if level >= depth_limit:
                # Cut off only if the next hop would reach something new.
                truncated = any(row["id"] not in depth for row in self._impact_hop(frontier))
                break
            level += 1
            nxt: list[int] = []
            for row in self._impact_hop(frontier):
                nid = row["id"]
                vias = [v for v in row.get("extra") or [] if v != nid]
                if not vias:
                    continue
                edges += len(vias)
                if edges > self.MAX_IMPACT_EDGES:
                    truncated = True
                    break
                for via in vias:
                    dependants_of.setdefault(via, []).append(nid)
                if nid in depth:
                    continue
                if len(depth) >= self.MAX_IMPACT_NODES:
                    truncated = True
                    break
                depth[nid] = level
                nodes.setdefault(nid, self._impact_node(row, label))
                nxt.append(nid)
            frontier = nxt

        reach = self._per_seed_reach(seeds, dependants_of, depth_limit)
        seed_bit = {seed: 1 << i for i, seed in enumerate(seeds)}
        totals = [0] * len(seeds)
        reached: list[int] = []
        for nid, bits in reach.items():
            bits &= ~seed_bit.get(nid, 0)  # a package is not its own dependant
            if not bits:
                continue
            reached.append(nid)
            while bits:
                low = bits & -bits
                totals[low.bit_length() - 1] += 1
                bits ^= low

        packages = []
        for i, seed in enumerate(seeds):
            node = nodes[seed]
            direct = len({u for u in dependants_of.get(seed, ()) if u != seed})
            packages.append(
                {
                    "project_name": node["project_name"],
                    "version": node["version"],
                    "purl": node["purl"] or None,
                    "direct_dependants": direct,
                    "transitive_dependants": totals[i] - direct,
                    "_total": totals[i],
                }
            )
        packages.sort(key=lambda p: (-p["_total"], p["project_name"], p["version"]))
        for pkg in packages:
            del pkg["_total"]

        statuses = reached_project_statuses([nodes[n] for n in reached], truncated=truncated)
        dependants: list[dict[str, Any]] = []
        affected_apps: list[dict[str, Any]] = []
        seen_dep: set[tuple[Any, ...]] = set()
        seen_app: set[tuple[Any, ...]] = set()
        for nid in reached:
            node = nodes[nid]
            if internal_only and not node["is_internal"]:
                continue
            if not in_scope(node, version_scope):
                continue
            flags = flag_fields(node)
            status = statuses.get(project_key(node), STATUS_UNKNOWN)
            node_type = "Application" if node["is_application"] else "Version"
            key = (node["project_group"], node["project_name"], node["version"], node_type)
            if key not in seen_dep:
                seen_dep.add(key)
                dependants.append(
                    {
                        "project_name": node["project_name"],
                        "version": node["version"],
                        "node_type": node_type,
                        "project_group": node["project_group"],
                        **flags,
                        "latest_status": status,
                    }
                )
            if node["is_application"] and key not in seen_app:
                seen_app.add(key)
                affected_apps.append(
                    {
                        "project_name": node["project_name"],
                        "version": node["version"],
                        "project_group": node["project_group"],
                        **flags,
                        "latest_status": status,
                    }
                )
        dependants.sort(key=lambda r: (r["project_name"], r["version"]))
        affected_apps.sort(key=lambda r: (r["project_name"], r["version"]))

        # Build graph_nodes and graph_edges for visualization
        node_ids: set[str] = set()
        graph_nodes: list[dict[str, Any]] = []
        graph_edges: list[dict[str, Any]] = []

        # Add source repo as root node
        repo_node_id = "repo:" + repo_url
        node_ids.add(repo_node_id)
        graph_nodes.append(
            {
                "id": repo_node_id,
                "label": "Source Repo",
                "type": "source_repo",
            }
        )

        # Add package nodes and edges from repo to packages
        for pkg in packages:
            nid = f"{pkg['project_name']}:{pkg['version']}"
            if nid not in node_ids:
                node_ids.add(nid)
                graph_nodes.append(
                    {
                        "id": nid,
                        "label": f"{pkg['project_name']}@{pkg['version']}",
                        "type": "package",
                    }
                )
            graph_edges.append({"source": repo_node_id, "target": nid, "type": "HAS_SOURCE"})

        # Add dependant nodes and edges (limit to avoid huge graphs)
        seen_edges: set[tuple[str, str]] = set()
        for dep in dependants[:200]:  # Cap for visualization
            nid = f"{dep['project_name']}:{dep['version']}"
            if nid not in node_ids:
                node_ids.add(nid)
                dtype = "application" if dep["node_type"] == "Application" else "dependant"
                graph_nodes.append(
                    {
                        "id": nid,
                        "label": f"{dep['project_name']}@{dep['version']}",
                        "type": dtype,
                    }
                )

        # Edges: dependant -> package (dependency direction), direct only,
        # from the walk (at most 300, as before).
        added = 0
        for seed in seeds:
            tnid = f"{nodes[seed]['project_name']}:{nodes[seed]['version']}"
            for dep_id in dependants_of.get(seed, ()):
                if added >= 300:
                    break
                dep = nodes.get(dep_id)
                if dep is None:
                    continue
                snid = f"{dep['project_name']}:{dep['version']}"
                if (snid, tnid) not in seen_edges and snid in node_ids and tnid in node_ids:
                    seen_edges.add((snid, tnid))
                    graph_edges.append({"source": snid, "target": tnid, "type": "DEPENDS_ON"})
                    added += 1

        return {
            "packages": packages,
            "dependants": dependants,
            "affected_applications": affected_apps,
            "graph_nodes": graph_nodes,
            "graph_edges": graph_edges,
            "stats": {
                "packages_from_repo": len(packages),
                "total_downstream_consumers": len(dependants),
                "affected_applications": len(affected_apps),
                "version_scope": version_scope,
                "truncated": truncated,
                "nodes_visited": len(depth),
                "edges_read": edges,
            },
        }

    def get_vulnerabilities_with_vex(
        self,
        internal_only: bool = False,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Return all vulnerabilities with their latest VEX status.

        Each vulnerability includes its latest VEX status (if any).
        """
        label = f":{self.get_node_label(internal_only)}"
        page_clause, page_params = self._page_clause(limit, offset)

        query = f"""
            MATCH (v{label})-[:VERSION_DEFECT]->(d:Defect)
            OPTIONAL MATCH (v)-[:HAS_VEX]->(s:VexStatement)-[:REFERS_TO]->(d)
            WITH d, collect(DISTINCT s) AS statements,
                 collect(DISTINCT {{
                     project_name: v.project_name,
                     version: v.name,
                     project_group: v.project_group
                 }}) AS affected
            RETURN COALESCE(d.id, d.defect_id) AS defect_id,
                   d.severity AS severity,
                   d.description AS description,
                   CASE WHEN size(statements) > 0
                        THEN head(statements).status
                        ELSE null END AS vex_status,
                   size(statements) AS vex_count,
                   affected
            ORDER BY
                CASE severity
                    WHEN 'CRITICAL' THEN 1 WHEN 'critical' THEN 1
                    WHEN 'HIGH' THEN 2 WHEN 'high' THEN 2
                    WHEN 'MEDIUM' THEN 3 WHEN 'medium' THEN 3
                    WHEN 'LOW' THEN 4 WHEN 'low' THEN 4
                    ELSE 5
                END
            {page_clause}
        """
        result = self.execute_query(query, page_params)
        vulns = []
        for row in result:
            vulns.append(
                {
                    "defect_id": row[0],
                    "severity": row[1],
                    "description": row[2],
                    "vex_status": row[3],
                    "vex_count": row[4],
                    "affected_versions": row[5] or [],
                }
            )
        return vulns

    def count_vulnerabilities_with_vex(self, internal_only: bool = False) -> int:
        """Return total count of distinct defects reachable from versions."""
        label = f":{self.get_node_label(internal_only)}"
        query = f"""
            MATCH (v{label})-[:VERSION_DEFECT]->(d:Defect)
            RETURN COUNT(DISTINCT d) AS total
        """
        result = self.execute_query(query, {})
        return int(result[0][0]) if result else 0

    # Trust Score methods

    def get_trust_score_for_purl(self, purl: str) -> dict[str, Any] | None:
        """Return the full trust score breakdown for a single package.

        Args:
            purl: Package URL.

        Returns:
            Dict with all trust score fields, or None if no score exists.
        """
        query = """
            MATCH (t:TrustScore {purl: $purl})
            RETURN t.purl AS purl,
                   t.direct_score AS direct_score,
                   t.effective_score AS effective_score,
                   t.inherited_score AS inherited_score,
                   t.min_path_score AS min_path_score,
                   t.confidence AS confidence,
                   t.dep_count AS dep_count,
                   t.security_practices_score AS security_practices_score,
                   t.vulnerability_profile_score AS vulnerability_profile_score,
                   t.maintenance_health_score AS maintenance_health_score,
                   t.supply_chain_hygiene_score AS supply_chain_hygiene_score,
                   t.sources_used AS sources_used,
                   t.scored_at AS scored_at
        """
        result = self.execute_query(query, {"purl": purl})
        if not result:
            return None
        row = result[0]
        return {
            "purl": row[0],
            "direct_score": row[1],
            "effective_score": row[2],
            "inherited_score": row[3],
            "min_path_score": row[4],
            "confidence": row[5],
            "dep_count": row[6],
            "security_practices_score": row[7],
            "vulnerability_profile_score": row[8],
            "maintenance_health_score": row[9],
            "supply_chain_hygiene_score": row[10],
            "sources_used": row[11],
            "scored_at": row[12],
        }

    def get_trust_score_risk_path(self, purl: str, limit: int = 10) -> list[dict[str, Any]]:
        """Return the dependency risk path from a package, sorted by score impact.

        Uses BFS to traverse DEPENDENCY_VERSION edges downward, collecting
        trust scores for each dependency.

        Args:
            purl: Starting package URL.
            limit: Maximum dependencies to return.

        Returns:
            List of dicts with purl, direct_score, effective_score, depth.
        """
        query = """
            MATCH path = (v:Version {package_url: $purl})-[:DEPENDENCY_VERSION*1..5]->(dep:Version)
            WHERE dep.package_url IS NOT NULL
            WITH dep, length(path) AS depth
            OPTIONAL MATCH (dep)-[:HAS_TRUST_SCORE]->(t:TrustScore)
            RETURN DISTINCT dep.package_url AS purl,
                   t.direct_score AS direct_score,
                   t.effective_score AS effective_score,
                   t.min_path_score AS min_path_score,
                   depth
            ORDER BY t.direct_score ASC
            LIMIT $limit
        """
        result = self.execute_query(query, {"purl": purl, "limit": limit})
        paths = []
        for row in result:
            paths.append(
                {
                    "purl": row[0],
                    "direct_score": row[1],
                    "effective_score": row[2],
                    "min_path_score": row[3],
                    "depth": row[4],
                }
            )
        return paths

    def get_application_supply_chain_risk(self, purl: str) -> dict[str, Any]:
        """Return aggregate supply-chain risk for an application package.

        Args:
            purl: Application package URL.

        Returns:
            Dict with effective_score, min_path_score, dep_count,
            risk_distribution, and weakest_links.
        """
        score = self.get_trust_score_for_purl(purl)
        if not score:
            return {"purl": purl, "error": "No trust score found"}

        weakest = self.get_trust_score_risk_path(purl, limit=5)

        return {
            "purl": purl,
            "effective_score": score.get("effective_score"),
            "direct_score": score.get("direct_score"),
            "inherited_score": score.get("inherited_score"),
            "min_path_score": score.get("min_path_score"),
            "dep_count": score.get("dep_count"),
            "confidence": score.get("confidence"),
            "weakest_links": weakest,
        }

    def get_trust_score_distribution(self) -> dict[str, int]:
        """Return a histogram of effective trust scores across all packages.

        Returns:
            Dict mapping score bucket labels to counts.
        """
        query = """
            MATCH (t:TrustScore)
            WHERE t.effective_score IS NOT NULL
            RETURN
                CASE
                    WHEN t.effective_score >= 9 THEN 'excellent'
                    WHEN t.effective_score >= 7 THEN 'good'
                    WHEN t.effective_score >= 5 THEN 'moderate'
                    WHEN t.effective_score >= 3 THEN 'poor'
                    ELSE 'critical'
                END AS bucket,
                count(t) AS count
            ORDER BY
                CASE bucket
                    WHEN 'critical' THEN 1
                    WHEN 'poor' THEN 2
                    WHEN 'moderate' THEN 3
                    WHEN 'good' THEN 4
                    WHEN 'excellent' THEN 5
                END
        """
        result = self.execute_query(query, {})
        distribution = {}
        for row in result:
            distribution[row[0]] = row[1]
        return distribution

    def get_most_depended_packages(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return packages with the most dependants (highest fan-in).

        Args:
            limit: Maximum packages to return.

        Returns:
            List of dicts with purl and fan_in (number of dependants).
        """
        query = """
            MATCH (v:Version)<-[:DEPENDENCY_VERSION]-(d:Version)
            WHERE v.package_url IS NOT NULL
            WITH v.package_url AS purl, count(DISTINCT d) AS fan_in
            RETURN purl, fan_in ORDER BY fan_in DESC LIMIT $limit
        """
        result = self.execute_query(query, {"limit": limit})
        return [{"purl": row[0] or "", "fan_in": row[1] or 0} for row in result]

    def get_remediation_priorities(
        self,
        limit: int = 20,
        internal_only: bool = False,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> list[dict[str, Any]]:
        """Return packages ranked by remediation priority.

        Packages with the lowest effective_score that are depended on by the
        most other packages are the highest priority for remediation.

        Args:
            limit: Maximum packages to return.
            internal_only: Count only internal dependants.
            version_scope: Count only dependants in scope (``latest``: each
                project's latest release). Applied in the query. With
                ``all`` and ``internal_only=False`` the ranking is the original
                one; otherwise packages with no dependant in scope are dropped,
                so the list shows what the latest internal releases still use.

        Returns:
            List of dicts with purl, effective_score, direct_score,
            min_path_score, confidence and dependents_count.
        """
        parent_label = self.get_node_label(internal_only)
        query = f"""
            MATCH (t:TrustScore)
            WHERE t.effective_score IS NOT NULL
            OPTIONAL MATCH (parent:{parent_label})-[:DEPENDENCY_VERSION]->(v:Version {{package_url: t.purl}})
            WHERE {scope_predicate("parent")}
            WITH t, count(DISTINCT parent) AS dependents_count
            WHERE ($version_scope = 'all' AND NOT $internal_only) OR dependents_count > 0
            RETURN t.purl AS purl,
                   t.effective_score AS effective_score,
                   t.direct_score AS direct_score,
                   t.min_path_score AS min_path_score,
                   t.confidence AS confidence,
                   dependents_count
            ORDER BY t.effective_score ASC, dependents_count DESC
            LIMIT $limit
        """
        result = self.execute_query(
            query,
            {"limit": limit, "version_scope": version_scope, "internal_only": internal_only},
        )
        priorities = []
        for row in result:
            priorities.append(
                {
                    "purl": row[0],
                    "effective_score": row[1],
                    "direct_score": row[2],
                    "min_path_score": row[3],
                    "confidence": row[4],
                    "dependents_count": row[5],
                }
            )
        return priorities

    def get_trust_score_gaps(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return packages with low confidence, sorted by dependency frequency.

        These are packages where more data sources are needed to improve
        scoring accuracy.

        Args:
            limit: Maximum packages to return.

        Returns:
            List of dicts with purl, project_name, version, confidence,
            sources_used, direct_score, dependents_count.
        """
        query = """
            MATCH (t:TrustScore)
            WHERE t.confidence < 0.75
            OPTIONAL MATCH (v:Version {package_url: t.purl})
            OPTIONAL MATCH (parent:Version)-[:DEPENDENCY_VERSION]->
                (v2:Version {package_url: t.purl})
            WITH t,
                 head(collect(DISTINCT v.project_name)) AS project_name,
                 head(collect(DISTINCT v.name)) AS version,
                 count(DISTINCT parent) AS dependents_count
            RETURN t.purl AS purl,
                   project_name,
                   version,
                   t.confidence AS confidence,
                   t.sources_used AS sources_used,
                   t.direct_score AS direct_score,
                   dependents_count
            ORDER BY dependents_count DESC, t.confidence ASC
            LIMIT $limit
        """
        result = self.execute_query(query, {"limit": limit})
        gaps = []
        for row in result:
            project_name = row[1]
            version = row[2]
            if isinstance(project_name, list):
                project_name = project_name[0] if project_name else None
            if isinstance(version, list):
                version = version[0] if version else None
            gaps.append(
                {
                    "purl": row[0],
                    "project_name": project_name,
                    "version": version,
                    "confidence": row[3],
                    "sources_used": row[4],
                    "direct_score": row[5],
                    "dependents_count": row[6],
                }
            )
        return gaps

    def get_all_trust_scores_for_report(
        self,
        internal_only: bool = False,
        min_score: float = 0.0,
        sort_by: str = "effective_score",
        limit: int | None = None,
        offset: int = 0,
        name: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return all packages with trust scores for report listing.

        Args:
            internal_only: If True, restrict to INTERNAL-labeled versions.
            min_score: Minimum effective_score (or direct_score) filter.
            sort_by: Sort key - "effective_score" or "direct_score".
            limit: Maximum rows to return (None = all).
            offset: Row offset for pagination.
            name: Optional case-insensitive project_name substring filter.

        Returns:
            List of dicts with purl, project_name, direct_score, effective_score,
            confidence, sources_used.
        """
        label_filter = f":{self.internal_label}" if internal_only else ""
        sort_field = "effective_score" if sort_by == "effective_score" else "direct_score"
        page_clause, page_params = self._page_clause(limit, offset)
        params: dict[str, Any] = {"min_score": min_score, **page_params}
        name_pred = self._name_predicate("v", name, params)
        name_clause = f"AND {name_pred}" if name_pred else ""
        query = f"""
            MATCH (v:Version{label_filter})-[:HAS_TRUST_SCORE]->(t:TrustScore)
            WHERE t.{sort_field} IS NOT NULL AND t.{sort_field} >= $min_score {name_clause}
            RETURN t.purl AS purl,
                   v.project_name AS project_name,
                   v.name AS version,
                   t.direct_score AS direct_score,
                   t.effective_score AS effective_score,
                   t.confidence AS confidence,
                   t.sources_used AS sources_used
            ORDER BY t.{sort_field} ASC
            {page_clause}
        """
        result = self.execute_query(query, params)
        return [
            {
                "purl": row[0],
                "project_name": row[1],
                "version": row[2],
                "direct_score": row[3],
                "effective_score": row[4],
                "confidence": row[5],
                "sources_used": row[6] or [],
            }
            for row in result
        ]

    def count_all_trust_scores_for_report(
        self,
        internal_only: bool = False,
        min_score: float = 0.0,
        sort_by: str = "effective_score",
        name: str | None = None,
    ) -> int:
        """Return total count of packages with trust scores matching the filter."""
        label_filter = f":{self.internal_label}" if internal_only else ""
        sort_field = "effective_score" if sort_by == "effective_score" else "direct_score"
        params: dict[str, Any] = {"min_score": min_score}
        name_pred = self._name_predicate("v", name, params)
        name_clause = f"AND {name_pred}" if name_pred else ""
        query = f"""
            MATCH (v:Version{label_filter})-[:HAS_TRUST_SCORE]->(t:TrustScore)
            WHERE t.{sort_field} IS NOT NULL AND t.{sort_field} >= $min_score {name_clause}
            RETURN COUNT(DISTINCT t) AS total
        """
        result = self.execute_query(query, params)
        return int(result[0][0]) if result else 0

    def get_trust_scores_summary(
        self,
        internal_only: bool = False,
        min_score: float = 0.0,
        sort_by: str = "effective_score",
        name: str | None = None,
    ) -> dict[str, Any]:
        """Return aggregate stats for trust scores report (FULL SET, no pagination).

        Honors the same internal_only / min_score / name filter as the paginated
        query. Returns total, avg_direct, avg_effective, low/medium/high counts.
        """
        label_filter = f":{self.internal_label}" if internal_only else ""
        sort_field = "effective_score" if sort_by == "effective_score" else "direct_score"
        params: dict[str, Any] = {"min_score": min_score}
        name_pred = self._name_predicate("v", name, params)
        name_clause = f"AND {name_pred}" if name_pred else ""
        query = f"""
            MATCH (v:Version{label_filter})-[:HAS_TRUST_SCORE]->(t:TrustScore)
            WHERE t.{sort_field} IS NOT NULL AND t.{sort_field} >= $min_score {name_clause}
            RETURN
                count(t) AS total,
                avg(t.direct_score) AS avg_direct,
                avg(t.effective_score) AS avg_effective,
                sum(CASE WHEN t.effective_score < 4 THEN 1 ELSE 0 END) AS low,
                sum(CASE WHEN t.effective_score >= 4 AND t.effective_score < 7 THEN 1 ELSE 0 END) AS medium,
                sum(CASE WHEN t.effective_score >= 7 THEN 1 ELSE 0 END) AS high
        """
        result = self.execute_query(query, params)
        if not result:
            return {
                "total": 0,
                "avg_direct": None,
                "avg_effective": None,
                "low": 0,
                "medium": 0,
                "high": 0,
            }
        row = result[0]
        return {
            "total": int(row[0]) if row[0] is not None else 0,
            "avg_direct": float(row[1]) if row[1] is not None else None,
            "avg_effective": float(row[2]) if row[2] is not None else None,
            "low": int(row[3]) if row[3] is not None else 0,
            "medium": int(row[4]) if row[4] is not None else 0,
            "high": int(row[5]) if row[5] is not None else 0,
        }

    def get_trust_scores_heatmap(
        self,
        internal_only: bool = False,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Return trust scores with category breakdowns for heatmap visualization.

        Args:
            internal_only: If True, restrict to INTERNAL-labeled versions.
            limit: Maximum packages to return.

        Returns:
            List of dicts with purl, project_name, version, effective_score,
            security_practices_score, vulnerability_profile_score,
            maintenance_health_score, supply_chain_hygiene_score.
        """
        label_filter = f":{self.internal_label}" if internal_only else ""
        query = f"""
            MATCH (v:Version{label_filter})-[:HAS_TRUST_SCORE]->(t:TrustScore)
            WHERE t.effective_score IS NOT NULL
            RETURN t.purl AS purl,
                   v.project_name AS project_name,
                   v.name AS version,
                   t.effective_score AS effective_score,
                   t.security_practices_score AS security_practices_score,
                   t.vulnerability_profile_score AS vulnerability_profile_score,
                   t.maintenance_health_score AS maintenance_health_score,
                   t.supply_chain_hygiene_score AS supply_chain_hygiene_score
            ORDER BY t.effective_score ASC
            LIMIT $limit
        """
        result = self.execute_query(query, {"limit": limit})
        return [
            {
                "purl": row[0],
                "project_name": row[1],
                "version": row[2],
                "effective_score": row[3],
                "security_practices_score": row[4],
                "vulnerability_profile_score": row[5],
                "maintenance_health_score": row[6],
                "supply_chain_hygiene_score": row[7],
            }
            for row in result
        ]

    def get_application_risk_dashboard(
        self,
        internal_only: bool = False,
        limit: int = 100,
        version_scope: str = VERSION_SCOPE_ALL,
    ) -> list[dict[str, Any]]:
        """Return applications with aggregate supply-chain risk for dashboard.

        Args:
            internal_only: If True, restrict to INTERNAL-labeled applications.
            limit: Maximum applications to return.
            version_scope: Applied to the application version before the
                limit (design §9, R2).

        Returns:
            List of dicts with purl, project_name, version, effective_score,
            direct_dep_count, transitive_dep_count (from dep_count).
        """
        label_filter = f":{self.internal_label}" if internal_only else ""
        query = f"""
            MATCH (app:Application{label_filter})
            WHERE {scope_predicate("app")}
            OPTIONAL MATCH (app)-[:HAS_TRUST_SCORE]->(t:TrustScore)
            OPTIONAL MATCH (app)-[:DEPENDENCY_VERSION]->(direct:Version)
            WITH app, t,
                 t.effective_score AS effective_score,
                 t.dep_count AS dep_count,
                 t.purl AS t_purl,
                 count(DISTINCT direct) AS direct_count
            WHERE app.package_url IS NOT NULL OR t_purl IS NOT NULL
            RETURN coalesce(t_purl, app.package_url) AS purl,
                   app.project_name AS project_name,
                   app.name AS version,
                   effective_score,
                   direct_count AS direct_dep_count,
                   coalesce(dep_count, direct_count) AS transitive_dep_count
            ORDER BY coalesce(effective_score, 10) ASC
            LIMIT $limit
        """
        result = self.execute_query(query, {"limit": limit, "version_scope": version_scope})
        return [
            {
                "purl": row[0],
                "project_name": row[1],
                "version": row[2],
                "effective_score": row[3],
                "direct_dep_count": row[4] or 0,
                "transitive_dep_count": row[5] or row[4] or 0,
            }
            for row in result
        ]

    def get_risk_outliers(
        self,
        min_dependents: int = 3,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Return packages with low effective_score and high fan-in (risk outliers).

        Packages with effective_score < 4 that are dependencies of >= min_dependents
        applications/packages.

        Args:
            min_dependents: Minimum number of dependants (default 3).
            limit: Maximum packages to return.

        Returns:
            List of dicts with purl, project_name, version, effective_score,
            dependents_count.
        """
        query = """
            MATCH (t:TrustScore)
            WHERE t.effective_score IS NOT NULL AND t.effective_score < 4
            OPTIONAL MATCH (parent:Version)-[:DEPENDENCY_VERSION]->(v:Version)
            WHERE v.package_url = t.purl
            WITH t, count(DISTINCT parent) AS dependents_count
            WHERE dependents_count >= $min_dependents
            OPTIONAL MATCH (v2:Version {package_url: t.purl})
            WITH t, dependents_count,
                 head(collect(DISTINCT v2.project_name)) AS project_name,
                 head(collect(DISTINCT v2.name)) AS version
            RETURN t.purl AS purl,
                   project_name,
                   version,
                   t.effective_score AS effective_score,
                   dependents_count
            ORDER BY t.effective_score ASC, dependents_count DESC
            LIMIT $limit
        """
        result = self.execute_query(query, {"min_dependents": min_dependents, "limit": limit})
        return [
            {
                "purl": row[0],
                "project_name": row[1] or "",
                "version": row[2] or "",
                "effective_score": row[3],
                "dependents_count": row[4],
            }
            for row in result
        ]

    def get_sbom_inventory(
        self,
        search: str | None = None,
        tool: str | None = None,
        sbom_format: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return all SBOMRecord nodes with metadata and linked version count.

        Args:
            search: Optional substring filter for record_id, tool_name, format.
            tool: Optional exact match for tool_name.
            sbom_format: Optional format filter (CycloneDX or SPDX).
            date_from: Optional start date (YYYY-MM-DD) for ingested_at.
            date_to: Optional end date (YYYY-MM-DD) for ingested_at.

        Returns:
            List of dicts with record_id, format, ingested_at, source,
            optional tool fields, and version_count.
        """
        search_val = (search or "").strip()
        tool_val = (tool or "").strip()
        format_val = (sbom_format or "").strip()
        date_from_val = (date_from or "").strip()
        date_to_val = (date_to or "").strip()

        params: dict[str, Any] = {
            "search": search_val,
            "tool": tool_val,
            "format_filter": format_val,
            "date_from": date_from_val + "T00:00:00Z" if date_from_val else "",
            "date_to": date_to_val + "T23:59:59Z" if date_to_val else "",
        }

        query = """
            MATCH (s:SBOMRecord)
            WHERE ($search = "" OR coalesce(s.record_id, "") CONTAINS $search
                   OR coalesce(s.tool_name, "") CONTAINS $search
                   OR toLower(toString(coalesce(s.format, ""))) CONTAINS toLower($search))
              AND ($tool = "" OR s.tool_name = $tool)
              AND ($format_filter = "" OR toLower(toString(s.format)) = toLower($format_filter))
              AND ($date_from = "" OR s.ingested_at >= $date_from)
              AND ($date_to = "" OR s.ingested_at <= $date_to)
            OPTIONAL MATCH (v:Version)-[:PRODUCED_BY_SBOM]->(s)
            WITH s, count(v) AS version_count
            RETURN s.record_id AS record_id,
                    s.format AS format,
                    s.ingested_at AS ingested_at,
                    s.source AS source,
                    s.tool_name AS tool_name,
                    s.tool_version AS tool_version,
                    s.serial_number AS serial_number,
                    s.document_hash AS document_hash,
                    version_count
        """
        result = self.execute_query(query, params)
        return [
            {
                "record_id": row[0],
                "format": row[1],
                "ingested_at": row[2],
                "source": row[3],
                "tool_name": row[4],
                "tool_version": row[5],
                "serial_number": row[6],
                "document_hash": row[7],
                "version_count": row[8] or 0,
            }
            for row in result
        ]

    def _sbom_inventory_params(
        self,
        search: str | None,
        tool: str | None,
        sbom_format: str | None,
        date_from: str | None,
        date_to: str | None,
    ) -> dict[str, Any]:
        """Build shared query params for SBOM inventory queries."""
        search_val = (search or "").strip()
        tool_val = (tool or "").strip()
        format_val = (sbom_format or "").strip()
        date_from_val = (date_from or "").strip()
        date_to_val = (date_to or "").strip()
        return {
            "search": search_val,
            "tool": tool_val,
            "format_filter": format_val,
            "date_from": date_from_val + "T00:00:00Z" if date_from_val else "",
            "date_to": date_to_val + "T23:59:59Z" if date_to_val else "",
        }

    def get_sbom_inventory_paged(
        self,
        search: str | None = None,
        tool: str | None = None,
        sbom_format: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        offset: int = 0,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """Paged version of get_sbom_inventory (PERF-001/SEC-003)."""
        params = self._sbom_inventory_params(search, tool, sbom_format, date_from, date_to)
        page_clause, page_params = self._page_clause(limit, offset)
        params.update(page_params)
        query = f"""
            MATCH (s:SBOMRecord)
            WHERE ($search = "" OR coalesce(s.record_id, "") CONTAINS $search
                   OR coalesce(s.tool_name, "") CONTAINS $search
                   OR toLower(toString(coalesce(s.format, ""))) CONTAINS toLower($search))
              AND ($tool = "" OR s.tool_name = $tool)
              AND ($format_filter = "" OR toLower(toString(s.format)) = toLower($format_filter))
              AND ($date_from = "" OR s.ingested_at >= $date_from)
              AND ($date_to = "" OR s.ingested_at <= $date_to)
            OPTIONAL MATCH (v:Version)-[:PRODUCED_BY_SBOM]->(s)
            WITH s, count(v) AS version_count
            RETURN s.record_id AS record_id,
                    s.format AS format,
                    s.ingested_at AS ingested_at,
                    s.source AS source,
                    s.tool_name AS tool_name,
                    s.tool_version AS tool_version,
                    s.serial_number AS serial_number,
                    s.document_hash AS document_hash,
                    version_count
            ORDER BY s.ingested_at DESC
            {page_clause}
        """
        result = self.execute_query(query, params)
        return [
            {
                "record_id": row[0],
                "format": row[1],
                "ingested_at": row[2],
                "source": row[3],
                "tool_name": row[4],
                "tool_version": row[5],
                "serial_number": row[6],
                "document_hash": row[7],
                "version_count": row[8] or 0,
            }
            for row in result
        ]

    def count_sbom_inventory(
        self,
        search: str | None = None,
        tool: str | None = None,
        sbom_format: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
    ) -> int:
        """Count SBOMRecord nodes matching filters (backs pagination, PERF-001)."""
        params = self._sbom_inventory_params(search, tool, sbom_format, date_from, date_to)
        query = """
            MATCH (s:SBOMRecord)
            WHERE ($search = "" OR coalesce(s.record_id, "") CONTAINS $search
                   OR coalesce(s.tool_name, "") CONTAINS $search
                   OR toLower(toString(coalesce(s.format, ""))) CONTAINS toLower($search))
              AND ($tool = "" OR s.tool_name = $tool)
              AND ($format_filter = "" OR toLower(toString(s.format)) = toLower($format_filter))
              AND ($date_from = "" OR s.ingested_at >= $date_from)
              AND ($date_to = "" OR s.ingested_at <= $date_to)
            RETURN COUNT(s) AS total
        """
        result = self.execute_query(query, params)
        return int(result[0][0]) if result else 0

    def get_sbom_inventory_tools(
        self,
        search: str | None = None,
        tool: str | None = None,
        sbom_format: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
    ) -> list[str]:
        """Return distinct tool names for the SBOM inventory filter UI."""
        params = self._sbom_inventory_params(search, tool, sbom_format, date_from, date_to)
        query = """
            MATCH (s:SBOMRecord)
            WHERE ($search = "" OR coalesce(s.record_id, "") CONTAINS $search
                   OR coalesce(s.tool_name, "") CONTAINS $search
                   OR toLower(toString(coalesce(s.format, ""))) CONTAINS toLower($search))
              AND ($tool = "" OR s.tool_name = $tool)
              AND ($format_filter = "" OR toLower(toString(s.format)) = toLower($format_filter))
              AND ($date_from = "" OR s.ingested_at >= $date_from)
              AND ($date_to = "" OR s.ingested_at <= $date_to)
            WITH s.tool_name AS tn WHERE tn IS NOT NULL
            RETURN DISTINCT tn ORDER BY tn
        """
        result = self.execute_query(query, params)
        return [row[0] for row in result if row[0]]

    def get_sbom_inventory_summary(
        self,
        search: str | None = None,
        tool: str | None = None,
        sbom_format: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
    ) -> dict[str, Any]:
        """Return aggregate stats for SBOM inventory report (FULL SET, no pagination).

        Returns total, by_format dict, by_source dict — honoring the same filters
        as the paged query.
        """
        params = self._sbom_inventory_params(search, tool, sbom_format, date_from, date_to)
        query = """
            MATCH (s:SBOMRecord)
            WHERE ($search = "" OR coalesce(s.record_id, "") CONTAINS $search
                   OR coalesce(s.tool_name, "") CONTAINS $search
                   OR toLower(toString(coalesce(s.format, ""))) CONTAINS toLower($search))
              AND ($tool = "" OR s.tool_name = $tool)
              AND ($format_filter = "" OR toLower(toString(s.format)) = toLower($format_filter))
              AND ($date_from = "" OR s.ingested_at >= $date_from)
              AND ($date_to = "" OR s.ingested_at <= $date_to)
            RETURN
                coalesce(toString(s.format), "Unknown") AS fmt,
                coalesce(s.source, "Unknown") AS src,
                count(s) AS cnt
        """
        result = self.execute_query(query, params)
        total = 0
        by_format: dict[str, int] = {}
        by_source: dict[str, int] = {}
        for row in result:
            fmt = str(row[0]) if row[0] is not None else "Unknown"
            src = str(row[1]) if row[1] is not None else "Unknown"
            cnt = int(row[2]) if row[2] is not None else 0
            by_format[fmt] = by_format.get(fmt, 0) + cnt
            by_source[src] = by_source.get(src, 0) + cnt
            total += cnt
        return {"total": total, "by_format": by_format, "by_source": by_source}

    def get_sbom_coverage(self, recent_days: int = 30) -> dict[str, int]:
        """Return SBOM coverage statistics for projects.

        Args:
            recent_days: Days within which an SBOM is considered recent.

        Returns:
            Dict with total_projects, with_recent_sbom, with_stale_sbom,
            with_no_sbom.
        """
        cutoff = (datetime.now(UTC) - timedelta(days=recent_days)).strftime("%Y-%m-%dT%H:%M:%SZ")

        total_result = self.execute_query(
            """
            MATCH (v:Version)
            WHERE v.project_name IS NOT NULL
            WITH DISTINCT v.project_name, v.project_group
            RETURN count(*) AS total
            """,
            {},
        )
        total = total_result[0][0] if total_result else 0

        recent_result = self.execute_query(
            """
            MATCH (v:Version)-[:PRODUCED_BY_SBOM]->(s:SBOMRecord)
            WHERE v.project_name IS NOT NULL AND s.ingested_at >= $cutoff
            WITH DISTINCT v.project_name, v.project_group
            RETURN count(*) AS cnt
            """,
            {"cutoff": cutoff},
        )
        with_recent = recent_result[0][0] if recent_result else 0

        with_any_result = self.execute_query(
            """
            MATCH (v:Version)-[:PRODUCED_BY_SBOM]->(s:SBOMRecord)
            WHERE v.project_name IS NOT NULL
            WITH DISTINCT v.project_name, v.project_group
            RETURN count(*) AS cnt
            """,
            {},
        )
        with_any = with_any_result[0][0] if with_any_result else 0

        with_stale = with_any - with_recent
        with_no_sbom = total - with_any

        return {
            "total_projects": total,
            "with_recent_sbom": with_recent,
            "with_stale_sbom": with_stale,
            "with_no_sbom": with_no_sbom,
        }

    def get_sbom_coverage_for_dashboard(
        self,
        internal_only: bool = False,
        recent_days: int = 30,
    ) -> dict[str, Any]:
        """Return SBOM coverage stats and per-version details for dashboard.

        Args:
            internal_only: If True, restrict to INTERNAL-labeled versions.
            recent_days: Days within which an SBOM is considered fresh.

        Returns:
            Dict with stats (total_projects, fresh, stale, never, percentages)
            and projects list (project_name, version_name, project_group,
            status, last_ingested, tool_name).
        """
        cutoff = (datetime.now(UTC) - timedelta(days=recent_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        node_label = self.get_node_label(internal_only)

        query = f"""
            MATCH (v:{node_label})
            WHERE v.project_name IS NOT NULL
            OPTIONAL MATCH (v)-[:PRODUCED_BY_SBOM]->(s:SBOMRecord)
            RETURN v.project_name AS project_name,
                   v.name AS version_name,
                   v.project_group AS project_group,
                   s.ingested_at AS ingested_at,
                   s.tool_name AS tool_name
        """
        result = self.execute_query(query, {})

        # Collapse to latest SBOM per version (same version may have multiple)
        version_to_latest: dict[tuple[str, str, str | None], dict[str, Any]] = {}
        for row in result:
            proj, ver, grp, ingested, tool = row[0], row[1], row[2], row[3], row[4]
            key = (proj or "", ver or "", grp)
            existing = version_to_latest.get(key)
            if existing is None or (
                ingested and (not existing["ingested_at"] or ingested > existing["ingested_at"])
            ):
                version_to_latest[key] = {
                    "project_name": proj,
                    "version_name": ver,
                    "project_group": grp or "",
                    "ingested_at": ingested,
                    "tool_name": tool or "-",
                }

        projects: list[dict[str, Any]] = []
        for entry in version_to_latest.values():
            ingested = entry["ingested_at"]
            if ingested is None:
                status = "never"
            elif ingested >= cutoff:
                status = "fresh"
            else:
                status = "stale"
            entry["status"] = status
            entry["last_ingested"] = ingested or "-"
            projects.append(entry)

        # Project-level stats: each project gets status of its "best" version
        project_status: dict[tuple[str, str], str] = {}
        for p in projects:
            pname = str(p.get("project_name", "") or "")
            pgrp = str(p.get("project_group", "") or "")
            pkey = (pname, pgrp)
            current = project_status.get(pkey, "never")
            if p["status"] == "fresh" or current == "fresh":
                project_status[pkey] = "fresh"
            elif p["status"] == "stale" or current == "stale":
                project_status[pkey] = "stale"
            else:
                project_status[pkey] = "never"

        fresh_count = sum(1 for s in project_status.values() if s == "fresh")
        stale_count = sum(1 for s in project_status.values() if s == "stale")
        never_count = sum(1 for s in project_status.values() if s == "never")
        total_projects = len(project_status)
        fresh_pct = (fresh_count / total_projects * 100) if total_projects else 0
        stale_pct = (stale_count / total_projects * 100) if total_projects else 0
        never_pct = (never_count / total_projects * 100) if total_projects else 0

        return {
            "stats": {
                "total_projects": total_projects,
                "fresh": fresh_count,
                "stale": stale_count,
                "never": never_count,
                "fresh_pct": round(fresh_pct, 1),
                "stale_pct": round(stale_pct, 1),
                "never_pct": round(never_pct, 1),
            },
            "projects": sorted(
                projects,
                key=lambda p: (
                    p["project_name"],
                    p["version_name"],
                    p["project_group"],
                ),
            ),
            "recent_days": recent_days,
        }

    def get_sbom_record_by_id(self, record_id: str) -> dict[str, Any] | None:
        """Return a single SBOMRecord by record_id with linked version purls.

        Args:
            record_id: The SBOM record identifier.

        Returns:
            Dict with record metadata and purls list, or None if not found.
        """
        query = """
            MATCH (s:SBOMRecord {record_id: $record_id})
            OPTIONAL MATCH (v:Version)-[:PRODUCED_BY_SBOM]->(s)
            WITH s, collect(DISTINCT v.package_url) AS purl_list
            RETURN s.record_id AS record_id,
                    s.format AS format,
                    s.ingested_at AS ingested_at,
                    s.source AS source,
                    s.tool_name AS tool_name,
                    s.tool_version AS tool_version,
                    s.serial_number AS serial_number,
                    s.document_hash AS document_hash,
                    purl_list
        """
        result = self.execute_query(query, {"record_id": record_id})
        if not result:
            return None

        row = result[0]
        purl_list = row[8] or []
        purls = [p for p in purl_list if p is not None]
        return {
            "record_id": row[0],
            "format": row[1],
            "ingested_at": row[2],
            "source": row[3],
            "tool_name": row[4],
            "tool_version": row[5],
            "serial_number": row[6],
            "document_hash": row[7],
            "purls": purls,
        }

    def simulate_risk_propagation(self, purl: str, simulated_score: float) -> list[dict[str, Any]]:
        """What-if: if package X drops to score Y, what applications are impacted?

        Args:
            purl: Package URL to simulate score change for.
            simulated_score: Simulated trust score (0-10).

        Returns:
            List of dicts with purl, current_effective, simulated_effective,
            impact for each transitive dependant.
        """
        current = self.get_trust_score_for_purl(purl)
        if not current:
            return []

        query = """
            MATCH (v:Version {package_url: $purl})
            MATCH (dep:Version)-[:DEPENDENCY_VERSION*1..20]->(v)
            WHERE dep.package_url IS NOT NULL
            WITH DISTINCT dep.package_url AS dep_purl
            LIMIT 500
            MATCH (dep2:Version {package_url: dep_purl})
            OPTIONAL MATCH (dep2)-[:HAS_TRUST_SCORE]->(t:TrustScore)
            RETURN dep_purl AS purl,
                   t.effective_score AS current_effective,
                   t.direct_score AS direct_score
        """
        result = self.execute_query(query, {"purl": purl})

        impacts = []
        for row in result:
            dep_purl = row[0]
            current_eff = row[1] or row[2] or 0.0
            simulated_eff = min(current_eff, simulated_score)
            impact = current_eff - simulated_eff
            impacts.append(
                {
                    "purl": dep_purl,
                    "current_effective": current_eff,
                    "simulated_effective": simulated_eff,
                    "impact": round(impact, 2),
                }
            )

        return sorted(impacts, key=lambda x: x["impact"], reverse=True)

    def evaluate_patch_plan(
        self,
        purl: str,
        current_version: str,
        target_version: str,
    ) -> dict[str, Any]:
        """Compare vulnerabilities between current and target version.

        Args:
            purl: Package URL prefix (without version).
            current_version: Current version in use.
            target_version: Target version to upgrade to.

        Returns:
            Dict with current_vulns, target_vulns, resolved, added, purl,
            ``latest_version`` (the project's latest release, or None when
            neither version is in the graph or flags are not computed) and
            ``target_is_latest``.
        """
        # The version's "@" is the first one after the path's last "/": an
        # unencoded npm scope ("pkg:npm/@babel/core") is not a version. Before
        # 2026-12-30 rsplit("@") cut that purl at its scope.
        head = purl.split("#", 1)[0].split("?", 1)[0].rstrip("/")
        at = head.find("@", head.rfind("/") + 1)
        purl_prefix = (head[:at] if at != -1 else head) + "@"
        current_purl = purl_prefix + current_version
        target_purl = purl_prefix + target_version

        current_vulns_query = """
            MATCH (v:Version {package_url: $purl})-[:VERSION_DEFECT]->(d:Defect)
            RETURN collect(d.id) AS vulns
        """
        target_vulns_query = """
            MATCH (v:Version {package_url: $purl})-[:VERSION_DEFECT]->(d:Defect)
            RETURN collect(d.id) AS vulns
        """

        current_res = self.execute_query(current_vulns_query, {"purl": current_purl})
        target_res = self.execute_query(target_vulns_query, {"purl": target_purl})

        current_vulns = set(current_res[0][0] or []) if current_res else set()
        target_vulns = set(target_res[0][0] or []) if target_res else set()

        resolved = list(current_vulns - target_vulns)
        added = list(target_vulns - current_vulns)

        # Version scope is not a filter here (the caller names both versions);
        # report whether the target is the project's latest release instead.
        target_info = self.package_latest_info(target_purl) or self.package_latest_info(
            current_purl
        )
        latest_version = target_info.get("latest_version") if target_info else None
        return {
            "purl": purl_prefix,
            "current_version": current_version,
            "target_version": target_version,
            "current_vulns": list(current_vulns),
            "target_vulns": list(target_vulns),
            "resolved": resolved,
            "added": added,
            "latest_version": latest_version,
            "target_is_latest": (
                None if latest_version is None else latest_version == target_version
            ),
            "latest_approximate": target_info.get("latest_approximate") if target_info else None,
        }

    def generate_vex_auto_stubs(
        self, purl: str, justification: str | None = None
    ) -> list[dict[str, Any]]:
        """Create VEX not_affected stubs for packages with vulns but no VEX.

        Args:
            purl: Package URL.
            justification: Optional justification for not_affected status.

        Returns:
            List of created stubs with statement_id, defect_id, status.
        """
        query = """
            MATCH (v:Version {package_url: $purl})-[:VERSION_DEFECT]->(d:Defect)
            WHERE NOT (v)-[:HAS_VEX]->(:VexStatement)-[:REFERS_TO]->(d)
            RETURN d.id AS defect_id
        """
        result = self.execute_query(query, {"purl": purl})
        if not result:
            return []

        defect_ids = [row[0] for row in result]
        created = []
        justification_val = justification or "Auto-generated not_affected stub"
        timestamp = datetime.now(UTC).isoformat()

        for defect_id in defect_ids:
            statement_id = str(uuid.uuid4())
            self.execute_write(
                """
                MERGE (s:VexStatement {statement_id: $statement_id})
                SET s.status = 'not_affected',
                    s.justification = $justification,
                    s.timestamp = $timestamp
                """,
                {
                    "statement_id": statement_id,
                    "justification": justification_val,
                    "timestamp": timestamp,
                },
            )
            self.execute_write(
                """
                MATCH (v:Version {package_url: $purl})
                MATCH (s:VexStatement {statement_id: $statement_id})
                MATCH (d:Defect {id: $defect_id})
                MERGE (v)-[:HAS_VEX]->(s)
                MERGE (s)-[:REFERS_TO]->(d)
                """,
                {
                    "purl": purl,
                    "statement_id": statement_id,
                    "defect_id": defect_id,
                },
            )
            created.append(
                {
                    "statement_id": statement_id,
                    "defect_id": defect_id,
                    "status": "not_affected",
                }
            )

        return created


# Global service instance
_service: FalkorDBService | None = None


def get_falkordb_service() -> FalkorDBService:
    """Get the FalkorDB service singleton."""
    global _service  # pylint: disable=global-statement
    if _service is None:
        _service = FalkorDBService()
    return _service


def reset_service() -> None:
    """Reset the service singleton (useful for testing)."""
    global _service  # pylint: disable=global-statement
    _service = None
