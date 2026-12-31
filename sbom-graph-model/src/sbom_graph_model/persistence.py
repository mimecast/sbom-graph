"""
Persistence layer for FalkorDB graph database operations.

This module provides the Persistence class for storing and retrieving
AppSec data from a FalkorDB graph database.
"""

import logging
import os
import re
from datetime import UTC, datetime, timedelta
from typing import Any, LiteralString, Self, cast

from falkordb import FalkorDB, Graph

from . import consumer_flags, direct_flags, version_flags
from .falkordb_tls import hostname_check_kwargs
from .identity_text import IdentityTypeError, coerce_identity, normalise_identity
from .model import (
    Defect,
    LicenseRiskCategory,
    PolicyType,
    Project,
    ProjectType,
    SbomDependencyGraph,
    Version,
    VersionDefect,
    VexStatus,
)
from .result_cap import (
    DEFAULT_RESULT_CAP,
    PAGE_ROWS,
    check_result_cap,
    result_cap_from_env,
)
from .upstream_key import (
    identity_forms,
    matches_internal_rules,
    rule_matches,
    upstream_key_for_purl,
)

logger = logging.getLogger(__name__)


class _DictQueryResult:
    """Thin wrapper around a FalkorDB QueryResult that converts
    positional list rows into dicts keyed by column alias.

    All other attributes are proxied to the underlying result.
    """

    def __init__(self, raw_result: Any) -> None:
        self._raw = raw_result
        if raw_result.header and raw_result.result_set:
            col_names = [col[1] for col in raw_result.header]
            self._result_set: list[dict[str, Any]] = [
                dict(zip(col_names, row)) for row in raw_result.result_set
            ]
        else:
            self._result_set = []

    @property
    def result_set(self) -> list[dict[str, Any]]:
        return self._result_set

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw, name)


INTERNAL_PREFIX_FIELDS: frozenset[str] = frozenset({"group", "name", "purl"})

# Singleton config node (FalkorDB) storing dynamic internal-prefix additions.
_SBOM_GRAPH_CONFIG_LABEL = "SbomGraphConfig"
_SBOM_GRAPH_CONFIG_ID_KEY = "graph_config_id"
_SBOM_GRAPH_CONFIG_ID_VALUE = "__sbom_graph__"
INTERNAL_PREFIX_OVERLAY_PROP = "internal_prefixes_overlay"
_MAX_INTERNAL_PREFIX_OVERLAY_CHARS = 16_384

#: ``Version`` properties a node keeps only while it is external: its deps.dev
#: identity is ``upstream_key``; these hold the deps.dev answer stored for it
#: by the enrichment worker's ``refresh_upstream_latest``
#: (``sbom_graph_enrichment.upstream.fields.FIELDS``; a test there keeps the
#: two lists equal). The admin back-fill clears them when it labels a node
#: internal, unless the answer came from the graph (``upstream_source =
#: 'ingested'``), which is what internal libraries get.
UPSTREAM_LOOKUP_FIELDS: tuple[str, ...] = (
    "upstream_latest_version",
    "upstream_latest_published_at",
    "upstream_relation",
    "upstream_releases_behind",
    "upstream_gap",
    "upstream_variant",
    "upstream_outdated_since",
    "upstream_deprecated",
    "upstream_package_deprecated",
    "upstream_source",
    "upstream_status",
    "upstream_order_approximate",
    "upstream_checked_at",
)

# The internal-label back-fill reads every Version's identity in id-keyset
# pages and decides in Python with the same canonical matching as ingest
# (upstream_key.rule_matches), because Cypher STARTS WITH on the raw strings
# missed other spellings of a name (certifier review item 3).
_INTERNAL_BACKFILL_PAGE_QUERY: LiteralString = """
    MATCH (v:Version) WHERE id(v) > $after
    RETURN id(v) AS id, v.project_group AS grp, v.project_name AS name,
           v.package_url AS purl
    ORDER BY id LIMIT $limit
"""


def _text(value: Any) -> str | None:
    """A stored property as text (the old Cypher used ``toString``)."""
    return None if value is None else str(value)


def _key_text(value: Any) -> str | None:
    """The stored form of a node key or purl, or ``None`` for no key.

    :func:`~sbom_graph_model.identity_text.coerce_identity` (review M2): a
    number becomes its text, and a value of another type is treated as no
    key, with a warning that names its type only (it may be personal data).
    """
    try:
        return coerce_identity(value)
    except IdentityTypeError as exc:
        logger.warning("Ignoring a key: %s", exc)
        return None


# Labels the given ids. Only the allowlist-validated secondary label is
# substituted ({label}; Cypher cannot parameterise a label), backtick-quoted
# so a hyphenated label is still valid (L9); the field list is the literal
# tuple above. A node made internal loses upstream_key, as ingest does, and
# a deps.dev answer stored for it (certifier review item 4).
_INTERNAL_BACKFILL_LABEL_QUERY: str = (
    "UNWIND $ids AS i MATCH (v:Version) WHERE id(v) = i\n"
    "WITH v, coalesce(v.upstream_source, '') = 'ingested' AS keep\n"
    "SET v:`{label}`, v.upstream_key = NULL, "
    + ", ".join(
        f"v.{field} = CASE WHEN keep THEN v.{field} ELSE NULL END"
        for field in UPSTREAM_LOOKUP_FIELDS
    )
    + "\nRETURN count(v) AS cnt"
)

# The same clearing for the ingest MERGE (node ``n``), appended to its
# internal clause: literal field names only, no substitution.
_CLEAR_DEPSDEV_ANSWER_CLAUSE: str = (
    "WITH n, coalesce(n.upstream_source, '') = 'ingested' AS keep\n"
    "SET "
    + ", ".join(
        f"n.{field} = CASE WHEN keep THEN n.{field} ELSE NULL END"
        for field in UPSTREAM_LOOKUP_FIELDS
    )
)

# CycloneDX 1.6 component type taxonomy (used as Cypher node labels).
# Values are validated against this set before interpolation into queries
# to prevent Cypher injection via externally-supplied type strings.
ALLOWED_PROJECT_TYPES: frozenset[str] = frozenset(
    {
        "Application",
        "Library",
        "Framework",
        "Container",
        "Platform",
        "Device",
        "Firmware",
        "File",
        "Machine-Learning-Model",
        "Data",
    }
)

_SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")


ALLOWED_SBOM_FORMATS: frozenset[str] = frozenset({"cyclonedx", "spdx"})
ALLOWED_SBOM_SOURCES: frozenset[str] = frozenset({"webhook", "api_upload", "cli"})


class Persistence:
    """Persistence class for FalkorDB database operations.

    Provides methods for creating and querying nodes and edges in the
    dependency graph, including Projects, Versions, Defects, and their
    relationships.

    Args:
        host: The host for the FalkorDB database.
        port: The port for the FalkorDB database.
        graph_name: The name of the graph to use.
        password: The password for the FalkorDB database.
        ssl: Whether to use SSL for the FalkorDB database.
        ssl_ca_certs: The CA certificates for the FalkorDB database.
        ssl_certfile: Client certificate for mutual TLS.
        ssl_keyfile: Client private key for mutual TLS.
        internal_prefixes: List of (field, prefix) tuples for INTERNAL
            label assignment. See :meth:`parse_internal_prefixes`.
        username: Redis ACL user to authenticate as. ``None`` or empty
            means the ``default`` user.
    """

    #: Rows at which a result counts as cut (``FALKORDB_RESULTSET_CAP``);
    #: set from the environment in ``__init__``.
    result_cap: int = DEFAULT_RESULT_CAP

    def __init__(
        self,
        host: str,
        port: int,
        graph_name: str,
        password: str,
        ssl: bool = True,
        ssl_ca_certs: str | None = None,
        ssl_certfile: str | None = None,
        ssl_keyfile: str | None = None,
        internal_prefixes: list[tuple[str, str]] | None = None,
        username: str | None = None,
        socket_timeout: float | None = None,
        socket_connect_timeout: float | None = None,
    ):
        """Initialize the Persistence class with database connection.

        Args:
            host: The host for the FalkorDB database.
            port: The port for the FalkorDB database.
            graph_name: The name of the graph to use.
            password: The password for the FalkorDB database.
            ssl: Whether to use SSL for the FalkorDB database.
            ssl_ca_certs: The CA certificates for the FalkorDB database.
            ssl_certfile: Path to the client certificate for mutual TLS.
            ssl_keyfile: Path to the client private key for mutual TLS.
            internal_prefixes: List of (field, prefix) tuples used to decide
                whether a project should receive the INTERNAL label. Supported
                fields: ``"group"``, ``"name"``, ``"purl"``.
                Example: ``[("group", "com.acme"), ("name", "acme-")]``.
            username: Redis ACL user to authenticate as (each deployed
                component has its own; see
                ``docs/design/e4-s2-falkordb-acl-users.md``). ``None`` or
                empty means the ``default`` user, for local development.
            socket_timeout: Seconds a socket read or write may take; ``None``
                (the default) waits without limit.
            socket_connect_timeout: Seconds a connection attempt may take;
                ``None`` (the default) uses the operating system's limit. The
                API's start-up index creation sets both so that an
                unreachable FalkorDB cannot hold up start-up.
        """
        connection_kwargs: dict = {
            "host": host,
            "port": port,
            "password": password,
            "ssl": ssl,
        }
        if username:
            connection_kwargs["username"] = username
        if socket_timeout is not None:
            connection_kwargs["socket_timeout"] = socket_timeout
        if socket_connect_timeout is not None:
            connection_kwargs["socket_connect_timeout"] = socket_connect_timeout
        if ssl_ca_certs:
            connection_kwargs["ssl_ca_certs"] = ssl_ca_certs
        if ssl_certfile:
            connection_kwargs["ssl_certfile"] = ssl_certfile
        if ssl_keyfile:
            connection_kwargs["ssl_keyfile"] = ssl_keyfile
        # The falkordb client defaults ssl_check_hostname=False and overrides
        # redis-py's secure default, so the flag is always set here: DNS hosts
        # are verified; an IPv4 literal needs mutual TLS instead (CWE-297).
        connection_kwargs.update(
            hostname_check_kwargs(
                host, ssl=ssl, mutual_tls=bool(ssl_certfile and ssl_keyfile)
            )
        )
        self.db = FalkorDB(**connection_kwargs)
        self.graph: Graph = self.db.select_graph(graph_name)
        self.result_cap = result_cap_from_env()
        self.internal_prefixes: list[tuple[str, str]] = internal_prefixes or []
        for field, _ in self.internal_prefixes:
            if field not in INTERNAL_PREFIX_FIELDS:
                raise ValueError(
                    f"Invalid internal prefix field {field!r}: "
                    f"must be one of {sorted(INTERNAL_PREFIX_FIELDS)}"
                )

    def close(self) -> None:
        """Close the underlying FalkorDB connection and release its sockets.

        Callers that create a short-lived ``Persistence`` (e.g. per request)
        must call this — or use the instance as a context manager — to avoid
        leaking the FalkorDB/redis connection pool. Long-lived process
        singletons do not need it. Safe to call more than once.
        """
        try:
            self.db.close()
        except Exception:  # pragma: no cover - best-effort teardown
            logger.debug("Error closing FalkorDB connection", exc_info=True)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def is_internal(self, project: Project) -> bool:
        """Check whether a project matches any configured internal prefix.

        Args:
            project: The project to check.

        Returns:
            True if any (field, prefix) pair matches the project's attribute,
            as spelled in the SBOM or in any canonical spelling of its purl
            (:func:`sbom_graph_model.upstream_key.matches_internal_rules`).

        The canonical spellings were added on 2026-12-30 (review finding H1,
        High): ``upstream_key`` is built from the canonical identity, so a
        raw-only match let ``pkg:npm/%40acme/x``, ``pkg:npm/acme/x``,
        ``pkg:NPM/@acme/x`` or an SPDX supplier group look external and their
        names reach deps.dev.
        """
        for field, prefix in self.internal_prefixes:
            raw = getattr(project, field, None)
            # The stored (normalised) spelling counts too: a group padded in
            # the SBOM is stored stripped and must not look external.
            for value in (raw, normalise_identity(raw)):
                if isinstance(value, str) and value.startswith(prefix):
                    return True
        if not self.internal_prefixes:
            return False
        return matches_internal_rules(
            self.internal_prefixes, project.group, project.name, project.purl
        ) or matches_internal_rules(
            self.internal_prefixes,
            normalise_identity(project.group),
            normalise_identity(project.name),
            normalise_identity(project.purl),
        )

    @staticmethod
    def parse_internal_prefixes(env_value: str) -> list[tuple[str, str]]:
        """Parse an ``INTERNAL_PREFIXES`` environment variable string.

        Format: ``"field:prefix,field:prefix,..."``
        Example: ``"group:com.acme,name:acme-"``

        Args:
            env_value: The raw environment variable value.

        Returns:
            List of validated (field, prefix) tuples.

        Raises:
            ValueError: If a field name is not in INTERNAL_PREFIX_FIELDS or
                a token is malformed.
        """
        if not env_value or not env_value.strip():
            return []

        prefixes: list[tuple[str, str]] = []
        for token in env_value.split(","):
            token = token.strip()
            if not token:
                continue
            if ":" not in token:
                raise ValueError(
                    f"Malformed INTERNAL_PREFIXES token {token!r}: "
                    "expected 'field:prefix'"
                )
            field, prefix = token.split(":", maxsplit=1)
            field = field.strip()
            if field not in INTERNAL_PREFIX_FIELDS:
                raise ValueError(
                    f"Invalid internal prefix field {field!r}: "
                    f"must be one of {sorted(INTERNAL_PREFIX_FIELDS)}"
                )
            prefixes.append((field, prefix))
        return prefixes

    @staticmethod
    def merge_internal_prefix_rule_lists(
        base: list[tuple[str, str]],
        overlay: list[tuple[str, str]],
    ) -> list[tuple[str, str]]:
        """Combine two prefix-rule lists, preserving order without duplicates."""
        merged: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for item in [*base, *overlay]:
            if item in seen:
                continue
            seen.add(item)
            merged.append(item)
        return merged

    @staticmethod
    def format_internal_prefixes_csv(rules: list[tuple[str, str]]) -> str:
        """Serialise prefix rules using the INTERNAL_PREFIXES field:prefix comma syntax."""
        return ",".join(f"{field}:{prefix}" for field, prefix in rules)

    def get_internal_prefixes_overlay_raw(self) -> str:
        """Return the raw overlay CSV stored on the graph singleton, or ``\"\"``.

        Overlay rules extend (never replace) the ``INTERNAL_PREFIXES`` environment list.
        """
        params = {"gid": _SBOM_GRAPH_CONFIG_ID_VALUE}
        query = cast(
            LiteralString,
            (
                "MATCH "
                "(n:SbomGraphConfig {graph_config_id: $gid}) "
                "RETURN n.internal_prefixes_overlay AS overlay"
            ),
        )
        result = self.run_query(query=query, params=params)
        if not result.result_set:
            return ""
        val = result.result_set[0].get("overlay")
        return val if isinstance(val, str) else ""

    def set_internal_prefixes_overlay_raw(self, overlay_csv: str) -> None:
        """Persist overlay CSV onto the singleton config node (replaces overlay only).

        Args:
            overlay_csv: CSV in the usual ``INTERNAL_PREFIXES`` grammar.
                Pass ``\"\"`` to clear the overlay while keeping Helm/env rules only.

        Raises:
            ValueError: When overlay string is too large or parses with errors.
        """
        if overlay_csv is None:
            overlay_csv = ""
        if len(overlay_csv) > _MAX_INTERNAL_PREFIX_OVERLAY_CHARS:
            raise ValueError(
                f"overlay exceeds {_MAX_INTERNAL_PREFIX_OVERLAY_CHARS} characters"
            )
        if overlay_csv.strip():
            # Fail fast rather than poisoning the graph store.
            self.parse_internal_prefixes(overlay_csv)
        merge_q = cast(
            LiteralString,
            (
                "MERGE "
                "(n:SbomGraphConfig {graph_config_id: $gid}) "
                "SET n.internal_prefixes_overlay = $overlay"
            ),
        )
        self.run_query(
            query=merge_q,
            params={"gid": _SBOM_GRAPH_CONFIG_ID_VALUE, "overlay": overlay_csv},
        )

    def reload_internal_prefixes_from_env_and_overlay(
        self, env_csv: str | None
    ) -> None:
        """Replace ``internal_prefixes`` with env rules merged with FalkorDB overlay.

        Parsing errors on the overlay string raise :class:`ValueError` — callers decide
        whether to degrade to env-only.
        """
        env_trimmed = (env_csv or "").strip()
        parsed_env = self.parse_internal_prefixes(env_trimmed)
        overlay_raw = self.get_internal_prefixes_overlay_raw()
        parsed_overlay: list[tuple[str, str]] = []
        if overlay_raw.strip():
            parsed_overlay = self.parse_internal_prefixes(overlay_raw.strip())
        self.internal_prefixes = self.merge_internal_prefix_rule_lists(
            parsed_env,
            parsed_overlay,
        )

    @classmethod
    def _validate_secondary_label_fragment(cls, label: str) -> str:
        """Ensure ``label`` is safe to interpolate after ``SET v:LABEL``.

        Mirrors the strict identifier rules used elsewhere to avoid Cypher injection.
        """
        if not label:
            raise ValueError("internal label is required")
        if len(label) > 96:
            raise ValueError("label is too long")
        if not _SAFE_IDENTIFIER_RE.fullmatch(label):
            raise ValueError(f"illegal internal graph label {label!r}")
        if label in {"Version", "Defect", "SbomGraphConfig", "Project"}:
            raise ValueError(f"reserved structural label {label!r}")
        return label

    #: Version nodes read per page by :meth:`apply_internal_label_for_prefix_rules`.
    INTERNAL_BACKFILL_PAGE = PAGE_ROWS

    def apply_internal_label_for_prefix_rules(
        self,
        internal_label: str,
        prefixes: list[tuple[str, str]],
    ) -> dict[str, Any]:
        """Add ``internal_label`` on existing ``Version`` nodes matching prefix rules.

        New ingests honour prefixes automatically at MERGE-time; this back-fills graphs
        that were populated before prefix rules were extended.

        A node matches as at ingest (:meth:`is_internal`): a rule's prefix
        starts its raw ``project_group`` / ``project_name`` / ``package_url``
        or any canonical spelling of them
        (:func:`sbom_graph_model.upstream_key.identity_forms`: npm ``%40``
        scope or scope without ``@``, any case of the purl type, PEP 503
        names). Nodes are read in id pages of :attr:`INTERNAL_BACKFILL_PAGE`,
        matched in Python and labelled by id. Every matched node also loses
        ``upstream_key`` and, unless ``upstream_source`` is ``ingested``, the
        :data:`UPSTREAM_LOOKUP_FIELDS` (the deps.dev answer about the name),
        so an internal node never keeps a deps.dev identity (§4.1) or shows
        a public package's versions as its own.

        Benchmark (2026-12-30, FalkorDB v4.24.1 in Docker on a laptop): 20,000
        versions, 5,000 matched, in about 0.4 s
        (``tests/test_internal_label_backfill_falkordb.py::TestCost``, bound
        30 s).

        Args:
            internal_label: Secondary label fragment (validated; typically matches
                ``FALKORDB_INTERNAL_LABEL``, e.g. ``INTERNAL``).
            prefixes: ``(field, prefix)`` rules identical to ingestion-time matching.

        Returns:
            JSON-serialisable dict with per-rule matched counts (nodes the rule
            names, whether or not they were labelled already).

        Raises:
            ValueError: An invalid label or an unsupported prefix field.
        """
        validated = self._validate_secondary_label_fragment(internal_label)
        for field, _prefix in prefixes:
            if field not in INTERNAL_PREFIX_FIELDS:
                raise ValueError(f"unsupported prefix field {field!r}")
        # An empty prefix would match every node: it is skipped, as before.
        rules = [(i, f, p) for i, (f, p) in enumerate(prefixes) if p]
        counts = [0] * len(prefixes)
        label_query = cast(
            LiteralString, _INTERNAL_BACKFILL_LABEL_QUERY.format(label=validated)
        )
        after = -1
        while True:
            page = self.run_query(
                _INTERNAL_BACKFILL_PAGE_QUERY,
                params={"after": after, "limit": self.INTERNAL_BACKFILL_PAGE},
            ).result_set
            ids = []
            for row in page:
                forms = identity_forms(
                    _text(row.get("grp")),
                    _text(row.get("name")),
                    _text(row.get("purl")),
                )
                matched = False
                for index, field, prefix in rules:
                    if rule_matches(forms, field, prefix):
                        counts[index] += 1
                        matched = True
                if matched:
                    ids.append(row["id"])
            if ids:
                self.run_query(label_query, params={"ids": ids})
            if len(page) < self.INTERNAL_BACKFILL_PAGE:
                break
            after = page[-1]["id"]
        per_rule = [
            {"field": field, "prefix": prefix, "matched_versions": counts[i]}
            for i, (field, prefix) in enumerate(prefixes)
        ]
        logger.info(
            "Applied internal label %s: %d rule(s), %d match(es)",
            validated,
            len(prefixes),
            sum(counts),
        )
        if any(counts):
            # Newly internal applications are not in the stored internal
            # consumer counts until the next backfill, so the internal views
            # could hide their CVEs: say so (review finding 3).
            try:
                consumer_flags.mark_consumers_stale(self._flag_rows)
            except Exception:  # pylint: disable=broad-exception-caught
                logger.exception("Could not mark consumer flags stale")
        return {"internal_label": validated, "per_rule": per_rule}

    # One-off repair of the duplicate Version nodes made before the L8 fix.

    #: Duplicate groups merged per round of :meth:`merge_duplicate_versions`.
    MERGE_DUPLICATES_BATCH = 200

    #: The properties that identify a Version node (the ingest MERGE key).
    _VERSION_IDENTITY_FIELDS: tuple[str, ...] = (
        "name",
        "project_name",
        "project_group",
        "package_url",
    )

    # Paged by id, below the result-set cap. ``id(v) > $after`` is not an
    # identity lookup, so the string-index defect cannot hide a node.
    _VERSION_IDENTITY_PAGE: LiteralString = """
        MATCH (v:Version)
        WHERE id(v) > $after
        RETURN id(v) AS id, v.name AS name, v.project_name AS project_name,
               v.project_group AS project_group, v.package_url AS package_url
        ORDER BY id
        LIMIT $limit
    """

    # Setting a property to null removes it.
    _NORMALISE_VERSION_IDENTITY: LiteralString = """
        UNWIND $rows AS row
        MATCH (v:Version) WHERE id(v) = row.id
        SET v.name = row.name, v.project_name = row.project_name,
            v.project_group = row.project_group, v.package_url = row.package_url
    """

    # (pattern matched on a duplicate d, relationship made on the kept node k)
    _MOVE_EDGE_PATTERNS: tuple[tuple[str, str], ...] = (
        ("(d)-[r:`{t}`]->(o)", "(k)-[n:`{t}`]->(o)"),
        ("(o)-[r:`{t}`]->(d)", "(o)-[n:`{t}`]->(k)"),
    )

    def merge_duplicate_versions(self, *, dry_run: bool = False) -> dict[str, int]:
        """Merge ``Version`` nodes that share one identity into one node.

        Before 2026-12-30 ingest put the type and internal labels in the
        Version MERGE pattern, so one identity (``name``, ``project_name``,
        ``project_group``, ``package_url``) could have an ``Application`` and
        a ``Library`` node, or an internal and an external one (lead L8).
        This merges each such group into its lowest-id node:

        - every relationship of the other nodes moves to it, with its type
          and properties; an equal relationship it already has is kept as
          is, and relationships between members of the group are dropped;
        - labels are united by the ingest rules: one type label, with
          ``Application`` winning (otherwise the kept node's own type), and
          every other label (the internal label included) kept;
        - properties are united, the kept node's values winning; ``scan_ids``
          lists are joined; ``type`` follows the type label; a node that ends
          up internal loses ``upstream_key``
          (``docs/design/dependency-freshness-upstream.md`` §4.1).

        First every node's identity is put in its stored form
        (:func:`sbom_graph_model.identity_text.normalise_identity`, review D3):
        before 2026-12-30 ingest stored a blank or whitespace-padded group,
        name, version or purl as given, which FalkorDB's index cannot find, so
        each ingest of such a component made another node. A blank value
        becomes a missing property and a padded one is stripped. Then nodes
        match only when all four normalised identity properties are equal, a
        missing one equal only to missing (so ``""`` and missing are one
        identity).

        The identities are read in pages by node id and grouped in memory
        (four strings per node), so the run takes one full read of the
        ``Version`` nodes. The grouping key is the whole normalised tuple, so
        a node without a group (or purl) is never merged into one with it
        (decision F1, 2026-12-31). Occurrences that ingest merged wrongly into
        a node with more fields before that decision cannot be split back:
        the graph no longer holds what each came from. Re-ingesting the
        affected SBOMs creates the correct separate nodes.

        Benchmark (2026-12-31, FalkorDB v4.24.1 in Docker on a laptop;
        ``tests/test_keyed_repair_benchmark_falkordb.py`` bounds it loosely):
        100,000 Version nodes plus 1,000 padded-group duplicates, each with
        one relationship: dry run 3.2 s, repair 6.2 s, second run 3.1 s; peak
        Python memory 54 MB (``tracemalloc``), so about 540 bytes per node.

        Not run automatically: run it once after upgrading
        (``python -m sbom_graph_model.merge_duplicate_versions``), then
        :meth:`refresh_all_version_flags`, which the script does. Safe to run
        again: an interrupted run leaves the duplicates in place until their
        relationships have moved, and the next run finishes them.

        Args:
            dry_run: Count the identities that would be normalised, the
                groups and the nodes that would be removed, and change nothing.

        A number stored as identity becomes its text (review M2), so an int
        version ``1`` merges with ``"1"``. A node with any other type of
        identity value (a list, a map, a bool) is skipped and counted as
        ``invalid``: no lookup can reach it, and the run carries on.

        Returns:
            ``{"groups": n, "removed": m, "normalised": k, "invalid": i}``.
        """
        identities = self._read_version_identities()
        to_normalise: list[dict[str, Any]] = []
        groups_by_key: dict[tuple[Any, ...], list[int]] = {}
        invalid = 0
        for node_id, raw in identities.items():
            try:
                canonical = tuple(coerce_identity(value) for value in raw)
            except IdentityTypeError:
                invalid += 1
                continue
            if canonical != raw:
                to_normalise.append(
                    {
                        "id": node_id,
                        **dict(
                            zip(self._VERSION_IDENTITY_FIELDS, canonical, strict=True)
                        ),
                    }
                )
            groups_by_key.setdefault(canonical, []).append(node_id)
        duplicate_groups = [ids for ids in groups_by_key.values() if len(ids) > 1]
        summary = {
            "groups": len(duplicate_groups),
            "removed": sum(len(ids) - 1 for ids in duplicate_groups),
            "normalised": len(to_normalise),
            "invalid": invalid,
        }
        if invalid:
            logger.warning(
                "%d Version nodes have an identity value that is not text; "
                "left in place",
                invalid,
            )
        if dry_run:
            return summary

        # Identities first, so each kept node ends with the stored form.
        for start in range(0, len(to_normalise), self.MERGE_DUPLICATES_BATCH):
            self.run_query(
                self._NORMALISE_VERSION_IDENTITY,
                params={
                    "rows": to_normalise[start : start + self.MERGE_DUPLICATES_BATCH]
                },
            )
        removed = 0
        for ids in duplicate_groups:
            removed += self._merge_version_group(ids)
        summary["removed"] = removed
        logger.info(
            "Normalised %d Version identities; merged %d duplicate groups, "
            "removed %d nodes",
            summary["normalised"],
            summary["groups"],
            removed,
        )
        return summary

    def _read_version_identities(self) -> dict[int, tuple[Any, ...]]:
        """Read the raw identity of every Version node, in pages by id.

        Returns:
            ``{node id: (name, project_name, project_group, package_url)}``.
        """
        identities: dict[int, tuple[Any, ...]] = {}
        after = -1
        while True:
            rows = self.run_query(
                self._VERSION_IDENTITY_PAGE,
                params={"after": after, "limit": PAGE_ROWS},
            ).result_set
            for row in rows:
                identities[int(row["id"])] = tuple(
                    row[field] for field in self._VERSION_IDENTITY_FIELDS
                )
            if len(rows) < PAGE_ROWS:
                return identities
            after = int(rows[-1]["id"])

    @staticmethod
    def _graph_label(label: str) -> str:
        """Check a label read from the graph before it is interpolated.

        Raises:
            ValueError: The label is not a plain identifier.
        """
        if len(label) > 96 or not _SAFE_IDENTIFIER_RE.fullmatch(label):
            raise ValueError(f"unsafe graph label {label!r}")
        return label

    def _merge_version_group(self, ids: list[int]) -> int:
        """Merge one duplicate group into its lowest-id node.

        Returns:
            The number of nodes removed.
        """
        ids = sorted(set(ids))
        keep, dups = ids[0], ids[1:]
        if not dups:
            return 0
        # ``UNWIND ... id(v) = i`` is an id seek; ``id(v) IN $ids`` scans
        # every node of the label (FalkorDB v4.24.1 plans), which made the
        # repair take about 65 ms per group on 100,000 nodes.
        rows = self.run_query(
            "UNWIND $ids AS i MATCH (v:Version) WHERE id(v) = i "
            "RETURN id(v) AS id, labels(v) AS labels, properties(v) AS props",
            params={"ids": ids},
        ).result_set
        by_id = {int(r["id"]): r for r in rows}
        if keep not in by_id:
            return 0

        labels: set[str] = set()
        for row in rows:
            labels.update(self._graph_label(label) for label in row["labels"])
        types = labels & ALLOWED_PROJECT_TYPES
        keep_types = set(by_id[keep]["labels"]) & ALLOWED_PROJECT_TYPES
        chosen: str | None = None
        if "Application" in types:
            chosen = "Application"
        elif keep_types or types:
            chosen = min(keep_types or types)
        configured = self._validate_secondary_label_fragment(self._internal_label())
        internal = bool(labels & {"INTERNAL", configured})

        # Kept node's values win: apply the others first, highest id first.
        props: dict[str, Any] = {}
        scan_ids: list[Any] = []
        for node_id in sorted(by_id, reverse=True):
            props.update(dict(by_id[node_id]["props"]))
        for node_id in sorted(by_id):
            for scan_id in by_id[node_id]["props"].get("scan_ids") or []:
                if scan_id not in scan_ids:
                    scan_ids.append(scan_id)
        if scan_ids:
            props["scan_ids"] = scan_ids
        if chosen == "Application":
            props["type"] = int(ProjectType.Application)
        if internal:
            props.pop("upstream_key", None)

        keep_labels = labels - ALLOWED_PROJECT_TYPES - {"Version"}
        if chosen is not None:
            keep_labels.add(chosen)
        add = sorted(keep_labels)
        drop = sorted(ALLOWED_PROJECT_TYPES - keep_labels)
        # Safety (AGENTS.md rule 9): labels are ALLOWED_PROJECT_TYPES members
        # or graph labels checked by _graph_label, backtick-quoted; values
        # are parameters.
        set_labels = "".join(f":`{label}`" for label in add)
        remove_labels = ", ".join(f"k:`{label}`" for label in drop)
        set_clause = f" SET k{set_labels}" if add else ""
        self.run_query(
            cast(
                LiteralString,
                "MATCH (k:Version) WHERE id(k) = $keep "
                f"SET k = $props REMOVE {remove_labels}{set_clause}",
            ),
            params={"keep": keep, "props": props},
        )

        self._move_relationships_and_delete("Version", keep, dups)
        logger.info("Merged %d duplicate Version nodes into node %d", len(dups), keep)
        return len(dups)

    def _move_relationships_and_delete(
        self, label: str, keep: int, dups: list[int]
    ) -> None:
        """Move every relationship of ``dups`` to ``keep``, then delete them.

        Each relationship keeps its type and properties; an equal one the kept
        node already has is kept as is (``ON CREATE``), and relationships
        between members of the group are dropped.

        Args:
            label: The nodes' label: ``Version`` or a label of
                :data:`KEYED_NODE_KEYS`, never external text.
            keep: The id of the node that stays.
            dups: The ids of the nodes merged into it.
        """
        label = self._graph_label(label)
        ids = [keep, *dups]
        # Every id lookup here is ``UNWIND ... id(d) = i``, an id seek; ``id(d)
        # IN $dups`` would scan every node (FalkorDB v4.24.1 plans). In the
        # move, ``d`` is found first (``WITH k, d``): otherwise the planner
        # starts from ``o`` with a scan of every node.
        rel_types = self.run_query(
            "UNWIND $dups AS i MATCH (d)-[r]-() WHERE id(d) = i "
            "RETURN DISTINCT type(r) AS t",
            params={"dups": dups},
        ).result_set
        for rel in rel_types:
            rel_type = self._graph_label(rel["t"])
            # ON CREATE: an equal relationship the kept node has wins.
            for matched, made in self._MOVE_EDGE_PATTERNS:
                # Safety (AGENTS.md rule 9): label and rel_type pass
                # _graph_label and are backtick-quoted; ids are parameters.
                query = (
                    f"MATCH (k:`{label}`) WHERE id(k) = $keep "
                    "UNWIND $dups AS i MATCH (d) WHERE id(d) = i WITH k, d "
                    f"MATCH {matched.format(t=rel_type)} "
                    "WHERE NOT id(o) IN $ids "
                    f"MERGE {made.format(t=rel_type)} "
                    "ON CREATE SET n += properties(r) "
                    "DELETE r"
                )
                self.run_query(
                    cast(LiteralString, query),
                    params={"keep": keep, "dups": dups, "ids": ids},
                )

        self.run_query(
            cast(
                LiteralString,
                f"UNWIND $dups AS i MATCH (d:`{label}`) WHERE id(d) = i "
                "DETACH DELETE d",
            ),
            params={"dups": dups},
        )

    # One-off repair of the other keyed nodes (decision F2, 2026-12-31).

    #: The indexed string key of every keyed node type but ``Version``
    #: (:meth:`create_indexes`), each written and looked up in its stored form
    #: (:func:`~sbom_graph_model.identity_text.normalise_identity`; for
    #: ``License`` :meth:`_license_key`). ``GraphMeta.key`` is left out: its
    #: values are constants of this library. These labels and properties are
    #: the only ones :meth:`merge_duplicate_keyed_nodes` interpolates.
    KEYED_NODE_KEYS: tuple[tuple[str, str], ...] = (
        ("Defect", "id"),
        ("License", "spdx_id"),
        ("PointOfContact", "email"),
        ("SourceRepository", "url"),
        ("TrustScore", "purl"),
        ("SBOMRecord", "record_id"),
        ("PolicyAnnotation", "annotation_id"),
        ("VexStatement", "statement_id"),
    )

    def _stored_key(self, label: str, value: Any) -> str | None:
        """The stored form of one key of :data:`KEYED_NODE_KEYS`.

        Raises:
            IdentityTypeError: the stored key is not text or a number.
        """
        if label == "License" and isinstance(value, str):
            return self._license_key(value)
        return coerce_identity(value)

    def merge_duplicate_keyed_nodes(
        self, *, dry_run: bool = False
    ) -> dict[str, dict[str, int]]:
        """Normalise the keys of the keyed nodes and merge the duplicates.

        Before 2026-12-31 the keys in :data:`KEYED_NODE_KEYS` were stored as
        given. FalkorDB v4.24.1's index trims ASCII whitespace when it indexes
        a string but not when it looks one up (:mod:`~sbom_graph_model.
        identity_text`), so a padded key was never found again (each write
        made another node), and a lookup of ``'a'`` also returned the node
        stored as ``' a'``. For each label this:

        - strips each key to its stored form (:meth:`_stored_key`);
        - merges the nodes whose stored keys are then equal into the
          lowest-id one: relationships move with their type and properties
          (an equal one the kept node has wins), labels are united, and
          properties are united with the kept node's values winning;
        - leaves a node whose key is blank where it is and counts it as
          ``blank``: no lookup can reach it, and whether to delete it (and
          its relationships) is a person's decision, so it is logged, not
          deleted;
        - turns a number key into its text, and leaves a node whose key is of
          another type (a list, a bool) where it is, counted as ``invalid``
          (review M2): the run never fails on it.

        Not run automatically; run it once after upgrading with
        ``python -m sbom_graph_model.merge_duplicate_versions
        --keyed-entities``. Safe to run again: the next run finishes what an
        interrupted one left.

        Cost: the keys are read in pages by node id (one string per node) and
        grouped in memory, one label at a time; each duplicate group then
        takes a few id-seek queries. Benchmark (2026-12-31, FalkorDB v4.24.1
        in Docker on a laptop; ``tests/test_keyed_repair_benchmark_falkordb.py``
        bounds it loosely): 100,000 ``Defect`` nodes plus 1,000 padded
        duplicates, each with one relationship: dry run 1.4 s, repair 4.1 s,
        second run 1.4 s; peak Python memory 23 MB (``tracemalloc``), so
        about 230 bytes per node of the largest label.

        Args:
            dry_run: Count only; change nothing.

        Returns:
            ``{"Label.prop": {"groups", "removed", "normalised", "blank",
            "invalid"}}``
            for every entry of :data:`KEYED_NODE_KEYS`.
        """
        summary: dict[str, dict[str, int]] = {}
        for label, prop in self.KEYED_NODE_KEYS:
            summary[f"{label}.{prop}"] = self._repair_keyed_label(
                label, prop, dry_run=dry_run
            )
        return summary

    def _repair_keyed_label(
        self, label: str, prop: str, *, dry_run: bool
    ) -> dict[str, int]:
        """Repair one entry of :data:`KEYED_NODE_KEYS`; see the caller."""
        # Safety (AGENTS.md rule 9): label and prop come from the literal
        # KEYED_NODE_KEYS table, never from input; values are parameters.
        page_query = cast(
            LiteralString,
            f"MATCH (n:`{label}`) WHERE id(n) > $after "
            f"RETURN id(n) AS id, n.`{prop}` AS key ORDER BY id LIMIT $limit",
        )
        to_normalise: list[dict[str, Any]] = []
        groups: dict[Any, list[int]] = {}
        blank = 0
        invalid = 0
        after = -1
        while True:
            rows = self.run_query(
                page_query, params={"after": after, "limit": PAGE_ROWS}
            ).result_set
            for row in rows:
                node_id, raw = int(row["id"]), row["key"]
                try:
                    stored = self._stored_key(label, raw)
                except IdentityTypeError:
                    invalid += 1
                    continue
                if stored is None:
                    blank += 1
                    continue
                if stored != raw:
                    to_normalise.append({"id": node_id, "key": stored})
                groups.setdefault(stored, []).append(node_id)
            if len(rows) < PAGE_ROWS:
                break
            after = int(rows[-1]["id"])

        duplicate_groups = [ids for ids in groups.values() if len(ids) > 1]
        result = {
            "groups": len(duplicate_groups),
            "removed": sum(len(ids) - 1 for ids in duplicate_groups),
            "normalised": len(to_normalise),
            "blank": blank,
            "invalid": invalid,
        }
        if invalid:
            logger.warning(
                "%d %s nodes have a %s that is not text; left in place",
                invalid,
                label,
                prop,
            )
        if blank:
            # Counts only: a key can be personal data (an email).
            logger.warning(
                "%d %s nodes have a blank %s; left in place", blank, label, prop
            )
        if dry_run:
            return result

        set_key = cast(
            LiteralString,
            "UNWIND $rows AS row "
            f"MATCH (n:`{label}`) WHERE id(n) = row.id SET n.`{prop}` = row.key",
        )
        for start in range(0, len(to_normalise), self.MERGE_DUPLICATES_BATCH):
            self.run_query(
                set_key,
                params={
                    "rows": to_normalise[start : start + self.MERGE_DUPLICATES_BATCH]
                },
            )
        removed = 0
        for ids in duplicate_groups:
            removed += self._merge_keyed_group(label, sorted(ids))
        result["removed"] = removed
        logger.info(
            "%s.%s: normalised %d keys; merged %d duplicate groups, removed %d",
            label,
            prop,
            result["normalised"],
            result["groups"],
            removed,
        )
        return result

    def _merge_keyed_group(self, label: str, ids: list[int]) -> int:
        """Merge one group of keyed nodes into its lowest-id node.

        Returns:
            The number of nodes removed.
        """
        keep, dups = ids[0], ids[1:]
        rows = self.run_query(
            cast(
                LiteralString,
                f"UNWIND $ids AS i MATCH (n:`{label}`) WHERE id(n) = i "
                "RETURN id(n) AS id, labels(n) AS labels, properties(n) AS props",
            ),
            params={"ids": ids},
        ).result_set
        by_id = {int(r["id"]): r for r in rows}
        if keep not in by_id:
            return 0
        labels: set[str] = set()
        props: dict[str, Any] = {}
        # Kept node's values win: apply the others first, highest id first.
        for node_id in sorted(by_id, reverse=True):
            labels.update(self._graph_label(lb) for lb in by_id[node_id]["labels"])
            props.update(dict(by_id[node_id]["props"]))
        extra = sorted(labels - {label})
        # Safety (AGENTS.md rule 9): labels read from the graph pass
        # _graph_label and are backtick-quoted; values are parameters.
        set_labels = "".join(f":`{lb}`" for lb in extra)
        label_clause = f" SET k{set_labels}" if extra else ""
        self.run_query(
            cast(
                LiteralString,
                f"MATCH (k:`{label}`) WHERE id(k) = $keep SET k = $props{label_clause}",
            ),
            params={"keep": keep, "props": props},
        )
        present = [d for d in dups if d in by_id]
        if present:
            self._move_relationships_and_delete(label, keep, present)
        return len(present)

    @staticmethod
    def _validate_label(label: str, allowed: frozenset[str]) -> str:
        """Validate a Cypher node label against an allowlist.

        Prevents Cypher injection by ensuring only pre-approved, safe
        identifiers are interpolated into query strings.

        Args:
            label: The candidate label string.
            allowed: Set of permitted label values.

        Returns:
            The validated label.

        Raises:
            ValueError: If the label is not in the allowlist or contains
                unsafe characters.
        """
        if label not in allowed:
            raise ValueError(
                f"Invalid node label {label!r}: must be one of {sorted(allowed)}"
            )
        if not _SAFE_IDENTIFIER_RE.match(label):
            raise ValueError(f"Node label {label!r} contains unsafe characters")
        return label

    def run_query(
        self,
        query: LiteralString,
        params: dict[str, Any] | None = None,
        *,
        check_cap: bool = True,
    ):
        """Execute a query on the graph.

        Args:
            query: The Cypher query to run.
            params: Optional parameters for the query.
            check_cap: Raise when the result reaches the result-set cap
                (default). Pass ``False`` only for a query whose own
                ``LIMIT`` is below the cap, where a full result is expected.

        Returns:
            The result of the query.  ``result_set`` rows are converted
            from positional lists to dicts keyed by the column aliases
            so callers can use ``row["col"]`` / ``row.get("col")``.

        Raises:
            ResultCapReached: the result has :attr:`result_cap` rows or more,
                so FalkorDB may have cut it silently (threat model D4;
                ``docs/design/falkordb-query-limits.md``). Bulk reads page
                below the cap, so this means a query was missed. For a write
                the raise comes after the write was applied: only the
                returned rows may be cut, so writes should return counts.
            redis.exceptions.ResponseError: FalkorDB rejected the query, for
                example ``Query timed out`` after the 60 s per-query timeout.
        """
        result = self.graph.query(q=query, params=params, timeout=60000)
        if check_cap:
            check_result_cap(len(result.result_set or []), self.result_cap)
        return _DictQueryResult(result)

    # Query building utilities

    @staticmethod
    def _append_to_main_fields(
        field_name: str,
        value: Any | None,
        params: dict[str, Any],
        main_fields: str,
    ) -> tuple[str, dict[str, Any]]:
        """Build main fields for Neo4j MERGE query.

        Ensures values are not None because MERGE doesn't like null values.

        Args:
            field_name: The name of the field to add.
            value: The value to add to parameters.
            params: The parameter dictionary to update.
            main_fields: The main fields string to append to.

        Returns:
            Tuple of (updated main_fields string, updated params dict).
        """
        if value is not None:
            params[field_name] = value
            if len(main_fields) > 0:
                main_fields += ","
            main_fields += f"{field_name}: ${field_name}"
        return main_fields, params

    @staticmethod
    def _append_to_additional_fields(
        field_name: str,
        value: Any,
        params: dict[str, Any],
        additional_fields: str,
    ) -> tuple[str, dict[str, Any]]:
        """Build additional fields for Neo4j ON MATCH/ON CREATE.

        Args:
            field_name: The name of the field to add.
            value: The value to add to parameters.
            params: The parameter dictionary to update.
            additional_fields: The additional fields string to append to.

        Returns:
            Tuple of (updated additional_fields string, updated params dict).
        """
        if value is not None:
            if len(additional_fields) == 0:
                additional_fields += "SET\n\t"
            else:
                additional_fields += ",\n\t"
            params[field_name] = value
            additional_fields += f"n.{field_name} = ${field_name}"
        return additional_fields, params

    @staticmethod
    def _create_extended_query(
        name_value_pairs: list[tuple[str, Any]],
        params: dict[str, Any],
    ) -> tuple[str, dict[str, Any]]:
        """Create ON MATCH and ON CREATE sections for MERGE queries.

        Due to a limitation of the MERGE feature in Cypher, this utility
        function simplifies creation of the ON MATCH and ON CREATE sections
        that update property values of a Node or Edge.

        Args:
            name_value_pairs: List of (property_name, property_value) tuples.
            params: The parameter dictionary for the parameterized query.

        Returns:
            Tuple of (query section string, updated params dict).
        """
        additional_fields = ""
        for name, value in name_value_pairs:
            additional_fields, params = Persistence._append_to_additional_fields(
                field_name=name,
                value=value,
                params=params,
                additional_fields=additional_fields,
            )

        if len(additional_fields) > 0:
            extended_query = f"""
            ON MATCH
                {additional_fields}
            ON CREATE 
                {additional_fields}
            """
        else:
            extended_query = ""
        return extended_query, params

    @staticmethod
    def _get_purl_prefix(purl: str) -> str:
        """Extract project part of purl without version info.

        Args:
            purl: The package URL to extract prefix from.

        Returns:
            The purl up to and including the ``@`` that starts its version,
            without qualifiers or subpath; for a versionless purl, the purl
            itself without them.

        The version's ``@`` is the first one after the last ``/`` of the path.
        Before 2026-12-30 this took the first ``@`` anywhere, so an unencoded
        npm scope (``pkg:npm/@babel/core@7.0.0``) gave ``pkg:npm/@``, which
        matched every scoped package, and a versionless purl got a trailing
        ``@`` that never matched its own node. Callers also match the project
        name exactly, so a versionless prefix cannot pick up ``lodash-es`` for
        ``lodash``.
        """
        head = purl.split("#", 1)[0].split("?", 1)[0]
        at = head.find("@", head.rfind("/") + 1)
        return head[: at + 1] if at != -1 else head

    @staticmethod
    def _type_label_clause(project_type: str, *, set_type_property: bool) -> str:
        """Cypher that leaves node ``n`` with exactly one type label.

        ``Application`` wins over every other type: an application occurrence
        replaces any other type label, and any other occurrence changes the
        type only when the node is not already an application (lead L8). The
        ``type`` property (parameter ``$type``) moves with the label.

        Args:
            project_type: A member of :data:`ALLOWED_PROJECT_TYPES`.
            set_type_property: Also set ``n.type = $type``.

        Returns:
            Clauses to follow ``MERGE (n:Version ...)``.

        Raises:
            ValueError: ``project_type`` is not an allowed type.
        """
        if project_type not in ALLOWED_PROJECT_TYPES:
            raise ValueError(f"Invalid node label {project_type!r}")
        type_set = ", n.type = $type" if set_type_property else ""
        # Only ALLOWED_PROJECT_TYPES members are interpolated, backtick-quoted.
        if project_type == "Application":
            others = sorted(ALLOWED_PROJECT_TYPES - {"Application"})
            removes = ", ".join(f"n:`{label}`" for label in others)
            return f"REMOVE {removes}\nSET n:`Application`{type_set}"
        others = sorted(ALLOWED_PROJECT_TYPES - {"Application", project_type})
        removes = ", ".join(f"n:`{label}`" for label in others)
        # FOREACH over an empty or one-element list is Cypher's conditional
        # write: it skips the relabel when the node is already an application.
        return (
            "FOREACH (_ IN CASE WHEN n:`Application` THEN [] ELSE [1] END |\n"
            f"    REMOVE {removes}\n"
            f"    SET n:`{project_type}`{type_set})"
        )

    # Node creation methods

    def create_project_version(self, version: Version) -> None:
        """Persist a Version node and associate it with its project.

        Creates a Version node in the database and associates it with
        a HAS_VERSION edge if the project is an application.

        An external node (not internal by ``INTERNAL_PREFIXES``, and not
        already carrying ``INTERNAL`` or ``FALKORDB_INTERNAL_LABEL``) whose
        purl deps.dev covers also gets ``upstream_key``
        (:func:`sbom_graph_model.upstream_key.upstream_key_for_purl`), in the
        same query. Cost, 2,000-component CycloneDX SBOM on FalkorDB v4.24.1:
        about 1.8 s to ingest with or without the key, within noise
        (``tests/test_upstream_ingest_falkordb.py``).

        **Identity (lead L8, decision F1).** The node is found by ``name``,
        ``project_name``, ``project_group`` and ``package_url`` only, exactly:
        a field missing from the version must be missing on the node
        (:meth:`_identity_match`), so a no-group, no-purl occurrence never
        lands on a grouped node with a purl. It is created when there is
        none, in the same query (a guarded lookup and a conditional
        ``CREATE``, not a ``MERGE``, which cannot carry the guards); labels
        are set afterwards in the same query. Before
        2026-12-30 the type and internal labels were part of the MERGE
        pattern, so a package that was the root of its own SBOM
        (``Application``) and a component elsewhere (``Library``), or that one
        ingest path saw as internal and the other did not, became two nodes.
        The label rules:

        - exactly one type label; ``Application`` wins, so a component
          occurrence never demotes an application to ``Library``, and an
          application occurrence promotes a library node (``type`` follows);
        - the internal label, ``FALKORDB_INTERNAL_LABEL`` (default
          ``INTERNAL``, lead L7), is added when the project is internal by
          the prefix rules and never removed here
          (:meth:`apply_internal_label_for_prefix_rules` owns labelling);
        - ``upstream_key`` is set only when, after the labels, the node has
          neither ``INTERNAL`` nor the configured label.

        :meth:`merge_duplicate_versions` merges the duplicates made before.

        Benchmark (2026-12-30, FalkorDB v4.24.1 in Docker on a laptop,
        2,000-component CycloneDX SBOM, median of 3,
        ``tests/test_ingest_cost_falkordb.py``): this method takes 1.3-1.4 s
        for the 2,000 nodes on an empty graph and 3.0-3.3 s on a graph that
        already holds 20 other releases of each package, the same with and
        without the ``Version.package_url`` index; the whole ingest takes
        1.9-2.1 s on an empty graph, as before the identity change. Re-run
        after decision F1 (2026-12-31, same set-up, two runs): 1.44-1.50 s on
        an empty graph and 2.8-3.2 s with 20 other releases; the whole ingest
        2.15-2.21 s on an empty graph, so the guarded lookup costs about 5 to
        10 per cent of an ingest of new nodes and nothing measurable on a
        populated graph.

        Args:
            version: The Version to persist.

        Raises:
            ValueError: If version or version.project is None.
        """
        if version is None:
            logger.warning("Cannot create project version: version is None")
            return

        if version.project is None:
            logger.warning(
                "Cannot create project version: project is None for version %s",
                version.version,
            )
            return

        identity = self._version_identity(version)
        if identity is None:
            return
        if identity["project_name"] is None:
            # Refused, not stored without a name: with project_name omitted the
            # MERGE would match any node of the same version and group, so
            # every unnamed component of a group would become one node.
            logger.warning(
                "Cannot create project version: project name is empty (version %s)",
                identity["name"],
            )
            return

        purl_value = identity["package_url"]
        if purl_value is None:
            logger.debug("Version has no purl: %s", version)

        identity_map, guard_e, params = self._identity_match("e", identity)
        _, guard_n, _ = self._identity_match("n", identity)

        set_pairs: list[tuple[str, Any]] = [
            ("app_id", version.project.application_id if version.project else None),
            ("public_id", version.project.public_app_id if version.project else None),
            # ``type`` is not here: it follows the type label (see
            # _type_label_clause), so a component occurrence cannot set it
            # back to Library on an application.
            ("repo", version.project.repo if version.project else None),
            ("sbom_format", version.sbom_format),
        ]

        if version.project and version.project.type == ProjectType.Application:
            set_pairs.append(("scan_id", version.scan_id))

        set_clause = ""
        for field_name, value in set_pairs:
            set_clause, params = self._append_to_additional_fields(
                field_name=field_name,
                value=value,
                params=params,
                additional_fields=set_clause,
            )

        raw_type = "Library"
        if version.project and version.project.type is not None:
            type_val = version.project.type
            raw_type = (
                type_val.name if hasattr(type_val, "name") else str(type_val).title()
            )
        project_type = self._validate_label(raw_type, ALLOWED_PROJECT_TYPES)

        internal = version.project is not None and self.is_internal(version.project)
        configured = self._validate_secondary_label_fragment(self._internal_label())

        project_type_value = version.project.type if version.project else None
        if project_type_value is not None:
            params["type"] = project_type_value
        type_clause = self._type_label_clause(
            project_type, set_type_property=project_type_value is not None
        )
        # Added, never removed: the admin back-fill owns internal labelling.
        # A node keyed while another path saw it as external loses its key
        # now: an internal node never keeps an upstream_key (§4.1), nor the
        # deps.dev answer stored for that key unless it came from the graph
        # (certifier review, residual 1; as the admin back-fill does).
        internal_clause = (
            f"SET n:`{configured}` REMOVE n.upstream_key\n"
            + _CLEAR_DEPSDEV_ANSWER_CLAUSE
            if internal
            else ""
        )

        upstream_clause = ""
        upstream_key = None if internal else upstream_key_for_purl(purl_value or "")
        if upstream_key is not None:
            # docs/design/dependency-freshness-upstream.md §4.1: only external
            # nodes get a key. The node may already exist and carry the
            # internal label (applied after INTERNAL_PREFIXES grew, or by the
            # other ingest path, which merges the admin overlay), so the
            # guard is in the query, after the labels are set, for both the
            # literal label older readers use and the configured one. In the
            # same query, so ingest makes no extra round trip (benchmark in
            # test_upstream_ingest_falkordb.py).
            labels = sorted({"INTERNAL", configured})
            guard = " AND ".join(f"NOT n:`{label}`" for label in labels)
            upstream_clause = f"""
            WITH n
            WHERE {guard}
            SET n.upstream_key = $upstream_key
            """
            params["upstream_key"] = upstream_key

        # Safety (AGENTS.md rule 9): identity_map, the guards and set_clause
        # use only the hardcoded field names with parameterised values;
        # type_clause interpolates only ALLOWED_PROJECT_TYPES members
        # (project_type is validated against it above); internal_clause and
        # upstream_clause interpolate only labels checked by
        # _validate_secondary_label_fragment, backtick-quoted because
        # allowlisted values such as "Machine-Learning-Model" contain hyphens
        # (CWE-20). Labels are not in the identity pattern: the identity is
        # the properties alone (lead L8).
        #
        # Not a MERGE (decision F1, 2026-12-31): a missing identity field must
        # match only a node without it, and FalkorDB's MERGE cannot carry the
        # ``IS NULL`` guards. So: find the node with the guards, create it when
        # there is none, then find it again to set the rest. The guards are on
        # the OPTIONAL MATCH itself: FalkorDB v4.24.1 drops a ``WITH ... WHERE``
        # filter that follows a leading OPTIONAL MATCH. The read and the
        # create are one query, and FalkorDB runs a writing query under the
        # graph's write lock from start to end, so two ingests of one
        # identity cannot both create it (tested with concurrent writers in
        # tests/test_identity_missing_falkordb.py).
        query = f"""
            OPTIONAL MATCH (e:Version {{{identity_map}}})
            {guard_e}
            WITH collect(e) AS found
            FOREACH (_ IN CASE WHEN size(found) = 0 THEN [1] ELSE [] END |
                CREATE (:Version {{{identity_map}}}))
            WITH found
            MATCH (n:Version {{{identity_map}}})
            {guard_n}
            {set_clause}
            {type_clause}
            {internal_clause}
            {upstream_clause}
        """

        logger.info(
            "Creating Version node for project=%s version=%s type=%s internal=%s",
            identity["project_name"],
            identity["name"],
            project_type,
            internal,
        )
        logger.debug("Version upsert query: %s | param_keys: %s", query, sorted(params))
        self.run_query(query=cast(LiteralString, query), params=params)

        # Add scan_id to the version's scan_ids list. A missing version is a
        # valid identity (review L2), so only a missing scan_id is skipped:
        # [null] is not a storable property value.
        if version.scan_id is not None:
            logger.debug(
                "Adding scan ID %s to version %s of project %s",
                version.scan_id,
                identity["name"],
                identity["project_name"],
            )
            self._append_scan_id(identity, version.scan_id)

    @staticmethod
    def _version_identity(version: Version) -> dict[str, Any] | None:
        """Return the normalised identity properties of a Version.

        Every query that finds a Version node by identity uses these values
        (:mod:`sbom_graph_model.identity_text`: FalkorDB's index cannot find a
        blank or whitespace-padded string, so none is ever stored).

        Values go through
        :func:`~sbom_graph_model.identity_text.coerce_identity` (review M2): a
        number is stored as its text, so ``1`` and ``"1"`` are one identity.

        Returns:
            ``name``, ``project_name``, ``project_group`` and ``package_url``,
            each ``None`` when missing or blank; or ``None`` (with a warning
            naming the type only) when a value is of another type, such as a
            list ``group``: no node is stored or found for it.
        """
        project = version.project
        try:
            return {
                "name": coerce_identity(version.version),
                "project_name": coerce_identity(project.name if project else None),
                "project_group": coerce_identity(project.group if project else None),
                "package_url": coerce_identity(project.purl if project else None),
            }
        except IdentityTypeError as exc:
            logger.warning("Ignoring a Version identity: %s", exc)
            return None

    @classmethod
    def _identity_match(
        cls,
        var: str,
        identity: dict[str, Any],
        prefix: str = "",
        param_names: dict[str, str] | None = None,
    ) -> tuple[str, str, dict[str, Any]]:
        """Build the exact identity match of one Version node.

        The rule (decision F1, 2026-12-31): a node matches only when every
        identity field present in ``identity`` is equal on the node, and
        every field missing from it (``None``) is missing on the node too;
        a missing value is equal only to a missing value. Before, the missing
        fields were left out of the pattern, so a no-group, no-purl
        occurrence matched (and was merged into) a grouped node with a purl.

        Args:
            var: The Cypher variable, a literal of the caller.
            identity: The normalised identity (:meth:`_version_identity`);
                ``project_name`` must be present.
            prefix: Prepended to each parameter name, to match two nodes in
                one query.
            param_names: Parameter names for some fields, overriding
                ``prefix + field``.

        Returns:
            ``(map, where, params)``: the property map for
            ``(var:Version {map})`` (present fields, as parameters), the
            ``WHERE var.f IS NULL AND ...`` clause for the missing fields
            (empty when none is missing), and the parameters.

        Raises:
            ValueError: ``project_name`` is missing; no caller stores or links
                a Version without one, and a map without it would match
                nodes of every project.
        """
        if identity.get("project_name") is None:
            raise ValueError("a Version identity needs a project name")
        names = param_names or {}
        props: list[str] = []
        missing: list[str] = []
        params: dict[str, Any] = {}
        for field in cls._VERSION_IDENTITY_FIELDS:
            value = identity.get(field)
            if value is None:
                missing.append(f"{var}.{field} IS NULL")
                continue
            param = names.get(field, prefix + field)
            params[param] = value
            props.append(f"{field}: ${param}")
        where = "WHERE " + " AND ".join(missing) if missing else ""
        return ", ".join(props), where, params

    def _append_scan_id(self, identity: dict[str, Any], scan_id: Any) -> None:
        """Append a scan_id to the Version node with this identity.

        Matches the exact identity :meth:`create_project_version` stored
        (:meth:`_identity_match`): a missing ``project_group`` or
        ``package_url`` matches only a node without it, so the scan_id never
        lands on another node of the same name and version (decision F1).

        Args:
            identity: The normalised identity (:meth:`_version_identity`).
            scan_id: The scan_id to record.
        """
        identity_map, where, params = self._identity_match("p", identity)
        params["scan_id"] = scan_id
        guard = f"{where} AND" if where else "WHERE"
        # Safety: identity_map and the guard use only hardcoded field names
        # with parameterised values (_identity_match).
        query = f"""
                    MATCH (p:Version {{{identity_map}}})
                    {guard} NOT $scan_id IN coalesce(p.scan_ids, [])
                    SET p.scan_ids = coalesce(p.scan_ids, []) + [$scan_id]
                """
        self.run_query(query=cast(LiteralString, query), params=params)

    def create_defect(self, defect: Defect) -> None:
        """Persist a Defect node to the database.

        Args:
            defect: The Defect to persist.
        """
        if defect is None:
            logger.warning("Cannot create defect: defect is None")
            return

        # The stored form of the key (decision F2): FalkorDB's index cannot
        # find a blank or padded string, so a blank id is no defect.
        defect_id = _key_text(defect.id)
        if defect_id is None:
            logger.warning("Cannot create defect: defect id is empty")
            return

        params = {"id": defect_id}

        name_value_pairs: list[tuple[str, Any]] = [
            ("source", defect.source),
            ("severity", defect.severity),
            ("cwes", defect.cwes),
            ("cvss", defect.cvss),
            ("cvss_string", defect.cvss_string),
            ("description", defect.description),
            ("last_enriched_at", defect.last_enriched_at),
            ("enrichment_source", defect.enrichment_source),
            ("aliases", defect.aliases if defect.aliases else None),
        ]

        extended_query, params = self._create_extended_query(
            name_value_pairs=name_value_pairs,
            params=params,
        )

        # Safety: the only dynamic part is extended_query which is built from
        # hardcoded field names with parameterized values — no external
        # identifiers are interpolated.
        query = f"""
            MERGE (
                n:Defect {{
                    id: $id
                }}
            )
            {extended_query}
        """
        logger.info(
            "Creating Defect node id=%s severity=%s", defect_id, defect.severity
        )
        logger.debug("Defect MERGE query: %s | param_keys: %s", query, sorted(params))
        self.run_query(query=cast(LiteralString, query), params=params)

    def update_defect_enrichment(
        self,
        defect_id: str,
        source: str,
        aliases: list[str] | None = None,
        timestamp: str | None = None,
    ) -> None:
        """Update enrichment metadata on an existing Defect node.

        Args:
            defect_id: The defect identifier.
            source: The enrichment source (e.g. "osv").
            aliases: List of cross-reference IDs.
            timestamp: ISO timestamp of enrichment.
        """
        defect_id = _key_text(defect_id)  # stored form (decision F2)
        if not defect_id:
            return

        params: dict[str, Any] = {
            "defect_id": defect_id,
            "enrichment_source": source,
            "last_enriched_at": timestamp,
        }
        alias_clause = ""
        if aliases:
            params["aliases"] = aliases
            alias_clause = ",\n                d.aliases = $aliases"

        query = f"""
            MATCH (d:Defect {{id: $defect_id}})
            SET d.enrichment_source = $enrichment_source,
                d.last_enriched_at = $last_enriched_at
                {alias_clause}
        """
        logger.info("Updating enrichment on defect %s source=%s", defect_id, source)
        self.run_query(query=cast(LiteralString, query), params=params)

    def get_packages_needing_enrichment(self, older_than_hours: int = 24) -> list[str]:
        """Return purls that have never been enriched or are stale.

        A package needs enrichment if either:
        - It has no linked Defect with ``last_enriched_at`` set, or
        - Its most-recent ``last_enriched_at`` is older than the threshold.

        Args:
            older_than_hours: Hours after which enrichment is considered stale.

        Returns:
            List of package URL strings.
        """
        cutoff = datetime.now(tz=UTC) - timedelta(hours=older_than_hours)
        cutoff_str = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")
        result = self.run_query(
            query=(
                "MATCH (v:Version) WHERE v.package_url IS NOT NULL "
                "OPTIONAL MATCH (v)-[:HAS_DEFECT]->(:VersionDefect)"
                "-[:IS]->(d:Defect) "
                "WITH v.package_url AS purl, "
                "max(d.last_enriched_at) AS latest "
                "WHERE latest IS NULL OR latest < $cutoff "
                "RETURN DISTINCT purl"
            ),
            params={"cutoff": cutoff_str},
        )
        return [row["purl"] for row in result.result_set if row.get("purl")]

    def create_policy_annotation(
        self,
        annotation_id: str,
        policy_type: str,
        justification: str,
        created_by: str,
        created_at: str,
        expires_at: str | None = None,
    ) -> None:
        """Create a PolicyAnnotation node.

        Args:
            annotation_id: Unique ID (UUID).
            policy_type: One of "bad", "good", "hold".
            justification: Reason for the annotation.
            created_by: Username of the creator.
            created_at: ISO timestamp.
            expires_at: Optional expiry ISO timestamp.
        """
        annotation_id = _key_text(annotation_id)  # decision F2
        if not annotation_id:
            logger.warning("Cannot create policy annotation: annotation_id is empty")
            return

        safe_type = PolicyType.from_str(policy_type)

        params: dict[str, Any] = {
            "annotation_id": annotation_id,
            "policy_type": safe_type,
            "justification": justification,
            "created_by": created_by,
            "created_at": created_at,
        }

        expires_clause = ""
        if expires_at:
            params["expires_at"] = expires_at
            expires_clause = ", n.expires_at = $expires_at"

        query = f"""
            MERGE (n:PolicyAnnotation {{annotation_id: $annotation_id}})
            ON CREATE SET
                n.type = $policy_type,
                n.justification = $justification,
                n.created_by = $created_by,
                n.created_at = $created_at
                {expires_clause}
            ON MATCH SET
                n.type = $policy_type,
                n.justification = $justification
                {expires_clause}
        """
        logger.info("Creating PolicyAnnotation id=%s type=%s", annotation_id, safe_type)
        self.run_query(query=cast(LiteralString, query), params=params)

    def link_policy_to_version(self, purl: str, annotation_id: str) -> None:
        """Create a HAS_POLICY edge between a Version and a PolicyAnnotation.

        Args:
            purl: The package URL of the version.
            annotation_id: The annotation ID.
        """
        # The stored forms of the keys (identity_text, review D3, decision F2).
        purl = _key_text(purl)
        annotation_id = _key_text(annotation_id)
        if not purl or not annotation_id:
            logger.warning(
                "Cannot create HAS_POLICY edge: purl=%s annotation_id=%s",
                purl,
                annotation_id,
            )
            return

        query = """
            MATCH (v:Version {package_url: $purl})
            MATCH (a:PolicyAnnotation {annotation_id: $annotation_id})
            MERGE (v)-[:HAS_POLICY]->(a)
        """
        logger.info(
            "Creating HAS_POLICY edge purl=%s -> annotation=%s", purl, annotation_id
        )
        self.run_query(
            query=query, params={"purl": purl, "annotation_id": annotation_id}
        )

    def delete_policy_annotation(self, annotation_id: str) -> bool:
        """Delete a PolicyAnnotation and its edges.

        Args:
            annotation_id: The annotation ID to delete.

        Returns:
            True if a node was deleted, False if not found.
        """
        annotation_id = _key_text(annotation_id)  # decision F2
        if not annotation_id:
            return False

        result = self.run_query(
            query="""
                MATCH (a:PolicyAnnotation {annotation_id: $annotation_id})
                DETACH DELETE a
                RETURN 1 AS deleted
            """,
            params={"annotation_id": annotation_id},
        )
        deleted = bool(result.result_set)
        if deleted:
            logger.info("Deleted PolicyAnnotation id=%s", annotation_id)
        return deleted

    def create_point_of_contact(
        self,
        email: str,
        team: str | None = None,
        slack_channel: str | None = None,
    ) -> None:
        """Create or update a PointOfContact node.

        Uses ``email`` as the MERGE key.

        Args:
            email: Contact email address.
            team: Team name.
            slack_channel: Slack channel.
        """
        email = _key_text(email)  # the stored form (decision F2)
        if not email:
            logger.warning("Cannot create point of contact: email is empty")
            return

        params: dict[str, Any] = {"email": email}
        name_value_pairs: list[tuple[str, Any]] = [
            ("team", team),
            ("slack_channel", slack_channel),
        ]

        extended_query, params = self._create_extended_query(
            name_value_pairs=name_value_pairs,
            params=params,
        )

        query = f"""
            MERGE (n:PointOfContact {{email: $email}})
            {extended_query}
        """
        # No email in the log (review L5, AGENTS.md rule 10): it is personal
        # data with no purpose here.
        logger.info("Creating PointOfContact (team=%s)", team)
        self.run_query(query=cast(LiteralString, query), params=params)

    def link_contact_to_version(self, email: str, purl: str) -> None:
        """Create a CONTACT_FOR edge between a PointOfContact and a Version.

        Args:
            email: The contact email.
            purl: The package URL of the version.
        """
        # The stored forms of the keys (identity_text, review D3, decision F2).
        purl = _key_text(purl)
        email = _key_text(email)
        if not email or not purl:
            # Which value is missing, not the email (review L5).
            logger.warning(
                "Cannot create CONTACT_FOR edge: email given=%s purl=%s",
                bool(email),
                purl,
            )
            return

        query = """
            MATCH (c:PointOfContact {email: $email})
            MATCH (v:Version {package_url: $purl})
            MERGE (c)-[:CONTACT_FOR]->(v)
        """
        logger.info("Creating CONTACT_FOR edge -> purl=%s", purl)  # no email (L5)
        self.run_query(query=query, params={"email": email, "purl": purl})

    def create_vex_statement(
        self,
        statement_id: str,
        status: str,
        justification: str | None = None,
        impact_statement: str | None = None,
        action_statement: str | None = None,
        source_document: str | None = None,
        timestamp: str | None = None,
    ) -> None:
        """Create or update a VexStatement node.

        Args:
            statement_id: Unique ID (UUID).
            status: One of not_affected, affected, fixed, under_investigation.
            justification: Reason for the status.
            impact_statement: Impact description.
            action_statement: Recommended action.
            source_document: Source document URI.
            timestamp: ISO timestamp.
        """
        statement_id = _key_text(statement_id)  # decision F2
        if not statement_id:
            logger.warning("Cannot create VEX statement: statement_id is empty")
            return

        safe_status = VexStatus.from_str(status)

        params: dict[str, Any] = {"statement_id": statement_id}
        name_value_pairs: list[tuple[str, Any]] = [
            ("status", safe_status),
            ("justification", justification),
            ("impact_statement", impact_statement),
            ("action_statement", action_statement),
            ("source_document", source_document),
            ("timestamp", timestamp),
        ]

        extended_query, params = self._create_extended_query(
            name_value_pairs=name_value_pairs,
            params=params,
        )

        query = f"""
            MERGE (n:VexStatement {{statement_id: $statement_id}})
            {extended_query}
        """
        logger.info("Creating VexStatement id=%s status=%s", statement_id, safe_status)
        self.run_query(query=cast(LiteralString, query), params=params)

    def link_vex_to_version(self, statement_id: str, purl: str) -> None:
        """Create a HAS_VEX edge between a Version and a VexStatement.

        Args:
            statement_id: The VEX statement ID.
            purl: The package URL of the version.
        """
        # The stored forms of the keys (identity_text, review D3, decision F2).
        purl = _key_text(purl)
        statement_id = _key_text(statement_id)
        if not statement_id or not purl:
            return

        query = """
            MATCH (v:Version {package_url: $purl})
            MATCH (s:VexStatement {statement_id: $statement_id})
            MERGE (v)-[:HAS_VEX]->(s)
        """
        logger.info("Creating HAS_VEX edge purl=%s -> statement=%s", purl, statement_id)
        self.run_query(query=query, params={"purl": purl, "statement_id": statement_id})

    def link_vex_to_defect(self, statement_id: str, defect_id: str) -> None:
        """Create a REFERS_TO edge between a VexStatement and a Defect.

        Args:
            statement_id: The VEX statement ID.
            defect_id: The defect/vulnerability ID.
        """
        # The stored forms of the keys (decision F2).
        statement_id = _key_text(statement_id)
        defect_id = _key_text(defect_id)
        if not statement_id or not defect_id:
            return

        query = """
            MATCH (s:VexStatement {statement_id: $statement_id})
            MATCH (d:Defect {id: $defect_id})
            MERGE (s)-[:REFERS_TO]->(d)
        """
        logger.info(
            "Creating REFERS_TO edge statement=%s -> defect=%s", statement_id, defect_id
        )
        self.run_query(
            query=query,
            params={"statement_id": statement_id, "defect_id": defect_id},
        )

    # Source repository methods

    def create_source_repository(
        self,
        url: str,
        vcs_type: str | None = None,
        namespace: str | None = None,
        name: str | None = None,
        tag: str | None = None,
        commit: str | None = None,
    ) -> None:
        """Create or update a SourceRepository node.

        Uses ``url`` as the MERGE key.

        Args:
            url: Canonical repository URL.
            vcs_type: Version control type (e.g. "git", "svn").
            namespace: Hosting platform (e.g. "github.com").
            name: Repository path (e.g. "org/repo").
            tag: Tag for the linked version.
            commit: Commit hash for the linked version.
        """
        url = _key_text(url)  # the stored form (decision F2)
        if not url:
            logger.warning("Cannot create source repository: url is empty")
            return

        params: dict[str, Any] = {"url": url}
        name_value_pairs: list[tuple[str, Any]] = [
            ("vcs_type", vcs_type),
            ("namespace", namespace),
            ("name", name),
            ("tag", tag),
            ("commit_hash", commit),
        ]

        extended_query, params = self._create_extended_query(
            name_value_pairs=name_value_pairs,
            params=params,
        )

        query = f"""
            MERGE (n:SourceRepository {{url: $url}})
            {extended_query}
        """
        logger.info("Creating SourceRepository url=%s", url)
        self.run_query(query=cast(LiteralString, query), params=params)

    def link_version_to_source(self, purl: str, repo_url: str) -> None:
        """Create a HAS_SOURCE edge between a Version and a SourceRepository.

        Args:
            purl: The package URL of the version.
            repo_url: The repository URL.
        """
        # The stored forms of the keys (identity_text, review D3, decision F2).
        purl = _key_text(purl)
        repo_url = _key_text(repo_url)
        if not purl or not repo_url:
            logger.warning(
                "Cannot create HAS_SOURCE edge: purl=%s repo_url=%s",
                purl,
                repo_url,
            )
            return

        query = """
            MATCH (v:Version {package_url: $purl})
            MATCH (r:SourceRepository {url: $repo_url})
            MERGE (v)-[:HAS_SOURCE]->(r)
        """
        logger.info("Creating HAS_SOURCE edge purl=%s -> repo=%s", purl, repo_url)
        self.run_query(query=query, params={"purl": purl, "repo_url": repo_url})

    @classmethod
    def _version_match_by_name(
        cls,
        project_name: str | None,
        project_group: str | None,
        version_name: str | None,
        package_url: str | None = None,
    ) -> tuple[str, dict[str, Any]] | None:
        """Build the ``MATCH`` pattern for a Version found by its identity.

        The values are normalised first (:mod:`sbom_graph_model.identity_text`),
        so a blank or padded value matches the node ingest stored. The match
        is exact (:meth:`_identity_match`, decision F1): a missing group or
        purl matches only a node without one. Before 2026-12-31 the purl was
        not part of this match and a missing group was left out, so a link for
        a no-group, no-purl component landed on every node of that name and
        version.

        Returns:
            ``(pattern, params)``, the pattern being ``(v:Version {...})``
            followed by its ``WHERE`` guard when a field is missing, or
            ``None`` when the project name is blank (ingest refuses one, so no
            node has that identity) or a value is not text or a number. A
            missing version is an identity like any other (review L2,
            2026-12-31): it matches the node stored without one, as
            :meth:`create_dependency` does; before, it was refused, so a
            version-less component got no licence or source edge.
        """
        version = Version()
        version.version = version_name
        version.project = Project()
        version.project.name = project_name
        version.project.group = project_group
        version.project.purl = package_url
        identity = cls._version_identity(version)
        if identity is None:
            return None
        if identity["project_name"] is None:
            logger.warning("Cannot link a Version without a project name")
            return None
        identity_map, where, params = cls._identity_match(
            "v", identity, param_names={"name": "version_name"}
        )
        return f"(v:Version {{{identity_map}}}) {where}".rstrip(), params

    def link_version_to_source_by_name(
        self,
        project_name: str,
        project_group: str | None,
        version_name: str,
        repo_url: str,
        *,
        package_url: str | None = None,
    ) -> None:
        """Create a HAS_SOURCE edge using version identity fields.

        The Version is matched on its whole identity (decision F1,
        2026-12-31): pass the component's ``package_url``; without one, only
        a node that has no purl matches.

        Args:
            project_name: The project name.
            project_group: The project group (may be None).
            version_name: The version string.
            repo_url: The repository URL.
            package_url: The component's purl, or ``None`` when it has none.
        """
        repo_url = _key_text(repo_url)  # the stored form (decision F2)
        if not repo_url:
            return

        found = self._version_match_by_name(
            project_name, project_group, version_name, package_url
        )
        if found is None:
            return
        version_match, params = found
        params["repo_url"] = repo_url
        # Safety: version_match is a hardcoded pattern with parameterised
        # values (_version_match_by_name).
        query = f"""
                MATCH {version_match}
                MATCH (r:SourceRepository {{url: $repo_url}})
                MERGE (v)-[:HAS_SOURCE]->(r)
            """

        logger.info(
            "Creating HAS_SOURCE edge %s/%s -> %s",
            params["project_name"],
            params.get("version_name"),
            repo_url,
        )
        self.run_query(query=cast(LiteralString, query), params=params)

    # Edge creation methods

    def create_dependency(self, parent: Version, child: Version) -> None:
        """Connect a dependency version to its parent version.

        Matches both ends on identity properties only, never on type or
        internal labels, so it finds the one node per identity that
        :meth:`create_project_version` keeps (lead L8). Each end matches
        exactly (:meth:`_identity_match`, decision F1, 2026-12-31): a missing
        group or purl matches only a node without one, and a present purl
        must be equal. Before, an end without a group was found by
        ``package_url STARTS WITH`` the purl up to its version (so a node
        with other qualifiers matched too) and the purl of a grouped end was
        not checked at all; an end with neither a group nor a purl was
        refused as ambiguous. With the exact match it is not ambiguous, so it
        is linked. Benchmark
        (2026-12-30, FalkorDB v4.24.1, ``tests/test_ingest_cost_falkordb.py``):
        the 2,000 edges of a 2,000-component SBOM take 0.6-0.8 s, empty graph
        or one holding 20 other releases of each package, with or without
        the ``Version.package_url`` index.

        Args:
            parent: The parent version.
            child: The dependency version.
        """
        if parent is None or child is None:
            logger.warning("Cannot create dependency: parent or child is None")
            return

        if parent.project is None or child.project is None:
            logger.warning(
                "Cannot create dependency: parent.project or child.project is None"
            )
            return

        # The same normalised identity as the nodes ingest stored.
        parent_id = self._version_identity(parent)
        child_id = self._version_identity(child)
        if parent_id is None or child_id is None:
            return
        if parent_id["project_name"] is None or child_id["project_name"] is None:
            logger.warning("Cannot create dependency: a project name is empty")
            return
        pv_map, pv_where, params = self._identity_match(
            "pv", parent_id, prefix="parent_"
        )
        cv_map, cv_where, child_params = self._identity_match(
            "cv", child_id, prefix="child_"
        )
        params.update(child_params)

        # Safety: the maps and guards are built from hardcoded field names
        # with parameterised values (_identity_match), no external identifiers.
        query = f"""
            MATCH (pv:Version {{{pv_map}}})
            {pv_where}
            CALL {{
                MATCH (cv:Version {{{cv_map}}})
                {cv_where}
                RETURN cv
            }}
            MERGE (pv)-[:DEPENDENCY_VERSION]->(cv)
        """
        logger.info(
            "Creating dependency edge %s/%s -> %s/%s",
            parent.project.name if parent.project else "?",
            parent.version,
            child.project.name if child.project else "?",
            child.version,
        )
        logger.debug(
            "Dependency MERGE query: %s | param_keys: %s", query, sorted(params)
        )
        self.run_query(query=cast(LiteralString, query), params=params)

    def create_version_defect(self, version_defect: VersionDefect) -> None:
        """Connect a project version to a Defect.

        The Version is matched exactly (:meth:`_identity_match`, decision F1,
        2026-12-31), as in :meth:`create_dependency`; a version with neither a
        group nor a purl is linked to the one node without either.

        Args:
            version_defect: The VersionDefect relationship to create.
        """
        if version_defect is None:
            logger.warning("Cannot create version_defect: version_defect is None")
            return

        if version_defect.project_version is None:
            logger.warning("Cannot create version_defect: project_version is None")
            return

        if version_defect.project_version.project is None:
            logger.warning(
                "Cannot create version_defect: project_version.project is None"
            )
            return

        if version_defect.defect is None:
            logger.warning("Cannot create version_defect: defect is None")
            return

        identity = self._version_identity(version_defect.project_version)
        if identity is None:
            return
        if identity["project_name"] is None:
            logger.warning("Cannot create version_defect: project name is empty")
            return

        pv_map, pv_where, params = self._identity_match(
            "pv", identity, param_names={"name": "version_name"}
        )
        defect_id = _key_text(version_defect.defect.id)
        if defect_id is None:
            logger.warning("Cannot create version_defect: defect id is empty")
            return
        params["id"] = defect_id

        # Safety: the map and guard are built from hardcoded field names with
        # parameterised values (_identity_match), no external identifiers.
        query = f"""
                MATCH (pv:Version {{{pv_map}}})
                {pv_where}
                CALL {{
                    MATCH (defect:Defect {{id: $id}})
                    RETURN defect
                }}
                MERGE (pv)-[:VERSION_DEFECT]->(defect)
            """

        logger.info(
            "Creating version-defect edge version=%s project=%s defect=%s",
            identity["name"],
            identity["project_name"],
            defect_id,
        )
        logger.debug(
            "VersionDefect MERGE query: %s | param_keys: %s", query, sorted(params)
        )
        self.run_query(query=cast(LiteralString, query), params=params)

    # License methods

    @staticmethod
    def _clean_license_text(value: str) -> str:
        """Sanitise SBOM-derived freetext license identifiers.

        Strips CR/LF/tab (prevents log + stored injection, CWE-117) and bounds
        length (CWE-400). ``spdx_id`` is used as the License MERGE key, so a
        newline in an attacker-supplied freetext license name must not reach the
        logs or the graph verbatim.
        """
        return (
            value.replace("\r", " ").replace("\n", " ").replace("\t", " ").strip()[:255]
        )

    @classmethod
    def _license_key(cls, spdx_id: Any) -> Any:
        """Return the stored form of a ``License.spdx_id``, or ``None``.

        The same at every write and lookup (decision F2, 2026-12-31): the
        freetext clean-up (:meth:`_clean_license_text`), then
        :func:`~sbom_graph_model.identity_text.normalise_identity`, because
        the cut to 255 characters can leave trailing whitespace the index
        would trim. A value that is not a string is returned unchanged.
        """
        if not isinstance(spdx_id, str):
            # A number is its text; another type is no licence (review M2).
            return _key_text(spdx_id)
        return normalise_identity(cls._clean_license_text(spdx_id))

    def create_license(
        self,
        spdx_id: str,
        name: str | None = None,
        url: str | None = None,
        risk_category: str | None = None,
    ) -> None:
        """Create or update a License node.

        Uses ``spdx_id`` as the MERGE key so duplicate licenses are
        deduplicated automatically.

        Args:
            spdx_id: The SPDX identifier (e.g. ``"MIT"``).
            name: Human-readable license name. Defaults to *spdx_id*.
            url: URL to the license text.
            risk_category: A :class:`LicenseRiskCategory` value.
                Unrecognised strings are normalised to ``"unknown"``. A new
                node always gets a category; an existing node's category is
                only replaced by a real classification, never by
                ``"unknown"``.

        SBOM ingest passes the model default (``unknown``) for every licence
        it sees, and enrichment (``sbom_graph_enrichment.tasks``) passes the
        ClearlyDefined classification. Before 2026-12-30 the MERGE set the
        category on match too, so every ingest reset a classified licence to
        ``unknown`` until enrichment ran again (lead L4).
        """
        spdx_id = self._license_key(spdx_id)
        if not spdx_id:
            logger.warning("Cannot create license: spdx_id is empty")
            return
        if name:
            name = self._clean_license_text(name)

        safe_category = LicenseRiskCategory.from_str(risk_category)

        params: dict[str, Any] = {
            "spdx_id": spdx_id,
            "name": name or spdx_id,
            "risk_category": safe_category,
        }
        on_create = ["n.name = $name", "n.risk_category = $risk_category"]
        on_match = ["n.name = $name"]
        if url is not None:
            params["url"] = url
            on_create.append("n.url = $url")
            on_match.append("n.url = $url")
        if safe_category != LicenseRiskCategory.UNKNOWN:
            on_match.append("n.risk_category = $risk_category")

        # Safety: the SET items are the literals above; values are parameters
        # (AGENTS.md rule 9).
        query = f"""
            MERGE (n:License {{spdx_id: $spdx_id}})
            ON CREATE SET {", ".join(on_create)}
            ON MATCH SET {", ".join(on_match)}
        """
        logger.info("Creating License node spdx_id=%s", spdx_id)
        self.run_query(query=cast(LiteralString, query), params=params)

    def create_version_license(self, purl: str, spdx_id: str) -> None:
        """Create a HAS_LICENSE edge between a Version and a License.

        Matches the Version by ``package_url`` and the License by
        ``spdx_id``.

        Args:
            purl: The package URL of the version.
            spdx_id: The SPDX identifier of the license.
        """
        # The stored forms of the keys (identity_text, review D3, decision F2).
        purl = _key_text(purl)
        spdx_id = self._license_key(spdx_id)
        if not purl or not spdx_id:
            logger.warning(
                "Cannot create version-license edge: purl=%s spdx_id=%s",
                purl,
                spdx_id,
            )
            return

        query = """
            MATCH (v:Version {package_url: $purl})
            MATCH (l:License {spdx_id: $spdx_id})
            MERGE (v)-[:HAS_LICENSE]->(l)
        """
        params = {"purl": purl, "spdx_id": spdx_id}
        logger.info("Creating HAS_LICENSE edge purl=%s -> spdx_id=%s", purl, spdx_id)
        self.run_query(query=query, params=params)

    def create_version_license_by_name(
        self,
        project_name: str,
        project_group: str | None,
        version_name: str,
        spdx_id: str,
        *,
        package_url: str | None = None,
    ) -> None:
        """Create a HAS_LICENSE edge using version identity fields.

        The Version is matched on its whole identity (decision F1,
        2026-12-31): pass the component's ``package_url``; without one, only
        a node that has no purl matches.

        Args:
            project_name: The project name.
            project_group: The project group (may be None).
            version_name: The version string.
            spdx_id: The SPDX identifier of the license.
            package_url: The component's purl, or ``None`` when it has none.
        """
        spdx_id = self._license_key(spdx_id)  # the stored form (decision F2)
        if not spdx_id:
            return

        found = self._version_match_by_name(
            project_name, project_group, version_name, package_url
        )
        if found is None:
            return
        version_match, params = found
        params["spdx_id"] = spdx_id
        # Safety: version_match is a hardcoded pattern with parameterised
        # values (_version_match_by_name).
        query = f"""
                MATCH {version_match}
                MATCH (l:License {{spdx_id: $spdx_id}})
                MERGE (v)-[:HAS_LICENSE]->(l)
            """

        logger.info(
            "Creating HAS_LICENSE edge %s/%s -> %s",
            params["project_name"],
            params.get("version_name"),
            spdx_id,
        )
        self.run_query(query=cast(LiteralString, query), params=params)

    # Labeling methods

    def label_projects_with_type_information(self) -> None:
        """Add type labels to all Version nodes.

        Returns a count, not the nodes: a write that returned every node
        would reach the result-set cap and raise after it had been applied.
        """
        self.run_query(
            query="""
                MATCH (p:Version {type: 'library'})
                SET p:Library
                RETURN count(p) AS n
            """
        )
        self.run_query(
            query="""
                MATCH (p:Version {type: 'application'})
                SET p:Application
                RETURN count(p) AS n
            """
        )

    def label_projects_with_renovate_usage(
        self, projects: list[dict[str, Any]]
    ) -> None:
        """Add Renovate label to projects that use Renovate.

        Args:
            projects: List of project dicts with 'project_name' and 'name' keys.
        """
        for project in projects:
            self.run_query(
                query="""
                    MATCH (p:Version {name: $version, project_name: $project_name})
                    SET p:Renovate
                    YIELD node
                    RETURN node
                """,
                params={
                    "project_name": project["project_name"],
                    "version": project["name"],
                },
            )

    # Query methods

    def get_versions_by_purl(self, purl: str) -> list[dict[str, str | None]]:
        """Return lightweight version/project info for a given package URL.

        Used by the enrichment pipeline to link newly discovered defects
        or licenses to the correct Version nodes without leaking raw
        Cypher into task code.

        Args:
            purl: The package URL to look up.

        Returns:
            List of dicts with keys ``name``, ``project_name``, and
            ``project_group`` (any of which may be ``None``).
        """
        # The stored form of the purl (identity_text, review D3).
        purl = _key_text(purl)
        if purl is None:
            return []
        result = self.run_query(
            query=(
                "MATCH (v:Version) WHERE v.package_url = $purl "
                "RETURN v.name AS name, v.project_name AS project_name, "
                "v.project_group AS project_group"
            ),
            params={"purl": purl},
        )
        return [
            {
                "name": row.get("name"),
                "project_name": row.get("project_name"),
                "project_group": row.get("project_group"),
            }
            for row in result.result_set
        ]

    def retrieve_all_project_nodes_with_repo_url(
        self, project_repo: str
    ) -> list[dict[str, Any]]:
        """Retrieve all project nodes with a specific repo URL.

        Args:
            project_repo: The repository URL to search for.

        Returns:
            List of project node dictionaries.
        """
        data = self.run_query(
            query="""
                MATCH (n:Version {repo: $project_repo})
                RETURN n
            """,
            params={"project_repo": project_repo},
        ).result_set
        return [elem.get("n") for elem in data]

    # Centrality methods

    # Stored degrees use the centrality report's definition (2026-12-30): only
    # DEPENDENCY_VERSION edges, counted as distinct *other* projects (group and
    # name). The earlier untyped ``SET n.inDegree = SIZE((n)<--())`` counted
    # SBOM, licence, trust-score, defect and source links, and FalkorDB
    # v4.24.1 refuses it outright ("Unable to locate a value with alias").
    _DEGREE_QUERY = """
        MATCH (n:Version:{label})
        OPTIONAL MATCH {pattern}
        WHERE NOT (m.project_name = n.project_name
                   AND coalesce(m.project_group, '') = coalesce(n.project_group, ''))
        WITH n, count(DISTINCT CASE WHEN m IS NULL THEN NULL
                      ELSE [coalesce(m.project_group, ''), m.project_name] END) AS degree
        SET n.{prop} = degree
        RETURN count(n)
    """

    def add_inward_centrality_scores(self, internal_label: str | None = None) -> None:
        """Set ``inDegree`` on internal ``Version`` nodes.

        ``inDegree`` is the number of distinct other projects with a version
        that depends on this one (``DEPENDENCY_VERSION`` edges only).

        Args:
            internal_label: Secondary graph label for internal versions (validated),
                defaulting to ``INTERNAL``. Must match ``FALKORDB_INTERNAL_LABEL`` / API
                configuration.
        """
        label = self._validate_secondary_label_fragment(internal_label or "INTERNAL")
        # Only the validated label and two constants are formatted in (rule 9).
        self.run_query(
            query=self._DEGREE_QUERY.format(
                label=label,
                pattern="(m:Version)-[:DEPENDENCY_VERSION]->(n)",
                prop="inDegree",
            )
        )

    def add_outward_centrality_scores(self, internal_label: str | None = None) -> None:
        """Set ``outDegree`` on internal ``Version`` nodes.

        ``outDegree`` is the number of distinct other projects this version
        depends on (``DEPENDENCY_VERSION`` edges only).

        Args:
            internal_label: Same semantics as :meth:`add_inward_centrality_scores`.
        """
        label = self._validate_secondary_label_fragment(internal_label or "INTERNAL")
        self.run_query(
            query=self._DEGREE_QUERY.format(
                label=label,
                pattern="(n)-[:DEPENDENCY_VERSION]->(m:Version)",
                prop="outDegree",
            )
        )

    def refresh_internal_degree_centrality(
        self, internal_label: str | None = None
    ) -> None:
        """Refresh stored in- and out-degree counts for internal ``Version`` nodes.

        Used by scheduled enrichment so ad-hoc queries can read ``inDegree`` /
        ``outDegree`` properties. The centrality report computes its counts
        live (``FalkorDBService.get_internal_centrality``) with the same
        definition.

        Args:
            internal_label: Secondary label fragment (default ``INTERNAL``).
        """
        self.add_inward_centrality_scores(internal_label=internal_label)
        self.add_outward_centrality_scores(internal_label=internal_label)

    # Trust Score methods

    def create_trust_score(
        self,
        purl: str,
        direct_score: float,
        confidence: float,
        security_practices_score: float,
        vulnerability_profile_score: float,
        maintenance_health_score: float,
        supply_chain_hygiene_score: float,
        sources_used: list[str],
        scored_at: str,
        scorecard_raw: str | None = None,
        depsdev_raw: str | None = None,
    ) -> None:
        """Create or update a TrustScore node and link it to Version nodes.

        Uses ``purl`` as the MERGE key so each package version has at most
        one TrustScore.

        Args:
            purl: Package URL identifying the package version.
            direct_score: Composite direct score (0--10).
            confidence: Data source coverage (0--1).
            security_practices_score: Category score (0--10).
            vulnerability_profile_score: Category score (0--10).
            maintenance_health_score: Category score (0--10).
            supply_chain_hygiene_score: Category score (0--10).
            sources_used: List of data source names.
            scored_at: ISO timestamp of scoring.
            scorecard_raw: Optional raw Scorecard JSON.
            depsdev_raw: Optional raw deps.dev JSON.
        """
        purl = _key_text(purl)  # the stored form (decision F2)
        if not purl:
            logger.warning("Cannot create TrustScore: purl is empty")
            return

        params: dict[str, Any] = {
            "purl": purl,
            "direct_score": direct_score,
            "confidence": confidence,
            "security_practices_score": security_practices_score,
            "vulnerability_profile_score": vulnerability_profile_score,
            "maintenance_health_score": maintenance_health_score,
            "supply_chain_hygiene_score": supply_chain_hygiene_score,
            "sources_used": sources_used,
            "scored_at": scored_at,
        }

        optional_sets: list[str] = []
        if scorecard_raw is not None:
            params["scorecard_raw"] = scorecard_raw
            optional_sets.append("n.scorecard_raw = $scorecard_raw")
        if depsdev_raw is not None:
            params["depsdev_raw"] = depsdev_raw
            optional_sets.append("n.depsdev_raw = $depsdev_raw")

        extra_set = ", " + ", ".join(optional_sets) if optional_sets else ""

        query = f"""
            MERGE (n:TrustScore {{purl: $purl}})
            ON CREATE SET
                n.direct_score = $direct_score,
                n.confidence = $confidence,
                n.security_practices_score = $security_practices_score,
                n.vulnerability_profile_score = $vulnerability_profile_score,
                n.maintenance_health_score = $maintenance_health_score,
                n.supply_chain_hygiene_score = $supply_chain_hygiene_score,
                n.sources_used = $sources_used,
                n.scored_at = $scored_at{extra_set}
            ON MATCH SET
                n.direct_score = $direct_score,
                n.confidence = $confidence,
                n.security_practices_score = $security_practices_score,
                n.vulnerability_profile_score = $vulnerability_profile_score,
                n.maintenance_health_score = $maintenance_health_score,
                n.supply_chain_hygiene_score = $supply_chain_hygiene_score,
                n.sources_used = $sources_used,
                n.scored_at = $scored_at{extra_set}
        """
        logger.info("Creating TrustScore purl=%s direct_score=%.2f", purl, direct_score)
        self.run_query(query=cast(LiteralString, query), params=params)

    def link_version_to_trust_score(self, purl: str) -> None:
        """Create HAS_TRUST_SCORE edge between Version nodes and TrustScore.

        Args:
            purl: The package URL shared by the Version and TrustScore nodes.
        """
        # The stored form of the purl (identity_text, review D3).
        purl = _key_text(purl)
        if not purl:
            return

        query = """
            MATCH (v:Version {package_url: $purl})
            MATCH (t:TrustScore {purl: $purl})
            MERGE (v)-[:HAS_TRUST_SCORE]->(t)
        """
        logger.info("Creating HAS_TRUST_SCORE edge for purl=%s", purl)
        self.run_query(query=query, params={"purl": purl})

    def update_trust_score_propagation(
        self,
        purl: str,
        effective_score: float,
        inherited_score: float,
        min_path_score: float,
        dep_count: int,
    ) -> None:
        """Update propagation fields on an existing TrustScore node.

        Called by the periodic propagation task after computing inherited
        risk through the dependency graph.

        Args:
            purl: Package URL identifying the TrustScore.
            effective_score: Blended own + inherited score (0--10).
            inherited_score: Weighted aggregate from deps (0--10).
            min_path_score: Weakest direct_score on any dependency path (0--10).
            dep_count: Distinct scored packages reachable within the
                propagation depth limit (direct + transitive).
        """
        purl = _key_text(purl)  # the stored form (decision F2)
        if not purl:
            return

        query = """
            MATCH (n:TrustScore {purl: $purl})
            SET n.effective_score = $effective_score,
                n.inherited_score = $inherited_score,
                n.min_path_score = $min_path_score,
                n.dep_count = $dep_count
        """
        self.run_query(
            query=query,
            params={
                "purl": purl,
                "effective_score": effective_score,
                "inherited_score": inherited_score,
                "min_path_score": min_path_score,
                "dep_count": dep_count,
            },
        )

    #: TrustScore nodes, keyset-paged by node id (audit finding H1).
    _TRUST_SCORES_PAGE_QUERY: LiteralString = (
        "MATCH (t:TrustScore) WHERE id(t) > $after "
        "RETURN id(t) AS id, t.purl AS purl, t.direct_score AS direct_score, "
        "t.effective_score AS effective_score, "
        "t.inherited_score AS inherited_score, "
        "t.min_path_score AS min_path_score, "
        "t.confidence AS confidence, "
        "t.dep_count AS dep_count "
        "ORDER BY id LIMIT $limit"
    )

    #: One row per parent Version with its child purls, keyset-paged by the
    #: parent's id (audit finding H1). The page of parents is chosen first,
    #: and ``OPTIONAL MATCH`` keeps parents without children, so a short page
    #: means the end. The ``WITH p`` before the edge match keeps the planner
    #: expanding from the page's parents rather than scanning edges.
    _PROPAGATION_EDGES_PAGE_QUERY: LiteralString = (
        "MATCH (p:Version) WHERE id(p) > $after AND p.package_url IS NOT NULL "
        "WITH p ORDER BY id(p) LIMIT $limit "
        "OPTIONAL MATCH (p)-[:DEPENDENCY_VERSION]->(c:Version) "
        "WHERE c.package_url IS NOT NULL "
        "RETURN id(p) AS id, p.package_url AS parent_purl, "
        "collect(DISTINCT c.package_url) AS child_purls"
    )

    def _keyset_pages(self, query: LiteralString) -> list[dict[str, Any]]:
        """All rows of a query paged by ``$after`` / ``$limit`` on ``id``.

        Each page has at most :data:`PAGE_ROWS` rows, half the result-set
        cap, so no page can be the cut one; a short page is the last. A node
        created during the read with a reused lower id (FalkorDB reuses
        deleted ids) is missed by this read; the next run sees it.
        """
        rows: list[dict[str, Any]] = []
        after = -1
        while True:
            page = self.run_query(
                query=query, params={"after": after, "limit": PAGE_ROWS}
            ).result_set
            rows.extend(page)
            if len(page) < PAGE_ROWS:
                return rows
            # Rows are not ordered after aggregation, so take the largest id.
            after = max(row["id"] for row in page)

    def get_all_trust_scores(self) -> list[dict[str, Any]]:
        """Return all TrustScore nodes as dictionaries.

        Used by the propagation task to read current direct_scores. Read in
        keyset pages of :data:`PAGE_ROWS` so a large graph is never cut at
        FalkorDB's result-set cap (audit finding H1). Measured 2026-12-30 on
        v4.24.1: 50,000 TrustScore nodes in 10 pages, 0.65 s (each page
        re-sorts the nodes after its cursor).

        Returns:
            List of dictionaries with purl, direct_score, effective_score,
            inherited_score, min_path_score, confidence, and dep_count.
        """
        return [
            {
                "purl": row.get("purl"),
                "direct_score": row.get("direct_score"),
                "effective_score": row.get("effective_score"),
                "inherited_score": row.get("inherited_score"),
                "min_path_score": row.get("min_path_score"),
                "confidence": row.get("confidence"),
                "dep_count": row.get("dep_count"),
            }
            for row in self._keyset_pages(self._TRUST_SCORES_PAGE_QUERY)
        ]

    def get_dependency_graph_for_propagation(self) -> list[dict[str, str]]:
        """Return the dependency adjacency list for trust score propagation.

        Returns the distinct (parent_purl, child_purl) pairs of the
        DEPENDENCY_VERSION edges between versions that have package_url set.
        Read as one row per parent version with its children collected,
        keyset-paged by the parent's id, so neither the number of edges nor
        the number of parents can reach the result-set cap (audit finding
        H1: past 10,000 rows propagation treated packages as leaves).
        Measured 2026-12-30 on v4.24.1: 21,000 Versions / 21,000 edges in
        0.27 s.

        Returns:
            List of dicts with ``parent_purl`` and ``child_purl`` keys.
        """
        pairs: dict[tuple[str, str], None] = {}
        for row in self._keyset_pages(self._PROPAGATION_EDGES_PAGE_QUERY):
            parent = row.get("parent_purl")
            if not parent:
                continue
            for child in row.get("child_purls") or []:
                if child:
                    pairs[(parent, child)] = None
        return [{"parent_purl": p, "child_purl": c} for p, c in pairs]

    # SBOM Record methods

    def create_sbom_record(
        self,
        record_id: str,
        sbom_format: str,
        ingested_at: str,
        source: str,
        tool_name: str | None = None,
        tool_version: str | None = None,
        serial_number: str | None = None,
        document_hash: str | None = None,
        dependency_graph: SbomDependencyGraph | None = None,
    ) -> None:
        """Create or update an SBOMRecord node.

        Uses ``record_id`` as the MERGE key. All fields are set on both
        ON CREATE and ON MATCH.

        Args:
            record_id: Unique identifier (UUID).
            sbom_format: SBOM format ("cyclonedx" or "spdx").
            ingested_at: ISO timestamp of ingestion.
            source: Ingestion source ("webhook", "api_upload", "cli").
            tool_name: Optional tool name (e.g. "trivy", "syft").
            tool_version: Optional tool version.
            serial_number: Optional CycloneDX serialNumber.
            document_hash: Optional SHA-256 hash of the SBOM document.
            dependency_graph: The processor's ``dependency_graph``
                (:class:`SbomDependencyGraph`). Writes ``unlinked_count``,
                ``has_dependency_graph`` and the root fields that have a
                value. ``None`` writes none of them, so readers treat the
                record as approximate rather than reading a guess.
        """
        record_id = _key_text(record_id)  # stored form (decision F2)
        if not record_id:
            logger.warning("Cannot create SBOM record: record_id is empty")
            return

        if sbom_format not in ALLOWED_SBOM_FORMATS:
            raise ValueError(
                f"Invalid SBOM format {sbom_format!r}: "
                f"must be one of {sorted(ALLOWED_SBOM_FORMATS)}"
            )
        if source not in ALLOWED_SBOM_SOURCES:
            raise ValueError(
                f"Invalid SBOM source {source!r}: "
                f"must be one of {sorted(ALLOWED_SBOM_SOURCES)}"
            )

        params: dict[str, Any] = {
            "record_id": record_id,
            "format": sbom_format,
            "ingested_at": ingested_at,
            "source": source,
        }
        opt_sets: list[str] = []
        if tool_name is not None:
            params["tool_name"] = tool_name
            opt_sets.append("n.tool_name = $tool_name")
        if tool_version is not None:
            params["tool_version"] = tool_version
            opt_sets.append("n.tool_version = $tool_version")
        if serial_number is not None:
            params["serial_number"] = serial_number
            opt_sets.append("n.serial_number = $serial_number")
        if document_hash is not None:
            params["document_hash"] = document_hash
            opt_sets.append("n.document_hash = $document_hash")
        if isinstance(dependency_graph, SbomDependencyGraph):
            graph_fields: dict[str, Any] = {
                "root_purl": dependency_graph.root_purl,
                "root_project_group": dependency_graph.root_project_group,
                "root_project_name": dependency_graph.root_project_name,
                "root_version": dependency_graph.root_version,
                "unlinked_count": dependency_graph.unlinked_count,
                "has_dependency_graph": dependency_graph.has_dependency_graph,
            }
            for field, value in graph_fields.items():
                if value is not None:
                    params[field] = value
                    # field is one of the literal keys above.
                    opt_sets.append(f"n.{field} = ${field}")

        extra = ", " + ", ".join(opt_sets) if opt_sets else ""
        query = f"""
            MERGE (n:SBOMRecord {{record_id: $record_id}})
            ON CREATE SET
                n.format = $format,
                n.ingested_at = $ingested_at,
                n.source = $source{extra}
            ON MATCH SET
                n.format = $format,
                n.ingested_at = $ingested_at,
                n.source = $source{extra}
        """

        logger.info(
            "Creating SBOMRecord record_id=%s format=%s", record_id, sbom_format
        )
        self.run_query(query=cast(LiteralString, query), params=params)

    def link_version_to_sbom_record(self, purl: str, record_id: str) -> None:
        """Create a PRODUCED_BY_SBOM edge from Version to SBOMRecord.

        Links **every** Version with this purl, whatever its group (review M1,
        2026-12-31). Ingest must not use it: an SBOM produced one occurrence,
        so ingest links by the whole identity with
        :meth:`link_version_to_sbom_record_by_name` and ``package_url=``.

        Args:
            purl: The package URL of the version.
            record_id: The SBOM record identifier.
        """
        # The stored forms of the keys (identity_text, review D3, decision F2).
        purl = _key_text(purl)
        record_id = _key_text(record_id)
        if not purl or not record_id:
            logger.warning(
                "Cannot create PRODUCED_BY_SBOM edge: purl=%s record_id=%s",
                purl,
                record_id,
            )
            return

        query = """
            MATCH (v:Version {package_url: $purl})
            MATCH (s:SBOMRecord {record_id: $record_id})
            MERGE (v)-[:PRODUCED_BY_SBOM]->(s)
        """
        logger.info(
            "Creating PRODUCED_BY_SBOM edge purl=%s -> record=%s", purl, record_id
        )
        self.run_query(query=query, params={"purl": purl, "record_id": record_id})

    def link_version_to_sbom_record_by_name(
        self,
        project_name: str,
        project_group: str | None,
        version_name: str,
        record_id: str,
        *,
        package_url: str | None = None,
    ) -> None:
        """Create a PRODUCED_BY_SBOM edge using version identity fields.

        Ingest calls this for a component without a purl
        (:meth:`link_version_to_sbom_record` takes the others). The Version
        is matched on its whole identity (decision F1, 2026-12-31): without a
        ``package_url``, only a node that has no purl matches.

        Args:
            project_name: The project name.
            project_group: The project group (may be None).
            version_name: The version string.
            record_id: The SBOM record identifier.
            package_url: The component's purl, or ``None`` when it has none.
        """
        record_id = _key_text(record_id)  # stored form (decision F2)
        if not record_id:
            return

        found = self._version_match_by_name(
            project_name, project_group, version_name, package_url
        )
        if found is None:
            return
        version_match, params = found
        params["record_id"] = record_id
        # Safety: version_match is a hardcoded pattern with parameterised
        # values (_version_match_by_name).
        query = f"""
                MATCH {version_match}
                MATCH (s:SBOMRecord {{record_id: $record_id}})
                MERGE (v)-[:PRODUCED_BY_SBOM]->(s)
            """

        logger.info(
            "Creating PRODUCED_BY_SBOM edge %s/%s -> record=%s",
            params["project_name"],
            params.get("version_name"),
            record_id,
        )
        self.run_query(query=cast(LiteralString, query), params=params)

    # ------------------------------------------------------------------
    # Latest / latest-minor version flags
    # (docs/design/version-scope-filtering.md)
    # ------------------------------------------------------------------

    #: Projects per read/write batch. One batch reads one row per version
    #: string (four short columns), so 500 projects with a few dozen versions
    #: each stays well under a megabyte (threat model D4).
    VERSION_FLAG_BATCH = 500

    @staticmethod
    def project_keys_from_processed(
        projects: dict[str, tuple[Any, Any]],
    ) -> list[tuple[str, str]]:
        """Return the distinct ``(project_group, project_name)`` keys of an ingest.

        Args:
            projects: The ``{key: (Project, Version)}`` mapping returned by the
                CycloneDX and SPDX processors.

        Returns:
            Sorted list of ``(group or "", name)`` pairs.
        """
        keys: set[tuple[str, str]] = set()
        for project, _version in projects.values():
            name = getattr(project, "name", None)
            group = getattr(project, "group", None)
            # Only string identities are graph keys; anything else cannot match
            # a Version node's project_name, so it is skipped.
            if isinstance(name, str) and name:
                keys.add((group if isinstance(group, str) else "", name))
        return sorted(keys)

    @staticmethod
    def version_keys_from_processed(
        projects: dict[str, tuple[Any, Any]],
    ) -> list[tuple[str, str, str]]:
        """Return the distinct ``(group, name, version)`` keys of an ingest.

        The consumer-flag refresh starts its walk from these nodes only:
        every new dependency edge leaves one of them (review finding 5).

        Args:
            projects: The ``{key: (Project, Version)}`` mapping returned by the
                CycloneDX and SPDX processors.

        Returns:
            Sorted list of ``(group or "", name, version)`` triples.
        """
        keys: set[tuple[str, str, str]] = set()
        for project, version in projects.values():
            name = getattr(project, "name", None)
            group = getattr(project, "group", None)
            ver = getattr(version, "version", None)
            if isinstance(name, str) and name and isinstance(ver, str) and ver:
                keys.add((group if isinstance(group, str) else "", name, ver))
        return sorted(keys)

    def _flag_rows(self, query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        """Run a flag query (constant text from the flag modules) and return rows.

        Raises:
            version_flags.ResultCapReached: the result has
                :attr:`result_cap` rows (``FALKORDB_RESULTSET_CAP``) and may have been cut
                by FalkorDB; callers fail (and mark the flags stale) rather
                than write from it (review finding HIGH 1).
        """
        rows = self.run_query(cast(LiteralString, query), params).result_set
        if len(rows) >= self.result_cap:
            raise version_flags.ResultCapReached(
                "flag query reached the result-set cap"
            )
        return rows

    def refresh_version_flags(self, project_keys: list[tuple[str, str]]) -> int:
        """Recompute ``is_latest`` / ``is_latest_minor`` for the given projects.

        Delegates to :func:`sbom_graph_model.version_flags.refresh_version_flags`
        (batched reads and writes, parameters only).

        Args:
            project_keys: ``(project_group or "", project_name)`` pairs.

        Returns:
            Number of version strings whose flags were written.
        """
        return version_flags.refresh_version_flags(
            self._flag_rows, project_keys, batch=self.VERSION_FLAG_BATCH
        )

    @staticmethod
    def _internal_label() -> str:
        """The INTERNAL label the API filters on (``FALKORDB_INTERNAL_LABEL``)."""
        return os.environ.get("FALKORDB_INTERNAL_LABEL") or "INTERNAL"

    def refresh_consumer_flags(
        self,
        project_keys: list[tuple[str, str]],
        version_keys: list[tuple[str, str, str]] | None = None,
    ) -> int:
        """Ingest-time, safe-direction refresh of the consumer flags.

        See :func:`sbom_graph_model.consumer_flags.refresh_consumer_flags`.
        Run after :meth:`refresh_version_flags` for the same projects.
        """
        return consumer_flags.refresh_consumer_flags(
            self._flag_rows,
            project_keys,
            internal_label=self._internal_label(),
            version_keys=version_keys,
        )

    def refresh_direct_flags(
        self,
        project_keys: list[tuple[str, str]],
        version_keys: list[tuple[str, str, str]] | None = None,
    ) -> int:
        """Ingest-time, exact refresh of the direct-dependant counts.

        See :func:`sbom_graph_model.direct_flags.refresh_direct_flags`.
        Run after :meth:`refresh_version_flags` for the same projects.
        """
        return direct_flags.refresh_direct_flags(
            self._flag_rows,
            project_keys,
            internal_label=self._internal_label(),
            version_keys=version_keys,
        )

    def refresh_version_flags_safely(
        self,
        project_keys: list[tuple[str, str]],
        version_keys: list[tuple[str, str, str]] | None = None,
    ) -> None:
        """Refresh version and consumer flags, logging instead of raising.

        Used by the ingest paths: a failure here must not fail an ingest whose
        graph writes already succeeded. A missing version flag makes the
        ``latest`` view show *more* rows, not fewer (design §5). A failed
        consumer refresh could leave a stale zero count, so it marks the flags
        stale (the API then reports ``version_flags_complete: false``) and the
        daily reconcile repairs them.

        Args:
            project_keys: ``(group or "", name)`` of the ingested projects.
            version_keys: ``(group or "", name, version)`` of the ingested
                versions (:meth:`version_keys_from_processed`). Optional: it
                narrows the consumer refresh to the ingested nodes.
        """
        try:
            self.refresh_version_flags(project_keys)
        except Exception:  # pylint: disable=broad-exception-caught
            logger.exception(
                "Version flag refresh failed for %d projects; the daily reconcile "
                "will repair it",
                len(project_keys),
            )
        try:
            if version_keys is None:
                self.refresh_consumer_flags(project_keys)
            else:
                self.refresh_consumer_flags(project_keys, version_keys)
        except Exception:  # pylint: disable=broad-exception-caught
            logger.exception(
                "Consumer flag refresh failed for %d projects; marking stale",
                len(project_keys),
            )
            try:
                consumer_flags.mark_consumers_stale(self._flag_rows)
            except Exception:  # pylint: disable=broad-exception-caught
                logger.exception("Could not mark consumer flags stale")
        try:
            self.refresh_direct_flags(project_keys, version_keys)
        except Exception:  # pylint: disable=broad-exception-caught
            # A stale count could hide a CVE's direct dependant: say so.
            logger.exception(
                "Direct-dependant flag refresh failed for %d projects; marking stale",
                len(project_keys),
            )
            try:
                consumer_flags.mark_consumers_stale(self._flag_rows)
            except Exception:  # pylint: disable=broad-exception-caught
                logger.exception("Could not mark consumer flags stale")

    def refresh_all_version_flags(self) -> dict[str, int]:
        """Backfill / reconcile the version flags for every project in the graph.

        Delegates to :func:`sbom_graph_model.version_flags.refresh_all_version_flags`,
        which pages through the project keys and then writes the
        ``(:GraphMeta {key: 'version_flags'})`` marker the API reports as
        ``version_flags_complete``.

        The exact consumer-flag and direct-dependant backfills
        (:func:`sbom_graph_model.consumer_flags.refresh_all_consumer_flags`,
        :func:`sbom_graph_model.direct_flags.refresh_all_direct_flags`)
        run after the version flags and before the marker, which also clears
        ``consumers_stale``.

        Returns:
            ``{"projects": n, "versions": m, "consumers": k}``.
        """
        return version_flags.refresh_all_version_flags(
            self._flag_rows,
            batch=self.VERSION_FLAG_BATCH,
            before_marker=self._backfill_consumer_and_direct_flags,
        )

    def _backfill_consumer_and_direct_flags(self) -> int:
        """Exact consumer and direct-dependant backfills (before the marker).

        Returns:
            Version nodes written by the consumer backfill.
        """
        written = consumer_flags.refresh_all_consumer_flags(
            self._flag_rows, internal_label=self._internal_label()
        )
        direct_flags.refresh_all_direct_flags(
            self._flag_rows, internal_label=self._internal_label()
        )
        return written

    def get_sbom_inventory(self) -> list[dict[str, Any]]:
        """Return all SBOMRecord nodes with metadata and linked version count.

        Returns:
            List of dicts with record_id, format, ingested_at, source,
            optional tool fields, and version_count.
        """
        result = self.run_query(
            query="""
                MATCH (s:SBOMRecord)
                OPTIONAL MATCH (v:Version)-[:PRODUCED_BY_SBOM]->(s)
                WITH s,
                    count(v) AS version_count
                RETURN s.record_id AS record_id,
                    s.format AS format,
                    s.ingested_at AS ingested_at,
                    s.source AS source,
                    s.tool_name AS tool_name,
                    s.tool_version AS tool_version,
                    s.serial_number AS serial_number,
                    s.document_hash AS document_hash,
                    version_count
            """,
        )
        return [
            {
                "record_id": row.get("record_id"),
                "format": row.get("format"),
                "ingested_at": row.get("ingested_at"),
                "source": row.get("source"),
                "tool_name": row.get("tool_name"),
                "tool_version": row.get("tool_version"),
                "serial_number": row.get("serial_number"),
                "document_hash": row.get("document_hash"),
                "version_count": row.get("version_count", 0),
            }
            for row in result.result_set
        ]

    def get_sbom_coverage(
        self,
        recent_days: int = 30,
    ) -> dict[str, int]:
        """Return SBOM coverage statistics for projects.

        Args:
            recent_days: Number of days within which an SBOM is
                considered "recent". Default 30.

        Returns:
            Dict with total_projects, with_recent_sbom, with_stale_sbom,
            with_no_sbom.
        """
        cutoff = (datetime.now(UTC) - timedelta(days=recent_days)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )

        # Total distinct projects (from Version nodes)
        total_result = self.run_query(
            query="""
                MATCH (v:Version)
                WHERE v.project_name IS NOT NULL
                WITH DISTINCT v.project_name, v.project_group
                RETURN count(*) AS total
            """,
        )
        total = 0
        if total_result.result_set:
            total = total_result.result_set[0].get("total", 0) or 0

        # Projects with recent SBOM (any Version linked to SBOMRecord
        # with ingested_at >= cutoff)
        recent_result = self.run_query(
            query="""
                MATCH (v:Version)-[:PRODUCED_BY_SBOM]->(s:SBOMRecord)
                WHERE v.project_name IS NOT NULL AND s.ingested_at >= $cutoff
                WITH DISTINCT v.project_name, v.project_group
                RETURN count(*) AS cnt
            """,
            params={"cutoff": cutoff},
        )
        with_recent = 0
        if recent_result.result_set:
            with_recent = recent_result.result_set[0].get("cnt", 0) or 0

        # Projects with any SBOM (recent or stale)
        with_any_result = self.run_query(
            query="""
                MATCH (v:Version)-[:PRODUCED_BY_SBOM]->(s:SBOMRecord)
                WHERE v.project_name IS NOT NULL
                WITH DISTINCT v.project_name, v.project_group
                RETURN count(*) AS cnt
            """,
        )
        with_any = 0
        if with_any_result.result_set:
            with_any = with_any_result.result_set[0].get("cnt", 0) or 0

        with_stale = with_any - with_recent
        with_no_sbom = total - with_any

        return {
            "total_projects": total,
            "with_recent_sbom": with_recent,
            "with_stale_sbom": with_stale,
            "with_no_sbom": with_no_sbom,
        }

    def get_sbom_record(self, record_id: str) -> dict[str, Any] | None:
        """Return a single SBOMRecord by record_id with linked version purls.

        Args:
            record_id: The SBOM record identifier.

        Returns:
            Dict with record metadata and purls list, or None if not found.
        """
        record_id = _key_text(record_id)  # stored form (decision F2)
        if not record_id:
            return None

        result = self.run_query(
            query="""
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
            """,
            params={"record_id": record_id},
        )

        if not result.result_set:
            return None

        row = result.result_set[0]
        purl_list = row.get("purl_list") or []
        purls = [p for p in purl_list if p is not None]
        return {
            "record_id": row.get("record_id"),
            "format": row.get("format"),
            "ingested_at": row.get("ingested_at"),
            "source": row.get("source"),
            "tool_name": row.get("tool_name"),
            "tool_version": row.get("tool_version"),
            "serial_number": row.get("serial_number"),
            "document_hash": row.get("document_hash"),
            "purls": purls,
        }

    def link_source_repo_to_trust_score(self, repo_url: str, purl: str) -> None:
        """Create a HAS_TRUST_SCORE edge from SourceRepository to TrustScore.

        Enables repo-level trust scoring.

        Args:
            repo_url: The repository URL.
            purl: The package URL of the TrustScore.
        """
        # The stored forms of the keys (decision F2).
        repo_url = _key_text(repo_url)
        purl = _key_text(purl)
        if not repo_url or not purl:
            logger.warning(
                "Cannot create SourceRepository HAS_TRUST_SCORE edge: "
                "repo_url=%s purl=%s",
                repo_url,
                purl,
            )
            return

        query = """
            MATCH (r:SourceRepository {url: $repo_url})
            MATCH (t:TrustScore {purl: $purl})
            MERGE (r)-[:HAS_TRUST_SCORE]->(t)
        """
        logger.info(
            "Creating HAS_TRUST_SCORE edge repo=%s -> purl=%s",
            repo_url,
            purl,
        )
        self.run_query(query=query, params={"repo_url": repo_url, "purl": purl})

    # Index management

    def create_indexes(self) -> dict[str, int]:
        """Create the indexes the queries rely on; safe to call at every start.

        The API (``create_app``) and every enrichment and ingest worker
        process (``worker_process_init``) call this at start-up. Before
        2026-12-30 nothing in production did, so a deployed graph had no
        indexes and every ``Version`` match scanned all nodes.

        FalkorDB v4.24.1 has no ``IF NOT EXISTS``: a second ``CREATE INDEX``
        fails with ``Attribute '<p>' is already indexed``, which counts as
        existing. Any other failure (connection, ACL, out of memory) is
        logged at ERROR with its traceback the first time and counted, and
        the remaining indexes are still tried; it is not raised, because the
        indexes affect speed, not correctness. A new index on a populated
        graph is built in the background by FalkorDB.

        ``Version.package_url`` is the match key of most queries (ingest's
        MERGE, the enrichment lookups by purl). Its effect on ingest is
        measured in ``tests/test_ingest_cost_falkordb.py``.

        Returns:
            ``{"created": n, "existing": n, "failed": n}``.
        """
        logger.info("Creating indexes...")

        index_definitions = [
            ("Version", "project_name"),
            ("Version", "project_group"),
            ("Version", "name"),
            ("Version", "package_url"),
            # Version-scope filtering (docs/design/version-scope-filtering.md).
            ("Version", "is_latest"),
            ("Version", "is_latest_minor"),
            # Upstream (deps.dev) freshness: the task pages by package
            # (docs/design/dependency-freshness-upstream.md §4.1).
            ("Version", "upstream_key"),
            ("GraphMeta", "key"),
            ("Defect", "id"),
            ("License", "spdx_id"),
            ("PolicyAnnotation", "annotation_id"),
            ("PolicyAnnotation", "type"),
            ("PointOfContact", "email"),
            ("VexStatement", "statement_id"),
            ("SourceRepository", "url"),
            ("TrustScore", "purl"),
            ("TrustScore", "effective_score"),
            ("TrustScore", "min_path_score"),
            ("SBOMRecord", "record_id"),
        ]

        summary = {"created": 0, "existing": 0, "failed": 0}
        for label, property_name in index_definitions:
            # Safety: label and property_name come from the hardcoded
            # index_definitions list above — no external input.
            query = f"CREATE INDEX FOR (n:{label}) ON (n.{property_name})"
            try:
                self.run_query(cast(LiteralString, query))
            except Exception as exc:  # pylint: disable=broad-exception-caught
                if "already indexed" in str(exc) or "already exists" in str(exc):
                    summary["existing"] += 1
                    logger.debug("Index on %s.%s exists", label, property_name)
                    continue
                summary["failed"] += 1
                if summary["failed"] == 1:
                    logger.exception(
                        "Could not create index on %s.%s", label, property_name
                    )
                continue
            summary["created"] += 1
            logger.info("Created index on %s.%s", label, property_name)
        if summary["failed"]:
            logger.warning(
                "%d of %d indexes could not be created",
                summary["failed"],
                len(index_definitions),
            )
        return summary
