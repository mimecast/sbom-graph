"""Configuration management for AppSec Data Views application.

Configuration values are loaded from environment variables with sensible defaults.
In Kubernetes, these will be populated from ConfigMaps and Secrets.
"""

import os
import re
from dataclasses import dataclass, field
from datetime import timedelta
from urllib.parse import urlsplit

from sbom_graph_model.k8s_service_host import resolve_k8s_service_link_host
from sbom_graph_model.result_cap import DEFAULT_RESULT_CAP, result_cap_from_env

# A FalkorDB/Cypher label is interpolated (not parameterised) into queries, so it
# must be a safe identifier — letters/digits/underscore, not starting with a digit.
_SAFE_LABEL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def secret_from_env_or_file(env_var: str, default: str | None = None) -> str | None:
    """Load a secret from ``{ENV}_FILE`` when set, otherwise from ``ENV``.

    Kubernetes Secrets-as-files and the AWS Secrets Store CSI driver mount material
    under paths referenced by ``*_FILE``. Plain ``ENV`` keeps backward compatibility
    with ``secretKeyRef`` injection.
    """
    path = os.environ.get(f"{env_var}_FILE")
    if path:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    if env_var in os.environ:
        return os.environ[env_var]
    return default


#: Hard cap on LDAP_STATUS_STALE_SECONDS (S7 design §11, answer 1).
LDAP_STATUS_STALE_SECONDS_MAX = 900

#: Upper bound accepted for SESSION_MAX_HOURS.
SESSION_MAX_HOURS_LIMIT = 24 * 7


def _positive_float(env_var: str, default: float) -> float:
    """Read a float above zero from ``env_var``; reject anything else.

    Raises:
        ValueError: If the value is not a number above zero.
    """
    raw = os.environ.get(env_var)
    if raw is None or not raw.strip():
        return default
    value = float(raw)
    if not value > 0 or value == float("inf"):
        raise ValueError(f"{env_var} must be a number above zero")
    return value


def _bounded_int(env_var: str, default: int, low: int, high: int) -> int:
    """Read an integer from ``env_var`` and clamp it to ``[low, high]``.

    Clamping (rather than refusing) keeps a cap the maintainer set from being
    exceeded by configuration, without stopping the service.

    Raises:
        ValueError: If the value is not an integer.
    """
    raw = os.environ.get(env_var)
    if raw is None or not raw.strip():
        return default
    return max(low, min(high, int(raw)))


def _origin_from_env(env_var: str) -> str | None:
    """Read a web origin (``http(s)://host[:port]``) from ``env_var``, normalised.

    Lower-cased, default port dropped, one trailing ``/`` allowed; a path,
    query, fragment, user info or any other scheme is refused.

    Raises:
        ValueError: If the value is not an http or https origin.
    """
    raw = (os.environ.get(env_var) or "").strip()
    if not raw:
        return None
    parts = urlsplit(raw)
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
        or parts.username is not None
        or parts.password is not None
    ):
        raise ValueError(f"{env_var} must be an origin such as https://sbom.example.com")
    port = parts.port  # raises ValueError for a bad port
    default_port = 443 if parts.scheme == "https" else 80
    host = parts.hostname
    if ":" in host:
        host = f"[{host}]"  # IPv6 literal
    suffix = f":{port}" if port is not None and port != default_port else ""
    return f"{parts.scheme}://{host}{suffix}"


@dataclass
class FalkorDBConfig:
    """FalkorDB connection configuration."""

    host: str
    port: int
    password: str | None
    graph_name: str
    socket_timeout: float
    socket_connect_timeout: float
    internal_label: str
    ssl: bool
    ssl_ca_certs: str | None
    ssl_certfile: str | None = None
    ssl_keyfile: str | None = None
    # Redis ACL user; None means ``default``. Each deployed component has its
    # own user (docs/design/e4-s2-falkordb-acl-users.md).
    username: str | None = None
    # Rows at which a result counts as cut by FalkorDB's RESULTSET_SIZE; the
    # service raises ResultCapReached there (threat model D4,
    # docs/design/falkordb-query-limits.md).
    resultset_cap: int = DEFAULT_RESULT_CAP

    def __post_init__(self) -> None:
        # internal_label is f-string-interpolated into Cypher labels/filters
        # throughout the service; reject unsafe values fail-closed (CWE-943).
        if not _SAFE_LABEL_RE.fullmatch(self.internal_label):
            raise ValueError(
                "FALKORDB_INTERNAL_LABEL must be a safe Cypher identifier "
                f"(matching {_SAFE_LABEL_RE.pattern!r}); got {self.internal_label!r}."
            )

    @classmethod
    def from_env(cls) -> "FalkorDBConfig":
        """Load FalkorDB configuration from environment variables.

        Environment variables:
        - FALKORDB_HOST: FalkorDB server hostname or FQDN (default: localhost).
          In Kubernetes, when Cluster DNS fails but service links are enabled,
          the effective host falls back to ``<name>_SERVICE_HOST`` (ClusterIP).
        - FALKORDB_PORT: FalkorDB server port (default: 6379)
        - FALKORDB_USERNAME: Redis ACL user to authenticate as (optional; empty
          means the ``default`` user, for local development)
        - FALKORDB_PASSWORD: FalkorDB password (optional)
        - FALKORDB_GRAPH_NAME: Name of the graph to use (default: acme-corp, the
          same default as the workers and the Helm chart)
        - FALKORDB_SOCKET_TIMEOUT: Socket timeout in seconds (default: 30.0)
        - FALKORDB_CONNECT_TIMEOUT: Connection timeout in seconds (default: 10.0)
        - FALKORDB_INTERNAL_LABEL: Label for internal nodes (default: INTERNAL)
          This label is used to filter internal-only views in reports and visualizations.
        - FALKORDB_SSL: Enable SSL for the FalkorDB connection (default: false)
        - FALKORDB_CA_FILE: Path to CA certificate file for SSL verification
        - FALKORDB_CLIENT_CERT: Path to client certificate for mTLS (optional)
        - FALKORDB_CLIENT_KEY: Path to client private key for mTLS (optional)
        - FALKORDB_RESULTSET_CAP: The server's RESULTSET_SIZE (default: 10000).
          A query result with this many rows raises ResultCapReached instead
          of being used, because FalkorDB may have cut it silently.
        """
        raw_host = os.environ.get("FALKORDB_HOST", "localhost") or "localhost"
        return cls(
            host=resolve_k8s_service_link_host(raw_host),
            port=int(os.environ.get("FALKORDB_PORT", "6379")),
            password=secret_from_env_or_file("FALKORDB_PASSWORD"),
            username=os.environ.get("FALKORDB_USERNAME") or None,
            graph_name=os.environ.get("FALKORDB_GRAPH_NAME", "acme-corp"),
            socket_timeout=float(os.environ.get("FALKORDB_SOCKET_TIMEOUT", "30.0")),
            socket_connect_timeout=float(os.environ.get("FALKORDB_CONNECT_TIMEOUT", "10.0")),
            internal_label=os.environ.get("FALKORDB_INTERNAL_LABEL", "INTERNAL"),
            ssl=os.environ.get("FALKORDB_SSL", "false").lower() == "true",
            ssl_ca_certs=os.environ.get("FALKORDB_CA_FILE"),
            ssl_certfile=os.environ.get("FALKORDB_CLIENT_CERT"),
            ssl_keyfile=os.environ.get("FALKORDB_CLIENT_KEY"),
            resultset_cap=result_cap_from_env(),
        )


@dataclass
class TLSConfig:
    """TLS/SSL configuration for secure connections."""

    enabled: bool
    cert_file: str | None
    key_file: str | None
    ca_file: str | None

    @classmethod
    def from_env(cls) -> "TLSConfig":
        """Load TLS configuration from environment variables."""
        return cls(
            enabled=os.environ.get("TLS_ENABLED", "false").lower() == "true",
            cert_file=os.environ.get("TLS_CERT_FILE"),
            key_file=os.environ.get("TLS_KEY_FILE"),
            ca_file=os.environ.get("TLS_CA_FILE"),
        )


@dataclass
class JWTConfig:
    """JWT authentication configuration."""

    secret_key: str
    access_token_expires: timedelta
    refresh_token_expires: timedelta
    algorithm: str
    token_location: list[str] = field(default_factory=lambda: ["headers", "cookies"])

    @classmethod
    def from_env(cls) -> "JWTConfig":
        """Load JWT configuration from environment variables."""
        access_hours = int(os.environ.get("JWT_ACCESS_TOKEN_EXPIRES_HOURS", "1"))
        refresh_days = int(os.environ.get("JWT_REFRESH_TOKEN_EXPIRES_DAYS", "30"))
        return cls(
            secret_key=(
                secret_from_env_or_file("JWT_SECRET_KEY") or "jwt-secret-key-change-in-production"
            ),
            access_token_expires=timedelta(hours=access_hours),
            refresh_token_expires=timedelta(days=refresh_days),
            algorithm=os.environ.get("JWT_ALGORITHM", "HS256"),
            token_location=os.environ.get("JWT_TOKEN_LOCATION", "headers,cookies").split(","),
        )


@dataclass
class LDAPConfig:
    """LDAP authentication configuration."""

    enabled: bool
    server: str
    port: int
    use_ssl: bool
    base_dn: str
    user_dn_template: str
    # Optional: used only by LDAPService.test_connection(), not user login.
    bind_dn: str | None
    bind_password: str | None
    search_filter: str
    group_search_base: str | None
    required_group: str | None
    allowed_groups: list[str]
    admin_groups: list[str]
    user_groups: list[str]
    require_group_membership: bool
    # Groups whose members may write VEX (threat model T7).  Empty: only
    # admins may.  Resolved at request time via the service bind, like admin.
    vex_author_groups: list[str] = field(default_factory=list)
    # ldap3 has no timeouts by default; the per-request status lookup (S7)
    # would otherwise let a hung directory pin every gunicorn thread.
    connect_timeout: float = 3.0
    receive_timeout: float = 3.0
    # How long the last ACTIVE directory answer may be used while the
    # directory cannot answer (S7 design §11, accepted by the maintainer).
    status_stale_seconds: int = 300
    # Optional LDAP filter the user's entry must match to count as active,
    # applied as the filter of the per-request BASE read (S7 round 4, H1).
    # Checked at start-up (app.create_app).  None: no extra condition.
    active_filter: str | None = None

    @classmethod
    def from_env(cls) -> "LDAPConfig":
        """Load LDAP configuration from environment variables.

        User sign-in uses LDAP_USER_DN_TEMPLATE and the password from the login request
        (see LDAPService.authenticate). LDAP_BIND_DN / LDAP_BIND_PASSWORD are optional
        and never used to authenticate end users. They are used by
        LDAPService.test_connection() and by LDAPService.lookup_is_admin(), which
        resolves admin rights at request time; without them, API tokens are
        never admin under LDAP (threat model E3).

        Group-based authorization:
        - LDAP_ADMIN_GROUPS: Comma-separated list of groups that grant admin access
        - LDAP_USER_GROUPS: Comma-separated list of groups that grant regular user access
        - LDAP_ALLOWED_GROUPS: Legacy - combined list (user must be in at least one)
        - LDAP_REQUIRED_GROUP: Legacy - single group (deprecated)

        If LDAP_ADMIN_GROUPS or LDAP_USER_GROUPS are set, users must be in at least
        one of those groups. Admin groups grant admin privileges.
        Set LDAP_REQUIRE_GROUP_MEMBERSHIP=true to enforce group checks.

        - LDAP_VEX_AUTHOR_GROUPS: Comma-separated list of groups whose members may
          upload VEX (threat model T7). Unset means only admins may. It grants no
          sign-in by itself: with LDAP_REQUIRE_GROUP_MEMBERSHIP=true, a VEX author
          must also be in an admin or user group.

        Directory status (threat model S7):
        - LDAP_CONNECT_TIMEOUT / LDAP_RECEIVE_TIMEOUT: seconds (default 3 each) for
          every LDAP connection, so a hung directory cannot pin request threads.
        - LDAP_STATUS_STALE_SECONDS: how long the last "active" answer is used while
          the directory cannot answer (default 300, capped at
          LDAP_STATUS_STALE_SECONDS_MAX = 900).  After that, LDAP users are signed out.
        """
        # Parse admin groups from comma-separated string
        admin_groups_str = os.environ.get("LDAP_ADMIN_GROUPS", "")
        admin_groups = [g.strip() for g in admin_groups_str.split(",") if g.strip()]

        # Parse user groups from comma-separated string
        user_groups_str = os.environ.get("LDAP_USER_GROUPS", "")
        user_groups = [g.strip() for g in user_groups_str.split(",") if g.strip()]

        # Parse allowed groups (legacy, combines admin + user groups)
        allowed_groups_str = os.environ.get("LDAP_ALLOWED_GROUPS", "")
        allowed_groups = [g.strip() for g in allowed_groups_str.split(",") if g.strip()]

        # Fall back to required_group if nothing else is set
        required_group = os.environ.get("LDAP_REQUIRED_GROUP")
        if not allowed_groups and not admin_groups and not user_groups and required_group:
            allowed_groups = [required_group]

        # If admin/user groups are set but allowed_groups is empty, combine them
        if (admin_groups or user_groups) and not allowed_groups:
            allowed_groups = list(set(admin_groups + user_groups))

        return cls(
            enabled=os.environ.get("LDAP_ENABLED", "false").lower() == "true",
            server=os.environ.get("LDAP_SERVER", "localhost"),
            port=int(os.environ.get("LDAP_PORT", "389")),
            use_ssl=os.environ.get("LDAP_USE_SSL", "false").lower() == "true",
            base_dn=os.environ.get("LDAP_BASE_DN", "dc=example,dc=com"),
            user_dn_template=os.environ.get(
                "LDAP_USER_DN_TEMPLATE", "uid={username},ou=users,dc=example,dc=com"
            ),
            bind_dn=os.environ.get("LDAP_BIND_DN"),
            bind_password=secret_from_env_or_file("LDAP_BIND_PASSWORD"),
            search_filter=os.environ.get("LDAP_SEARCH_FILTER", "(uid={username})"),
            group_search_base=os.environ.get("LDAP_GROUP_SEARCH_BASE"),
            required_group=required_group,
            allowed_groups=allowed_groups,
            admin_groups=admin_groups,
            user_groups=user_groups,
            require_group_membership=os.environ.get(
                "LDAP_REQUIRE_GROUP_MEMBERSHIP", "false"
            ).lower()
            == "true",
            vex_author_groups=[
                g.strip()
                for g in os.environ.get("LDAP_VEX_AUTHOR_GROUPS", "").split(",")
                if g.strip()
            ],
            connect_timeout=_positive_float("LDAP_CONNECT_TIMEOUT", 3.0),
            receive_timeout=_positive_float("LDAP_RECEIVE_TIMEOUT", 3.0),
            status_stale_seconds=_bounded_int(
                "LDAP_STATUS_STALE_SECONDS", 300, 0, LDAP_STATUS_STALE_SECONDS_MAX
            ),
            active_filter=(os.environ.get("LDAP_ACTIVE_FILTER") or "").strip() or None,
        )


@dataclass
class DatabaseConfig:
    """Token storage database configuration."""

    path: str
    encryption_key: str

    @classmethod
    def from_env(cls) -> "DatabaseConfig":
        """Load database configuration from environment variables."""
        return cls(
            path=os.environ.get("TOKEN_DB_PATH", "/data/tokens.db"),
            encryption_key=(
                secret_from_env_or_file("TOKEN_DB_ENCRYPTION_KEY")
                or "db-encryption-key-change-in-production"
            ),
        )


@dataclass
class AppConfig:
    """Application configuration."""

    debug: bool
    host: str
    port: int
    secret_key: str
    falkordb: FalkorDBConfig
    tls: TLSConfig
    jwt: JWTConfig
    ldap: LDAPConfig
    database: DatabaseConfig
    auth_enabled: bool
    # Absolute lifetime of an interactive login (threat model S7): the server-
    # side session row ends then, whatever the cookies say.
    session_max_hours: int = 12
    # The origin browsers use (scheme://host[:port]), accepted by logout's
    # same-origin check besides the request's own (S7 implementation review,
    # issue 9).  Needed only behind TLS termination with TRUSTED_PROXY_HOPS=0.
    public_origin: str | None = None

    @classmethod
    def from_env(cls) -> "AppConfig":
        """Load application configuration from environment variables."""
        return cls(
            debug=os.environ.get("FLASK_DEBUG", "false").lower() == "true",
            # Development server only (production runs gunicorn). Loopback by
            # default: the Werkzeug debugger must never listen on every
            # interface, and main() refuses that combination outright.
            host=os.environ.get("FLASK_HOST", "127.0.0.1"),
            port=int(os.environ.get("FLASK_PORT", "8080")),
            secret_key=(
                secret_from_env_or_file("FLASK_SECRET_KEY") or "dev-secret-key-change-in-production"
            ),
            falkordb=FalkorDBConfig.from_env(),
            tls=TLSConfig.from_env(),
            jwt=JWTConfig.from_env(),
            ldap=LDAPConfig.from_env(),
            database=DatabaseConfig.from_env(),
            auth_enabled=os.environ.get("AUTH_ENABLED", "false").lower() == "true",
            session_max_hours=_bounded_int("SESSION_MAX_HOURS", 12, 1, SESSION_MAX_HOURS_LIMIT),
            public_origin=_origin_from_env("PUBLIC_ORIGIN"),
        )


# Global configuration instance
_config: AppConfig | None = None


def get_config() -> AppConfig:
    """Get the application configuration singleton."""
    global _config  # pylint: disable=global-statement
    if _config is None:
        _config = AppConfig.from_env()
    return _config


def reset_config() -> None:
    """Reset the configuration singleton (useful for testing)."""
    global _config  # pylint: disable=global-statement
    _config = None


#: Default and bounds of UPSTREAM_LATEST_TTL in seconds (24 h; one second to
#: a year). The same variable sets the enrichment task's refresh TTL
#: (docs/design/dependency-freshness-upstream.md §4.3).
UPSTREAM_LATEST_TTL_DEFAULT = 86400
UPSTREAM_LATEST_TTL_MIN = 1
UPSTREAM_LATEST_TTL_MAX = 365 * 86400


def upstream_latest_ttl_seconds() -> int:
    """``UPSTREAM_LATEST_TTL`` in seconds, clamped to its bounds.

    The dependency-freshness report shows stored upstream data older than
    three TTLs as ``unknown`` (design §4.5), so the API reads the same value
    as the enrichment worker. Read per request, so a test or an operator
    change needs no restart of the singleton.

    A value that is not an integer gives the default, as the enrichment
    worker's ``Settings.from_env`` does, so both read the same TTL.
    """
    try:
        return _bounded_int(
            "UPSTREAM_LATEST_TTL",
            UPSTREAM_LATEST_TTL_DEFAULT,
            UPSTREAM_LATEST_TTL_MIN,
            UPSTREAM_LATEST_TTL_MAX,
        )
    except ValueError:
        return UPSTREAM_LATEST_TTL_DEFAULT


#: Default and bounds of FRESHNESS_PRECOMPUTED_MAX_AGE in seconds (6 h; 0
#: turns the precomputed rows off, at most 30 days). Design:
#: docs/design/dependency-freshness-upstream.md §15.
FRESHNESS_PRECOMPUTED_MAX_AGE_DEFAULT = 21600
FRESHNESS_PRECOMPUTED_MAX_AGE_MAX = 30 * 86400


def freshness_precomputed_max_age_seconds() -> int:
    """``FRESHNESS_PRECOMPUTED_MAX_AGE`` in seconds, clamped to its bounds.

    The dependency-freshness report reads the rows the enrichment worker
    precomputes while they are at most this old; older (the worker stopped),
    or with ``0``, it runs the live query. Read per request, like
    :func:`upstream_latest_ttl_seconds`; a value that is not an integer gives
    the default.
    """
    try:
        return _bounded_int(
            "FRESHNESS_PRECOMPUTED_MAX_AGE",
            FRESHNESS_PRECOMPUTED_MAX_AGE_DEFAULT,
            0,
            FRESHNESS_PRECOMPUTED_MAX_AGE_MAX,
        )
    except ValueError:
        return FRESHNESS_PRECOMPUTED_MAX_AGE_DEFAULT
