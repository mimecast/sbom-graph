"""Flask routes for authentication (login, logout, token management)."""

import logging
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import wraps
from typing import Any

from flask import (
    Blueprint,
    Response,
    g,
    has_app_context,
    has_request_context,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask.typing import ResponseReturnValue
from flask_jwt_extended import (
    create_access_token,
    decode_token,
    get_jwt,
    get_jwt_identity,
    jwt_required,
    set_access_cookies,
    unset_jwt_cookies,
    verify_jwt_in_request,
)
from flask_jwt_extended.config import config as jwt_settings

from sbom_graph_api.config import get_config
from sbom_graph_api.logging_setup import current_request_id
from sbom_graph_api.services.ldap_service import (
    DirectoryState,
    DirectoryStatus,
    LDAPAuthenticationError,
    LDAPUser,
    get_ldap_service,
)
from sbom_graph_api.services.token_storage import (
    StoredToken,
    TokenStorageError,
    get_token_storage,
)
from sbom_graph_api.services.user_storage import LocalUser, get_user_storage
from sbom_graph_api.utils import token_scopes
from sbom_graph_api.utils.audit import audit
from sbom_graph_api.utils.validation import (
    DEFAULT_EXPIRES_DAYS,
    MAX_EXPIRES_DAYS,
    MAX_TOKEN_DESCRIPTION_LENGTH,
    get_safe_redirect_url,
    validate_format,
    validate_username,
)

logger = logging.getLogger(__name__)

bp = Blueprint("auth", __name__, url_prefix="/auth")

# Shown when the credentials were right but the login session could not be
# recorded (S7); fixed text, no detail (AGENTS.md rule 10).
_LOGIN_FAILED = "Sign-in failed. Please try again."


# ---------------------------------------------------------------------------
# In-memory per-IP login rate limiter (defense-in-depth)
#
# Each Gunicorn worker maintains its own dict.  This provides per-worker
# protection against brute-force attacks.  Network-level rate limiting at
# ingress / WAF remains the primary control; this is a secondary safeguard.
# ---------------------------------------------------------------------------

_LOGIN_MAX_ATTEMPTS = 10
_LOGIN_WINDOW_SECONDS = 900  # 15 minutes
_LOGIN_CLEANUP_INTERVAL = 300  # purge stale entries every 5 min

_login_attempts: dict[str, tuple[int, float]] = {}
_login_lock = threading.Lock()
_login_state = {"last_cleanup": time.monotonic()}


def _cleanup_stale_entries() -> None:
    """Remove entries whose window has expired.  Called under ``_login_lock``."""
    now = time.monotonic()
    stale_keys = [
        ip
        for ip, (_, window_start) in _login_attempts.items()
        if now - window_start > _LOGIN_WINDOW_SECONDS
    ]
    for ip in stale_keys:
        del _login_attempts[ip]


def _check_login_rate_limit() -> tuple[Response, int] | None:
    """Return a 429 response if the caller has exceeded the login rate limit.

    Returns ``None`` when the request is within limits.
    """

    client_ip = request.remote_addr or "unknown"
    now = time.monotonic()

    with _login_lock:
        # Periodic housekeeping to prevent unbounded memory growth
        last_cleanup = _login_state["last_cleanup"]
        if now - last_cleanup > _LOGIN_CLEANUP_INTERVAL:
            _cleanup_stale_entries()
            _login_state["last_cleanup"] = now

        entry = _login_attempts.get(client_ip)
        if entry is not None:
            count, window_start = entry
            elapsed = now - window_start
            if elapsed < _LOGIN_WINDOW_SECONDS:
                if count >= _LOGIN_MAX_ATTEMPTS:
                    retry_after = int(_LOGIN_WINDOW_SECONDS - elapsed) + 1
                    logger.warning(
                        "Login rate limit exceeded for IP %s (%d attempts in %.0fs)",
                        client_ip,
                        count,
                        elapsed,
                    )
                    resp = jsonify({"error": "Too many login attempts. Please try again later."})
                    resp.headers["Retry-After"] = str(retry_after)
                    return resp, 429
            else:
                # Window expired -- reset
                _login_attempts[client_ip] = (0, now)

    return None


def _record_login_attempt() -> None:
    """Increment the attempt counter for the current request IP."""
    client_ip = request.remote_addr or "unknown"
    now = time.monotonic()

    with _login_lock:
        entry = _login_attempts.get(client_ip)
        if entry is None or (now - entry[1]) >= _LOGIN_WINDOW_SECONDS:
            _login_attempts[client_ip] = (1, now)
        else:
            _login_attempts[client_ip] = (entry[0] + 1, entry[1])


def _reset_login_attempts() -> None:
    """Clear the counter after a successful login."""
    client_ip = request.remote_addr or "unknown"
    with _login_lock:
        _login_attempts.pop(client_ip, None)


def get_current_user() -> str | None:
    """Get the current authenticated user's username.

    Checks JWT token first, then falls back to session.

    Returns:
        Username string or None if not authenticated
    """

    # Try JWT first - silently fall back to session auth if JWT fails

    try:
        verify_jwt_in_request(optional=True)
        identity = get_jwt_identity()
        if identity:
            return identity
    except Exception:  # nosec B110  # pylint: disable=broad-exception-caught
        pass

    # Fall back to session
    if session.get("authenticated") and session.get("username"):
        return session.get("username")

    return None


def jwt_payload_is_revoked(payload: dict[str, Any]) -> bool:
    """Blocklist check run by Flask-JWT-Extended on every verified JWT.

    Exhaustive on the token ``type`` (S7 design §11 issue 11):

    - ``api_token``: long-lived, so a valid signature is not enough (finding
      S1).  The token must be active in the token store: recorded under its
      ``jti``, owned by its ``sub``, not revoked and not past its stored
      expiry.  The owner must still be allowed in: with local users, an
      existing, enabled account; with LDAP and a service bind, an ``ACTIVE``
      directory status (cached, S7 §11 issue 4).  The same lookup returns the
      token's stored scopes (IA1); they are kept on ``flask.g`` for
      :func:`current_token_scopes`, so the scope check costs no second query.
    - ``access`` or ``refresh`` (browser sign-in): the ``sid`` claim must name
      an active login session of ``sub`` (:func:`login_session_is_active`).
      A token without a ``sid`` (issued before S7) is rejected.
    - anything else: rejected.

    The verdict is cached on ``flask.g`` for the request, because one request
    can verify the same JWT several times (S7 §11 issue 8).

    Args:
        payload: The decoded, signature-verified JWT claims.

    Returns:
        True to reject the token.
    """
    key = (payload.get("type"), payload.get("jti"), payload.get("sub"), payload.get("sid"))
    cache: dict[tuple[Any, ...], bool] | None = None
    if has_request_context():
        cache = g.setdefault("_jwt_revoked_verdicts", {})
        if key in cache:
            return cache[key]
    token_type = payload.get("type")
    if token_type == "api_token":  # nosec B105 -- a JWT type name, not a credential
        verdict = _api_token_is_revoked(payload)
    elif token_type in ("access", "refresh"):
        verdict = not login_session_is_active(payload.get("sid"), payload.get("sub"))
    else:
        verdict = True
    if cache is not None:
        cache[key] = verdict
    return verdict


def _api_token_is_revoked(payload: dict[str, Any]) -> bool:
    """The ``api_token`` branch of :func:`jwt_payload_is_revoked`."""
    username = payload.get("sub")
    jti = payload.get("jti")
    ldap = get_config().ldap
    not_before = None
    if not ldap.enabled:
        user = _request_user(str(username))
        if user is None or not user.is_active:
            return True
        # Tokens created before the last reset, disable, deletion or
        # (unless kept) password change are refused, linked to a session or
        # not (S7 implementation review, issue 2).
        not_before = user.tokens_valid_after
    scopes = get_token_storage().get_active_api_token_scopes(jti, username, not_before)
    if scopes is None:
        return True
    if ldap.enabled and not _api_token_entry_permits(str(username), str(jti)):
        return True
    if has_app_context():
        g.api_token_scopes = (jti, scopes)
    return False


def _api_token_entry_permits(username: str, jti: str) -> bool:
    """Whether an LDAP API token may still be used (S7, M1).

    A token minted before directory identities were recorded
    (``directory_id`` NULL) is refused in every LDAP mode: maintainer
    decision (Brett Crawley, 2026-12-30, S7 residual 3), so every LDAP API
    token must be re-created after the upgrade.  With a service bind the
    recorded identifier must also equal the directory's.  Nothing is
    written.  Fails closed on a store error.
    """
    try:
        directory_id, directory_dn = get_token_storage().get_api_token_directory_identity(jti)
    except Exception:  # pylint: disable=broad-exception-caught
        logger.exception("API token directory check failed; rejecting the token")
        return False
    if directory_id is None:
        # The message names a token but logs only the username (the actor,
        # allowed by AGENTS.md rule 10), never the token or its jti.
        # nosemgrep: python-logger-credential-disclosure -- logs the username only
        logger.info(
            "API token of user %s was created before directory identities were recorded; "
            "refusing it (re-create the token)",
            username,
        )
        return False
    ldap = get_config().ldap
    if not (ldap.bind_dn and ldap.bind_password):
        return True
    entry = _directory_entry(username, directory_dn)
    return entry.verdict and _same_directory_entry(username, directory_id, entry)


def _same_directory_entry(
    username: str, directory_id: str | None, entry: "_DirectoryCacheEntry"
) -> bool:
    """Whether the credential's recorded entry is the one the directory has now (M1).

    Neither identifier is logged: they are personal data.
    """
    if directory_id is None or entry.entry_id is None or directory_id != entry.entry_id:
        logger.info(
            "Directory entry for user %s is not the one this credential belongs to; refusing it",
            username,
        )
        return False
    if has_request_context():
        g.setdefault("_s7_directory_dns", {})[_ldap_name_key(username)] = entry.entry_dn
    return True


def current_token_jti() -> str | None:
    """The ``jti`` of the API token behind this request, for audit records (S4).

    The ``jti`` identifies a token row (``GET /auth/tokens`` lists it); it is
    not a credential, so it may be logged.  Returns None for sessions.
    """
    try:
        claims = get_jwt()
    except Exception:  # pylint: disable=broad-exception-caught
        return None
    if claims.get("type") != "api_token":
        return None
    jti = claims.get("jti")
    return str(jti) if jti else None


def audit_principal_fields() -> dict[str, object]:
    """``via`` and, for API tokens, ``token_jti``: added to audit records."""
    fields: dict[str, object] = {"via": caller_auth_method()}
    jti = current_token_jti()
    if jti:
        fields["token_jti"] = jti
    return fields


def current_token_scopes() -> frozenset[str]:
    """Stored scopes of the API token that authenticated this request (IA1).

    Read from the token store, never from the JWT's ``scopes`` claim.  Call
    only after the JWT was verified and found to be an API token.  Returns an
    empty set when the store cannot answer (fail closed).
    """
    claims = get_jwt()
    jti = claims.get("jti")
    cached = g.get("api_token_scopes")
    if cached is not None and cached[0] == jti:
        return cached[1]
    scopes = get_token_storage().get_active_api_token_scopes(jti, claims.get("sub"))
    return scopes or frozenset()


# ---------------------------------------------------------------------------
# Admin status, resolved at request time (threat model E3)
#
# A JWT's is_admin claim is frozen when the token is minted, so it is never
# trusted.  Local users are read from the user store on every check.  LDAP
# users are looked up with the service account (LDAP_BIND_DN), cached per
# worker for ADMIN_STATUS_CACHE_SECONDS.  Without a service bind, only an
# interactive login can establish LDAP admin status: the session flag counts
# (at most PERMANENT_SESSION_LIFETIME old) and API tokens are never admin.
# ---------------------------------------------------------------------------

ADMIN_STATUS_CACHE_SECONDS = 60

# How long a forced password change may stay pending after the temporary
# password was accepted (S7 design review, issue 6).
PENDING_PASSWORD_CHANGE_TTL = timedelta(minutes=10)


def _pending_change_expired(pending_since: object) -> bool:
    """True if the pending password change is missing its start time or too old."""
    if not isinstance(pending_since, str):
        return True
    try:
        started = datetime.fromisoformat(pending_since)
    except ValueError:
        return True
    if started.tzinfo is None:
        return True
    return datetime.now(UTC) - started > PENDING_PASSWORD_CHANGE_TTL


def reset_admin_status_cache() -> None:
    """Clear the LDAP directory cache, roles included (tests, or after a group change)."""
    reset_directory_status_cache()


def _ldap_role_status(role: str, username: str) -> bool:
    """LDAP admin or VEX-author status, from the cached directory entry.

    Status, admin and VEX author all come from one read of the user's entry
    per ``LDAP_STATUS_CACHE_SECONDS`` per worker (S7 implementation review,
    issue 7), resolved on every request, never from a login-time flag (E3,
    T7).  Roles need a fresh ``ACTIVE`` answer: while the directory is
    unknown a user inside the stale window stays signed in but holds no
    elevated role (fail closed, as the separate lookups did).
    """
    config = get_config().ldap
    wanted = config.admin_groups if role == "admin" else config.vex_author_groups
    if not wanted:
        return False
    entry = _directory_entry(username, _request_directory_dn(username))
    return entry.verdict and bool(entry.groups & set(wanted))


def _request_directory_dn(username: str) -> str | None:
    """The entry DN of this request's verified credential, so roles reuse its read."""
    if not has_request_context():
        return None
    dns: dict[str, str | None] = g.get("_s7_directory_dns") or {}
    return dns.get(_ldap_name_key(username))


def _ldap_admin_status(username: str) -> bool:
    """LDAP admin status via the service account, cached briefly."""
    return _ldap_role_status("admin", username)


def current_admin_status(username: str, login_flag: bool | None) -> bool:
    """Whether ``username`` is an admin now, from the authoritative source.

    Args:
        username: The authenticated identity.
        login_flag: The admin flag set by this browser session's interactive
            login, or None for API tokens.  Used only for LDAP without a
            service bind, where nothing else can answer.

    Returns:
        True only if the source of truth says the user is an admin.
    """
    config = get_config()
    if not config.ldap.enabled:
        user = _request_user(username)
        return bool(user is not None and user.is_active and user.is_admin)
    if config.ldap.bind_dn and config.ldap.bind_password:
        return _ldap_admin_status(username)
    return bool(login_flag)


def current_vex_author_status(
    username: str, admin_login_flag: bool | None, vex_login_flag: bool | None
) -> bool:
    """Whether ``username`` may write VEX now (threat model T7).

    Admins may.  Otherwise: the user store's ``is_vex_author`` flag (LDAP
    off); membership of ``LDAP_VEX_AUTHOR_GROUPS`` via the service bind,
    cached like admin status; or, for LDAP without a service bind, the
    session's login-time result.  No configured group means only admins
    (fail closed).

    Args:
        username: The authenticated identity.
        admin_login_flag: This session's login-time admin flag, or None for
            API tokens.
        vex_login_flag: This session's login-time VEX-author flag, or None
            for API tokens.

    Returns:
        True only if the source of truth says the user is an admin or a VEX
        author.
    """
    if current_admin_status(username, admin_login_flag):
        return True
    config = get_config()
    if not config.ldap.enabled:
        user = _request_user(username)
        return bool(user is not None and user.is_active and user.is_vex_author)
    if not config.ldap.vex_author_groups:
        return False
    if config.ldap.bind_dn and config.ldap.bind_password:
        return _ldap_role_status("vex_author", username)
    return bool(vex_login_flag)


def _session_login_flag(username: str, key: str = "is_admin") -> bool | None:
    """This session's login-time role flag, if the session is ``username``'s."""
    if session.get("authenticated") and session.get("username") == username:
        return bool(session.get(key))
    return None


def _current_principal() -> tuple[str | None, bool]:
    """The authenticated identity and whether it came from an API token.

    Same precedence as :func:`auth_required`: a valid JWT first, then the
    session.  An invalid, expired or revoked JWT is ignored here, so the
    route's own authentication decides (and answers 401).
    """
    try:
        verify_jwt_in_request(optional=True)
        identity = get_jwt_identity()
        if identity:
            return str(identity), get_jwt().get("type") == "api_token"
    except Exception:  # nosec B110  # pylint: disable=broad-exception-caught
        pass
    username = session.get("username")
    if (
        session.get("authenticated")
        and username
        and login_session_is_active(session.get("sid"), str(username))
    ):
        return str(username), False
    return None, False


def _holds_role(identity: str, is_api_token: bool, scope: str) -> bool:
    """Whether the principal holds ``scope``'s underlying right now.

    ``read``, ``ingest`` and ``annotate`` belong to every user.  ``vex`` needs
    VEX-author (or admin) status and ``admin`` needs admin status, both
    resolved at request time.  For an API token the login-time session flags
    never count.
    """
    if scope in token_scopes.BASE_SCOPES:
        return True
    admin_flag = None if is_api_token else _session_login_flag(identity)
    if scope == token_scopes.ADMIN:
        return current_admin_status(identity, admin_flag)
    if scope == token_scopes.VEX:
        vex_flag = None if is_api_token else _session_login_flag(identity, "is_vex_author")
        return current_vex_author_status(identity, admin_flag, vex_flag)
    return False


def _caller_holds(scope: str) -> bool:
    """Whether the active principal may exercise ``scope``'s right now.

    For an API token the token must also carry the scope (IA1), so an
    admin's ``annotate`` token cannot use admin rights.
    """
    if not get_config().auth_enabled:
        return True
    identity, is_api_token = _current_principal()
    if identity is None:
        return False
    if is_api_token and scope not in current_token_scopes():
        return False
    return _holds_role(identity, is_api_token, scope)


def caller_is_admin() -> bool:
    """Whether the active principal is an admin now (never from a JWT claim).

    An API token counts only if it carries the ``admin`` scope (IA1).
    """
    return _caller_holds(token_scopes.ADMIN)


def caller_is_vex_author() -> bool:
    """Whether the active principal may write VEX now (T7).

    An API token counts only if it carries the ``vex`` scope (IA1).
    """
    return _caller_holds(token_scopes.VEX)


def caller_auth_method() -> str:
    """How the current request authenticated, for audit records."""
    identity, is_api_token = _current_principal()
    if identity is None:
        return "anonymous"
    return "api_token" if is_api_token else "session"


def held_scopes(identity: str, is_api_token: bool = False) -> list[str]:
    """Scopes ``identity`` holds now, in display order (token creation form)."""
    return [s for s in token_scopes.ALL_SCOPES if _holds_role(identity, is_api_token, s)]


# ---------------------------------------------------------------------------
# Login sessions (threat model S7; docs/design/s7-session-revocation.md)
#
# Every interactive login has a row in the token store's login_sessions table,
# named by a random sid that the Flask session and the session JWTs carry.
# Revoking the row ends every copy of those credentials.  The checks below run
# on every request, so they are cached per request on flask.g, and the LDAP
# directory answer per worker.
# ---------------------------------------------------------------------------

#: How long a directory ACTIVE / NOT_PERMITTED answer is reused (as admin status).
LDAP_STATUS_CACHE_SECONDS = ADMIN_STATUS_CACHE_SECONDS

#: How long an UNKNOWN answer is reused, so an outage does not reconnect on
#: every request (S7 design §11 issue 9).
LDAP_UNKNOWN_CACHE_SECONDS = 10

#: Absolute session lifetime for LDAP without a service bind: the Flask
#: session lifetime, because nothing can see a directory removal (S7 §4.2).
LDAP_NO_BIND_SESSION_HOURS = 8

# Monotonic clock for the directory cache; tests replace it to move time
# without sleeping.
_status_clock: Callable[[], float] = time.monotonic


@dataclass
class _DirectoryCacheEntry:
    """One user's cached directory verdict (per gunicorn worker)."""

    verdict: bool
    fresh_until: float
    # When the directory last answered ACTIVE; None after NOT_PERMITTED.
    last_active_at: float | None
    # Group names from this answer, when it was ACTIVE; empty otherwise, so
    # an unknown directory grants no role (S7 implementation review, issue 7).
    groups: frozenset[str] = frozenset()
    stale_logged: bool = False
    closed_logged: bool = False
    # The entry's immutable identifier and DN from the last ACTIVE answer
    # (S7 round 4, M1), kept through the stale window; None otherwise.
    entry_id: str | None = None
    entry_dn: str | None = None


# Keyed by (folded username, entry DN recorded on the credential or None).
_directory_cache: dict[tuple[str, str | None], _DirectoryCacheEntry] = {}
_directory_cache_lock = threading.Lock()
# One lookup per username per worker at a time (S7 design §11 issue 9).
_directory_user_locks: dict[tuple[str, str | None], threading.Lock] = {}

# Per-worker circuit breaker (S7 implementation review, issue 7).  After the
# directory could not be reached, no user's lookup is attempted until
# ``open_until``; then one thread probes while the others keep using their
# cached answers.  Without it the UNKNOWN cache and the lookup lock are per
# user, so during an outage every user costs a full connect timeout, and
# with gunicorn's two threads a few users can tie up a worker.
#
# ``generation`` counts openings (S7 round 4, L3): a lookup closes the
# breaker only if it was not opened after that lookup started, so a slow
# success that began before an outage was seen cannot close it.
_directory_breaker: dict[str, float | None] = {"open_until": None, "generation": 0}
_directory_probe_lock = threading.Lock()


def reset_directory_status_cache() -> None:
    """Clear the per-worker LDAP directory cache and circuit breaker (tests)."""
    with _directory_cache_lock:
        _directory_cache.clear()
        _directory_user_locks.clear()
        _directory_breaker["open_until"] = None


def _directory_user_lock(key: tuple[str, str | None]) -> threading.Lock:
    with _directory_cache_lock:
        lock = _directory_user_locks.get(key)
        if lock is None:
            lock = _directory_user_locks[key] = threading.Lock()
        return lock


# Only ASCII letters are folded (S7 implementation review, issue 10):
# str.casefold() and str.lower() also merge distinct Unicode names (ß and
# "ss"; the Kelvin sign and "k"), which may be different directory entries.
_ASCII_FOLD = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _ldap_name_key(username: str) -> str:
    """``username`` with only ASCII letters lower-cased: how LDAP names are compared here."""
    return username.translate(_ASCII_FOLD)


def _ldap_user_permitted(username: str) -> bool:
    """Whether the directory still lets ``username`` in, via the service bind.

    ``ACTIVE`` and ``NOT_PERMITTED`` are cached for
    ``LDAP_STATUS_CACHE_SECONDS``.  On ``UNKNOWN`` (directory error) the last
    ``ACTIVE`` answer is used for up to ``LDAP_STATUS_STALE_SECONDS``
    (maintainer decision, S7 design §11 answer 1), then the user is refused.
    The first stale use and the fail-closed are logged once each.  Nothing is
    ever written to the session store from a directory answer (issue 1): the
    per-request check is what refuses a removed user.

    Usernames are compared with ASCII letters case-insensitive
    (:func:`_ldap_name_key`).
    """
    return _directory_entry(username).verdict


def _directory_entry(username: str, entry_dn: str | None = None) -> _DirectoryCacheEntry:
    """The cached directory entry for ``username``, read from the directory when stale.

    One read gives the status, the entry's identifier and the groups that
    admin and VEX-author status come from (:func:`_ldap_role_status`).
    ``entry_dn`` is the DN recorded on the credential at login (S7 round 4,
    L2); None reads the DN built from ``LDAP_USER_DN_TEMPLATE``.
    """
    key = (_ldap_name_key(username), entry_dn)
    now = _status_clock()
    with _directory_cache_lock:
        hit = _directory_cache.get(key)
        if hit is not None and hit.fresh_until > now:
            return hit
    with _directory_user_lock(key):
        now = _status_clock()
        with _directory_cache_lock:
            hit = _directory_cache.get(key)
            if hit is not None and hit.fresh_until > now:
                return hit  # another thread looked it up meanwhile
        status = _ask_directory(username, entry_dn)
        now = _status_clock()
        entry = _next_directory_entry(username, status, hit, now)
        with _directory_cache_lock:
            _directory_cache[key] = entry
        return entry


def _ask_directory(username: str, entry_dn: str | None = None) -> DirectoryStatus:
    """``lookup_user_status`` behind the per-worker circuit breaker.

    While the breaker is open the answer is ``UNKNOWN`` without a connection,
    and each user's cached ``ACTIVE`` answer carries them through the stale
    window as usual.
    """
    with _directory_cache_lock:
        open_until = _directory_breaker["open_until"]
        generation = _directory_breaker["generation"]
    probing = False
    if open_until is not None:
        if _status_clock() < open_until or not _directory_probe_lock.acquire(blocking=False):
            return DirectoryStatus(DirectoryState.UNKNOWN, unreachable=True)
        probing = True
    try:
        service = get_ldap_service()
        status = (
            service.lookup_user_status(username, entry_dn=entry_dn)
            if entry_dn is not None
            else service.lookup_user_status(username)
        )
    finally:
        if probing:
            _directory_probe_lock.release()
    with _directory_cache_lock:
        if status.state is DirectoryState.UNKNOWN and status.unreachable:
            if _directory_breaker["open_until"] is None:
                logger.warning(
                    "Directory unreachable; pausing directory lookups in this worker "
                    "for %d seconds at a time",
                    LDAP_UNKNOWN_CACHE_SECONDS,
                )
            _directory_breaker["open_until"] = _status_clock() + LDAP_UNKNOWN_CACHE_SECONDS
            _directory_breaker["generation"] = (_directory_breaker["generation"] or 0) + 1
        elif _directory_breaker["generation"] == generation:
            # Any answer that reached the directory closes the breaker, an
            # UNKNOWN about one entry included (third review N4), unless the
            # breaker was opened after this lookup started (round 4, L3).
            if _directory_breaker["open_until"] is not None:
                logger.info("Directory reachable again; directory lookups resumed")
            _directory_breaker["open_until"] = None
    return status


def _next_directory_entry(
    username: str,
    status: DirectoryStatus,
    previous: _DirectoryCacheEntry | None,
    now: float,
) -> _DirectoryCacheEntry:
    """The cache entry that follows ``previous`` after the directory answered ``status``."""
    state = status.state
    if state is DirectoryState.ACTIVE:
        return _DirectoryCacheEntry(
            True,
            now + LDAP_STATUS_CACHE_SECONDS,
            now,
            groups=frozenset(status.groups),
            entry_id=status.entry_id,
            entry_dn=status.entry_dn,
        )
    if state is DirectoryState.NOT_PERMITTED:
        if previous is None or previous.verdict:
            logger.info("Directory no longer permits user %s; refusing their credentials", username)
        return _DirectoryCacheEntry(False, now + LDAP_STATUS_CACHE_SECONDS, None)
    window = get_config().ldap.status_stale_seconds
    last_active = previous.last_active_at if previous is not None else None
    stale_logged = previous.stale_logged if previous is not None else False
    closed_logged = previous.closed_logged if previous is not None else False
    if last_active is not None and now - last_active <= window:
        if not stale_logged:
            logger.warning(
                "Directory unavailable; using user %s's last known active status "
                "for up to %d seconds",
                username,
                window,
            )
        return _DirectoryCacheEntry(
            True,
            min(now + LDAP_UNKNOWN_CACHE_SECONDS, last_active + window),
            last_active,
            stale_logged=True,
            closed_logged=False,
            entry_id=previous.entry_id if previous is not None else None,
            entry_dn=previous.entry_dn if previous is not None else None,
        )
    if not closed_logged:
        logger.error(
            "Directory unavailable and no recent active status for user %s; signing them out",
            username,
        )
    return _DirectoryCacheEntry(
        False,
        now + LDAP_UNKNOWN_CACHE_SECONDS,
        last_active,
        stale_logged=stale_logged,
        closed_logged=True,
    )


def _request_user(username: str) -> LocalUser | None:
    """The local user row, read once per request (S7 design §4.1, §11 issue 8).

    The session check, the admin check and the VEX-author check all need the
    same row; outside a request it is read every time.
    """
    if not has_request_context():
        return get_user_storage().get_user_by_username(username)
    users: dict[str, LocalUser | None] = g.setdefault("_s7_users", {})
    if username not in users:
        users[username] = get_user_storage().get_user_by_username(username)
    return users[username]


def _naive_utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _request_started() -> datetime:
    """When this request began (naive UTC), before any credential was checked.

    Recorded by :func:`validate_login_session`.  A login session or API token
    is stamped with it, not with the time it is written: a password change,
    reset or disable that commits while the request is checking a password
    or minting a token is then later than the stamp and ends the new
    credential too (S7 implementation review, issues 1 and 2).
    """
    if has_request_context():
        started = g.get("_s7_request_started")
        if isinstance(started, datetime):
            return started
    return _naive_utcnow()


def login_session_is_active(sid: object, username: object) -> bool:
    """Whether ``sid`` names an unrevoked, unexpired login session of ``username``.

    And whether ``username`` may still use the system: with local users the
    account exists, is enabled and the session started at or after
    ``sessions_valid_after``; with LDAP and a service bind the directory
    status is ``ACTIVE`` (:func:`_ldap_user_permitted`); with LDAP and no
    service bind, the row alone decides (residual recorded under S7).

    Fails closed: a store error answers False and is logged with
    ``logger.exception()``.  The ``sid`` is never logged.  Cached on
    ``flask.g`` per request.

    Benchmark (S7 design §5, §11 issue 8; Apple M4 Max, Python 3.14, SQLite
    on local disk, 10,000 session rows): 0.19 ms per uncached check; the
    whole stack for ``GET /auth/tokens?format=json`` with a session cookie
    and its access-JWT cookie costs 0.83 ms per request against 0.61 ms with
    this check stubbed.  Upper-bound tests:
    ``tests/test_session_revocation.py::TestPerformance``.

    Args:
        sid: The ``sid`` from the session or the JWT.
        username: The identity the credential names.

    Returns:
        True only if every check passes.
    """
    if not isinstance(sid, str) or not sid or not isinstance(username, str) or not username:
        return False
    cache: dict[tuple[str, str], bool] | None = None
    if has_request_context():
        cache = g.setdefault("_s7_session_verdicts", {})
        if (sid, username) in cache:
            return cache[(sid, username)]
    verdict = _login_session_verdict(sid, username)
    if cache is not None:
        cache[(sid, username)] = verdict
    return verdict


def _login_session_verdict(sid: str, username: str) -> bool:
    """Uncached body of :func:`login_session_is_active`."""
    try:
        row = get_token_storage().get_login_session(sid)
    except Exception:  # pylint: disable=broad-exception-caught
        logger.exception("Login-session check failed; treating the request as signed out")
        return False
    if row is None or row["revoked_at"] is not None or row["expires_at"] <= _naive_utcnow():
        return False
    ldap = get_config().ldap
    if ldap.enabled:
        if row["auth_method"] != "ldap" or _ldap_name_key(row["username"]) != _ldap_name_key(
            username
        ):
            return False
        if ldap.bind_dn and ldap.bind_password:
            # The session belongs to the entry that signed in (S7 round 4,
            # M1).  A session recorded before identities were kept has none
            # and is refused: its user signs in again once after upgrading.
            entry = _directory_entry(username, row.get("directory_dn"))
            return entry.verdict and _same_directory_entry(username, row.get("directory_id"), entry)
        return True
    if row["auth_method"] != "local" or row["username"] != username:
        return False
    user = _request_user(username)
    if user is None or not user.is_active:
        return False
    valid_after = user.sessions_valid_after
    return valid_after is None or row["created_at"] >= valid_after


def _verified_request_jwt() -> dict[str, Any] | None:
    """Claims of a valid JWT on this request, or None (absent, invalid, expired, revoked)."""
    try:
        verify_jwt_in_request(optional=True)
        claims = get_jwt()
    except Exception:  # pylint: disable=broad-exception-caught
        return None
    return claims or None


def _ignore_session_cookie() -> None:
    """Empty the session for the rest of this request, leaving the cookie as it is.

    Flask does not save an empty session that is not marked modified, so the
    browser's cookie is untouched; nothing in this request can read the
    other identity.
    """
    session.clear()
    session.modified = False


def validate_login_session() -> None:
    """Check the session cookie once, before any view, decorator or template (S7 §11 issue 2).

    Registered in ``app.py`` straight after ``assign_request_id``.  If the
    session says it is signed in and its ``sid`` is not active, it is cleared,
    so every reader of ``session`` (``/``, ``/auth/status``, templates, the
    home-button hook) sees a signed-out user.  When a valid JWT names a
    different login (another ``sid``, or an API token), the cookie is ignored
    for this request, so one request never mixes two identities.
    """
    g._s7_request_started = _naive_utcnow()
    if not get_config().auth_enabled or request.endpoint in _PUBLIC_ENDPOINTS:
        return
    if not session.get("authenticated"):
        return
    if not login_session_is_active(session.get("sid"), session.get("username")):
        # Kept for logout: the session is refused now (directory outage,
        # NOT_PERMITTED, disabled user), but its row may still be open and a
        # copied cookie could work again after recovery or re-enabling.
        # Logout revokes this sid too (S7 implementation review, issue 5).
        # The cookie is signed, so the sid is ours.
        _remember_refused_sid()
        session.clear()
        return
    claims = _verified_request_jwt()
    if claims and (claims.get("type") == "api_token" or claims.get("sid") != session.get("sid")):
        _ignore_session_cookie()


def _remember_refused_sid() -> None:
    """Keep a refused session's ``sid`` on ``flask.g`` for :func:`logout`."""
    sid = session.get("sid")
    if isinstance(sid, str) and sid:
        g._s7_refused_sid = sid
        username = session.get("username")
        g._s7_refused_username = username if isinstance(username, str) else None


def _current_sid() -> str | None:
    """The ``sid`` of the browser login behind this request, if any."""
    claims = _verified_request_jwt()
    if claims and claims.get("type") in ("access", "refresh"):
        sid = claims.get("sid")
        return sid if isinstance(sid, str) else None
    if claims and claims.get("type") == "api_token":
        return None
    sid = session.get("sid") if session.get("authenticated") else None
    return sid if isinstance(sid, str) else None


def _session_lifetime(auth_method: str) -> timedelta:
    """Absolute lifetime of a new login session (S7 §4.2, §11 answer 3)."""
    config = get_config()
    hours = config.session_max_hours
    ldap = config.ldap
    if auth_method == "ldap" and not (ldap.bind_dn and ldap.bind_password):
        hours = min(hours, LDAP_NO_BIND_SESSION_HOURS)
    return timedelta(hours=hours)


def _start_login(
    user: LDAPUser | LocalUser,
    auth_method: str,
    response: Response,
    valid_from: datetime | None = None,
) -> bool:
    """Sign ``user`` in on ``response``: one place for every login path (S7 §3.3).

    Used by LDAP login, first-user creation, local login, the forced password
    change and the self-service password change.  It re-reads a local user
    and refuses a missing or disabled one (§11 issue 6), clears the old
    session, records a new login session and puts its ``sid`` in the Flask
    session and the access JWT.  No refresh cookie is issued (§11 answer 3);
    any old one is removed.  Role flags kept in the session are login-time
    hints used only for LDAP without a service bind; roles are resolved per
    request (E3, T7; §11 issue 11).

    Args:
        user: The authenticated user.
        auth_method: ``local`` or ``ldap``.
        response: The response that will carry the cookies.
        valid_from: The session's ``created_at``: when the password that
            signs the user in was checked or set.  Default: the start of
            this request, which is before the password check (S7
            implementation review, issue 1).  A change committed after it
            ends the session.

    Returns:
        False if the user may not sign in or the session could not be
        recorded; the session is then cleared and no cookie is set.
    """
    username = user.username
    started = valid_from if valid_from is not None else _request_started()
    claims: dict[str, Any] = {}
    if auth_method == "local":
        fresh = get_user_storage().get_user_by_username(username)
        if fresh is None or not fresh.is_active:
            session.clear()
            unset_jwt_cookies(response)
            return False
        is_admin, is_vex_author = bool(fresh.is_admin), bool(fresh.is_vex_author)
        display_name, email = fresh.display_name, fresh.email
    else:
        is_admin, is_vex_author = bool(user.is_admin), bool(user.is_vex_author)
        display_name, email = user.display_name, user.email
        claims.update({"display_name": display_name, "email": email})
    try:
        # For a local user the insert re-checks, in its own transaction, that
        # the password verified for this sign-in is still the stored one and
        # that no change since ``started`` ended it (third review N3).  That
        # check is the authoritative one: a re-read here could be overtaken.
        expect_hash = user.password_hash if isinstance(user, LocalUser) else None
        sid = get_token_storage().create_login_session(
            username,
            auth_method,
            _session_lifetime(auth_method),
            created_at=started,
            expect_password_hash=expect_hash if auth_method == "local" else None,
            # The directory entry that signed in (S7 round 4, M1 and L2).
            directory_id=user.entry_id if isinstance(user, LDAPUser) else None,
            directory_dn=user.entry_dn if isinstance(user, LDAPUser) else None,
        )
    except TokenStorageError:
        session.clear()
        unset_jwt_cookies(response)
        return False

    session.clear()
    session.permanent = True  # PERMANENT_SESSION_LIFETIME: sliding, 8 h
    session["authenticated"] = True
    session["username"] = username
    session["display_name"] = display_name or username
    session["email"] = email
    session["is_admin"] = is_admin
    session["is_vex_author"] = is_vex_author
    session["auth_method"] = auth_method
    session["login_time"] = datetime.now(UTC).isoformat()
    session["sid"] = sid

    claims["sid"] = sid
    unset_jwt_cookies(response)
    set_access_cookies(response, create_access_token(identity=username, additional_claims=claims))
    audit("login_session_started", actor=username, auth_method=auth_method)
    return True


def _audit_sessions_ended(username: str, reason: str, actor: str | None) -> None:
    """Audit that every session of ``username`` ended, with the tokens they minted.

    The ending itself is part of the user store's write (password change,
    reset, disable, delete): the session rows and their tokens are revoked
    in that transaction (third review N2), so there is no second write here
    that could fail.
    """
    audit("login_sessions_revoked", actor=actor, username=username, reason=reason)


def _presented_tokens() -> Iterator[str]:
    """Every raw JWT presented on this request: bearer header, access and refresh cookies."""
    header = request.headers.get(jwt_settings.header_name, "")
    prefix = f"{jwt_settings.header_type} " if jwt_settings.header_type else ""
    if header and header.startswith(prefix):
        yield header[len(prefix) :].strip()
    for name in (jwt_settings.access_cookie_name, jwt_settings.refresh_cookie_name):
        value = request.cookies.get(name)
        if value:
            yield value


def _presented_sids() -> tuple[set[str], str | None]:
    """Every ``sid`` in any presented credential, and the identity they name.

    JWTs are decoded with their signature checked but expiry and revocation
    not (``allow_expired=True``; ``decode_token`` skips the blocklist), so an
    expired copy is still ended.
    """
    sids: set[str] = set()
    actor = session.get("username") if isinstance(session.get("username"), str) else None
    sid = session.get("sid")
    if isinstance(sid, str) and sid:
        sids.add(sid)
    # A session the request hook (or auth_required) refused and cleared.
    refused = g.get("_s7_refused_sid")
    if isinstance(refused, str) and refused:
        sids.add(refused)
        actor = actor or g.get("_s7_refused_username")
    for raw in _presented_tokens():
        try:
            claims = decode_token(raw, allow_expired=True)
        except Exception:  # nosec B112  # pylint: disable=broad-exception-caught
            continue  # not a token of ours: nothing to revoke
        token_sid = claims.get("sid")
        if claims.get("type") in ("access", "refresh") and isinstance(token_sid, str) and token_sid:
            sids.add(token_sid)
            actor = actor or (claims.get("sub") if isinstance(claims.get("sub"), str) else None)
    return sids, actor


def _is_same_origin() -> bool:
    """Whether a browser sent this request from our own origin (AP3, S7 §11 issue 12).

    ``Sec-Fetch-Site`` (set by the browser, not by page script) must be
    ``same-origin``; without it, ``Origin`` must equal this host's origin.
    A request with neither is refused.

    ``Origin`` is compared exactly, scheme included: accepting ``http://``
    for an ``https://`` site would let a network attacker who can inject
    into plain-HTTP traffic for our host pass.  Behind a TLS-terminating
    proxy whose ``X-Forwarded-Proto`` is not trusted (``TRUSTED_PROXY_HOPS=0``)
    ``request.host_url`` says ``http://``; ``PUBLIC_ORIGIN`` names the
    origin browsers use, and that exact value is accepted too (S7
    implementation review, issue 9).
    """
    site = request.headers.get("Sec-Fetch-Site")
    if site is not None:
        return site == "same-origin"
    origin = request.headers.get("Origin")
    if origin is None or not origin:
        return False
    if origin == request.host_url.rstrip("/"):
        return True
    public_origin = get_config().public_origin
    return public_origin is not None and origin == public_origin


# Endpoints that need no authentication; the scope hook leaves them alone.
_PUBLIC_ENDPOINTS = frozenset({"health", "ready", "static"})


@bp.before_app_request
def enforce_request_authorisation() -> ResponseReturnValue | None:
    """Central per-request authorisation for API-token scopes and VEX writes.

    Runs before every view in the app (registered by this blueprint).

    1. API tokens (IA1): the request must need a scope the token carries in
       the token store and that its owner still holds
       (:func:`token_scopes.required_scope`).  Requests the map does not
       allow for tokens are refused (fail closed).  Session users are not
       affected.
    2. VEX writes (T7): every principal must be an admin or a VEX author.

    Returns:
        A 401/403 response to stop the request, or None to continue.
    """
    endpoint = request.endpoint
    if endpoint is None or endpoint in _PUBLIC_ENDPOINTS:
        return None  # no route (404/405) or a public probe
    if not get_config().auth_enabled:
        return None
    identity, is_api_token = _current_principal()

    if identity is not None and is_api_token:
        required = token_scopes.required_scope(endpoint, request.method)
        if required is None:
            audit(
                "api_token_refused",
                level=logging.WARNING,
                actor=identity,
                token_jti=current_token_jti(),
                endpoint=endpoint,
                method=request.method,
            )
            return jsonify({"error": "API tokens cannot be used for this endpoint"}), 403
        if required not in current_token_scopes() or not _holds_role(identity, True, required):
            audit(
                "api_token_scope_denied",
                level=logging.WARNING,
                actor=identity,
                token_jti=current_token_jti(),
                endpoint=endpoint,
                method=request.method,
                required_scope=required,
            )
            return jsonify(
                {"error": "API token lacks the required scope", "required_scope": required}
            ), 403

    if (
        endpoint in token_scopes.VEX_WRITE_ENDPOINTS
        and request.method.upper() not in token_scopes.SAFE_METHODS
    ):
        if identity is None:
            # Do not rely on the route remembering @auth_required.
            audit(
                "vex_write_denied",
                level=logging.WARNING,
                actor=None,
                via="anonymous",
                endpoint=endpoint,
            )
            return jsonify({"error": "Authentication required"}), 401
        if not _holds_role(identity, is_api_token, token_scopes.VEX):
            audit(
                "vex_write_denied",
                level=logging.WARNING,
                actor=identity,
                via="api_token" if is_api_token else "session",
                token_jti=current_token_jti() if is_api_token else None,
                endpoint=endpoint,
            )
            return jsonify({"error": "VEX author role required"}), 403
    return None


def api_admin_required(fn: Callable) -> Callable:
    """Require admin privileges for programmatic JSON/API routes."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        cfg = get_config()
        if not cfg.auth_enabled:
            return fn(*args, **kwargs)
        if not caller_is_admin():
            return jsonify({"error": "Admin privileges required"}), 403
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn: Callable) -> Callable:
    """Decorator to require admin privileges for an endpoint."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        config = get_config()

        # If auth is disabled, allow all requests
        if not config.auth_enabled:
            return fn(*args, **kwargs)

        # Check if user is authenticated and is admin.  The login session is
        # checked here too (cached per request), not only in the before-
        # request hook, so the decorator is safe on its own (S7).
        username = str(session.get("username") or "")
        if not session.get("authenticated") or not login_session_is_active(
            session.get("sid"), username
        ):
            if request.is_json:
                return jsonify({"error": "Authentication required"}), 401
            return redirect(url_for("auth.login"))

        if not current_admin_status(username, bool(session.get("is_admin"))):
            if request.is_json:
                return jsonify({"error": "Admin privileges required"}), 403
            return render_template(
                "error.html",
                error="Access Denied",
                message="You need administrator privileges to access this page.",
            ), 403

        return fn(*args, **kwargs)

    return wrapper


def auth_required(fn: Callable) -> Callable:
    """Decorator to require authentication for an endpoint.

    Checks for valid JWT token or active session. Returns 401 for API calls
    or redirects to login page for browser requests.
    """

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        config = get_config()

        # If auth is disabled, allow all requests
        if not config.auth_enabled:
            return fn(*args, **kwargs)

        # Check for JWT token first
        try:
            verify_jwt_in_request(optional=True)
            identity = get_jwt_identity()
            if identity:
                return fn(*args, **kwargs)
        except Exception as e:  # pylint: disable=broad-exception-caught
            # JWT verification failed - fall back to session auth
            logger.debug("JWT verification failed, trying session auth: %s", e)

        # Check for session-based authentication: the session must name an
        # active login session (threat model S7).
        if (
            session.get("authenticated")
            and session.get("username")
            and login_session_is_active(session.get("sid"), session.get("username"))
        ):
            return fn(*args, **kwargs)
        if session.get("authenticated"):
            _remember_refused_sid()
            session.clear()

        # Not authenticated - check if this is an API request or browser
        if request.is_json or request.headers.get("Accept") == "application/json":
            return jsonify({"error": "Authentication required"}), 401

        # Redirect to login page
        return redirect(url_for("auth.login", next=request.url))

    return wrapper


@bp.route("/login", methods=["GET", "POST"])
def login() -> ResponseReturnValue:
    """Login page and authentication endpoint.

    GET: Display login form
    POST: Authenticate user via LDAP or local authentication

    Returns:
        Login page HTML or redirect on success
    """
    config = get_config()
    error = None
    info = None

    # Get safe redirect URL to prevent open redirect attacks
    next_url = get_safe_redirect_url("index")

    # Check if this is the first user (local auth only)
    user_storage = get_user_storage()
    is_first_user = not config.ldap.enabled and not user_storage.has_any_users()

    if is_first_user:
        info = "Welcome! Create your admin account by entering your desired username and password."

    if request.method == "POST":
        # Defense-in-depth: per-IP rate limiting (per Gunicorn worker)
        rate_limit_resp = _check_login_rate_limit()
        if rate_limit_resp is not None:
            return rate_limit_resp

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            _record_login_attempt()
            error = "Username and password are required"
        else:
            # Try LDAP authentication if enabled
            user: LDAPUser | LocalUser | None
            if config.ldap.enabled:
                try:
                    ldap_service = get_ldap_service()
                    user = ldap_service.authenticate(username, password)

                    if user:
                        response = make_response(redirect(next_url))
                        if _start_login(user, "ldap", response):
                            logger.info(
                                "LDAP user %s logged in (admin=%s, groups=%s)",
                                user.username,
                                user.is_admin,
                                user.groups,
                            )
                            _reset_login_attempts()
                            return response
                        error = _LOGIN_FAILED
                    else:
                        _record_login_attempt()
                        error = "Invalid username or password"

                except LDAPAuthenticationError as e:
                    _record_login_attempt()
                    # Log the actual error for debugging, show generic message to user
                    logger.error("LDAP authentication error: %s", e)
                    error = "Authentication failed. Please try again."
            else:
                # LDAP not enabled - use local authentication
                # Check if this is the first user (auto-create admin)
                if not user_storage.has_any_users():
                    user = user_storage.create_first_user(username, password)
                    if user:
                        logger.info("First user '%s' created as admin", username)
                        # Auto-login the first user
                        response = make_response(redirect(next_url))
                        # The account was created during this request, after
                        # its start: the session starts with the account.
                        if _start_login(
                            user, "local", response, valid_from=user.sessions_valid_after
                        ):
                            _reset_login_attempts()
                            return response
                        error = _LOGIN_FAILED
                    else:
                        _record_login_attempt()
                        error = "Failed to create admin account. Please try again."
                else:
                    # Authenticate against local database
                    user = user_storage.authenticate(username, password)
                    if user and isinstance(user, LocalUser):
                        # Check if user must change password
                        if user.must_change_password:
                            # Start from an empty session so no earlier user's
                            # keys survive the pending state (S7 review, issue 6).
                            session.clear()
                            session["pending_password_change"] = True
                            session["pending_username"] = username
                            session["pending_since"] = datetime.now(UTC).isoformat()
                            # Also drop any JWT cookies an earlier sign-in left.
                            pending = make_response(
                                redirect(url_for("auth.change_password_required"))
                            )
                            unset_jwt_cookies(pending)
                            return pending

                        response = make_response(redirect(next_url))
                        if _start_login(user, "local", response):
                            _reset_login_attempts()
                            return response
                        error = _LOGIN_FAILED
                    else:
                        _record_login_attempt()
                        error = "Invalid username or password"

    return render_template(
        "login.html",
        error=error,
        info=info,
        next_url=next_url,
        ldap_enabled=config.ldap.enabled,
        is_first_user=is_first_user,
    )


@bp.route("/logout", methods=["POST"])
def logout() -> ResponseReturnValue:
    """Sign out: end every login session named by any presented credential (S7, AP3).

    POST only, and only from our own origin (``Sec-Fetch-Site: same-origin``
    or a matching ``Origin``), so a cross-site page cannot sign a user out.
    No CSRF token is needed, so a page left open past the CSRF time limit can
    still sign out, and no authentication is needed: an expired or revoked
    credential is still ended.  The ``sid`` of the session cookie, the access
    JWT (cookie or bearer) and the refresh cookie are all revoked, with the
    API tokens minted from those sessions.  If that write fails, the cookies
    are still cleared and the user is told sign-out may be incomplete.

    Returns:
        Redirect to the login page; 403 for a cross-origin request; 500 with
        the request ID when the revocation could not be recorded.
    """
    if not _is_same_origin():
        if _wants_json():
            return jsonify({"error": "Cross-origin sign-out refused"}), 403
        return render_template(
            "error.html",
            error="Sign-out refused",
            message="Sign out from the application's own pages.",
        ), 403

    sids, actor = _presented_sids()
    complete = True
    if sids:
        try:
            count = get_token_storage().revoke_login_sessions(sids, "logout")
            audit("logout", actor=actor, reason="logout", count=count)
        except TokenStorageError:
            complete = False
            audit("logout_incomplete", level=logging.ERROR, actor=actor, reason="logout")
    session.clear()

    if complete:
        response = make_response(redirect(url_for("auth.login")))
    else:
        request_id = current_request_id() or "-"
        message = (
            "Your cookies were cleared, but the sign-out could not be recorded, so a "
            f"copied session may still work. Please tell an administrator. Reference: {request_id}"
        )
        if _wants_json():
            response = make_response(
                jsonify({"error": "Sign-out may be incomplete", "request_id": request_id}), 500
            )
        else:
            response = make_response(
                render_template("error.html", error="Sign-out may be incomplete", message=message),
                500,
            )
    unset_jwt_cookies(response)
    return response


def _wants_json() -> bool:
    return request.is_json or request.headers.get("Accept") == "application/json"


@bp.route("/refresh", methods=["POST"])
@jwt_required(refresh=True)
def refresh() -> ResponseReturnValue:
    """Refresh access token using refresh token.

    The blocklist loader has already checked the refresh token's ``sid``
    (S7).  The new access token carries that same ``sid`` and nothing from
    the Flask session (§11 issue 3); admin rights are resolved per request
    (E3).  Browser login no longer issues refresh tokens.

    Returns:
        New access token in JSON response
    """
    identity = get_jwt_identity()
    sid = get_jwt().get("sid")
    if not identity or not isinstance(sid, str) or not sid:
        return jsonify({"error": "Invalid identity"}), 401

    access_token = create_access_token(
        identity=identity,
        additional_claims={"sid": sid},
    )

    if request.is_json:
        return jsonify({"access_token": access_token})

    # For cookie-based auth, set the new cookie
    response = make_response(jsonify({"message": "Token refreshed"}))
    set_access_cookies(response, access_token)
    return response


@bp.route("/tokens", methods=["GET"])
@auth_required
def list_tokens() -> ResponseReturnValue:
    """List user's stored API tokens.

    Returns:
        HTML page or JSON list of tokens
    """
    identity = get_current_user()
    if not identity:
        return jsonify({"error": "Authentication required"}), 401

    session_username = session.get("username")

    token_storage = get_token_storage()
    # Include revoked tokens so users can manage (delete) them
    tokens = token_storage.list_tokens(identity, include_revoked=True)
    # Debug, not info: this runs on every token-page view, and logging each
    # caller's username there adds personal data without security value.
    # nosemgrep: python-logger-credential-disclosure -- logs a count and a username, not a secret
    logger.debug("Found %d tokens for user '%s'", len(tokens), identity)

    if request.is_json or validate_format(request.args.get("format")) == "json":
        return jsonify(
            {
                "tokens": tokens,
                "current_user": identity,
                "session_user": session_username,
            }
        )

    return render_template("tokens.html", tokens=tokens, username=identity)


@bp.route("/tokens/create", methods=["GET", "POST"])
@auth_required
def create_token() -> ResponseReturnValue:
    """Create a new API token.

    GET: Display token creation form
    POST: Create new token and display it

    Form field ``scopes`` (repeatable) chooses the token's scopes (threat
    model IA1); none chosen means ``read``.  Only scopes the user holds now
    are offered or accepted.  API tokens cannot call this route (see
    ``token_scopes.required_scope``), so a token cannot mint a wider one.

    Returns:
        HTML page with form or created token
    """
    identity = get_current_user()
    if not identity:
        return jsonify({"error": "Authentication required"}), 401
    error = None
    created_token = None
    created_scopes: list[str] | None = None
    # Offer only scopes a token could use: a token never counts a login-time
    # session flag, so (for example, LDAP without a service bind) a session
    # admin may hold no token-usable admin right (T7/IA1 review N1).
    available_scopes = held_scopes(identity, is_api_token=True)

    if request.method == "POST":
        token_name = request.form.get("token_name", "").strip()
        description = request.form.get("description", "").strip()
        expires_days = request.form.get("expires_days", type=int)
        requested = set(request.form.getlist("scopes")) or set(token_scopes.DEFAULT_SCOPES)
        chosen_scopes = sorted(requested)

        if requested - set(token_scopes.ALL_SCOPES):
            error = "Unknown scope requested"
        elif requested - set(available_scopes):
            # Fixed message: does not echo the submitted value.
            error = "You cannot grant a scope you do not hold"
        elif not token_name:
            error = "Token name is required"
        elif len(token_name) > 255:
            error = "Token name must be 255 characters or less"
        elif len(description) > MAX_TOKEN_DESCRIPTION_LENGTH:
            error = f"Description must be {MAX_TOKEN_DESCRIPTION_LENGTH} characters or less"
        elif expires_days is not None and (expires_days < 1 or expires_days > MAX_EXPIRES_DAYS):
            error = f"Expiration must be between 1 and {MAX_EXPIRES_DAYS} days"
        else:
            # Every API token expires (finding S1): blank means the default.
            lifetime = timedelta(days=expires_days or DEFAULT_EXPIRES_DAYS)
            minting_sid = _current_sid()
            minting = _minting_session_row(minting_sid)
            session_end = _token_expiry_cap(minting)
            now_utc = datetime.now(UTC)
            if session_end is not None:
                lifetime = min(
                    lifetime, max(session_end - now_utc.replace(tzinfo=None), timedelta(0))
                )
            # Naive datetime for SQLite compatibility
            expires_at = (now_utc + lifetime).replace(tzinfo=None)

            # Our own jti, recorded with the token, is what the per-request
            # revocation check looks up (jwt_payload_is_revoked).
            api_claims = {
                "type": "api_token",
                "token_name": token_name,
                # No is_admin claim: admin rights are resolved per request (E3).
                "jti": str(uuid.uuid4()),
                # Informational only: the token store's copy is enforced (IA1).
                "scopes": chosen_scopes,
            }
            access_token = create_access_token(
                identity=identity,
                expires_delta=lifetime,
                additional_claims=api_claims,
            )

            # Store the token
            token_storage = get_token_storage()
            try:
                token_storage.store_token(
                    username=identity,
                    token=access_token,
                    token_name=token_name,
                    expires_at=expires_at,
                    description=description or None,
                    jti=str(api_claims["jti"]),
                    scopes=chosen_scopes,
                    # Revoking the minting session revokes this token (S7).
                    created_by_sid=minting_sid,
                    # Compared with tokens_valid_after (review issue 2).
                    created_at=_request_started(),
                    # The directory entry of the minting session (round 4, M1).
                    directory_id=(minting or {}).get("directory_id"),
                    directory_dn=(minting or {}).get("directory_dn"),
                )
                created_token = access_token
                created_scopes = chosen_scopes
                audit(
                    "api_token_created",
                    actor=identity,
                    token_name=token_name,
                    scopes=" ".join(chosen_scopes),
                    expires_at=expires_at.date().isoformat(),
                )
            except Exception as e:  # pylint: disable=broad-exception-caught
                # Log the actual error for debugging, show generic message to user
                # nosemgrep: python-logger-credential-disclosure -- logs the storage error (secrets masked by log_redaction), not the token, not a secret
                logger.error("Failed to store token: %s", e)
                error = "Failed to create token. Please try again."

    if request.is_json:
        if error:
            return jsonify({"error": error}), 400
        if created_token:
            return jsonify(
                {
                    "token": created_token,
                    "scopes": created_scopes,
                    "message": "Token created successfully",
                }
            )
        return jsonify({"error": "Invalid request"}), 400

    return render_template(
        "create_token.html",
        error=error,
        created_token=created_token,
        username=identity,
        # The API-token default, not the refresh lifetime (S7 §11 issue 13).
        default_expires_days=DEFAULT_EXPIRES_DAYS,
        # LDAP without a service bind: tokens end with the session (round 4, M2).
        capped_at_session_end=_tokens_capped_at_session_end(),
        available_scopes=available_scopes,
        default_scopes=token_scopes.DEFAULT_SCOPES,
        created_scopes=created_scopes,
    )


def _minting_session_row(sid: str | None) -> dict[str, Any] | None:
    """The login-session row of the session ``sid`` minting a token, or None."""
    if not sid:
        return None
    try:
        return get_token_storage().get_login_session(sid)
    except Exception:  # pylint: disable=broad-exception-caught
        logger.exception("Could not read the minting login session")
        return None


def _tokens_capped_at_session_end() -> bool:
    """Whether API tokens expire with their minting session (S7 round 4, M2).

    With LDAP and no service bind nothing can see a directory removal, so a
    token must not outlive the session (at most ``LDAP_NO_BIND_SESSION_HOURS``)
    that the residual is bounded by.
    """
    ldap = get_config().ldap
    return bool(ldap.enabled and not (ldap.bind_dn and ldap.bind_password))


def _token_expiry_cap(minting: dict[str, Any] | None) -> datetime | None:
    """The latest ``expires_at`` (naive UTC) a new token may have, or None for no cap.

    In no-bind LDAP mode a token minted without a readable session row gets
    an already-past cap: the token is created expired rather than unbounded.
    """
    if not _tokens_capped_at_session_end():
        return None
    if minting is None:
        return _naive_utcnow()
    return minting["expires_at"]


@bp.route("/tokens/<int:token_id>", methods=["GET"])
@auth_required
def get_token(token_id: int) -> ResponseReturnValue:
    """Get a specific token's details (including the token value).

    Args:
        token_id: The token ID

    Returns:
        JSON with token details
    """
    identity = get_current_user()
    if not identity:
        return jsonify({"error": "Authentication required"}), 401
    token_storage = get_token_storage()
    token = token_storage.get_token(token_id, identity)

    if not token:
        return jsonify({"error": "Token not found"}), 404

    return jsonify(token)


@bp.route("/tokens/<int:token_id>/revoke", methods=["POST"])
@auth_required
def revoke_token(token_id: int) -> ResponseReturnValue:
    """Revoke a stored token.

    Args:
        token_id: The token ID to revoke

    Returns:
        JSON response indicating success or failure
    """
    identity = get_current_user()
    if not identity:
        return jsonify({"error": "Authentication required"}), 401
    token_storage = get_token_storage()

    if token_storage.revoke_token(token_id, identity):
        if request.is_json:
            return jsonify({"message": "Token revoked successfully"})
        return redirect(url_for("auth.list_tokens"))

    return jsonify({"error": "Token not found or already revoked"}), 404


@bp.route("/tokens/<int:token_id>/delete", methods=["POST"])
@auth_required
def delete_token(token_id: int) -> ResponseReturnValue:
    """Permanently delete a stored token.

    Args:
        token_id: The token ID to delete

    Returns:
        JSON response indicating success or failure
    """
    identity = get_current_user()
    if not identity:
        return jsonify({"error": "Authentication required"}), 401
    token_storage = get_token_storage()

    if token_storage.delete_token(token_id, identity):
        if request.is_json:
            return jsonify({"message": "Token deleted successfully"})
        return redirect(url_for("auth.list_tokens"))

    return jsonify({"error": "Token not found"}), 404


@bp.route("/tokens/debug", methods=["GET"])
@admin_required
def debug_tokens() -> ResponseReturnValue:
    """Debug endpoint to check token storage state.

    Returns:
        JSON with debug information about tokens
    """
    identity = get_current_user()
    if not identity:
        return jsonify({"error": "Authentication required"}), 401
    session_username = session.get("username")
    token_storage = get_token_storage()

    # Get raw database access
    db_session = token_storage._get_session()  # pylint: disable=protected-access
    all_tokens = db_session.query(StoredToken).all()

    debug_info = {
        "current_user_from_get_current_user": identity,
        "session_username": session_username,
        "session_authenticated": session.get("authenticated"),
        "total_tokens_in_db": len(all_tokens),
        "all_tokens": [
            {
                "id": t.id,
                "username": t.username,
                "token_name": t.token_name,
                "is_revoked": t.is_revoked,  # type: ignore[reportGeneralTypeIssues]
                "created_at": (
                    t.created_at.isoformat()  # type: ignore[reportGeneralTypeIssues]
                    if t.created_at
                    else None
                ),
            }
            for t in all_tokens
        ],
        "tokens_for_current_user": [
            t.token_name  # type: ignore[reportGeneralTypeIssues]
            for t in all_tokens
            if t.username == identity
        ],
    }

    db_session.close()
    return jsonify(debug_info)


@bp.route("/status")
def auth_status() -> ResponseReturnValue:
    """Get current authentication status.

    Returns:
        JSON with authentication status
    """
    config = get_config()

    status: dict[str, Any] = {
        "auth_enabled": config.auth_enabled,
        "ldap_enabled": config.ldap.enabled,
        "authenticated": False,
        "username": None,
    }

    # Check JWT
    try:
        verify_jwt_in_request(optional=True)
        identity = get_jwt_identity()
        if identity:
            status["authenticated"] = True
            status["username"] = identity
            status["auth_method"] = "jwt"
    except Exception as e:  # pylint: disable=broad-exception-caught
        # JWT not present or invalid - will check session next
        logger.debug("JWT check failed in auth_status: %s", e)

    # Check session
    if not status["authenticated"] and session.get("authenticated"):
        status["authenticated"] = True
        status["username"] = session.get("username")
        status["auth_method"] = "session"

    if status["authenticated"]:
        # Resolved now, never from the login-time session flag (E3; S7
        # implementation review, issue 10).  An API token counts as admin
        # only with the admin scope, as everywhere else.
        status["is_admin"] = caller_is_admin()

    return jsonify(status)


# ============================================================================
# Password Change Routes
# ============================================================================


@bp.route("/change-password-required", methods=["GET", "POST"])
def change_password_required() -> ResponseReturnValue:
    """Force password change for users with temporary passwords.

    This page is shown after login when must_change_password is True.
    """
    # Check if user has pending password change
    if not session.get("pending_password_change"):
        return redirect(url_for("auth.login"))

    username = session.get("pending_username")
    if not username:
        return redirect(url_for("auth.login"))

    if _pending_change_expired(session.get("pending_since")):
        session.clear()
        return redirect(url_for("auth.login"))

    error = None

    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not current_password or not new_password or not confirm_password:
            error = "All fields are required"
        elif new_password != confirm_password:
            error = "New passwords do not match"
        elif len(new_password) < 8:
            error = "Password must be at least 8 characters"
        elif new_password == current_password:
            error = "New password must be different from current password"
        else:
            user_storage = get_user_storage()
            # The admin reset already ended the API tokens; a token minted
            # since would need a session, which a pending change does not have.
            changed_at = user_storage.change_password_at(
                username, current_password, new_password, revoke_api_tokens=False
            )
            if changed_at is not None:
                # Clear pending state and log user in
                session.pop("pending_password_change", None)
                session.pop("pending_username", None)
                # Every session started with the old password ended in the
                # change's own write (S7).
                _audit_sessions_ended(username, "password_changed", username)

                # _start_login re-reads the user and refuses a disabled one:
                # the account may have been disabled while the change was
                # pending (S7 review, issue 6).
                user = user_storage.get_user_by_username(username)
                response = make_response(redirect(url_for("index")))
                if user is not None and _start_login(
                    user, "local", response, valid_from=changed_at
                ):
                    return response

                session.clear()
                return redirect(url_for("auth.login"))
            error = "Current password is incorrect"

    return render_template(
        "change_password_required.html",
        username=username,
        error=error,
    )


@bp.route("/change-password", methods=["GET", "POST"])
@auth_required
def change_password() -> ResponseReturnValue:
    """Allow authenticated users to change their password."""
    config = get_config()

    # Only available for local auth users
    if config.ldap.enabled or session.get("auth_method") == "ldap":
        return render_template(
            "error.html",
            error="Not Available",
            message="Password changes are managed by your LDAP administrator.",
        ), 400

    username = session.get("username")
    if not username:
        return jsonify({"error": "Authentication required"}), 401
    error = None
    success = None

    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not current_password or not new_password or not confirm_password:
            error = "All fields are required"
        elif new_password != confirm_password:
            error = "New passwords do not match"
        elif len(new_password) < 8:
            error = "Password must be at least 8 characters"
        elif new_password == current_password:
            error = "New password must be different from current password"
        else:
            user_storage = get_user_storage()
            # Revoking the API tokens is part of the password write (S7
            # implementation review, issue 3): it cannot fail on its own.
            keep_tokens = request.form.get("keep_api_tokens") == "on"
            changed_at = user_storage.change_password_at(
                username, current_password, new_password, revoke_api_tokens=not keep_tokens
            )
            if changed_at is not None:
                return _after_password_change(username, changed_at, keep_tokens)
            error = "Current password is incorrect"

    return render_template(
        "change_password.html",
        username=username,
        error=error,
        success=success,
    )


def _after_password_change(
    username: str, changed_at: datetime, kept_tokens: bool
) -> ResponseReturnValue:
    """Audit the end of every session of ``username``, then sign this browser in afresh.

    The password write already ended every session, the API tokens those
    sessions minted and, unless the user ticked "keep my API tokens", every
    API token (S7 §11 issues 4 and 5; implementation review, issue 3; third
    review N2).  Every session ends, this
    one included, so a thief who copied this browser's cookies is signed out
    too; this browser gets a new ``sid``, stamped with ``changed_at`` so a
    reset that commits after the change still ends it (review issue 1).
    """
    _audit_sessions_ended(username, "password_changed", username)
    audit(
        "api_tokens_kept" if kept_tokens else "api_tokens_revoked",
        actor=username,
        username=username,
    )
    user = get_user_storage().get_user_by_username(username)
    message = "Password changed successfully. Your other sessions were signed out"
    message += "." if kept_tokens else " and your API tokens revoked."
    response = make_response("")
    if user is None or not _start_login(user, "local", response, valid_from=changed_at):
        session.clear()
        failed = make_response(redirect(url_for("auth.login")))
        unset_jwt_cookies(failed)
        return failed
    # Rendered after the new login: _start_login clears the session, and the
    # page's CSRF token must belong to the new one.
    response.set_data(
        render_template("change_password.html", username=username, error=None, success=message)
    )
    return response


# ============================================================================
# Admin User Management Routes
# ============================================================================


@bp.route("/admin/users")
@admin_required
def admin_users() -> ResponseReturnValue:
    """Admin page for managing users."""
    config = get_config()

    # Only available when LDAP is disabled
    if config.ldap.enabled:
        return render_template(
            "error.html",
            error="Not Available",
            message="User management is not available when LDAP is enabled.",
        ), 400

    user_storage = get_user_storage()
    users = user_storage.list_users()

    return render_template(
        "admin_users.html",
        users=users,
        current_user=session.get("username"),
    )


@bp.route("/admin/users/create", methods=["GET", "POST"])
@admin_required
def admin_create_user() -> ResponseReturnValue:
    """Admin page to create a new user."""
    config = get_config()

    if config.ldap.enabled:
        return render_template(
            "error.html",
            error="Not Available",
            message="User management is not available when LDAP is enabled.",
        ), 400

    error = None
    temp_password = None

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip() or None
        display_name = request.form.get("display_name", "").strip() or None
        is_admin = request.form.get("is_admin") == "true"
        is_vex_author = request.form.get("is_vex_author") == "true"

        if not username:
            error = "Username is required"
        elif not validate_username(username):
            error = "Invalid username format"
        else:
            try:
                user_storage = get_user_storage()
                user, temp_password = user_storage.create_user(
                    username=username,
                    email=email,
                    display_name=display_name,
                    is_admin=is_admin,
                    must_change_password=True,
                    created_by=session.get("username"),
                    is_vex_author=is_vex_author,
                )
                if user and temp_password:
                    if is_vex_author:
                        audit(
                            "user_vex_author_granted",
                            actor=session.get("username"),
                            username=username,
                        )
                    return render_template(
                        "admin_user_created.html",
                        user=user,
                        temp_password=temp_password,
                    )
                error = "Failed to create user"
            except Exception as e:  # pylint: disable=broad-exception-caught
                logger.error("Failed to create user: %s", e)
                if "already exists" in str(e):
                    error = "Username already exists"
                else:
                    error = "Failed to create user"

    return render_template(
        "admin_create_user.html",
        error=error,
    )


@bp.route("/admin/users/<username>/toggle-admin", methods=["POST"])
@admin_required
def admin_toggle_admin(  # pylint: disable=too-many-return-statements
    username: str,
) -> ResponseReturnValue:
    """Toggle admin status for a user."""
    if not validate_username(username):
        if request.is_json:
            return jsonify({"error": "Invalid username"}), 400
        return redirect(url_for("auth.admin_users"))

    config = get_config()

    if config.ldap.enabled:
        return jsonify({"error": "Not available with LDAP"}), 400

    # Prevent removing own admin status
    admin_username = get_current_user()
    if not admin_username:
        if request.is_json:
            return jsonify({"error": "Authentication required"}), 401
        return redirect(url_for("auth.login"))
    if username == admin_username:
        if request.is_json:
            return jsonify({"error": "Cannot change your own admin status"}), 400
        return redirect(url_for("auth.admin_users"))

    user_storage = get_user_storage()
    user = user_storage.get_user_by_username(username)

    if not user:
        if request.is_json:
            return jsonify({"error": "User not found"}), 404
        return redirect(url_for("auth.admin_users"))

    new_admin_status = not user.is_admin
    if user_storage.set_admin(username, new_admin_status, admin_username):
        if request.is_json:
            return jsonify({"message": "Admin status updated", "is_admin": new_admin_status})
        return redirect(url_for("auth.admin_users"))

    if request.is_json:
        return jsonify({"error": "Failed to update admin status"}), 500
    return redirect(url_for("auth.admin_users"))


@bp.route("/admin/users/<username>/toggle-vex-author", methods=["POST"])
@admin_required
def admin_toggle_vex_author(  # pylint: disable=too-many-return-statements
    username: str,
) -> ResponseReturnValue:
    """Grant or remove the VEX-author role for a local user (threat model T7).

    Takes effect on the user's next request; their existing ``vex`` tokens
    stop working when the role is removed.
    """
    if not validate_username(username):
        if request.is_json:
            return jsonify({"error": "Invalid username"}), 400
        return redirect(url_for("auth.admin_users"))

    if get_config().ldap.enabled:
        return jsonify({"error": "Not available with LDAP"}), 400

    admin_username = get_current_user()
    if not admin_username:
        if request.is_json:
            return jsonify({"error": "Authentication required"}), 401
        return redirect(url_for("auth.login"))

    user_storage = get_user_storage()
    user = user_storage.get_user_by_username(username)
    if not user:
        if request.is_json:
            return jsonify({"error": "User not found"}), 404
        return redirect(url_for("auth.admin_users"))

    new_status = not user.is_vex_author
    if user_storage.set_vex_author(username, new_status, admin_username):
        audit(
            "user_vex_author_granted" if new_status else "user_vex_author_removed",
            actor=admin_username,
            username=username,
        )
        if request.is_json:
            return jsonify({"message": "VEX author status updated", "is_vex_author": new_status})
        return redirect(url_for("auth.admin_users"))

    if request.is_json:
        return jsonify({"error": "Failed to update VEX author status"}), 500
    return redirect(url_for("auth.admin_users"))


@bp.route("/admin/users/<username>/toggle-active", methods=["POST"])
@admin_required
def admin_toggle_active(  # pylint: disable=too-many-return-statements
    username: str,
) -> ResponseReturnValue:
    """Toggle active status for a user."""
    if not validate_username(username):
        if request.is_json:
            return jsonify({"error": "Invalid username"}), 400
        return redirect(url_for("auth.admin_users"))

    config = get_config()

    if config.ldap.enabled:
        return jsonify({"error": "Not available with LDAP"}), 400

    # Prevent disabling own account
    admin_username = get_current_user()
    if not admin_username:
        if request.is_json:
            return jsonify({"error": "Authentication required"}), 401
        return redirect(url_for("auth.login"))
    if username == admin_username:
        if request.is_json:
            return jsonify({"error": "Cannot disable your own account"}), 400
        return redirect(url_for("auth.admin_users"))

    user_storage = get_user_storage()
    user = user_storage.get_user_by_username(username)

    if not user:
        if request.is_json:
            return jsonify({"error": "User not found"}), 404
        return redirect(url_for("auth.admin_users"))

    new_active_status = not user.is_active
    if user_storage.set_active(username, new_active_status, admin_username):
        if not new_active_status:
            # Ended in set_active's own write (third review N2).
            _audit_sessions_ended(username, "user_disabled", admin_username)
        if request.is_json:
            return jsonify({"message": "Active status updated", "is_active": new_active_status})
        return redirect(url_for("auth.admin_users"))

    if request.is_json:
        return jsonify({"error": "Failed to update active status"}), 500
    return redirect(url_for("auth.admin_users"))


@bp.route("/admin/users/<username>/reset-password", methods=["POST"])
@admin_required
def admin_reset_password(username: str) -> ResponseReturnValue:
    """Reset a user's password (admin action)."""
    if not validate_username(username):
        if request.is_json:
            return jsonify({"error": "Invalid username"}), 400
        return redirect(url_for("auth.admin_users"))

    config = get_config()

    if config.ldap.enabled:
        return jsonify({"error": "Not available with LDAP"}), 400

    admin_username = get_current_user()
    if not admin_username:
        if request.is_json:
            return jsonify({"error": "Authentication required"}), 401
        return redirect(url_for("auth.login"))

    user_storage = get_user_storage()
    temp_password = user_storage.reset_password(username, admin_username)

    if temp_password:
        # The reset ended the user's sessions and API tokens in its own
        # write (sessions_valid_after, tokens_valid_after, the session rows
        # and the token rows; implementation review issue 3, third review
        # N2), so nothing here can leave them valid.
        audit("api_tokens_revoked", actor=admin_username, username=username)
        _audit_sessions_ended(username, "password_reset", admin_username)

        if request.is_json:
            return jsonify({"message": "Password reset", "temp_password": temp_password})
        return render_template(
            "admin_password_reset.html",
            username=username,
            temp_password=temp_password,
        )

    if request.is_json:
        return jsonify({"error": "Failed to reset password"}), 500
    return redirect(url_for("auth.admin_users"))


@bp.route("/admin/users/<username>/delete", methods=["POST"])
@admin_required
def admin_delete_user(username: str) -> ResponseReturnValue:
    """Delete a user account."""
    if not validate_username(username):
        if request.is_json:
            return jsonify({"error": "Invalid username"}), 400
        return redirect(url_for("auth.admin_users"))

    config = get_config()

    if config.ldap.enabled:
        return jsonify({"error": "Not available with LDAP"}), 400

    # Prevent deleting own account
    admin_username = get_current_user()
    if not admin_username:
        if request.is_json:
            return jsonify({"error": "Authentication required"}), 401
        return redirect(url_for("auth.login"))
    if username == admin_username:
        if request.is_json:
            return jsonify({"error": "Cannot delete your own account"}), 400
        return redirect(url_for("auth.admin_users"))

    user_storage = get_user_storage()
    if user_storage.delete_user(username, admin_username):
        # Ended in delete_user's own write (third review N2).
        _audit_sessions_ended(username, "user_deleted", admin_username)
        if request.is_json:
            return jsonify({"message": "User deleted"})
        return redirect(url_for("auth.admin_users"))

    if request.is_json:
        return jsonify({"error": "Failed to delete user"}), 500
    return redirect(url_for("auth.admin_users"))
