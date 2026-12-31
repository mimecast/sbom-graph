"""Flask application factory and main entry point.

This module provides the Flask application factory and configuration
for the AppSec Data Views service.
"""

import logging
import os
from datetime import timedelta
from typing import Any

from flask import Flask, Response, jsonify, redirect, render_template, request, session, url_for
from flask_jwt_extended import JWTManager
from flask_wtf.csrf import CSRFError, CSRFProtect
from sbom_graph_model import Persistence
from sbom_graph_model.identity_text import normalise_identity
from werkzeug.exceptions import InternalServerError
from werkzeug.middleware.proxy_fix import ProxyFix

from sbom_graph_api.config import FalkorDBConfig, get_config
from sbom_graph_api.logging_setup import (
    REQUEST_ID_HEADER,
    assign_request_id,
    configure_logging,
    current_request_id,
)
from sbom_graph_api.routes import (
    admin,
    api_v1,
    auth,
    ingest,
    reports,
    schemas,
    visualizations,
)
from sbom_graph_api.services.ldap_service import validate_ldap_config
from sbom_graph_api.services.token_storage import get_token_storage
from sbom_graph_api.services.user_storage import get_user_storage
from sbom_graph_api.utils.validation import path_segment

logger = logging.getLogger(__name__)

csrf = CSRFProtect()

_INSECURE_DEFAULT_SECRETS = frozenset(
    {
        "dev-secret-key-change-in-production",
        "jwt-secret-key-change-in-production",
        "db-encryption-key-change-in-production",
    }
)


def _require_one_credential_database() -> None:
    """Refuse to start unless the user store and the token store share one SQLite file.

    A password change, reset, disable or delete revokes the user's login
    sessions and API tokens in the same transaction as the change, which
    only works when the ``login_sessions`` and ``tokens`` tables are in the
    user store's file (threat model S7, third review N7).  Paths are
    compared after resolving symlinks and ``.`` segments.

    Raises:
        RuntimeError: If the two stores use different files.
    """
    users = os.path.realpath(get_user_storage().config.path)
    tokens = os.path.realpath(get_token_storage().config.path)
    if users != tokens:
        raise RuntimeError(
            "The user store and the token store must use the same database file "
            "(TOKEN_DB_PATH); session and API-token revocation depends on it."
        )


def _ensure_graph_indexes(falk: FalkorDBConfig) -> None:
    """Create the graph indexes once at start-up; never stop the API starting.

    Nothing else creates them in production (``Persistence.create_indexes``
    is idempotent: an existing index counts as existing). Not fatal, because
    indexes affect query speed, not correctness: a FalkorDB that is briefly
    unavailable at start-up must not crash-loop the API, ``/ready`` already
    reports the database state, and the next start tries again. The
    connection uses the configured socket timeouts, so an unreachable
    FalkorDB delays start-up by at most ``FALKORDB_SOCKET_CONNECT_TIMEOUT``.

    Args:
        falk: The FalkorDB configuration.
    """
    try:
        persistence = Persistence(
            host=falk.host,
            port=falk.port,
            graph_name=falk.graph_name,
            password=falk.password or "",
            username=falk.username,
            ssl=falk.ssl,
            ssl_ca_certs=falk.ssl_ca_certs,
            ssl_certfile=falk.ssl_certfile,
            ssl_keyfile=falk.ssl_keyfile,
            socket_timeout=falk.socket_timeout,
            socket_connect_timeout=falk.socket_connect_timeout,
        )
    except Exception:  # pylint: disable=broad-exception-caught
        logger.exception("Could not connect to create the graph indexes at start-up")
        return
    try:
        summary = persistence.create_indexes()
        if summary.get("failed"):
            logger.warning("%d graph indexes could not be created at start-up", summary["failed"])
    except Exception:  # pylint: disable=broad-exception-caught
        logger.exception("Could not create the graph indexes at start-up")
    finally:
        persistence.close()


#: Path arguments that name a package (see :func:`normalise_identity_view_args`).
IDENTITY_VIEW_ARGS: frozenset[str] = frozenset(
    {"purl", "project_name", "project_group", "version", "version_name"}
)


def normalise_identity_view_args(_endpoint: str | None, values: dict[str, Any] | None) -> None:
    """Normalise identity path arguments in place (a URL-value preprocessor).

    Uses :func:`sbom_graph_model.identity_text.normalise_identity`, the rule
    the model stores identity text with. A blank result becomes ``""`` so the
    view's validator refuses it.
    """
    if not values:
        return
    for key in IDENTITY_VIEW_ARGS & values.keys():
        value = values[key]
        if isinstance(value, str):
            values[key] = normalise_identity(value) or ""


def create_app() -> Flask:
    """Create and configure the Flask application.

    Returns:
        Configured Flask application instance
    """
    # First, so everything below logs through the redacting handler.
    configure_logging()

    # Configure template folder relative to this module
    template_dir = os.path.join(os.path.dirname(__file__), "templates")
    static_dir = os.path.join(os.path.dirname(__file__), "static")
    app = Flask(__name__, template_folder=template_dir, static_folder=static_dir)
    # One URL path segment: unlike Jinja's urlencode, "/" is encoded too, so
    # a name such as "@scope/pkg" stays one segment (review finding LOW 5).
    app.jinja_env.filters["path_segment"] = path_segment

    # Behind a reverse proxy / K8s ingress, trust X-Forwarded-* so request.remote_addr
    # reflects the real client IP (rate limiters key on it). TRUSTED_PROXY_HOPS=0
    # disables this for direct-exposure deployments (where XFF would be spoofable).
    _proxy_hops = int(os.environ.get("TRUSTED_PROXY_HOPS", "1"))
    if _proxy_hops > 0:
        app.wsgi_app = ProxyFix(  # type: ignore[method-assign]
            app.wsgi_app, x_for=_proxy_hops, x_proto=_proxy_hops, x_host=_proxy_hops
        )

    config = get_config()

    # Reject known insecure default secrets in non-debug mode
    if not config.debug:
        for label, value in [
            ("FLASK_SECRET_KEY", config.secret_key),
            ("JWT_SECRET_KEY", config.jwt.secret_key),
            ("TOKEN_DB_ENCRYPTION_KEY", config.database.encryption_key),
        ]:
            if value in _INSECURE_DEFAULT_SECRETS:
                raise RuntimeError(
                    f"{label} is set to an insecure default value. "
                    f"Set a strong, unique value via environment variable before deploying."
                )

    _require_one_credential_database()

    # LDAP_ACTIVE_FILTER and a DN-less LDAP_USER_DN_TEMPLATE are refused here,
    # not on the first request after login (S7 round 4, H1 and L2).
    if config.ldap.enabled:
        validate_ldap_config(config.ldap)

    # LDAP without TLS sends bind credentials in cleartext (CWE-319).
    if config.ldap.enabled and not config.ldap.use_ssl:
        if not config.debug:
            raise RuntimeError(
                "LDAP is enabled without TLS (LDAP_USE_SSL=false); bind credentials "
                "would be sent in cleartext. Set LDAP_USE_SSL=true before deploying."
            )
        logger.warning(
            "LDAP is enabled without SSL (LDAP_USE_SSL=false). "
            "Credentials will be sent in cleartext. Set LDAP_USE_SSL=true for production."
        )

    # After the configuration checks, so a misconfigured API fails first.
    _ensure_graph_indexes(config.falkordb)

    # Flask configuration
    app.config["SECRET_KEY"] = config.secret_key
    app.config["DEBUG"] = config.debug

    # JWT configuration
    app.config["JWT_SECRET_KEY"] = config.jwt.secret_key
    app.config["JWT_ACCESS_TOKEN_EXPIRES"] = config.jwt.access_token_expires
    app.config["JWT_REFRESH_TOKEN_EXPIRES"] = config.jwt.refresh_token_expires
    app.config["JWT_ALGORITHM"] = config.jwt.algorithm
    app.config["JWT_TOKEN_LOCATION"] = config.jwt.token_location
    app.config["JWT_COOKIE_SECURE"] = config.tls.enabled  # Only send cookies over HTTPS
    # CSRF for cookies handled by session; disable JWT-cookie CSRF
    app.config["JWT_COOKIE_CSRF_PROTECT"] = False
    app.config["JWT_COOKIE_SAMESITE"] = "Lax"

    # Session configuration
    app.config["SESSION_COOKIE_SECURE"] = config.tls.enabled
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    # Sliding (refreshed on each request).  The absolute limit is the login
    # session row's expires_at, SESSION_MAX_HOURS (threat model S7).
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)

    # CSRF protection (Flask-WTF auto-exempts requests with Content-Type: application/json)
    app.config["WTF_CSRF_TIME_LIMIT"] = 3600
    csrf.init_app(app)

    # Initialize JWT extension
    jwt = JWTManager(app)

    # JWT error handlers
    @jwt.expired_token_loader
    def expired_token_callback(_jwt_header, _jwt_payload):
        if _is_api_request():
            return jsonify({"error": "Token has expired", "code": "token_expired"}), 401
        return redirect(url_for("auth.login"))

    # Revocation, deletion and stored expiry of API tokens (finding S1).
    @jwt.token_in_blocklist_loader
    def token_in_blocklist_callback(_jwt_header, jwt_payload):
        return auth.jwt_payload_is_revoked(jwt_payload)

    @jwt.revoked_token_loader
    def revoked_token_callback(_jwt_header, _jwt_payload):
        if _is_api_request():
            return jsonify({"error": "Token has been revoked", "code": "token_revoked"}), 401
        return redirect(url_for("auth.login"))

    @jwt.invalid_token_loader
    def invalid_token_callback(_error):
        if _is_api_request():
            return jsonify({"error": "Invalid token", "code": "invalid_token"}), 401
        return redirect(url_for("auth.login"))

    @jwt.unauthorized_loader
    def missing_token_callback(_error):
        if _is_api_request():
            return jsonify({"error": "Authorization required", "code": "missing_token"}), 401
        return redirect(url_for("auth.login"))

    # Enforce a maximum request body size (50 MB) to mitigate oversized payloads
    app.config.setdefault("MAX_CONTENT_LENGTH", 50 * 1024 * 1024)

    # Register blueprints
    app.register_blueprint(admin.bp)
    app.register_blueprint(auth.bp)
    app.register_blueprint(visualizations.bp)
    app.register_blueprint(reports.bp)
    app.register_blueprint(schemas.bp)
    app.register_blueprint(ingest.bp)
    app.register_blueprint(api_v1.bp)

    # CSRF exemptions — these endpoints authenticate exclusively via JWT
    # Bearer tokens (not cookies), so CSRF does not apply.  See CWE-352.
    csrf.exempt(app.view_functions["auth.refresh"])
    # Sign-out is guarded by a same-origin check instead of a CSRF token, so a
    # page left open past WTF_CSRF_TIME_LIMIT can still sign out (S7 §11
    # issue 12, finding AP3).  See routes.auth.logout.
    csrf.exempt(app.view_functions["auth.logout"])
    csrf.exempt(app.view_functions["ingest.upload_cyclonedx"])
    csrf.exempt(app.view_functions["ingest.upload_spdx"])
    csrf.exempt(app.view_functions["ingest.upload_sbom"])
    csrf.exempt(app.view_functions["ingest.upload_vex"])
    csrf.exempt(api_v1.bp)

    # The request ID must exist before any other before-request hook runs, so
    # refusals from CSRF and from the central authorisation hook
    # (routes.auth.enforce_request_authorisation) carry it in the response and
    # in their audit records (AGENTS.md rule 10; T7/IA1 review S1).
    app.before_request_funcs.setdefault(None, []).insert(0, assign_request_id)
    # Second: a revoked or expired login session is cleared before any other
    # hook, view, decorator or template reads the session (threat model S7,
    # design §11 issue 2).
    app.before_request_funcs[None].insert(1, auth.validate_login_session)

    # Identity path arguments (purl, project name, version, group) are
    # normalised with the model's rule before any view sees them: FalkorDB's
    # index trims ASCII whitespace when it stores a value but not when it
    # looks one up, so a padded argument found nothing and 'a' also matched
    # ' a' (decision F3, 2026-12-31). One hook covers every route, including
    # those that validate a purl and then pass the raw value on.
    app.url_value_preprocessor(normalise_identity_view_args)

    if (
        config.auth_enabled
        and config.ldap.enabled
        and not (config.ldap.bind_dn and config.ldap.bind_password)
    ):
        logger.warning(
            "LDAP without a service bind (LDAP_BIND_DN): users removed from the "
            "directory keep access until their session ends, at most %d hours; "
            "API tokens minted from a session expire with it "
            "(threat model S7 residual)",
            auth.LDAP_NO_BIND_SESSION_HOURS,
        )

    @app.after_request
    def _set_request_id_header(response: Response) -> Response:
        request_id = current_request_id()
        if request_id:
            response.headers[REQUEST_ID_HEADER] = request_id
        return response

    @app.after_request
    def _set_security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Referrer-Policy",
            "strict-origin-when-cross-origin",
        )
        response.headers.setdefault(
            "Permissions-Policy",
            "geolocation=(), microphone=(), camera=()",
        )
        # PyVis visualizations embed inline JS/CSS (cdn_resources="in_line"), so
        # script/style-src must allow 'unsafe-inline'; everything else is locked to
        # 'self'. frame-ancestors 'none' complements X-Frame-Options: DENY.
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "base-uri 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'none'",
        )
        return response

    @app.after_request
    def _inject_home_button(response: Response) -> Response:
        """Inject a floating home button into HTML pages for session-authenticated users.

        Only visible when the user is browsing via the UI (active Flask session),
        not when the response is served to a programmatic API client. Skips the
        home page itself, login/auth pages, and non-HTML responses.
        """
        if (
            response.content_type
            and "text/html" in response.content_type
            and session.get("authenticated")
            and response.status_code == 200
            and request.path != "/"
            and not request.path.startswith("/auth/")
            and not request.path.startswith("/health")
            and not request.path.startswith("/ready")
        ):
            home_btn = (
                '<a id="sbom-home-btn" href="/" title="Back to Home" style="'
                "position:fixed;top:14px;left:14px;z-index:10000;"
                "width:40px;height:40px;border-radius:50%;"
                "background:#2c3e50;color:#fff;display:flex;"
                "align-items:center;justify-content:center;"
                "text-decoration:none;font-size:20px;"
                "box-shadow:0 2px 8px rgba(0,0,0,0.25);"
                "transition:background 0.2s,transform 0.2s;"
                '"'
                " onmouseenter=\"this.style.background='#3498db';this.style.transform='scale(1.1)'\""
                " onmouseleave=\"this.style.background='#2c3e50';this.style.transform='scale(1)'\""
                ">"
                "&#8962;"
                "</a>"
            )
            data = response.get_data(as_text=True)
            if "</body>" in data:
                data = data.replace("</body>", f"{home_btn}</body>", 1)
                response.set_data(data)
        return response

    # Health check endpoint (no auth, no CSRF)
    @csrf.exempt
    @app.route("/health")
    def health():
        """Health check endpoint for Kubernetes probes."""
        return jsonify({"status": "healthy"})

    # Ready check endpoint (no auth, no CSRF)
    @csrf.exempt
    @app.route("/ready")
    def ready():
        """Readiness check endpoint for Kubernetes probes."""
        try:
            from sbom_graph_api.services.falkordb_service import get_falkordb_service

            service = get_falkordb_service()
            # Simple connectivity check
            service.execute_query("RETURN 1", {})
            return jsonify({"status": "ready"})
        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.error("Readiness check failed: %s", e)
            return jsonify({"status": "not_ready", "error": "Database connection failed"}), 503

    # Index/documentation endpoint
    @app.route("/")
    def index():
        """API documentation endpoint with interactive forms."""
        # Check authentication if enabled
        if config.auth_enabled:
            if not session.get("authenticated"):
                return redirect(url_for("auth.login"))
        return render_template(
            "api_docs.html",
            auth_enabled=config.auth_enabled,
            username=session.get("username"),
            is_admin=session.get("is_admin", False),
            ldap_enabled=config.ldap.enabled,
        )

    @app.errorhandler(CSRFError)
    def handle_csrf_error(e):  # pylint: disable=unused-argument
        """Return a user-friendly message for CSRF failures."""
        if _is_api_request():
            return jsonify({"error": "CSRF token missing or invalid"}), 400
        return render_template(
            "error.html",
            error="Session Expired",
            message="Your session has expired or the form token is invalid. "
            "Please go back and try again.",
        ), 400

    @app.errorhandler(InternalServerError)
    def handle_internal_error(e: InternalServerError):  # pylint: disable=unused-argument
        """Return a static message plus the request ID; never exception detail.

        Flask has already logged the traceback (with the same request ID) by
        the time this runs, so the ID is all a user needs to report.
        """
        request_id = current_request_id() or "-"
        if _is_api_request():
            return jsonify({"error": "Internal server error", "request_id": request_id}), 500
        return render_template(
            "error.html",
            error="Something went wrong",
            message=f"The server hit an unexpected error. Reference: {request_id}",
        ), 500

    return app


def _is_api_request() -> bool:
    """Check if the current request is an API request."""
    return (
        request.is_json
        or request.headers.get("Accept") == "application/json"
        or request.headers.get("Authorization") is not None
    )


_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def main() -> None:
    """Run the Flask development server; production uses gunicorn instead.

    Binds to ``FLASK_HOST`` (default ``127.0.0.1``). When ``FLASK_DEBUG=true``
    enables the Werkzeug debugger, which can execute arbitrary code for anyone
    who reaches it, a non-loopback host is refused.

    Raises:
        SystemExit: If the debugger is enabled with a non-loopback host.
    """
    config = get_config()
    if config.debug and config.host not in _LOOPBACK_HOSTS:
        raise SystemExit(
            "Refusing to start the Werkzeug debugger on a non-loopback host; "
            "unset FLASK_DEBUG or FLASK_HOST."
        )
    app = create_app()

    # Configure SSL if enabled
    ssl_context = None
    if config.tls.enabled and config.tls.cert_file and config.tls.key_file:
        ssl_context = (config.tls.cert_file, config.tls.key_file)

    app.run(
        host=config.host,
        port=config.port,
        debug=config.debug,
        ssl_context=ssl_context,
    )


if __name__ == "__main__":
    main()
