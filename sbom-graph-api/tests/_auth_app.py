"""Shared factory for an auth-enabled test app with local users (LDAP off)."""

import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from flask import Flask

from sbom_graph_api.config import (
    AppConfig,
    DatabaseConfig,
    FalkorDBConfig,
    JWTConfig,
    LDAPConfig,
    TLSConfig,
    reset_config,
)
from sbom_graph_api.services.falkordb_service import reset_service
from sbom_graph_api.services.token_storage import reset_token_storage
from sbom_graph_api.services.user_storage import reset_user_storage

# Generated per test run: no signing key is written into the source (AGENTS.md
# rule 7), and tests that decode tokens import this value.
JWT_SECRET = secrets.token_urlsafe(32)


def _reset() -> None:
    reset_config()
    reset_service()
    reset_user_storage()
    reset_token_storage()


def make_config(tmp_path: Path) -> AppConfig:
    """Return an AppConfig with auth on, LDAP off and a temp token database."""
    return AppConfig(
        debug=True,
        host="127.0.0.1",
        port=8080,
        secret_key="test-secret",
        falkordb=FalkorDBConfig(
            host="t",
            port=6379,
            password="",
            graph_name="t",
            socket_timeout=30.0,
            socket_connect_timeout=10.0,
            internal_label="INTERNAL",
            ssl=False,
            ssl_ca_certs=None,
        ),
        tls=TLSConfig(enabled=False, cert_file=None, key_file=None, ca_file=None),
        jwt=JWTConfig(
            secret_key=JWT_SECRET,
            access_token_expires=timedelta(hours=1),
            refresh_token_expires=timedelta(days=30),
            algorithm="HS256",
            token_location=["headers", "cookies"],
        ),
        ldap=LDAPConfig(
            enabled=False,
            server="localhost",
            port=389,
            use_ssl=False,
            base_dn="dc=test",
            user_dn_template="uid={username}",
            bind_dn=None,
            bind_password=None,
            search_filter="(uid={username})",
            group_search_base=None,
            required_group=None,
            allowed_groups=[],
            admin_groups=[],
            user_groups=[],
            require_group_membership=False,
        ),
        database=DatabaseConfig(path=str(tmp_path / "tok.db"), encryption_key="enc"),
        auth_enabled=True,
    )


@contextmanager
def auth_app(tmp_path: Path, config: AppConfig | None = None) -> Iterator[Flask]:
    """Yield an auth-enabled app; config is patched for the whole block."""
    _reset()
    config = config or make_config(tmp_path)
    with patch("sbom_graph_api.config.AppConfig.from_env", return_value=config):
        from sbom_graph_api.app import create_app

        app = create_app()
        app.config["TESTING"] = True
        app.config["WTF_CSRF_ENABLED"] = False
        try:
            yield app
        finally:
            _reset()


#: The directory-entry identifier the LDAP test doubles report and that
#: :func:`sign_in` records (S7 round 4, M1).
TEST_DIRECTORY_ID = "entryUUID:test-entry"


def sign_in(client, username: str, is_admin: bool = False, auth_method: str | None = None) -> str:
    """Give a test client a signed-in session and return its ``sid``.

    Requirement change (threat model S7; docs/design/s7-session-revocation.md
    §8 test 8 and §11 issue 2): a session is signed in only if its ``sid``
    names an active row in ``login_sessions``.  The helper used to write the
    session keys alone; it now records the row, as a real login does.
    ``auth_method`` defaults to ``ldap`` when LDAP is on, else ``local``.

    Requirement change (S7 round 4, M1): an LDAP session belongs to the
    directory entry that signed in, and a session without one is refused when
    a service bind can check it.  A real LDAP login records the entry's
    identifier, so the helper records :data:`TEST_DIRECTORY_ID` for LDAP.
    """
    from sbom_graph_api.config import get_config
    from sbom_graph_api.services.token_storage import get_token_storage

    method = auth_method or ("ldap" if get_config().ldap.enabled else "local")
    sid = get_token_storage().create_login_session(
        username,
        method,
        timedelta(hours=12),
        directory_id=TEST_DIRECTORY_ID if method == "ldap" else None,
    )
    with client.session_transaction() as sess:
        sess["authenticated"] = True
        sess["username"] = username
        sess["is_admin"] = is_admin
        sess["auth_method"] = method
        sess["sid"] = sid
    return sid
