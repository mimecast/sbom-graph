"""Regression tests for the forced password-change sign-in path.

Found by the independent review of the S7 design (docs/design/s7-session-revocation.md,
§11 issue 6), 2026-12-30:

- a user disabled while their forced password change was pending could still
  complete it and be signed in;
- the pending state was written on top of the existing session, so an earlier
  user's ``authenticated``/``username`` keys survived in the same cookie;
- the pending state never expired.
"""

import re
import secrets
from datetime import UTC, datetime, timedelta

import pytest

from sbom_graph_api.services.user_storage import get_user_storage

from .test_routes_auth import _login_first_user, auth_app, auth_client  # noqa: F401

PENDING_PATH = "/auth/change-password-required"


def _create_user_with_temp_password(client, username: str) -> str:
    """As the signed-in admin, create a local user and return its temp password."""
    resp = client.post("/auth/admin/users/create", data={"username": username})
    match = re.search(r'id="tempPassword">([^<]+)<', resp.data.decode())
    if not match:
        pytest.fail("could not read the temporary password from the create page")
    return match.group(1).strip()


def _start_pending_change(client, username: str) -> str:
    """Bootstrap an admin, create ``username`` and sign in with its temp password.

    The admin's session is left in place (no logout), as it would be when a
    second person signs in on a shared browser.
    """
    _login_first_user(client, "admin", secrets.token_urlsafe(12))
    temp_pw = _create_user_with_temp_password(client, username)
    resp = client.post(
        "/auth/login",
        data={"username": username, "password": temp_pw},
        follow_redirects=False,
    )
    assert "change-password-required" in (resp.headers.get("Location") or "")
    return temp_pw


def _submit_change(client, current: str):
    new_pw = secrets.token_urlsafe(16)
    return client.post(
        PENDING_PATH,
        data={
            "current_password": current,
            "new_password": new_pw,
            "confirm_password": new_pw,
        },
        follow_redirects=False,
    )


def test_pending_state_replaces_the_previous_session(auth_client):  # noqa: F811
    """Signing in as another user must not leave the earlier user signed in."""
    _start_pending_change(auth_client, "newuser")
    with auth_client.session_transaction() as sess:
        assert not sess.get("authenticated")
        assert sess.get("username") is None
        assert sess.get("pending_username") == "newuser"


def test_user_disabled_while_pending_is_not_signed_in(auth_client):  # noqa: F811
    """Disabling the account during the pending change blocks the sign-in."""
    temp_pw = _start_pending_change(auth_client, "newuser")
    assert get_user_storage().set_active("newuser", False, "admin")

    _submit_change(auth_client, temp_pw)

    with auth_client.session_transaction() as sess:
        assert not sess.get("authenticated")
        assert sess.get("username") != "newuser"
    resp = auth_client.get("/auth/tokens", follow_redirects=False)
    assert resp.status_code in (302, 401)


def test_store_refuses_password_change_for_disabled_user(tmp_path):
    """The store itself refuses, so the route check is not the only guard."""
    from sbom_graph_api.config import DatabaseConfig
    from sbom_graph_api.services.user_storage import UserStorageService

    store = UserStorageService(
        DatabaseConfig(path=str(tmp_path / "u.db"), encryption_key=secrets.token_urlsafe(32))
    )
    old_pw = secrets.token_urlsafe(16)
    assert store.create_first_user("alice", old_pw) is not None
    assert store.set_active("alice", False, "admin")

    assert store.change_password("alice", old_pw, secrets.token_urlsafe(16)) is False


def test_pending_state_expires(auth_client):  # noqa: F811
    """A pending change older than ten minutes sends the user back to sign in."""
    temp_pw = _start_pending_change(auth_client, "newuser")
    with auth_client.session_transaction() as sess:
        sess["pending_since"] = (datetime.now(UTC) - timedelta(minutes=11)).isoformat()

    resp = _submit_change(auth_client, temp_pw)

    assert resp.status_code in (302, 303)
    assert "/auth/login" in (resp.headers.get("Location") or "")
    with auth_client.session_transaction() as sess:
        assert not sess.get("authenticated")
        assert not sess.get("pending_password_change")


def test_active_user_completes_the_change(auth_client):  # noqa: F811
    """The normal path still works: an active user changes the password and signs in."""
    temp_pw = _start_pending_change(auth_client, "newuser")

    resp = _submit_change(auth_client, temp_pw)

    assert resp.status_code in (302, 303)
    with auth_client.session_transaction() as sess:
        assert sess.get("authenticated") is True
        assert sess.get("username") == "newuser"
        assert not sess.get("pending_password_change")
