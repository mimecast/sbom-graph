"""Browser sessions end on logout, disable, delete and password change (threat model S7).

Covers docs/design/s7-session-revocation.md §8 (tests 1-12) and the test
changes listed in §11 ("Test changes from the review").  Every credential a
browser login produces carries a ``sid`` naming a row in ``login_sessions``;
revoking the row must end every copy of every credential at once.

Passwords and signing keys are generated per run (AGENTS.md rule 7).  Time
is injected through ``auth._status_clock``, never slept, except in the one
concurrency test that needs two threads to overlap.
"""

from __future__ import annotations

import logging
import secrets
import sqlite3
import threading
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import jwt
import ldap3
import pytest
from flask_jwt_extended import create_access_token, create_refresh_token
from ldap3 import NONE as LDAP_NO_INFO
from ldap3.core.exceptions import LDAPSocketOpenError

from sbom_graph_api.config import LDAPConfig
from sbom_graph_api.routes import auth
from sbom_graph_api.services import ldap_service as ldap_module
from sbom_graph_api.services.ldap_service import (
    DirectoryState,
    DirectoryStatus,
    LDAPService,
    LDAPUser,
    groups_permit_login,
)
from sbom_graph_api.services.token_storage import (
    LOGIN_SESSION_RETENTION,
    LoginSession,
    StoredToken,
    TokenStorageError,
    get_token_storage,
    hash_sid,
    reset_token_storage,
)
from sbom_graph_api.services.user_storage import (
    UserStorageService,
    get_user_storage,
    reset_user_storage,
)
from tests._auth_app import JWT_SECRET, TEST_DIRECTORY_ID, auth_app, make_config, sign_in

PROTECTED = "/auth/tokens?format=json"
JSON = {"Accept": "application/json"}
# The test client's origin is http://localhost (AP3 same-origin check).
SAME_ORIGIN = {"Origin": "http://localhost"}

ROOT_PW = secrets.token_urlsafe(16)
ALICE_PW = secrets.token_urlsafe(16)


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def app(tmp_path):
    """Auth on, LDAP off, with an admin (root) and a plain user (alice)."""
    with auth_app(tmp_path) as application:
        users = get_user_storage()
        users.create_user("root", password=ROOT_PW, is_admin=True, must_change_password=False)
        users.create_user("alice", password=ALICE_PW, must_change_password=False)
        yield application


def _login(app, username: str = "alice", password: str = ALICE_PW):
    """Sign in through the real login route; return the client."""
    client = app.test_client()
    resp = client.post("/auth/login", data={"username": username, "password": password})
    assert resp.status_code == 302, resp.data
    return client


def _sid(client) -> str:
    with client.session_transaction() as sess:
        return sess["sid"]


def _cookie(client, name: str) -> str:
    cookie = client.get_cookie(name)
    assert cookie is not None, f"no {name} cookie"
    return cookie.value


def _session_cookie_status(app, value: str, path: str = PROTECTED) -> int:
    """Present only a copied Flask session cookie, from another browser."""
    other = app.test_client()
    other.set_cookie("session", value)
    return other.get(path, headers=JSON).status_code


def _bearer_status(app, token: str, path: str = PROTECTED) -> int:
    resp = app.test_client().get(path, headers={"Authorization": f"Bearer {token}", **JSON})
    return resp.status_code


def _refresh(app, token: str):
    return app.test_client().post(
        "/auth/refresh", json={}, headers={"Authorization": f"Bearer {token}", **JSON}
    )


def _refresh_jwt(app, username: str, sid: str | None) -> str:
    """A refresh JWT for ``sid``: browser login no longer issues one (§11 answer 3)."""
    claims = {"sid": sid} if sid else {}
    with app.app_context():
        return create_refresh_token(identity=username, additional_claims=claims)


def _copied_credentials(app, client, username: str) -> dict[str, str]:
    """Everything a thief could copy from this browser after login."""
    sid = _sid(client)
    return {
        "session": _cookie(client, "session"),
        "access": _cookie(client, "access_token_cookie"),
        "refresh": _refresh_jwt(app, username, sid),
        "sid": sid,
    }


def _assert_all_rejected(app, creds: dict[str, str]) -> None:
    assert _session_cookie_status(app, creds["session"]) == 401
    assert _bearer_status(app, creds["access"]) == 401
    assert _refresh(app, creds["refresh"]).status_code == 401


def _assert_all_accepted(app, creds: dict[str, str]) -> None:
    assert _session_cookie_status(app, creds["session"]) == 200
    assert _bearer_status(app, creds["access"]) == 200
    assert _refresh(app, creds["refresh"]).status_code == 200


def _row(sid: str) -> LoginSession:
    with get_token_storage()._get_session() as db:  # pylint: disable=protected-access
        row = db.query(LoginSession).filter(LoginSession.sid_hash == hash_sid(sid)).one()
        db.expunge(row)
        return row


def _rows(username: str) -> list[LoginSession]:
    with get_token_storage()._get_session() as db:  # pylint: disable=protected-access
        rows = db.query(LoginSession).filter(LoginSession.username == username).all()
        for row in rows:
            db.expunge(row)
        return rows


def _admin_post(app, path: str):
    admin = _login(app, "root", ROOT_PW)
    return admin.post(path, headers=JSON, content_type="application/json")


def _mint_api_token(client, name: str = "ci") -> str:
    resp = client.post("/auth/tokens/create", data={"token_name": name, "expires_days": "30"})
    assert resp.status_code == 200
    listed = client.get(PROTECTED).get_json()["tokens"]
    token_id = next(t["id"] for t in listed if t["token_name"] == name)
    return client.get(f"/auth/tokens/{token_id}").get_json()["token"]


class _Clock:
    """Injected monotonic clock for the directory cache."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# ---------------------------------------------------------------------------
# §8 test 1: logout ends every copy of every credential
# ---------------------------------------------------------------------------


class TestLogout:
    def test_logout_rejects_old_session_access_and_refresh(self, app) -> None:
        client = _login(app)
        creds = _copied_credentials(app, client, "alice")
        _assert_all_accepted(app, creds)

        resp = client.post("/auth/logout", headers=SAME_ORIGIN)

        assert resp.status_code == 302
        assert "/auth/login" in resp.headers["Location"]
        _assert_all_rejected(app, creds)
        assert _row(creds["sid"]).revoked_reason == "logout"

    def test_browser_gets_redirect_to_login_after_logout(self, app) -> None:
        client = _login(app)
        creds = _copied_credentials(app, client, "alice")
        client.post("/auth/logout", headers=SAME_ORIGIN)
        other = app.test_client()
        other.set_cookie("session", creds["session"])
        resp = other.get("/auth/tokens", follow_redirects=False)
        assert resp.status_code == 302
        assert "/auth/login" in resp.headers["Location"]

    def test_logout_revokes_sid_of_bearer_and_refresh_cookie_too(self, app) -> None:
        """Every sid presented is ended, not only the session cookie's (§11 issue 12)."""
        first = _login(app)
        second = _login(app)
        refresh_sid = _sid(_login(app))
        logout_client = app.test_client()
        logout_client.set_cookie("refresh_token_cookie", _refresh_jwt(app, "alice", refresh_sid))
        resp = logout_client.post(
            "/auth/logout",
            headers={
                "Authorization": f"Bearer {_cookie(first, 'access_token_cookie')}",
                **SAME_ORIGIN,
            },
        )
        assert resp.status_code == 302
        assert _row(_sid(first)).revoked_reason == "logout"
        assert _row(refresh_sid).revoked_reason == "logout"
        assert _row(_sid(second)).revoked_at is None

    def test_logout_needs_no_authentication_and_accepts_expired_jwt(self, app) -> None:
        client = _login(app)
        sid = _sid(client)
        with app.app_context():
            expired = create_access_token(
                identity="alice",
                additional_claims={"sid": sid},
                expires_delta=timedelta(seconds=-5),
            )
        resp = app.test_client().post(
            "/auth/logout", headers={"Authorization": f"Bearer {expired}", **SAME_ORIGIN}
        )
        assert resp.status_code == 302
        assert _row(sid).revoked_reason == "logout"

    def test_logout_write_failure_still_clears_cookies_and_says_so(self, app, caplog) -> None:
        client = _login(app)
        with patch.object(
            get_token_storage(),
            "revoke_login_sessions",
            side_effect=TokenStorageError("disk I/O error near secret"),
        ):
            resp = client.post("/auth/logout", headers=SAME_ORIGIN)
        assert resp.status_code == 500
        body = resp.get_data(as_text=True)
        assert "may be incomplete" in body
        assert "disk I/O" not in body  # no exception text (rule 10)
        assert resp.headers["X-Request-ID"] in body
        set_cookies = " ".join(resp.headers.getlist("Set-Cookie"))
        assert "access_token_cookie=;" in set_cookies
        with client.session_transaction() as sess:
            assert not sess.get("authenticated")
        assert "logout_incomplete" in caplog.text


# ---------------------------------------------------------------------------
# §8 test 12 and §11 issue 12: AP3, logout is POST-only and same-origin
# ---------------------------------------------------------------------------


class TestLogoutIsNotCrossSite:
    def test_get_no_longer_signs_out(self, app) -> None:
        client = _login(app)
        assert client.get("/auth/logout").status_code == 405
        assert client.get(PROTECTED, headers=JSON).status_code == 200
        assert _row(_sid(client)).revoked_at is None

    @pytest.mark.parametrize(
        "headers",
        [
            {"Origin": "https://evil.example"},
            {"Sec-Fetch-Site": "cross-site", "Origin": "http://localhost"},
            {"Sec-Fetch-Site": "same-site"},
            {},
        ],
    )
    def test_cross_origin_post_is_refused(self, app, headers) -> None:
        client = _login(app)
        assert client.post("/auth/logout", headers=headers).status_code == 403
        assert client.get(PROTECTED, headers=JSON).status_code == 200

    def test_same_origin_post_signs_out(self, app) -> None:
        client = _login(app)
        resp = client.post("/auth/logout", headers={"Sec-Fetch-Site": "same-origin"})
        assert resp.status_code == 302
        assert client.get(PROTECTED, headers=JSON).status_code == 401

    def test_logout_works_from_a_page_whose_csrf_token_expired(self, app) -> None:
        """Sign-out needs no CSRF token (§11 issue 12), even with CSRF enforced."""
        app.config["WTF_CSRF_ENABLED"] = True
        client = _login_with_csrf(app)
        resp = client.post("/auth/logout", headers=SAME_ORIGIN)  # no csrf_token at all
        assert resp.status_code == 302
        assert client.get(PROTECTED, headers=JSON).status_code == 401

    def test_navigation_uses_a_logout_form(self, app) -> None:
        client = _login(app)
        page = client.get("/auth/tokens").get_data(as_text=True)
        assert 'href="/auth/logout"' not in page
        assert 'method="post" action="/auth/logout"' in page


def _login_with_csrf(app):
    """Sign in with CSRF enforced: fetch the form's token first."""
    import re

    client = app.test_client()
    page = client.get("/auth/login").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page)
    assert token is not None
    resp = client.post(
        "/auth/login",
        data={"username": "alice", "password": ALICE_PW, "csrf_token": token.group(1)},
    )
    assert resp.status_code == 302
    return client


# ---------------------------------------------------------------------------
# §8 tests 2 and 3: disable, delete, admin password reset
# ---------------------------------------------------------------------------


class TestAdminActionsEndSessions:
    def test_disable_ends_other_browsers_session_access_and_refresh(self, app) -> None:
        creds = _copied_credentials(app, _login(app), "alice")
        assert _admin_post(app, "/auth/admin/users/alice/toggle-active").status_code == 200
        _assert_all_rejected(app, creds)
        assert _row(creds["sid"]).revoked_reason == "user_disabled"

    def test_reenabling_does_not_revive_old_sessions(self, app) -> None:
        creds = _copied_credentials(app, _login(app), "alice")
        _admin_post(app, "/auth/admin/users/alice/toggle-active")
        _admin_post(app, "/auth/admin/users/alice/toggle-active")
        assert get_user_storage().get_user_by_username("alice").is_active
        _assert_all_rejected(app, creds)

    def test_delete_ends_sessions(self, app) -> None:
        creds = _copied_credentials(app, _login(app), "alice")
        assert _admin_post(app, "/auth/admin/users/alice/delete").status_code == 200
        _assert_all_rejected(app, creds)
        assert _row(creds["sid"]).revoked_reason == "user_deleted"

    def test_recreated_user_does_not_inherit_old_sessions(self, app) -> None:
        """Delete straight in the store (no row revocation), then recreate the name."""
        creds = _copied_credentials(app, _login(app), "alice")
        assert get_user_storage().delete_user("alice", "root")
        get_user_storage().create_user("alice", password=ALICE_PW, must_change_password=False)
        _assert_all_rejected(app, creds)
        # Requirement change (S7 third review, N2): delete_user now revokes
        # the rows in its own write; the recreated user is refused either way.
        assert _row(creds["sid"]).revoked_reason == "user_deleted"

    def test_admin_password_reset_ends_sessions_and_api_tokens(self, app) -> None:
        client = _login(app)
        api_token = _mint_api_token(client)
        creds = _copied_credentials(app, client, "alice")
        assert _bearer_status(app, api_token) == 200

        resp = _admin_post(app, "/auth/admin/users/alice/reset-password")

        assert resp.status_code == 200
        _assert_all_rejected(app, creds)
        assert _bearer_status(app, api_token) == 401
        assert _row(creds["sid"]).revoked_reason == "password_reset"

    def test_reset_holds_even_if_the_row_revocation_fails(self, app) -> None:
        """sessions_valid_after is set in the reset's own write (§11 issue 7).

        Requirement change (S7 third review, N2): the session rows are now
        revoked in that same write too, so the token store's separate
        revocation (patched to fail) is no longer used and the row is revoked.
        """
        creds = _copied_credentials(app, _login(app), "alice")
        with patch.object(
            get_token_storage(), "revoke_user_sessions", side_effect=TokenStorageError("x")
        ):
            assert get_user_storage().reset_password("alice", "root")
        _assert_all_rejected(app, creds)
        assert _row(creds["sid"]).revoked_reason == "password_reset"

    def test_disable_holds_even_if_the_row_revocation_fails(self, app) -> None:
        # Strengthened (S7 implementation review, issue 4; the requirement is
        # unchanged): the account is enabled again before the check, so
        # is_active alone cannot make this pass; sessions_valid_after must.
        creds = _copied_credentials(app, _login(app), "alice")
        with patch.object(
            get_token_storage(), "revoke_user_sessions", side_effect=TokenStorageError("x")
        ):
            assert _admin_post(app, "/auth/admin/users/alice/toggle-active").status_code == 200
        assert _admin_post(app, "/auth/admin/users/alice/toggle-active").status_code == 200
        assert get_user_storage().get_user_by_username("alice").is_active
        _assert_all_rejected(app, creds)
        # Requirement change (S7 third review, N2): the row is revoked in the
        # disable's own write, so the failing separate write no longer matters.
        assert _row(creds["sid"]).revoked_reason == "user_disabled"

    def test_revocations_are_audited_without_the_sid(self, app, caplog) -> None:
        creds = _copied_credentials(app, _login(app), "alice")
        with caplog.at_level(logging.DEBUG):
            _admin_post(app, "/auth/admin/users/alice/toggle-active")
        records = [r for r in caplog.records if r.name == "sbom_graph_api.audit"]
        revoked = [r.getMessage() for r in records if "login_sessions_revoked" in r.getMessage()]
        assert revoked and "reason='user_disabled'" in revoked[0]
        assert "actor='root'" in revoked[0] and "username='alice'" in revoked[0]
        assert creds["sid"] not in caplog.text


# ---------------------------------------------------------------------------
# §8 test 4 (changed by §11 issue 5): self-service password change
# ---------------------------------------------------------------------------


def _change_password(client, new_pw: str, keep_tokens: bool = False):
    data = {
        "current_password": ALICE_PW,
        "new_password": new_pw,
        "confirm_password": new_pw,
    }
    if keep_tokens:
        data["keep_api_tokens"] = "on"
    return client.post("/auth/change-password", data=data)


class TestSelfServicePasswordChange:
    def test_current_browser_gets_a_new_sid_and_others_end(self, app) -> None:
        """Test 4 as changed by §11: the current session is replaced, not kept."""
        client = _login(app)
        other = _copied_credentials(app, _login(app), "alice")
        mine = _copied_credentials(app, client, "alice")

        resp = _change_password(client, secrets.token_urlsafe(16))

        assert resp.status_code == 200
        assert b"Password changed successfully" in resp.data
        new_sid = _sid(client)
        assert new_sid != mine["sid"]
        assert client.get(PROTECTED, headers=JSON).status_code == 200
        _assert_all_rejected(app, other)
        _assert_all_rejected(app, mine)  # a copy of this browser's old cookies
        assert _row(mine["sid"]).revoked_reason == "password_changed"
        assert _row(new_sid).revoked_at is None

    def test_api_tokens_are_revoked_by_default(self, app) -> None:
        client = _login(app)
        api_token = _mint_api_token(client)
        _change_password(client, secrets.token_urlsafe(16))
        assert _bearer_status(app, api_token) == 401

    def test_user_may_keep_api_tokens(self, app) -> None:
        client = _login(app)
        api_token = _mint_api_token(client)
        # Minted from this session: that session ends, so the token goes too
        # (§11 issue 4).  A token from another session survives when kept.
        other_client = _login(app)
        kept = _mint_api_token(other_client, "kept")
        assert _bearer_status(app, kept) == 200
        third = _login(app)
        _change_password(third, secrets.token_urlsafe(16), keep_tokens=True)
        assert _bearer_status(app, api_token) == 401
        assert _bearer_status(app, kept) == 401  # its minting session ended too

    def test_kept_token_without_session_link_survives(self, app) -> None:
        client = _login(app)
        get_token_storage().store_token(
            "alice", "legacy-token-value", "legacy", jti="legacy-jti", scopes=["read"]
        )
        _change_password(client, secrets.token_urlsafe(16), keep_tokens=True)
        assert get_token_storage().is_api_token_active("legacy-jti", "alice")


# ---------------------------------------------------------------------------
# §8 test 8 and §11 issue 11: credentials without a sid, unknown token types
# ---------------------------------------------------------------------------


class TestCredentialsWithoutSid:
    def test_session_cookie_without_sid_is_signed_out(self, app) -> None:
        client = app.test_client()
        with client.session_transaction() as sess:
            sess.update({"authenticated": True, "username": "alice", "auth_method": "local"})
        assert client.get(PROTECTED, headers=JSON).status_code == 401
        with client.session_transaction() as sess:
            assert not sess.get("authenticated")

    def test_access_jwt_without_sid_is_rejected(self, app) -> None:
        with app.app_context():
            token = create_access_token(identity="alice")
        assert _bearer_status(app, token) == 401

    def test_refresh_jwt_without_sid_is_rejected(self, app) -> None:
        assert _refresh(app, _refresh_jwt(app, "alice", None)).status_code == 401

    def test_jwt_for_unknown_sid_is_rejected(self, app) -> None:
        with app.app_context():
            token = create_access_token(
                identity="alice", additional_claims={"sid": secrets.token_urlsafe(32)}
            )
        assert _bearer_status(app, token) == 401

    def test_sid_of_another_user_is_rejected(self, app) -> None:
        sid = _sid(_login(app))
        with app.app_context():
            token = create_access_token(identity="root", additional_claims={"sid": sid})
        assert _bearer_status(app, token) == 401

    @pytest.mark.parametrize("token_type", ["weird", "api", "", None])
    def test_unknown_token_type_is_rejected(self, app, token_type) -> None:
        sid = _sid(_login(app))
        with app.app_context():
            token = create_access_token(
                identity="alice", additional_claims={"sid": sid, "type": token_type}
            )
        assert _bearer_status(app, token) == 401

    def test_expired_login_session_is_rejected(self, app) -> None:
        client = _login(app)
        with get_token_storage()._get_session() as db:  # pylint: disable=protected-access
            row = db.query(LoginSession).filter_by(sid_hash=hash_sid(_sid(client))).one()
            row.expires_at = datetime.now(UTC).replace(tzinfo=None) - timedelta(seconds=1)
            db.commit()
        assert client.get(PROTECTED, headers=JSON).status_code == 401

    def test_login_session_lasts_session_max_hours(self, app) -> None:
        row = _row(_sid(_login(app)))
        assert row.expires_at - row.created_at == timedelta(hours=12)

    def test_browser_login_issues_no_refresh_cookie(self, app) -> None:
        client = _login(app)
        assert client.get_cookie("refresh_token_cookie") is None
        claims = jwt.decode(_cookie(client, "access_token_cookie"), JWT_SECRET, ["HS256"])
        assert claims["sid"] == _sid(client)
        assert "is_admin" not in claims  # E3: never trusted, so no longer minted


# ---------------------------------------------------------------------------
# §11 issue 2: the session is validated once, before anything reads it
# ---------------------------------------------------------------------------


class TestEveryReaderSeesTheRevocation:
    def test_index_redirects_after_revocation(self, app) -> None:
        client = _login(app)
        assert client.get("/").status_code == 200
        get_token_storage().revoke_user_sessions("alice", "admin_revoked")
        resp = client.get("/", follow_redirects=False)
        assert resp.status_code == 302
        assert "/auth/login" in resp.headers["Location"]

    def test_auth_status_says_signed_out_after_revocation(self, app) -> None:
        client = _login(app)
        client.delete_cookie("access_token_cookie")  # session cookie only
        assert client.get("/auth/status").get_json()["authenticated"] is True
        get_token_storage().revoke_user_sessions("alice", "admin_revoked")
        status = client.get("/auth/status").get_json()
        assert status["authenticated"] is False
        assert status["username"] is None

    def test_home_button_hook_sees_signed_out_user(self, app) -> None:
        client = _login(app)
        get_token_storage().revoke_user_sessions("alice", "admin_revoked")
        with client.session_transaction() as sess:
            sid = sess.get("sid")
        assert sid  # still in the cookie until the next request clears it
        client.get("/auth/login")
        with client.session_transaction() as sess:
            assert not sess.get("authenticated")

    def test_bearer_for_one_user_with_cookie_for_another(self, app) -> None:
        """Mixed identity: a JWT naming another login makes the cookie ignored."""
        admin = _login(app, "root", ROOT_PW)
        admin.delete_cookie("access_token_cookie")
        alice_access = _cookie(_login(app), "access_token_cookie")
        headers = {"Authorization": f"Bearer {alice_access}", **JSON}

        listing = admin.get(PROTECTED, headers=headers).get_json()
        assert listing["current_user"] == "alice"
        assert listing["session_user"] is None
        # admin_required reads the session; the admin's cookie must not count
        # (signed out: 401 for JSON bodies, a redirect to login otherwise).
        assert admin.get("/auth/admin/users", headers=headers).status_code in (302, 401)
        # The admin cookie itself is untouched and still works alone.
        assert admin.get("/auth/admin/users", headers=JSON).status_code == 200

    def test_api_token_with_another_users_admin_cookie(self, app) -> None:
        api_token = _mint_api_token(_login(app))
        admin = _login(app, "root", ROOT_PW)
        admin.delete_cookie("access_token_cookie")
        headers = {"Authorization": f"Bearer {api_token}", **JSON}
        assert admin.get("/auth/admin/users", headers=headers).status_code in (401, 403)
        listing = admin.get(PROTECTED, headers=headers).get_json()
        assert listing["session_user"] is None


# ---------------------------------------------------------------------------
# §11 issue 3: refresh keeps the sid and nothing else
# ---------------------------------------------------------------------------


class TestRefresh:
    def test_refresh_keeps_sid(self, app) -> None:
        sid = _sid(_login(app))
        resp = _refresh(app, _refresh_jwt(app, "alice", sid))
        assert resp.status_code == 200
        new_access = resp.get_json()["access_token"]
        claims = jwt.decode(new_access, JWT_SECRET, ["HS256"])
        assert claims["sid"] == sid
        assert "is_admin" not in claims
        assert _bearer_status(app, new_access) == 200

    def test_refresh_ignores_the_flask_session(self, app) -> None:
        admin = _login(app, "root", ROOT_PW)
        alice_sid = _sid(_login(app))
        resp = admin.post(
            "/auth/refresh",
            json={},
            headers={"Authorization": f"Bearer {_refresh_jwt(app, 'alice', alice_sid)}", **JSON},
        )
        claims = jwt.decode(resp.get_json()["access_token"], JWT_SECRET, ["HS256"])
        assert claims["sub"] == "alice" and claims["sid"] == alice_sid
        assert "is_admin" not in claims


# ---------------------------------------------------------------------------
# §11 issue 4: API tokens minted from a session end with it
# ---------------------------------------------------------------------------


class TestApiTokensFromSessions:
    def test_token_minted_from_revoked_session_is_rejected(self, app) -> None:
        client = _login(app)
        api_token = _mint_api_token(client)
        assert _bearer_status(app, api_token) == 200
        client.post("/auth/logout", headers=SAME_ORIGIN)
        assert _bearer_status(app, api_token) == 401

    def test_token_records_only_the_hash_of_its_session(self, app) -> None:
        client = _login(app)
        _mint_api_token(client)
        with get_token_storage()._get_session() as db:  # pylint: disable=protected-access
            row = db.query(StoredToken).one()
            assert row.created_by_sid_hash == hash_sid(_sid(client))

    def test_other_sessions_tokens_survive_a_logout(self, app) -> None:
        keep = _mint_api_token(_login(app), "keep")
        leaving = _login(app)
        leaving.post("/auth/logout", headers=SAME_ORIGIN)
        assert _bearer_status(app, keep) == 200


# ---------------------------------------------------------------------------
# §11 issue 6: the forced password change starts a proper login
# ---------------------------------------------------------------------------


class TestForcedPasswordChange:
    def _pending(self, app):
        _, temp = get_user_storage().create_user("newbie", must_change_password=True)
        client = app.test_client()
        resp = client.post("/auth/login", data={"username": "newbie", "password": temp})
        assert "change-password-required" in resp.headers["Location"]
        return client, temp

    def test_completed_change_gets_a_login_session(self, app) -> None:
        client, temp = self._pending(app)
        new_pw = secrets.token_urlsafe(16)
        resp = client.post(
            "/auth/change-password-required",
            data={"current_password": temp, "new_password": new_pw, "confirm_password": new_pw},
        )
        assert resp.status_code == 302
        assert client.get(PROTECTED, headers=JSON).status_code == 200
        assert _row(_sid(client)).username == "newbie"

    def test_start_login_refuses_a_disabled_user(self, app) -> None:
        user = get_user_storage().get_user_by_username("alice")
        assert get_user_storage().set_active("alice", False, "root")
        with app.test_request_context("/"):
            from flask import make_response, session

            response = make_response("x")
            assert auth._start_login(user, "local", response) is False
            assert not session.get("authenticated")
        assert _rows("alice") == []

    def test_start_login_refuses_a_missing_user(self, app) -> None:
        user = get_user_storage().get_user_by_username("alice")
        assert get_user_storage().delete_user("alice", "root")
        with app.test_request_context("/"):
            from flask import make_response

            assert auth._start_login(user, "local", make_response("x")) is False

    def test_login_fails_closed_when_the_session_cannot_be_recorded(self, app) -> None:
        with patch.object(
            get_token_storage(), "create_login_session", side_effect=TokenStorageError("x")
        ):
            resp = app.test_client().post(
                "/auth/login", data={"username": "alice", "password": ALICE_PW}
            )
        assert resp.status_code == 200
        assert b"Sign-in failed" in resp.data


# ---------------------------------------------------------------------------
# §6: fail closed on a store error
# ---------------------------------------------------------------------------


class TestStoreFailure:
    def test_store_error_signs_out_without_detail(self, app, caplog) -> None:
        client = _login(app)
        with patch.object(
            get_token_storage(), "get_login_session", side_effect=RuntimeError("db locked")
        ):
            resp = client.get(PROTECTED, headers=JSON)
        assert resp.status_code == 401
        assert b"db locked" not in resp.data
        failures = [r for r in caplog.records if "Login-session check failed" in r.getMessage()]
        assert failures and failures[0].exc_text and "RuntimeError" in failures[0].exc_text


# ---------------------------------------------------------------------------
# Storage: sweep, sign everyone out, sid stored only as a hash
# ---------------------------------------------------------------------------


class TestStorage:
    def test_sweep_deletes_rows_ended_over_30_days_ago(self, app) -> None:
        storage = get_token_storage()
        old_sid = storage.create_login_session("alice", "local", timedelta(hours=12))
        fresh_sid = storage.create_login_session("alice", "local", timedelta(hours=12))
        revoked_sid = storage.create_login_session("alice", "local", timedelta(hours=12))
        long_ago = datetime.now(UTC).replace(tzinfo=None) - LOGIN_SESSION_RETENTION
        with storage._get_session() as db:  # pylint: disable=protected-access
            db.query(LoginSession).filter_by(sid_hash=hash_sid(old_sid)).update(
                {"expires_at": long_ago - timedelta(minutes=1)}
            )
            db.query(LoginSession).filter_by(sid_hash=hash_sid(revoked_sid)).update(
                {"revoked_at": long_ago - timedelta(minutes=1), "revoked_reason": "logout"}
            )
            db.commit()
        assert storage.sweep_login_sessions() == 2
        assert storage.get_login_session(old_sid) is None
        assert storage.get_login_session(revoked_sid) is None
        assert storage.get_login_session(fresh_sid) is not None

    def test_login_runs_the_sweep(self, app) -> None:
        with patch.object(get_token_storage(), "sweep_login_sessions") as sweep:
            _login(app)
        sweep.assert_called_once()

    def test_sign_everyone_out(self, app) -> None:
        alice = _copied_credentials(app, _login(app), "alice")
        root = _copied_credentials(app, _login(app, "root", ROOT_PW), "root")
        assert get_user_storage().invalidate_all_sessions() == 2
        _assert_all_rejected(app, alice)
        _assert_all_rejected(app, root)

    def test_revoke_all_sessions_is_one_update(self, app) -> None:
        _login(app)
        _login(app, "root", ROOT_PW)
        assert get_token_storage().revoke_all_sessions() == 2
        assert all(r.revoked_reason == "admin_revoked" for r in _rows("alice") + _rows("root"))

    def test_unknown_reason_is_refused(self, app) -> None:
        with pytest.raises(ValueError):
            get_token_storage().revoke_user_sessions("alice", "because")

    def test_sid_is_stored_only_as_a_hash(self, app, tmp_path) -> None:
        client = _login(app)
        sid = _sid(client)
        raw = (tmp_path / "tok.db").read_bytes()
        assert sid.encode() not in raw
        assert hash_sid(sid).encode() in raw
        assert len(sid) >= 43  # 32 random bytes, base64url


# ---------------------------------------------------------------------------
# §8 test 10: migration of an older token database
# ---------------------------------------------------------------------------


class TestMigration:
    def test_old_database_gains_table_and_columns_and_tokens_keep_working(self, app, tmp_path):
        client = _login(app)
        api_token = _mint_api_token(client)
        db_path = tmp_path / "tok.db"
        reset_token_storage()
        reset_user_storage()
        # Turn the database back into its pre-S7 shape.
        with sqlite3.connect(db_path) as conn:
            conn.execute("DROP TABLE login_sessions")
            conn.execute("DROP INDEX IF EXISTS ix_tokens_created_by_sid_hash")
            conn.execute("ALTER TABLE tokens DROP COLUMN created_by_sid_hash")
            conn.execute("ALTER TABLE local_users DROP COLUMN sessions_valid_after")
        with sqlite3.connect(db_path) as conn:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}
        assert "login_sessions" not in tables

        # Token rows survive, but the cascade link is gone with the column.
        assert _bearer_status(app, api_token) == 200

        with sqlite3.connect(db_path) as conn:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}
            token_cols = {r[1] for r in conn.execute("PRAGMA table_info(tokens)")}
            user_cols = {r[1] for r in conn.execute("PRAGMA table_info(local_users)")}
        assert "login_sessions" in tables
        assert "created_by_sid_hash" in token_cols
        assert "sessions_valid_after" in user_cols
        # And sign-in works on the migrated database.
        assert _login(app).get(PROTECTED, headers=JSON).status_code == 200


# ---------------------------------------------------------------------------
# LDAP: §8 tests 5-7 as changed by §11 issues 1, 9 and answer 1
# ---------------------------------------------------------------------------


@pytest.fixture
def ldap_app(tmp_path, request):
    """LDAP on; ``request.param`` is True when a service bind is configured."""
    bind = getattr(request, "param", True)
    cfg = make_config(tmp_path)
    ldap = replace(
        cfg.ldap,
        enabled=True,
        user_groups=["staff"],
        require_group_membership=True,
        bind_dn="cn=svc,dc=test" if bind else None,
        bind_password=secrets.token_urlsafe(8) if bind else None,
    )
    with auth_app(tmp_path, config=replace(cfg, ldap=ldap)) as application:
        auth.reset_admin_status_cache()
        yield application
        auth.reset_admin_status_cache()


@pytest.fixture
def clock(monkeypatch) -> _Clock:
    fake = _Clock()
    monkeypatch.setattr(auth, "_status_clock", fake)
    return fake


@pytest.fixture
def directory():
    """A mocked directory whose answer the test sets in ``directory.state``.

    Requirement change (S7 round 4, M1): a directory answer names the entry
    (``entry_id``), and credentials are accepted only for the entry they were
    issued to, so the double reports the entry :func:`sign_in` records.
    """
    with patch.object(auth, "get_ldap_service") as svc:
        svc.state = DirectoryState.ACTIVE
        svc.return_value.lookup_user_status.side_effect = lambda _u, **_kw: DirectoryStatus(
            svc.state, entry_id=TEST_DIRECTORY_ID
        )
        svc.return_value.lookup_is_admin.return_value = False
        svc.return_value.lookup_is_vex_author.return_value = False
        yield svc


def _ldap_login(app, username: str = "dana"):
    # Requirement change (S7 round 4, M1): an LDAP login with a service bind
    # carries the entry's identifier, as LDAPService.authenticate now returns.
    user = LDAPUser(
        username=username, dn=f"uid={username}", groups=["staff"], entry_id=TEST_DIRECTORY_ID
    )
    client = app.test_client()
    with patch.object(auth, "get_ldap_service") as svc:
        svc.return_value.authenticate.return_value = user
        resp = client.post(
            "/auth/login", data={"username": username, "password": secrets.token_urlsafe(8)}
        )
    assert resp.status_code == 302
    return client


def _ldap_access_jwt(app, username: str) -> str:
    # Requirement change (S7 round 4, M1): LDAP sessions record their entry.
    sid = get_token_storage().create_login_session(
        username, "ldap", timedelta(hours=1), directory_id=TEST_DIRECTORY_ID
    )
    with app.app_context():
        return create_access_token(identity=username, additional_claims={"sid": sid})


class TestLdapWithServiceBind:
    def test_removed_user_is_signed_out_after_cache_expiry(
        self, ldap_app, clock, directory
    ) -> None:
        """§8 test 5 as changed by §11 issue 1: refused, and no revocation row."""
        client = app_client = ldap_app.test_client()
        sid = sign_in(client, "dana")
        assert app_client.get(PROTECTED, headers=JSON).status_code == 200

        directory.state = DirectoryState.NOT_PERMITTED
        clock.advance(30)
        assert client.get(PROTECTED, headers=JSON).status_code == 200  # cached
        clock.advance(31)
        assert client.get(PROTECTED, headers=JSON).status_code == 401
        assert _row(sid).revoked_at is None  # nothing written from a directory answer

    def test_unknown_within_stale_window_keeps_user_and_writes_nothing(
        self, ldap_app, clock, directory, caplog
    ) -> None:
        """§8 test 6 and §11: last good answer inside the window, signed out after it."""
        client = ldap_app.test_client()
        sid = sign_in(client, "dana")
        assert client.get(PROTECTED, headers=JSON).status_code == 200

        directory.state = DirectoryState.UNKNOWN
        for _ in range(4):  # 61 s .. 241 s after the last ACTIVE answer
            clock.advance(60)
            assert client.get(PROTECTED, headers=JSON).status_code == 200
        clock.advance(60)  # 301 s
        clock.advance(0.5)
        assert client.get(PROTECTED, headers=JSON).status_code == 401
        assert _row(sid).revoked_at is None

        stale = [r for r in caplog.records if "last known active" in r.getMessage()]
        closed = [r for r in caplog.records if "signing them out" in r.getMessage()]
        assert len(stale) == 1 and len(closed) == 1

    def test_directory_recovery_restores_access(self, ldap_app, clock, directory) -> None:
        # A refused session cookie is cleared, so this test and the cache test
        # below present an access JWT (which nothing can clear).
        token = _ldap_access_jwt(ldap_app, "dana")
        directory.state = DirectoryState.UNKNOWN
        assert _bearer_status(ldap_app, token) == 401  # no earlier ACTIVE answer
        directory.state = DirectoryState.ACTIVE
        clock.advance(auth.LDAP_UNKNOWN_CACHE_SECONDS + 1)
        assert _bearer_status(ldap_app, token) == 200

    def test_not_permitted_is_not_overridden_by_a_later_outage(
        self, ldap_app, clock, directory
    ) -> None:
        client = ldap_app.test_client()
        sign_in(client, "dana")
        client.get(PROTECTED, headers=JSON)
        directory.state = DirectoryState.NOT_PERMITTED
        clock.advance(61)
        assert client.get(PROTECTED, headers=JSON).status_code == 401
        directory.state = DirectoryState.UNKNOWN
        clock.advance(61)
        assert client.get(PROTECTED, headers=JSON).status_code == 401

    def test_unknown_is_cached_briefly(self, ldap_app, clock, directory) -> None:
        token = _ldap_access_jwt(ldap_app, "dana")
        lookups = directory.return_value.lookup_user_status
        directory.state = DirectoryState.UNKNOWN
        _bearer_status(ldap_app, token)
        calls = lookups.call_count
        clock.advance(5)
        _bearer_status(ldap_app, token)
        assert lookups.call_count == calls
        clock.advance(auth.LDAP_UNKNOWN_CACHE_SECONDS)
        _bearer_status(ldap_app, token)
        assert lookups.call_count == calls + 1

    def test_one_lookup_per_user_at_a_time(self, ldap_app, directory) -> None:
        started = threading.Event()

        def slow(_username):
            started.set()
            time.sleep(0.05)  # long enough for the other threads to queue
            return DirectoryStatus(DirectoryState.ACTIVE)

        directory.return_value.lookup_user_status.side_effect = slow
        with ldap_app.app_context():
            threads = [
                threading.Thread(target=auth._ldap_user_permitted, args=("dana",)) for _ in range(5)
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        assert directory.return_value.lookup_user_status.call_count == 1

    def test_api_token_of_removed_ldap_user_is_rejected(self, ldap_app, clock, directory):
        """§11 issue 4: the directory check covers LDAP API tokens too."""
        with ldap_app.app_context():
            token = create_access_token(
                identity="dana", additional_claims={"type": "api_token", "jti": "j-dana"}
            )
        # Requirement change (maintainer decision, Brett Crawley, 2026-12-30, S7
        # residual 3): an LDAP API token without a recorded directory identity is
        # refused, so the test token records one, as tokens minted after the
        # upgrade do (ignored for local users).
        get_token_storage().store_token(
            "dana", token, "t", jti="j-dana", scopes=["read"], directory_id=TEST_DIRECTORY_ID
        )
        assert _bearer_status(ldap_app, token) == 200
        directory.state = DirectoryState.NOT_PERMITTED
        clock.advance(61)
        assert _bearer_status(ldap_app, token) == 401

    def test_usernames_compare_case_insensitively(self, ldap_app, directory) -> None:
        # Requirement change (S7 round 4, M1): LDAP sessions record their entry.
        sid = get_token_storage().create_login_session(
            "Dana", "ldap", timedelta(hours=1), directory_id=TEST_DIRECTORY_ID
        )
        with ldap_app.app_context():
            token = create_access_token(identity="dana", additional_claims={"sid": sid})
        assert _bearer_status(ldap_app, token) == 200

    def test_session_lifetime_is_session_max_hours(self, ldap_app) -> None:
        row = _row(_sid(_ldap_login(ldap_app)))
        assert row.expires_at - row.created_at == timedelta(hours=12)

    def test_local_session_row_is_not_accepted_in_ldap_mode(self, ldap_app, directory) -> None:
        client = ldap_app.test_client()
        sign_in(client, "dana", auth_method="local")
        assert client.get(PROTECTED, headers=JSON).status_code == 401


class TestLdapWithoutServiceBind:
    @pytest.mark.parametrize("ldap_app", [False], indirect=True)
    def test_logout_works_and_lifetime_is_eight_hours(self, ldap_app) -> None:
        """§8 test 7."""
        client = _ldap_login(ldap_app)
        creds = _copied_credentials(ldap_app, client, "dana")
        row = _row(creds["sid"])
        assert row.expires_at - row.created_at == timedelta(hours=8)
        _assert_all_accepted(ldap_app, creds)

        client.post("/auth/logout", headers=SAME_ORIGIN)

        _assert_all_rejected(ldap_app, creds)

    @pytest.mark.parametrize("ldap_app", [False], indirect=True)
    def test_startup_log_names_the_residual(self, ldap_app, tmp_path, caplog) -> None:
        cfg = make_config(tmp_path)
        cfg = replace(cfg, ldap=replace(cfg.ldap, enabled=True))
        with caplog.at_level(logging.WARNING), auth_app(tmp_path, config=cfg):
            pass
        assert any("without a service bind" in r.getMessage() for r in caplog.records)


# ---------------------------------------------------------------------------
# LDAPService.lookup_user_status (§11 issues 1 and 9)
# ---------------------------------------------------------------------------


def _ldap_cfg(**overrides) -> LDAPConfig:
    base = LDAPConfig(
        enabled=True,
        server="ldap.example.com",
        port=636,
        use_ssl=True,
        base_dn="dc=example,dc=com",
        user_dn_template="uid={username},ou=users,dc=example,dc=com",
        bind_dn="cn=svc,dc=example,dc=com",
        bind_password=secrets.token_urlsafe(8),
        search_filter="(uid={username})",
        group_search_base=None,
        required_group=None,
        allowed_groups=[],
        admin_groups=["admins"],
        user_groups=["staff"],
        require_group_membership=True,
    )
    return replace(base, **overrides)


def _entry(groups: list[str]) -> MagicMock:
    entry = MagicMock()
    entry.memberOf = groups
    return entry


@patch.object(ldap_module, "Server")
@patch.object(ldap_module, "Connection")
class TestLookupUserStatus:
    def test_reads_the_bound_dn_with_base_scope(self, conn_cls, _server) -> None:
        conn = conn_cls.return_value
        conn.entries = [_entry(["CN=staff,OU=g,DC=example,DC=com"])]
        status = LDAPService(config=_ldap_cfg()).lookup_user_status("da,na")
        assert status.state is DirectoryState.ACTIVE
        assert status.groups == ("staff",)
        kwargs = conn.search.call_args.kwargs
        assert kwargs["search_base"] == "uid=da\\,na,ou=users,dc=example,dc=com"
        assert kwargs["search_scope"] == ldap_module.BASE

    def test_entry_outside_allowed_groups_is_not_permitted(self, conn_cls, _server) -> None:
        conn_cls.return_value.entries = [_entry(["CN=contractors,DC=example,DC=com"])]
        status = LDAPService(config=_ldap_cfg()).lookup_user_status("dana")
        assert status.state is DirectoryState.NOT_PERMITTED

    def test_no_such_object_is_not_permitted(self, conn_cls, _server) -> None:
        conn_cls.return_value.search.side_effect = ldap_module.LDAPNoSuchObjectResult()
        status = LDAPService(config=_ldap_cfg()).lookup_user_status("dana")
        assert status.state is DirectoryState.NOT_PERMITTED

    def test_successful_empty_read_is_not_permitted(self, conn_cls, _server) -> None:
        conn_cls.return_value.entries = []
        conn_cls.return_value.result = {"result": 0, "description": "success"}
        status = LDAPService(config=_ldap_cfg()).lookup_user_status("dana")
        assert status.state is DirectoryState.NOT_PERMITTED

    def test_empty_read_without_success_is_unknown(self, conn_cls, _server) -> None:
        conn_cls.return_value.entries = []
        conn_cls.return_value.result = {"result": 51, "description": "busy"}
        status = LDAPService(config=_ldap_cfg()).lookup_user_status("dana")
        assert status.state is DirectoryState.UNKNOWN

    def test_more_than_one_entry_is_unknown(self, conn_cls, _server) -> None:
        conn_cls.return_value.entries = [_entry(["CN=staff"]), _entry(["CN=staff"])]
        status = LDAPService(config=_ldap_cfg()).lookup_user_status("dana")
        assert status.state is DirectoryState.UNKNOWN

    def test_ldap_error_is_unknown_not_gone(self, conn_cls, _server) -> None:
        """§11 issue 1: "could not ask" must never look like "user gone"."""
        conn_cls.side_effect = ldap_module.LDAPException("socket timeout")
        status = LDAPService(config=_ldap_cfg()).lookup_user_status("dana")
        assert status.state is DirectoryState.UNKNOWN

    def test_unexpected_error_is_unknown(self, conn_cls, _server) -> None:
        conn_cls.return_value.search.side_effect = OSError("reset")
        status = LDAPService(config=_ldap_cfg()).lookup_user_status("dana")
        assert status.state is DirectoryState.UNKNOWN

    def test_without_service_bind_is_unknown(self, conn_cls, _server) -> None:
        cfg = _ldap_cfg(bind_dn=None, bind_password=None)
        assert LDAPService(config=cfg).lookup_user_status("dana").state is DirectoryState.UNKNOWN
        conn_cls.assert_not_called()

    def test_timeouts_are_set(self, conn_cls, server_cls) -> None:
        """§11 issue 9: ldap3 has no timeouts by default."""
        conn_cls.return_value.entries = [_entry(["CN=staff"])]
        cfg = _ldap_cfg(connect_timeout=2.5, receive_timeout=4.0)
        LDAPService(config=cfg).lookup_user_status("dana")
        assert server_cls.call_args.kwargs["connect_timeout"] == 2.5
        assert conn_cls.call_args.kwargs["receive_timeout"] == 4.0

    def test_login_bind_has_a_receive_timeout(self, conn_cls, _server) -> None:
        conn_cls.return_value.entries = [_entry(["CN=staff"])]
        LDAPService(config=_ldap_cfg()).authenticate("dana", secrets.token_urlsafe(8))
        assert conn_cls.call_args.kwargs["receive_timeout"] == 3.0

    def test_roles_come_from_the_same_read(self, conn_cls, _server) -> None:
        conn_cls.return_value.entries = [_entry(["CN=admins", "CN=staff"])]
        assert LDAPService(config=_ldap_cfg()).lookup_is_admin("dana") is True
        assert conn_cls.return_value.search.call_args.kwargs["search_scope"] == ldap_module.BASE


class TestGroupRuleIsShared:
    @pytest.mark.parametrize(
        ("overrides", "groups", "expected"),
        [
            ({}, ["staff"], True),
            ({}, ["admins"], True),
            ({}, ["other"], False),
            (
                {"admin_groups": [], "user_groups": [], "allowed_groups": ["legacy"]},
                ["legacy"],
                True,
            ),
            ({"admin_groups": [], "user_groups": [], "allowed_groups": []}, ["any"], True),
            ({"require_group_membership": False, "required_group": "req"}, ["req"], True),
            ({"require_group_membership": False, "required_group": "req"}, ["x"], False),
            ({"require_group_membership": False}, [], True),
        ],
    )
    def test_rule(self, overrides, groups, expected) -> None:
        assert groups_permit_login(_ldap_cfg(**overrides), groups) is expected

    @patch.object(ldap_module, "Server")
    @patch.object(ldap_module, "Connection")
    def test_login_and_status_agree(self, conn_cls, _server) -> None:
        conn_cls.return_value.entries = [_entry(["CN=other"])]
        service = LDAPService(config=_ldap_cfg())
        assert service.authenticate("dana", secrets.token_urlsafe(8)) is None
        assert service.lookup_user_status("dana").state is DirectoryState.NOT_PERMITTED


class TestConfiguration:
    def test_defaults(self, monkeypatch) -> None:
        for name in (
            "LDAP_CONNECT_TIMEOUT",
            "LDAP_RECEIVE_TIMEOUT",
            "LDAP_STATUS_STALE_SECONDS",
            "SESSION_MAX_HOURS",
        ):
            monkeypatch.delenv(name, raising=False)
        cfg = LDAPConfig.from_env()
        assert (cfg.connect_timeout, cfg.receive_timeout, cfg.status_stale_seconds) == (
            3.0,
            3.0,
            300,
        )

    def test_stale_window_is_capped_at_900(self, monkeypatch) -> None:
        monkeypatch.setenv("LDAP_STATUS_STALE_SECONDS", "5000")
        assert LDAPConfig.from_env().status_stale_seconds == 900

    @pytest.mark.parametrize("value", ["0", "-1", "nan", "inf"])
    def test_timeout_must_be_positive(self, monkeypatch, value) -> None:
        monkeypatch.setenv("LDAP_RECEIVE_TIMEOUT", value)
        with pytest.raises(ValueError):
            LDAPConfig.from_env()

    def test_session_max_hours(self, monkeypatch) -> None:
        from sbom_graph_api.config import AppConfig

        monkeypatch.setenv("SESSION_MAX_HOURS", "6")
        assert AppConfig.from_env().session_max_hours == 6
        monkeypatch.setenv("SESSION_MAX_HOURS", "100000")
        assert AppConfig.from_env().session_max_hours == 24 * 7


# ---------------------------------------------------------------------------
# §8 test 11, §5 and §11 issue 8: performance
# ---------------------------------------------------------------------------


def _bulk_sessions(count: int) -> None:
    now = datetime.now(UTC).replace(tzinfo=None)
    with get_token_storage()._get_session() as db:  # pylint: disable=protected-access
        db.add_all(
            LoginSession(
                sid_hash=hash_sid(secrets.token_urlsafe(32)),
                username=f"user{i % 500}",
                auth_method="local",
                created_at=now,
                expires_at=now + timedelta(hours=12),
            )
            for i in range(count)
        )
        db.commit()


class TestPerformance:
    """Benchmark: 10,000 session rows (S7 design §5; §11 issue 8: the whole stack).

    Measured 2026-12-30 on an Apple M4 Max laptop, Python 3.14, SQLite on
    local disk (best of three runs; numbers vary by machine, so the bounds
    below are loose, about 25 times the measurement):

    - ``_login_session_verdict`` uncached (one indexed ``login_sessions``
      lookup plus the local-user read), 10,000 calls: 0.19 ms per call.
    - Whole stack for ``GET /auth/tokens?format=json`` with the session
      cookie and the matching access-JWT cookie (request-ID hook, session
      hook, scope hook, ``auth_required``, the view and its token listing),
      500 requests: 0.83 ms per request, against 0.61 ms with the session
      verdict stubbed out, so S7 adds about 0.22 ms per request.  The
      ``flask.g`` caches hold it to one session lookup and one user read per
      request, however many times the JWT is verified (asserted below).
    """

    def test_verdict_upper_bound(self, app) -> None:
        _bulk_sessions(10_000)
        sid = _sid(_login(app))
        calls = 10_000
        with app.app_context():
            start = time.perf_counter()
            for _ in range(calls):
                assert auth._login_session_verdict(sid, "alice")
            per_call = (time.perf_counter() - start) / calls
        assert per_call < 0.005, f"{per_call * 1000:.3f} ms per session check"

    def test_whole_stack_upper_bound_and_lookups_per_request(self, app) -> None:
        _bulk_sessions(10_000)
        client = _login(app)
        storage = get_token_storage()
        users = get_user_storage()
        real_get, real_user = storage.get_login_session, users.get_user_by_username
        counts = {"session": 0, "user": 0}

        def counting_get(sid):
            counts["session"] += 1
            return real_get(sid)

        def counting_user(name):
            counts["user"] += 1
            return real_user(name)

        requests = 200
        with (
            patch.object(storage, "get_login_session", side_effect=counting_get),
            patch.object(users, "get_user_by_username", side_effect=counting_user),
        ):
            start = time.perf_counter()
            for _ in range(requests):
                assert client.get(PROTECTED, headers=JSON).status_code == 200
            per_request = (time.perf_counter() - start) / requests
        # The session cookie and the access JWT carry the same sid: one lookup.
        assert counts["session"] == requests
        assert counts["user"] == requests
        assert per_request < 0.025, f"{per_request * 1000:.2f} ms per request"


def test_password_change_page_has_a_csrf_token_for_the_new_session(app) -> None:
    """The success page is rendered after the new login, so its form still works."""
    import re

    app.config["WTF_CSRF_ENABLED"] = True
    client = _login_with_csrf(app)
    page = client.get("/auth/change-password").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    new_pw = secrets.token_urlsafe(16)
    resp = client.post(
        "/auth/change-password",
        data={
            "csrf_token": token,
            "current_password": ALICE_PW,
            "new_password": new_pw,
            "confirm_password": new_pw,
        },
    )
    assert resp.status_code == 200
    token = re.search(r'name="csrf_token" value="([^"]+)"', resp.get_data(as_text=True)).group(1)
    newer = secrets.token_urlsafe(16)
    again = client.post(
        "/auth/change-password",
        data={
            "csrf_token": token,
            "current_password": new_pw,
            "new_password": newer,
            "confirm_password": newer,
        },
    )
    assert again.status_code == 200
    assert b"Password changed successfully" in again.data


# ===========================================================================
# Second review of the implementation (S7 design §12, "Implementation
# review").  Each class names the review issue it proves.  The reviewer's
# reproductions (login racing a password change, a deleted user's token
# coming back, logout during an outage) are turned into the tests below.
# ===========================================================================


def _unlinked_api_token(app, username: str = "alice") -> str:
    """An API token with no minting session: legacy, or its session row was swept."""
    jti = secrets.token_urlsafe(12)
    with app.app_context():
        token = create_access_token(
            identity=username,
            expires_delta=timedelta(days=30),
            additional_claims={"type": "api_token", "jti": jti, "scopes": ["read"]},
        )
    get_token_storage().store_token(username, token, f"t-{jti}", jti=jti, scopes=["read"])
    return token


def _token_from_an_ended_session(app) -> str:
    """An API token whose minting session expired (not revoked): tokens outlive expiry."""
    client = _login(app)
    token = _mint_api_token(client, "from-expired")
    with get_token_storage()._get_session() as db:  # pylint: disable=protected-access
        db.query(LoginSession).filter(LoginSession.sid_hash == hash_sid(_sid(client))).update(
            {"expires_at": datetime.now(UTC).replace(tzinfo=None) - timedelta(minutes=1)}
        )
        db.commit()
    assert _bearer_status(app, token) == 200
    return token


def _token_rows_revoked(username: str) -> list[bool]:
    with get_token_storage()._get_session() as db:  # pylint: disable=protected-access
        return [t.is_revoked for t in db.query(StoredToken).filter_by(username=username)]


class TestLoginRacingAPasswordChange:
    """Review issue 1: a login whose password check overlaps a change must not survive it."""

    @pytest.mark.parametrize("change", ["self_service", "admin_reset"])
    @pytest.mark.parametrize("moment", ["after_verify", "before_record"])
    def test_overlapping_login_does_not_survive_the_change(self, app, change, moment) -> None:
        """The change commits after the old hash matched, before the session is recorded.

        ``after_verify`` is the reviewer's reproduction (PBKDF2 takes ~0.3 s);
        ``before_record`` is the last moment before the login-session row is
        written.
        """
        users = get_user_storage()
        fired: list[bool] = []

        def change_once() -> None:
            if fired:
                return
            fired.append(True)
            if change == "self_service":
                assert users.change_password("alice", ALICE_PW, secrets.token_urlsafe(16))
            else:
                assert users.reset_password("alice", "root")

        thief = app.test_client()
        if moment == "after_verify":
            real_verify = UserStorageService._verify_password

            def verify_then_change(self, password, stored):
                ok = real_verify(self, password, stored)  # the old hash matched
                change_once()
                return ok

            target = patch.object(UserStorageService, "_verify_password", verify_then_change)
        else:
            storage = get_token_storage()
            real_create = storage.create_login_session

            def change_then_create(*args, **kwargs):
                change_once()
                return real_create(*args, **kwargs)

            target = patch.object(storage, "create_login_session", side_effect=change_then_create)
        with target:
            thief.post("/auth/login", data={"username": "alice", "password": ALICE_PW})
        assert fired
        assert thief.get(PROTECTED, headers=JSON).status_code == 401

    def test_session_is_stamped_with_the_request_start(self, app) -> None:
        before = datetime.now(UTC).replace(tzinfo=None)
        row = _row(_sid(_login(app)))
        assert before <= row.created_at

    def test_new_session_of_the_changing_browser_survives(self, app) -> None:
        client = _login(app)
        _change_password(client, secrets.token_urlsafe(16))
        assert client.get(PROTECTED, headers=JSON).status_code == 200

    def test_first_user_is_signed_in(self, tmp_path) -> None:
        with auth_app(tmp_path) as application:
            client = application.test_client()
            pw = secrets.token_urlsafe(16)
            resp = client.post("/auth/login", data={"username": "first", "password": pw})
            assert resp.status_code == 302
            assert client.get(PROTECTED, headers=JSON).status_code == 200


class TestApiTokensEndWithTheAccount:
    """Review issues 2, 3 and 4: tokens with no live session link are revoked too."""

    def test_admin_reset_ends_unlinked_and_ended_session_tokens(self, app) -> None:
        unlinked = _unlinked_api_token(app)
        orphaned = _token_from_an_ended_session(app)
        assert _bearer_status(app, unlinked) == 200
        assert _admin_post(app, "/auth/admin/users/alice/reset-password").status_code == 200
        assert _bearer_status(app, unlinked) == 401
        assert _bearer_status(app, orphaned) == 401
        assert _token_rows_revoked("alice") and all(_token_rows_revoked("alice"))

    def test_self_service_change_ends_unlinked_and_ended_session_tokens(self, app) -> None:
        unlinked = _unlinked_api_token(app)
        orphaned = _token_from_an_ended_session(app)
        _change_password(_login(app), secrets.token_urlsafe(16))
        assert _bearer_status(app, unlinked) == 401
        assert _bearer_status(app, orphaned) == 401

    def test_keep_still_keeps_unlinked_and_ended_session_tokens(self, app) -> None:
        unlinked = _unlinked_api_token(app)
        orphaned = _token_from_an_ended_session(app)
        _change_password(_login(app), secrets.token_urlsafe(16), keep_tokens=True)
        assert _bearer_status(app, unlinked) == 200
        assert _bearer_status(app, orphaned) == 200

    def test_deleted_users_token_does_not_work_for_a_recreated_user(self, app) -> None:
        """The reviewer's reproduction: delete, then recreate the same name."""
        token = _unlinked_api_token(app)
        assert _admin_post(app, "/auth/admin/users/alice/delete").status_code == 200
        assert _bearer_status(app, token) == 401
        assert all(_token_rows_revoked("alice"))
        admin = _login(app, "root", ROOT_PW)
        assert admin.post("/auth/admin/users/create", data={"username": "alice"}).status_code == 200
        assert _bearer_status(app, token) == 401

    def test_recreated_user_does_not_inherit_tokens_whose_rows_were_not_revoked(self, app) -> None:
        """tokens_valid_after alone refuses them, whatever the token rows say."""
        token = _unlinked_api_token(app)
        assert get_user_storage().delete_user("alice", "root")
        with get_token_storage()._get_session() as db:  # pylint: disable=protected-access
            db.query(StoredToken).update({"is_revoked": False})
            db.commit()
        get_user_storage().create_user("alice", password=ALICE_PW, must_change_password=False)
        assert _bearer_status(app, token) == 401

    def test_reset_refuses_old_tokens_even_if_their_rows_are_not_revoked(self, app) -> None:
        """Proves the check, not the row flag (review issue 4)."""
        token = _unlinked_api_token(app)
        assert get_user_storage().reset_password("alice", "root")
        with get_token_storage()._get_session() as db:  # pylint: disable=protected-access
            db.query(StoredToken).update({"is_revoked": False})
            db.commit()
        assert _bearer_status(app, token) == 401

    def test_disable_ends_tokens_and_enabling_again_does_not_revive_them(self, app) -> None:
        """Decision (review issue 2): re-enabling does not revive any API token."""
        unlinked = _unlinked_api_token(app)
        _admin_post(app, "/auth/admin/users/alice/toggle-active")
        assert _bearer_status(app, unlinked) == 401
        _admin_post(app, "/auth/admin/users/alice/toggle-active")
        assert get_user_storage().get_user_by_username("alice").is_active
        assert _bearer_status(app, unlinked) == 401
        assert _bearer_status(app, _unlinked_api_token(app)) == 200  # new ones work

    @pytest.mark.parametrize(
        "path", ["/auth/admin/users/alice/reset-password", "/auth/admin/users/alice/delete"]
    )
    def test_token_revocation_is_not_a_separate_write(self, app, path) -> None:
        """Review issue 3: a failing token-store write cannot leave tokens valid."""
        token = _unlinked_api_token(app)
        storage = get_token_storage()
        failing = TokenStorageError("x")
        with (
            patch.object(storage, "revoke_user_api_tokens", side_effect=failing),
            patch.object(storage, "revoke_user_sessions", side_effect=failing),
        ):
            assert _admin_post(app, path).status_code == 200
        assert _bearer_status(app, token) == 401

    def test_a_failed_reset_is_reported_and_changes_nothing(self, app) -> None:
        token = _unlinked_api_token(app)
        users = get_user_storage()
        admin = _login(app, "root", ROOT_PW)
        with patch.object(users, "_hash_password", side_effect=RuntimeError("disk")):
            resp = admin.post(
                "/auth/admin/users/alice/reset-password",
                headers=JSON,
                content_type="application/json",
            )
        assert resp.status_code == 500
        assert _bearer_status(app, token) == 200
        assert not any(_token_rows_revoked("alice"))

    def test_token_minted_while_a_reset_commits_is_refused(self, app) -> None:
        """The token is stamped with its request's start, before the reset (issue 2).

        The reset commits after the request was authenticated and before the
        token row's time is taken.  The token's session link is dropped, so
        only tokens_valid_after can refuse it.
        """
        client = _login(app)

        def reset_then_no_session() -> None:
            assert get_user_storage().reset_password("alice", "root")
            return None

        with patch.object(auth, "_current_sid", side_effect=reset_then_no_session):
            client.post("/auth/tokens/create", data={"token_name": "racing", "expires_days": "30"})
        storage = get_token_storage()
        with storage._get_session() as db:  # pylint: disable=protected-access
            jti = db.query(StoredToken).filter_by(token_name="racing").one().jti
        assert storage.is_api_token_active(jti, "alice")  # the row alone says valid
        with app.test_request_context("/"):
            assert auth._api_token_is_revoked({"sub": "alice", "jti": jti})

    def test_migration_adds_tokens_valid_after_and_keeps_tokens(self, app, tmp_path) -> None:
        token = _unlinked_api_token(app)
        db_path = get_user_storage().config.path
        reset_user_storage()
        with sqlite3.connect(db_path) as conn:
            conn.execute("ALTER TABLE local_users DROP COLUMN tokens_valid_after")
        reset_user_storage()
        assert _bearer_status(app, token) == 200
        with sqlite3.connect(db_path) as conn:
            cols = [r[1] for r in conn.execute("PRAGMA table_info(local_users)")]
        assert "tokens_valid_after" in cols


class TestLogoutAfterTheHookClearedTheSession:
    """Review issue 5: logout must end a session the request hook already refused."""

    @pytest.mark.parametrize("refusal", [DirectoryState.UNKNOWN, DirectoryState.NOT_PERMITTED])
    def test_logout_during_refusal_revokes_the_row(
        self, ldap_app, clock, directory, refusal
    ) -> None:
        browser = ldap_app.test_client()
        sid = sign_in(browser, "dana")
        stolen = _cookie(browser, "session")
        assert browser.get(PROTECTED, headers=JSON).status_code == 200

        directory.state = refusal
        clock.advance(get_config_stale_window() + 100)
        resp = browser.post("/auth/logout", headers=SAME_ORIGIN)
        assert resp.status_code == 302
        assert _row(sid).revoked_reason == "logout"

        directory.state = DirectoryState.ACTIVE
        clock.advance(auth.LDAP_STATUS_CACHE_SECONDS + 1)
        assert _session_cookie_status(ldap_app, stolen) == 401


def get_config_stale_window() -> int:
    from sbom_graph_api.config import get_config

    return get_config().ldap.status_stale_seconds


class TestTokenFromAConcurrentlyRevokedSession:
    """Review issue 6: the token row is written only if its session is still open."""

    def test_store_refuses_a_revoked_minting_session(self, app) -> None:
        sid = _sid(_login(app))
        storage = get_token_storage()
        storage.revoke_login_sessions([sid], "logout")
        with pytest.raises(TokenStorageError):
            storage.store_token("alice", "t-value", "late", jti="late-jti", created_by_sid=sid)
        assert not storage.is_api_token_active("late-jti", "alice")

    def test_session_revoked_while_minting_gets_no_token(self, app) -> None:
        client = _login(app)
        sid = _sid(client)
        storage = get_token_storage()
        real_store = storage.store_token

        def revoke_then_store(*args, **kwargs):
            storage.revoke_login_sessions([sid], "logout")  # logout in another request
            return real_store(*args, **kwargs)

        with patch.object(storage, "store_token", side_effect=revoke_then_store):
            resp = client.post(
                "/auth/tokens/create", data={"token_name": "late", "expires_days": "30"}
            )
        assert b"Failed to create token" in resp.data
        with storage._get_session() as db:  # pylint: disable=protected-access
            assert db.query(StoredToken).filter_by(token_name="late").count() == 0


# ---------------------------------------------------------------------------
# Review issue 7: one directory read per user per window, and a breaker
# ---------------------------------------------------------------------------


@pytest.fixture
def role_ldap_app(tmp_path):
    """LDAP with a service bind and admin, user and VEX-author groups."""
    cfg = make_config(tmp_path)
    ldap = replace(
        cfg.ldap,
        enabled=True,
        admin_groups=["admins"],
        user_groups=["staff"],
        vex_author_groups=["vex"],
        require_group_membership=True,
        bind_dn="cn=svc,dc=test",
        bind_password=secrets.token_urlsafe(8),
    )
    with auth_app(tmp_path, config=replace(cfg, ldap=ldap)) as application:
        ldap_module.reset_ldap_service()
        auth.reset_admin_status_cache()
        yield application
        auth.reset_admin_status_cache()
        ldap_module.reset_ldap_service()


@pytest.fixture
def ldap3_mock():
    """ldap3 ``Server`` and ``Connection`` replaced; ``Connection`` counts directory connections."""
    with (
        patch.object(ldap_module, "Server") as server_cls,
        patch.object(ldap_module, "Connection") as conn_cls,
    ):
        conn_cls.return_value.entries = [_entry(["CN=staff,DC=t", "CN=admins,DC=t", "CN=vex"])]
        conn_cls.server_cls = server_cls
        yield conn_cls


def _one_request_of_checks(app, username: str) -> tuple[bool, bool, bool]:
    """What one request does for an LDAP user: status, admin and VEX author."""
    with app.test_request_context("/"):
        return (
            auth._ldap_user_permitted(username),
            auth.current_admin_status(username, None),
            auth.current_vex_author_status(username, None, None),
        )


class TestOneDirectoryReadPerUser:
    def test_status_admin_and_vex_share_one_connection_per_window(
        self, role_ldap_app, clock, ldap3_mock
    ) -> None:
        for _ in range(50):
            assert _one_request_of_checks(role_ldap_app, "dana") == (True, True, True)
        assert ldap3_mock.call_count == 1
        clock.advance(auth.LDAP_STATUS_CACHE_SECONDS + 1)
        _one_request_of_checks(role_ldap_app, "dana")
        assert ldap3_mock.call_count == 2

    def test_service_lookups_do_not_read_the_schema(self, role_ldap_app, clock, ldap3_mock) -> None:
        _one_request_of_checks(role_ldap_app, "dana")
        assert ldap3_mock.server_cls.call_args.kwargs["get_info"] == LDAP_NO_INFO

    def test_role_removal_is_seen_after_the_window(self, role_ldap_app, clock, ldap3_mock):
        assert _one_request_of_checks(role_ldap_app, "dana") == (True, True, True)
        ldap3_mock.return_value.entries = [_entry(["CN=staff"])]
        clock.advance(auth.LDAP_STATUS_CACHE_SECONDS + 1)
        assert _one_request_of_checks(role_ldap_app, "dana") == (True, False, False)

    def test_no_role_while_the_directory_is_unknown(self, role_ldap_app, clock, ldap3_mock):
        """Inside the stale window the user stays in, but holds no elevated role."""
        _one_request_of_checks(role_ldap_app, "dana")
        ldap3_mock.side_effect = ldap_module.LDAPException("down")
        clock.advance(auth.LDAP_STATUS_CACHE_SECONDS + 1)
        assert _one_request_of_checks(role_ldap_app, "dana") == (True, False, False)

    def test_session_flag_never_grants_a_role_with_a_service_bind(
        self, role_ldap_app, clock, ldap3_mock
    ) -> None:
        ldap3_mock.return_value.entries = [_entry(["CN=staff"])]
        with role_ldap_app.test_request_context("/"):
            assert not auth.current_admin_status("dana", True)
            assert not auth.current_vex_author_status("dana", True, True)


class TestDirectoryCircuitBreaker:
    def test_outage_costs_one_connection_per_worker_per_interval(
        self, role_ldap_app, clock, ldap3_mock
    ) -> None:
        ldap3_mock.side_effect = ldap_module.LDAPException("down")
        for i in range(10):
            clock.advance(0.5)
            _one_request_of_checks(role_ldap_app, f"user{i}")
        assert ldap3_mock.call_count == 1
        clock.advance(auth.LDAP_UNKNOWN_CACHE_SECONDS)
        _one_request_of_checks(role_ldap_app, "user0")
        assert ldap3_mock.call_count == 2

    def test_breaker_closes_when_the_directory_answers(
        self, role_ldap_app, clock, ldap3_mock
    ) -> None:
        ldap3_mock.side_effect = ldap_module.LDAPException("down")
        _one_request_of_checks(role_ldap_app, "dana")
        ldap3_mock.side_effect = None
        clock.advance(auth.LDAP_UNKNOWN_CACHE_SECONDS + 1)
        assert _one_request_of_checks(role_ldap_app, "dana") == (True, True, True)
        assert _one_request_of_checks(role_ldap_app, "erin") == (True, True, True)
        assert ldap3_mock.call_count == 3

    def test_users_inside_their_stale_window_stay_in_while_it_is_open(
        self, role_ldap_app, clock, ldap3_mock
    ) -> None:
        _one_request_of_checks(role_ldap_app, "dana")
        clock.advance(auth.LDAP_STATUS_CACHE_SECONDS + 1)
        ldap3_mock.side_effect = ldap_module.LDAPException("down")
        _one_request_of_checks(role_ldap_app, "erin")  # trips the breaker
        assert _one_request_of_checks(role_ldap_app, "dana")[0] is True
        assert ldap3_mock.call_count == 2

    def test_a_bad_entry_does_not_trip_the_breaker(self, role_ldap_app, clock, ldap3_mock):
        ldap3_mock.return_value.entries = [_entry(["CN=staff"]), _entry(["CN=staff"])]
        assert _one_request_of_checks(role_ldap_app, "dup")[0] is False
        ldap3_mock.return_value.entries = [_entry(["CN=staff"])]
        assert _one_request_of_checks(role_ldap_app, "dana")[0] is True
        assert ldap3_mock.call_count == 2

    def test_lookup_status_says_whether_the_directory_was_reachable(self, ldap3_mock) -> None:
        ldap3_mock.side_effect = ldap_module.LDAPException("down")
        assert LDAPService(config=_ldap_cfg()).lookup_user_status("d").unreachable
        ldap3_mock.side_effect = None
        ldap3_mock.return_value.entries = [_entry(["CN=staff"]), _entry(["CN=staff"])]
        status = LDAPService(config=_ldap_cfg()).lookup_user_status("d")
        assert status.state is DirectoryState.UNKNOWN and not status.unreachable


class TestLdapPathBenchmark:
    """Benchmark for review issue 7 (mocked ldap3; Apple M4 Max, Python 3.14).

    Before the change: one user in one 60 s window cost 3 directory
    connections (status, admin, VEX author), each re-reading the root DSE and
    schema (``get_info=ALL``); 10 users during an outage cost 30 connection
    attempts within 10 s, each waiting for its own timeouts.  After: 1
    connection per user per window with ``get_info=NONE``, and 1 attempt per
    worker per ``LDAP_UNKNOWN_CACHE_SECONDS`` during an outage.  The cached
    path (no connection: status, admin and VEX author from the per-worker
    cache, inside a request context) costs about 36 us per request before
    and after (37 us before; 35-38 us after, three runs), so the bound below
    is loose.  A real directory connection costs a TCP/TLS handshake, a bind
    and, before, the root DSE and schema reads, so the saving is in the
    connection counts, not the cached path.
    """

    def test_cached_path_upper_bound(self, role_ldap_app, clock, ldap3_mock) -> None:
        _one_request_of_checks(role_ldap_app, "dana")
        calls = 2_000
        start = time.perf_counter()
        for _ in range(calls):
            _one_request_of_checks(role_ldap_app, "dana")
        per_request = (time.perf_counter() - start) / calls
        assert ldap3_mock.call_count == 1
        assert per_request < 0.002, f"{per_request * 1e6:.0f} us per request"


# ---------------------------------------------------------------------------
# Review issue 9: logout behind TLS termination without trusted proxy headers
# ---------------------------------------------------------------------------


class TestPublicOrigin:
    def test_configured_public_origin_is_same_origin(self, tmp_path) -> None:
        cfg = replace(make_config(tmp_path), public_origin="https://sbom.example.com")
        with auth_app(tmp_path, config=cfg) as application:
            get_user_storage().create_user("alice", password=ALICE_PW, must_change_password=False)
            client = _login(application)
            resp = client.post("/auth/logout", headers={"Origin": "https://sbom.example.com"})
            assert resp.status_code == 302

    @pytest.mark.parametrize(
        "origin",
        ["http://sbom.example.com", "https://sbom.example.com.evil.test", "https://evil.test"],
    )
    def test_other_origins_are_still_refused(self, tmp_path, origin) -> None:
        cfg = replace(make_config(tmp_path), public_origin="https://sbom.example.com")
        with auth_app(tmp_path, config=cfg) as application:
            resp = application.test_client().post("/auth/logout", headers={"Origin": origin})
            assert resp.status_code == 403

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("https://sbom.example.com", "https://sbom.example.com"),
            ("https://SBOM.example.com:8443/", "https://sbom.example.com:8443"),
            ("", None),
        ],
    )
    def test_public_origin_setting(self, monkeypatch, value, expected) -> None:
        from sbom_graph_api.config import AppConfig

        monkeypatch.setenv("PUBLIC_ORIGIN", value)
        assert AppConfig.from_env().public_origin == expected

    @pytest.mark.parametrize(
        "value", ["sbom.example.com", "ftp://sbom.example.com", "https://sbom.example.com/app"]
    )
    def test_public_origin_must_be_an_origin(self, monkeypatch, value) -> None:
        from sbom_graph_api.config import AppConfig

        monkeypatch.setenv("PUBLIC_ORIGIN", value)
        with pytest.raises(ValueError):
            AppConfig.from_env()


# ---------------------------------------------------------------------------
# Review issue 10 (nits) and issue 8 (what the pages say)
# ---------------------------------------------------------------------------


class TestDirectoryCacheKey:
    @pytest.mark.parametrize(("first", "second"), [("strasse", "straße"), ("k", "\u212a")])
    def test_distinct_unicode_names_are_not_merged(
        self, ldap_app, directory, first, second
    ) -> None:
        directory.return_value.lookup_user_status.side_effect = lambda u: DirectoryStatus(
            DirectoryState.ACTIVE if u == first else DirectoryState.NOT_PERMITTED
        )
        with ldap_app.app_context():
            assert auth._ldap_user_permitted(first) is True
            assert auth._ldap_user_permitted(second) is False

    def test_ascii_case_variants_share_an_entry(self, ldap_app, directory) -> None:
        with ldap_app.app_context():
            auth._ldap_user_permitted("Dana")
            auth._ldap_user_permitted("dana")
        assert directory.return_value.lookup_user_status.call_count == 1


def test_auth_status_resolves_is_admin_per_request(app) -> None:
    client = _login(app, "root", ROOT_PW)
    assert client.get("/auth/status").get_json()["is_admin"] is True
    get_user_storage().create_user("root2", password=ROOT_PW, is_admin=True)
    assert get_user_storage().set_admin("root", False, "root2")
    assert client.get("/auth/status").get_json()["is_admin"] is False


def test_user_dn_escapes_nul_as_hex() -> None:
    dn = LDAPService(config=_ldap_cfg())._user_dn("a\x00b")
    assert dn == "uid=a\\00b,ou=users,dc=example,dc=com"
    assert "\x00" not in dn


def test_token_page_warns_that_browser_tokens_end_with_the_session(app) -> None:
    page = _login(app).get("/auth/tokens/create").get_data(as_text=True)
    assert "revoked when the browser session that created it is signed out" in page


def test_password_page_says_what_keep_can_keep(app) -> None:
    page = _login(app).get("/auth/change-password").get_data(as_text=True)
    assert "Tokens created from a session that this change signs out" in page


# ===========================================================================
# Third review (second fresh-context review of the fixes): N1-N7 and the
# surviving mutations.  Reproductions from the reviewer turned into tests.
# ===========================================================================


def _change_in_window(app, do_change, hold_seconds: float = 1.0):
    """Run ``do_change`` in a thread that pauses inside its transaction; sign in meanwhile.

    The pause sits after the change has computed its timestamps and written
    the token rows, before it commits: where a commit waiting on another
    writer's lock (up to the 5 s busy timeout) would leave it.
    """
    import sbom_graph_api.services.user_storage as user_storage_module

    real = user_storage_module._revoke_api_token_rows
    in_window = threading.Event()

    def slow(session, username):
        count = real(session, username)
        in_window.set()
        time.sleep(hold_seconds)
        return count

    result: dict[str, object] = {}
    with patch.object(user_storage_module, "_revoke_api_token_rows", slow):
        worker = threading.Thread(target=lambda: result.setdefault("ok", do_change()))
        worker.start()
        assert in_window.wait(5)
        thief = app.test_client()
        thief.post("/auth/login", data={"username": "alice", "password": ALICE_PW})
        worker.join()
    assert result["ok"]
    return thief


class TestLoginInsideTheChangeTransaction:
    """N3: a login that starts after the change stamped its time, before it committed."""

    @pytest.mark.parametrize("change", ["self_service", "admin_reset", "disable"])
    def test_login_overlapping_the_commit_does_not_survive(self, app, change) -> None:
        users = get_user_storage()
        do_change = {
            "self_service": lambda: users.change_password(
                "alice", ALICE_PW, secrets.token_urlsafe(16)
            ),
            "admin_reset": lambda: users.reset_password("alice", "root"),
            "disable": lambda: users.set_active("alice", False, "root"),
        }[change]
        thief = _change_in_window(app, do_change)
        if change == "disable":
            assert users.set_active("alice", True, "root")
        assert thief.get(PROTECTED, headers=JSON).status_code == 401

    def test_session_row_is_refused_if_the_password_changed_before_it_was_written(
        self, app
    ) -> None:
        """The check made inside the session insert's own transaction."""
        verified = get_user_storage().get_user_by_username("alice").password_hash
        assert get_user_storage().change_password("alice", ALICE_PW, secrets.token_urlsafe(16))
        with pytest.raises(TokenStorageError):
            get_token_storage().create_login_session(
                "alice", "local", timedelta(hours=1), expect_password_hash=verified
            )
        assert _rows("alice") == []

    def test_session_row_is_refused_for_a_disabled_or_missing_user(self, app) -> None:
        verified = get_user_storage().get_user_by_username("alice").password_hash
        storage = get_token_storage()
        assert get_user_storage().set_active("alice", False, "root")
        with pytest.raises(TokenStorageError):
            storage.create_login_session(
                "alice", "local", timedelta(hours=1), expect_password_hash=verified
            )
        with pytest.raises(TokenStorageError):
            storage.create_login_session(
                "nobody", "local", timedelta(hours=1), expect_password_hash=verified
            )

    def test_session_row_is_refused_when_created_before_sessions_valid_after(self, app) -> None:
        verified = get_user_storage().get_user_by_username("alice").password_hash
        long_ago = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=1)
        with pytest.raises(TokenStorageError):
            get_token_storage().create_login_session(
                "alice",
                "local",
                timedelta(hours=1),
                created_at=long_ago,
                expect_password_hash=verified,
            )

    def test_change_takes_the_write_lock_before_stamping_its_time(self, app) -> None:
        """ended_at is taken after the lock is held, so no commit can come between."""
        users = get_user_storage()
        before = datetime.now(UTC).replace(tzinfo=None)
        blocker = sqlite3.connect(users.config.path, timeout=0, check_same_thread=False)
        blocker.execute("BEGIN IMMEDIATE")
        released_at: list[datetime] = []

        def release() -> None:
            time.sleep(0.3)
            released_at.append(datetime.now(UTC).replace(tzinfo=None))
            blocker.rollback()

        t = threading.Thread(target=release)
        t.start()
        assert users.reset_password("alice", "root")
        t.join()
        blocker.close()
        stamped = users.get_user_by_username("alice").sessions_valid_after
        assert before < released_at[0] <= stamped


class TestKeptTokensFromSignedOutSessions:
    """N2: with "keep", tokens of the sessions the change signs out end in the same write."""

    def test_keep_with_failing_session_store_still_ends_those_tokens(self, app) -> None:
        thief = _login(app)
        stolen = _mint_api_token(thief, "thief")
        stolen_sid = _sid(thief)
        me = _login(app)
        with patch.object(
            get_token_storage(), "revoke_user_sessions", side_effect=TokenStorageError("x")
        ):
            resp = _change_password(me, secrets.token_urlsafe(16), keep_tokens=True)
        assert resp.status_code == 200
        assert _bearer_status(app, stolen) == 401
        assert _row(stolen_sid).revoked_reason == "password_changed"

    @pytest.mark.parametrize(
        ("action", "reason"),
        [
            (lambda users: users.reset_password("alice", "root"), "password_reset"),
            (lambda users: users.set_active("alice", False, "root"), "user_disabled"),
            (lambda users: users.delete_user("alice", "root"), "user_deleted"),
        ],
    )
    def test_session_rows_end_in_the_users_own_write(self, app, action, reason) -> None:
        sid = _sid(_login(app))
        assert action(get_user_storage())
        assert _row(sid).revoked_reason == reason


class TestBreakerTripsOnlyForAnUnreachableDirectory:
    """N1 and N4."""

    def test_one_users_unreadable_entry_does_not_refuse_others(
        self, role_ldap_app, clock, ldap3_mock
    ) -> None:
        """The reviewer's reproduction: insufficientAccessRights on one entry."""
        from ldap3.core.exceptions import LDAPInsufficientAccessRightsResult

        conn = ldap3_mock.return_value

        def search(search_base, **_kwargs):
            if "locked" in search_base:
                raise LDAPInsufficientAccessRightsResult("no read on this entry")
            conn.entries = [_entry(["CN=staff", "CN=admins"])]

        conn.search.side_effect = search
        assert _one_request_of_checks(role_ldap_app, "locked")[0] is False
        assert _one_request_of_checks(role_ldap_app, "erin")[0] is True

    @pytest.mark.parametrize(
        ("where", "error", "unreachable"),
        [
            ("connect", "LDAPSocketOpenError", True),
            ("connect", "LDAPBindError", True),
            ("connect", "LDAPInvalidCredentialsResult", True),
            ("search", "LDAPSessionTerminatedByServerError", True),
            ("search", "LDAPSocketReceiveError", True),
            ("search", "LDAPResponseTimeoutError", True),
            ("search", "LDAPBusyResult", True),
            ("search", "LDAPUnavailableResult", True),
            ("search", "LDAPInsufficientAccessRightsResult", False),
            ("search", "LDAPReferralResult", False),
            ("search", "LDAPReferralError", False),
            ("search", "LDAPSizeLimitExceededResult", False),
            ("search", "LDAPInvalidDNSyntaxResult", False),
        ],
    )
    def test_which_errors_mean_unreachable(self, ldap3_mock, where, error, unreachable) -> None:
        import ldap3.core.exceptions as ldap_errors

        exc = getattr(ldap_errors, error)("x")
        if where == "connect":
            ldap3_mock.side_effect = exc
        else:
            ldap3_mock.return_value.search.side_effect = exc
        status = LDAPService(config=_ldap_cfg()).lookup_user_status("dana")
        assert status.state is DirectoryState.UNKNOWN
        assert status.unreachable is unreachable

    def test_probe_answering_for_one_bad_entry_closes_the_breaker(
        self, role_ldap_app, clock, ldap3_mock
    ) -> None:
        """N4: any answer that reached the directory closes it."""
        from ldap3.core.exceptions import LDAPInsufficientAccessRightsResult

        ldap3_mock.side_effect = ldap_module.LDAPException("down")
        _one_request_of_checks(role_ldap_app, "dana")  # trips the breaker
        ldap3_mock.side_effect = None
        ldap3_mock.return_value.search.side_effect = LDAPInsufficientAccessRightsResult("x")
        clock.advance(auth.LDAP_UNKNOWN_CACHE_SECONDS + 1)
        _one_request_of_checks(role_ldap_app, "locked")  # the probe
        assert auth._directory_breaker["open_until"] is None
        ldap3_mock.return_value.search.side_effect = None
        calls = ldap3_mock.call_count
        assert _one_request_of_checks(role_ldap_app, "erin")[0] is True
        assert ldap3_mock.call_count == calls + 1


class TestTokenStoreMustShareTheUserStoreFile:
    """N7: the same-write revocation needs both stores in one SQLite file."""

    def test_app_refuses_to_start_with_separate_files(self, tmp_path) -> None:
        from sbom_graph_api.config import DatabaseConfig
        from sbom_graph_api.services import user_storage as user_storage_module

        other = user_storage_module.UserStorageService(
            DatabaseConfig(path=str(tmp_path / "users.db"), encryption_key="e")
        )
        with (
            patch("sbom_graph_api.app.get_user_storage", return_value=other),
            pytest.raises(RuntimeError, match="same database file"),
            auth_app(tmp_path),
        ):
            pass

    def test_same_file_through_a_different_spelling_is_accepted(self, tmp_path) -> None:
        from sbom_graph_api.config import DatabaseConfig
        from sbom_graph_api.services import user_storage as user_storage_module

        other = user_storage_module.UserStorageService(
            DatabaseConfig(path=str(tmp_path / "." / "tok.db"), encryption_key="e")
        )
        with (
            patch("sbom_graph_api.app.get_user_storage", return_value=other) as checked,
            auth_app(tmp_path),
        ):
            assert checked.called


class TestEachMechanismAloneSuffices:
    """T1: the mutations M12, M16 and M17 survived; each mechanism is tested alone."""

    def test_token_minted_while_a_change_commits_is_refused_by_the_column(self, app) -> None:
        """M12: the self-service change's tokens_valid_after, with the rows left alone."""
        client = _login(app)

        def change_then_no_session() -> None:
            assert get_user_storage().change_password("alice", ALICE_PW, secrets.token_urlsafe(16))
            return None

        with patch.object(auth, "_current_sid", side_effect=change_then_no_session):
            client.post("/auth/tokens/create", data={"token_name": "racing", "expires_days": "30"})
        storage = get_token_storage()
        with storage._get_session() as db:  # pylint: disable=protected-access
            jti = db.query(StoredToken).filter_by(token_name="racing").one().jti
        assert storage.is_api_token_active(jti, "alice")  # the row alone says valid
        with app.test_request_context("/"):
            assert auth._api_token_is_revoked({"sub": "alice", "jti": jti})

    def test_disable_marks_the_token_rows_revoked(self, app) -> None:
        """M16: the row revocation, read without the column."""
        _unlinked_api_token(app)
        assert get_user_storage().set_active("alice", False, "root")
        assert _token_rows_revoked("alice") == [True]

    def test_disable_sets_tokens_valid_after(self, app) -> None:
        """M17: the column, with the rows un-revoked by hand and the user re-enabled."""
        token = _unlinked_api_token(app)
        assert get_user_storage().set_active("alice", False, "root")
        with get_token_storage()._get_session() as db:  # pylint: disable=protected-access
            db.query(StoredToken).update({"is_revoked": False})
            db.commit()
        assert get_user_storage().set_active("alice", True, "root")
        assert _bearer_status(app, token) == 401


def test_disable_sets_sessions_valid_after_alone(app) -> None:
    """Mutation M18: the column refuses old sessions with the rows un-revoked and re-enabled."""
    creds = _copied_credentials(app, _login(app), "alice")
    assert get_user_storage().set_active("alice", False, "root")
    with get_token_storage()._get_session() as db:  # pylint: disable=protected-access
        db.query(LoginSession).update({"revoked_at": None, "revoked_reason": None})
        db.commit()
    assert get_user_storage().set_active("alice", True, "root")
    _assert_all_rejected(app, creds)


def test_disable_button_warns_that_api_tokens_end_for_good(app) -> None:
    """N6: the admin is told before disabling."""
    page = _login(app, "root", ROOT_PW).get("/auth/admin/users").get_data(as_text=True)
    assert "permanently ends all of their API tokens" in page


# ===========================================================================
# Fourth review (S7 round 4): LDAP gaps H1, M1, M2, L1, L2, L3.  These tests
# use ldap3's own MOCK_SYNC strategy as the directory, so entries behave as
# real ldap3 entries (absent attributes, BASE reads, filters, binds).
# ===========================================================================

DIT_SVC_DN = "cn=svc,dc=t"
DIT_SVC_PW = secrets.token_urlsafe(12)
DIT_USER_PW = secrets.token_urlsafe(12)


def _dit_dn(username: str) -> str:
    return f"uid={username},ou=users,dc=t"


class _MockDirectory:
    """A directory for ``ldap_service.Connection``: every connection gets these entries."""

    def __init__(self) -> None:
        self.entries: dict[str, dict] = {
            DIT_SVC_DN: {"objectClass": ["person"], "userPassword": DIT_SVC_PW}
        }
        self.connections = 0
        self.down = False
        self.searches: list[dict] = []
        # Bind names that are not DNs (a UPN), mapped to the entry they name.
        self.aliases: dict[str, str] = {}

    def add(self, username: str, groups=("staff",), dn: str | None = None, **attrs) -> str:
        dn = dn or _dit_dn(username)
        entry = {
            "objectClass": ["person"],
            "uid": username,
            "userPassword": DIT_USER_PW,
            "memberOf": [f"CN={g},OU=groups,DC=t" for g in groups],
            "entryUUID": attrs.pop("entryUUID", f"uuid-{username}-{secrets.token_hex(4)}"),
        }
        entry.update(attrs)
        self.entries[dn] = {k: v for k, v in entry.items() if v is not None}
        return dn

    def remove(self, username: str) -> None:
        self.entries.pop(_dit_dn(username), None)

    def connection(self, _server, user=None, password=None, auto_bind=False, **kwargs):
        self.connections += 1
        if self.down:
            raise LDAPSocketOpenError("directory down")
        conn = ldap3.Connection(
            ldap3.Server("mock", get_info=ldap3.NONE),
            user=self.aliases.get(user, user),
            password=password,
            client_strategy=ldap3.MOCK_SYNC,
            raise_exceptions=kwargs.get("raise_exceptions", False),
        )
        for dn, attrs in self.entries.items():
            conn.strategy.add_entry(dn, attrs)
        real_search = conn.search

        def search(*args, **search_kwargs):
            self.searches.append(search_kwargs)
            return real_search(*args, **search_kwargs)

        conn.search = search
        if auto_bind and not conn.bind():
            raise ldap_module.LDAPException("bind failed")
        return conn


def _dit_ldap(**overrides) -> LDAPConfig:
    base = LDAPConfig(
        enabled=True,
        server="mock",
        port=389,
        use_ssl=True,
        base_dn="dc=t",
        user_dn_template="uid={username},ou=users,dc=t",
        bind_dn=DIT_SVC_DN,
        bind_password=DIT_SVC_PW,
        search_filter="(uid={username})",
        group_search_base=None,
        required_group=None,
        allowed_groups=[],
        admin_groups=["admins"],
        user_groups=["staff"],
        require_group_membership=True,
    )
    return replace(base, **overrides)


@pytest.fixture
def mock_dir():
    directory = _MockDirectory()
    with (
        patch.object(ldap_module, "Connection", side_effect=directory.connection),
        patch.object(ldap_module, "Server"),
    ):
        yield directory


@pytest.fixture
def dit_app(tmp_path, request, mock_dir):
    overrides = getattr(request, "param", {})
    cfg = make_config(tmp_path)
    with auth_app(tmp_path, config=replace(cfg, ldap=_dit_ldap(**overrides))) as application:
        ldap_module.reset_ldap_service()
        auth.reset_admin_status_cache()
        yield application
        auth.reset_admin_status_cache()
        ldap_module.reset_ldap_service()


def _dit_login(app, username: str = "dana"):
    client = app.test_client()
    resp = client.post("/auth/login", data={"username": username, "password": DIT_USER_PW})
    return client, resp


class TestDisabledDirectoryAccounts:
    """H1: an account disabled but not deleted must not be ACTIVE."""

    @pytest.mark.parametrize(
        ("attrs", "state"),
        [
            ({}, DirectoryState.ACTIVE),
            ({"userAccountControl": "512"}, DirectoryState.ACTIVE),
            ({"userAccountControl": "514"}, DirectoryState.NOT_PERMITTED),
            ({"userAccountControl": "66050"}, DirectoryState.NOT_PERMITTED),
            ({"nsAccountLock": "TRUE"}, DirectoryState.NOT_PERMITTED),
            ({"nsAccountLock": "true"}, DirectoryState.NOT_PERMITTED),
            ({"nsAccountLock": "FALSE"}, DirectoryState.ACTIVE),
            ({"pwdAccountLockedTime": "000001010000Z"}, DirectoryState.NOT_PERMITTED),
            ({"pwdAccountLockedTime": "20261230120000Z"}, DirectoryState.NOT_PERMITTED),
        ],
    )
    def test_disable_markers(self, mock_dir, attrs, state) -> None:
        mock_dir.add("dana", **attrs)
        assert LDAPService(config=_dit_ldap()).lookup_user_status("dana").state is state

    def test_reviewers_disabled_ad_account(self, mock_dir) -> None:
        """The reviewer's reproduction (userAccountControl 514, still in its groups)."""
        mock_dir.add("dana", userAccountControl="514")
        status = LDAPService(config=_dit_ldap()).lookup_user_status("dana")
        assert status.state is DirectoryState.NOT_PERMITTED
        wanted = {a.lower() for a in mock_dir.searches[-1]["attributes"]}
        assert {"useraccountcontrol", "nsaccountlock", "pwdaccountlockedtime"} <= wanted

    def test_markers_are_read_in_the_one_base_read(self, mock_dir) -> None:
        mock_dir.add("dana")
        LDAPService(config=_dit_ldap()).lookup_user_status("dana")
        assert len(mock_dir.searches) == 1
        assert mock_dir.searches[0]["search_scope"] == ldap_module.BASE

    @pytest.mark.parametrize(
        ("attrs", "state"),
        [
            ({"employeeType": "active"}, DirectoryState.ACTIVE),
            ({"employeeType": "leaver"}, DirectoryState.NOT_PERMITTED),
            ({}, DirectoryState.NOT_PERMITTED),
        ],
    )
    def test_active_filter_must_match(self, mock_dir, attrs, state) -> None:
        mock_dir.add("dana", **attrs)
        cfg = _dit_ldap(active_filter="(employeeType=active)")
        assert LDAPService(config=cfg).lookup_user_status("dana").state is state

    def test_disabled_account_is_signed_out(self, dit_app, mock_dir, clock) -> None:
        mock_dir.add("dana")
        client, resp = _dit_login(dit_app)
        assert resp.status_code == 302
        assert client.get(PROTECTED, headers=JSON).status_code == 200
        mock_dir.entries[_dit_dn("dana")]["userAccountControl"] = "514"
        clock.advance(auth.LDAP_STATUS_CACHE_SECONDS + 1)
        assert client.get(PROTECTED, headers=JSON).status_code == 401

    @pytest.mark.parametrize(
        "attrs", [{"userAccountControl": "514"}, {"nsAccountLock": "TRUE"}, {"employeeType": "x"}]
    )
    @pytest.mark.parametrize("dit_app", [{"active_filter": "(employeeType=active)"}], indirect=True)
    def test_disabled_account_cannot_sign_in(self, dit_app, mock_dir, attrs) -> None:
        """Login reads the same entry and markers as every request, so it refuses too."""
        mock_dir.add("dana", **{"employeeType": "active", **attrs})
        client, resp = _dit_login(dit_app)
        assert resp.status_code != 302
        assert client.get(PROTECTED, headers=JSON).status_code == 401
        assert not _rows("dana")

    @pytest.mark.parametrize("value", ["(a=b", "x=y", "((a=b))"])
    def test_bad_active_filter_refuses_start_up(self, tmp_path, mock_dir, value) -> None:
        cfg = replace(make_config(tmp_path), ldap=_dit_ldap(active_filter=value))
        with (
            pytest.raises(RuntimeError, match="LDAP_ACTIVE_FILTER"),
            auth_app(tmp_path, config=cfg),
        ):
            pass

    def test_active_filter_is_read_from_the_environment(self, monkeypatch) -> None:
        monkeypatch.setenv("LDAP_ACTIVE_FILTER", "(employeeType=active)")
        assert LDAPConfig.from_env().active_filter == "(employeeType=active)"
        monkeypatch.setenv("LDAP_ACTIVE_FILTER", "")
        assert LDAPConfig.from_env().active_filter is None


class TestDirectoryIdentity:
    """M1: a credential belongs to one directory entry, not to a username."""

    def test_login_records_the_entry_identifier_and_dn(self, dit_app, mock_dir) -> None:
        mock_dir.add("dana", entryUUID="uuid-dana-1")
        client, resp = _dit_login(dit_app)
        assert resp.status_code == 302
        row = _row(_sid(client))
        assert row.directory_id == "entryUUID:uuid-dana-1"
        assert row.directory_dn == _dit_dn("dana")

    def test_reused_username_revives_neither_session_nor_token(
        self, dit_app, mock_dir, clock
    ) -> None:
        """The reviewer's reproduction: the leaver is removed, the uid re-created."""
        mock_dir.add("dana")
        client, _ = _dit_login(dit_app)
        token = _mint_api_token(client)
        stolen = _cookie(client, "session")
        assert _bearer_status(dit_app, token) == 200
        mock_dir.remove("dana")
        clock.advance(auth.LDAP_STATUS_CACHE_SECONDS + 1)
        assert _bearer_status(dit_app, token) == 401
        mock_dir.add("dana")  # a new person, a new entryUUID
        clock.advance(auth.LDAP_STATUS_CACHE_SECONDS + 1)
        assert _bearer_status(dit_app, token) == 401
        assert _session_cookie_status(dit_app, stolen) == 401

    def test_token_minted_under_ldap_records_the_identity(self, dit_app, mock_dir) -> None:
        mock_dir.add("dana", entryUUID="uuid-dana-1")
        client, _ = _dit_login(dit_app)
        _mint_api_token(client)
        with get_token_storage()._get_session() as db:  # pylint: disable=protected-access
            row = db.query(StoredToken).one()
        assert row.directory_id == "entryUUID:uuid-dana-1"
        assert row.directory_dn == _dit_dn("dana")

    def test_object_guid_or_dn_when_there_is_no_entry_uuid(self, mock_dir) -> None:
        mock_dir.add("ad", entryUUID=None, objectGUID=b"\x01\x02\xab")
        mock_dir.add("plain", entryUUID=None)
        service = LDAPService(config=_dit_ldap())
        assert service.lookup_user_status("ad").entry_id == "objectGUID:0102ab"
        assert service.lookup_user_status("plain").entry_id == f"dn:{_dit_dn('plain')}"

    # Requirement change (maintainer decision, Brett Crawley, 2026-12-30, S7
    # residual 3): LDAP API tokens from before identities were recorded are
    # no longer bound to the entry on their first ACTIVE answer; every one is
    # refused, and must be re-created after the upgrade.  This test used to
    # be test_legacy_token_is_bound_on_its_first_active_answer.
    @pytest.mark.parametrize(
        "dit_app", [{}, {"bind_dn": None, "bind_password": None}], indirect=True
    )
    def test_legacy_token_is_refused(self, dit_app, mock_dir, caplog) -> None:
        """With or without a service bind, a token without a directory_id is refused."""
        mock_dir.add("dana", entryUUID="uuid-old")
        token = _ldap_api_token(dit_app, "dana")
        with caplog.at_level(logging.INFO):
            assert _bearer_status(dit_app, token) == 401
        with get_token_storage()._get_session() as db:  # pylint: disable=protected-access
            assert db.query(StoredToken).one().directory_id is None
        assert "uuid-old" not in caplog.text
        assert "before directory identities were recorded" in caplog.text

    @pytest.mark.parametrize("dit_app", [{"bind_dn": None, "bind_password": None}], indirect=True)
    def test_token_minted_without_a_service_bind_keeps_working(self, dit_app, mock_dir) -> None:
        """A token minted after the upgrade carries the identity, so it is accepted."""
        mock_dir.add("dana")
        client, resp = _dit_login(dit_app)
        assert resp.status_code == 302
        token = _mint_api_token(client)
        assert _row(_sid(client)).directory_id == f"dn:{_dit_dn('dana')}"
        assert _bearer_status(dit_app, token) == 200

    def test_nothing_is_written_on_unknown(self, dit_app, mock_dir) -> None:
        mock_dir.add("dana")
        token = _ldap_api_token(dit_app, "dana")
        mock_dir.down = True
        assert _bearer_status(dit_app, token) == 401
        with get_token_storage()._get_session() as db:  # pylint: disable=protected-access
            assert db.query(StoredToken).one().directory_id is None

    def test_nothing_is_written_from_a_stale_answer(self, dit_app, mock_dir, clock) -> None:
        """A legacy token is bound only on a fresh ACTIVE read, not on the stale reuse of one."""
        mock_dir.add("dana")
        token = _ldap_api_token(dit_app, "dana")
        with dit_app.test_request_context("/"):
            assert auth._ldap_user_permitted("dana")  # a fresh ACTIVE, then cached
        mock_dir.down = True
        clock.advance(auth.LDAP_STATUS_CACHE_SECONDS + 1)  # inside the stale window
        assert _bearer_status(dit_app, token) == 401
        with get_token_storage()._get_session() as db:  # pylint: disable=protected-access
            assert db.query(StoredToken).one().directory_id is None

    def test_session_without_an_identifier_is_refused(self, dit_app, mock_dir, clock) -> None:
        """A session recorded before identities were kept: signed in again once."""
        mock_dir.add("dana")
        client, _ = _dit_login(dit_app)
        assert client.get(PROTECTED, headers=JSON).status_code == 200
        with sqlite3.connect(get_token_storage().config.path) as conn:
            conn.execute("UPDATE login_sessions SET directory_id = NULL, directory_dn = NULL")
        clock.advance(auth.LDAP_STATUS_CACHE_SECONDS + 1)
        assert client.get(PROTECTED, headers=JSON).status_code == 401

    def test_migration_adds_the_identity_columns(self, app, tmp_path) -> None:
        _login(app)
        path = tmp_path / "tok.db"
        reset_token_storage()
        with sqlite3.connect(path) as conn:
            for table in ("tokens", "login_sessions"):
                conn.execute(f"ALTER TABLE {table} DROP COLUMN directory_id")  # nosec B608
                conn.execute(f"ALTER TABLE {table} DROP COLUMN directory_dn")  # nosec B608
        reset_token_storage()
        get_token_storage().create_login_session("x", "ldap", timedelta(hours=1))
        with sqlite3.connect(path) as conn:
            for table in ("tokens", "login_sessions"):
                cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}  # nosec B608
                assert {"directory_id", "directory_dn"} <= cols


def _ldap_api_token(app, username: str) -> str:
    """An LDAP API token from before identities were recorded (no directory_id)."""
    jti = secrets.token_urlsafe(12)
    with app.app_context():
        token = create_access_token(
            identity=username,
            expires_delta=timedelta(days=30),
            additional_claims={"type": "api_token", "jti": jti, "scopes": ["read"]},
        )
    get_token_storage().store_token(username, token, f"t-{jti}", jti=jti, scopes=["read"])
    return token


class TestNonDnUserTemplate:
    """L2: a UPN or DOMAIN\\user template works through the DN recorded at login."""

    @pytest.mark.parametrize("dit_app", [{"user_dn_template": "{username}@t"}], indirect=True)
    def test_requests_read_the_recorded_dn(self, dit_app, mock_dir) -> None:
        dn = mock_dir.add("dana")
        # MOCK_SYNC binds by DN; the directory resolves the UPN, as AD does.
        mock_dir.aliases["dana@t"] = dn
        client, resp = _dit_login(dit_app)
        assert resp.status_code == 302
        assert _row(_sid(client)).directory_dn == dn
        mock_dir.searches.clear()
        assert client.get(PROTECTED, headers=JSON).status_code == 200
        assert mock_dir.searches[-1]["search_base"] == dn

    @pytest.mark.parametrize("template", ["{username}@example.com", "EXAMPLE\\{username}"])
    def test_start_up_refuses_a_non_dn_template_without_a_search(
        self, tmp_path, mock_dir, template
    ) -> None:
        ldap_cfg = _dit_ldap(user_dn_template=template, search_filter="")
        cfg = replace(make_config(tmp_path), ldap=ldap_cfg)
        with (
            pytest.raises(RuntimeError, match="LDAP_USER_DN_TEMPLATE"),
            auth_app(tmp_path, config=cfg),
        ):
            pass


class TestNoBindTokensEndWithTheSession:
    """M2: without a service bind an API token cannot outlive its minting session."""

    @pytest.mark.parametrize("ldap_app", [False], indirect=True)
    def test_token_expiry_is_capped_at_the_session(self, ldap_app) -> None:
        client = _ldap_login(ldap_app)
        token = _mint_api_token(client)
        session_end = _row(_sid(client)).expires_at
        with get_token_storage()._get_session() as db:  # pylint: disable=protected-access
            stored = db.query(StoredToken).one().expires_at
        assert stored <= session_end
        exp = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])["exp"]
        assert datetime.fromtimestamp(exp, UTC).replace(tzinfo=None) <= session_end

    @pytest.mark.parametrize("ldap_app", [False], indirect=True)
    def test_form_shows_the_cap(self, ldap_app) -> None:
        page = _ldap_login(ldap_app).get("/auth/tokens/create").get_data(as_text=True)
        assert "expires when your sign-in session ends" in page

    @pytest.mark.parametrize("ldap_app", [True], indirect=True)
    def test_with_a_service_bind_there_is_no_cap(self, ldap_app, directory) -> None:
        client = _ldap_login(ldap_app)
        _mint_api_token(client)
        with get_token_storage()._get_session() as db:  # pylint: disable=protected-access
            stored = db.query(StoredToken).one().expires_at
        assert stored > _row(_sid(client)).expires_at

    def test_start_up_warning_covers_api_tokens(self, tmp_path, caplog) -> None:
        cfg = make_config(tmp_path)
        cfg = replace(cfg, ldap=replace(cfg.ldap, enabled=True))
        with caplog.at_level(logging.WARNING), auth_app(tmp_path, config=cfg):
            pass
        text = " ".join(r.getMessage() for r in caplog.records)
        assert "API tokens minted from a session expire with it" in text


def test_ldap_login_logs_no_personal_data(mock_dir, caplog) -> None:
    """L1: email, display name and group names stay out of every log level."""
    mock_dir.add(
        "dana",
        groups=("staff", "secret-project-x"),
        mail="dana.private@example.com",
        displayName="Dana Private-Name",
    )
    with caplog.at_level(logging.DEBUG):
        user = LDAPService(config=_dit_ldap()).authenticate("dana", DIT_USER_PW)
    assert user is not None and user.email == "dana.private@example.com"
    for secret in ("dana.private@example.com", "Dana Private-Name", "secret-project-x"):
        assert secret not in caplog.text


def test_stale_success_does_not_close_a_newer_breaker(role_ldap_app, clock) -> None:
    """L3: a lookup that started before the breaker opened cannot close it."""
    calls: list[str] = []

    def lookup(username, entry_dn=None):
        calls.append(username)
        if username == "slow":
            # While this lookup is in flight another thread finds the
            # directory unreachable and opens the breaker.
            auth._ask_directory("other")
            return DirectoryStatus(DirectoryState.ACTIVE, ("staff",), entry_id="x")
        return DirectoryStatus(DirectoryState.UNKNOWN, unreachable=True)

    with patch.object(auth, "get_ldap_service") as svc:
        svc.return_value.lookup_user_status.side_effect = lookup
        auth._ask_directory("slow")
    assert auth._directory_breaker["open_until"] is not None
