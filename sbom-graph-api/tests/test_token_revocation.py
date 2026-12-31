"""API tokens are checked against the token store on every request (S1).

A signature-valid API token must be rejected once it is revoked, deleted,
past its stored expiry, never recorded, or owned by a disabled or deleted
local user.  Every new token expires, after at most MAX_EXPIRES_DAYS.
"""

import sqlite3
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from flask_jwt_extended import create_access_token

from sbom_graph_api.config import DatabaseConfig
from sbom_graph_api.services.token_storage import (
    LEGACY_NO_EXPIRY_GRACE_DAYS,
    StoredToken,
    TokenStorageService,
    get_token_storage,
)
from sbom_graph_api.services.user_storage import get_user_storage
from sbom_graph_api.utils.validation import DEFAULT_EXPIRES_DAYS, MAX_EXPIRES_DAYS
from tests._auth_app import JWT_SECRET, auth_app, sign_in

PROTECTED = "/auth/tokens?format=json"
JSON = {"Accept": "application/json"}


@pytest.fixture
def app(tmp_path):
    with auth_app(tmp_path) as application:
        users = get_user_storage()
        users.create_user("alice", password="Alice-pass-123!", must_change_password=False)
        users.create_user("admin", password="Admin-pass-123!", is_admin=True)
        yield application


def _mint(app, username: str = "alice", expires_days: str | None = "30") -> tuple[int, str]:
    """Create an API token through the real route; return (id, token)."""
    client = app.test_client()
    sign_in(client, username)
    data = {"token_name": f"ci-{username}-{expires_days}"}
    if expires_days is not None:
        data["expires_days"] = expires_days
    resp = client.post("/auth/tokens/create", data=data)
    assert resp.status_code == 200
    listed = client.get(PROTECTED).get_json()["tokens"]
    token_id = next(t["id"] for t in listed if t["token_name"] == data["token_name"])
    token = client.get(f"/auth/tokens/{token_id}").get_json()["token"]
    return token_id, token


def _call(app, token: str) -> int:
    """Call an auth-protected route with only the bearer token."""
    resp = app.test_client().get(PROTECTED, headers={"Authorization": f"Bearer {token}", **JSON})
    return resp.status_code


class TestRevocationIsEnforced:
    def test_fresh_token_is_accepted(self, app) -> None:
        _, token = _mint(app)
        assert _call(app, token) == 200

    def test_revoked_token_is_rejected(self, app) -> None:
        token_id, token = _mint(app)
        assert get_token_storage().revoke_token(token_id, "alice")
        assert _call(app, token) == 401

    def test_deleted_token_is_rejected(self, app) -> None:
        token_id, token = _mint(app)
        assert get_token_storage().delete_token(token_id, "alice")
        assert _call(app, token) == 401

    def test_token_past_stored_expiry_is_rejected(self, app) -> None:
        token_id, token = _mint(app)
        storage = get_token_storage()
        with storage._get_session() as session:  # pylint: disable=protected-access
            row = session.get(StoredToken, token_id)
            row.expires_at = datetime.now(UTC).replace(tzinfo=None) - timedelta(minutes=1)
            session.commit()
        assert _call(app, token) == 401

    def test_unrecorded_api_token_is_rejected(self, app) -> None:
        """A correctly signed api_token that the store never saw is refused."""
        with app.app_context():
            forged = create_access_token(
                identity="alice",
                additional_claims={"type": "api_token", "jti": "not-in-store"},
            )
        assert _call(app, forged) == 401

    def test_token_presented_under_another_identity_is_rejected(self, app) -> None:
        """A stored jti only counts for the user it was issued to."""
        _, token = _mint(app)
        jti = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])["jti"]
        with app.app_context():
            other = create_access_token(
                identity="admin", additional_claims={"type": "api_token", "jti": jti}
            )
        assert _call(app, other) == 401

    def test_disabled_user_token_is_rejected(self, app) -> None:
        _, token = _mint(app)
        assert get_user_storage().set_active("alice", False, "admin")
        assert _call(app, token) == 401

    def test_deleted_user_token_is_rejected(self, app) -> None:
        _, token = _mint(app)
        assert get_user_storage().delete_user("alice", "admin")
        assert _call(app, token) == 401

    def test_session_jwt_needs_an_active_login_session(self, app) -> None:
        """Login JWTs are checked against their login session (S7).

        Requirement change (threat model S7, design §8 test 8): this test was
        ``test_session_jwt_is_not_looked_up`` and expected a session JWT
        without a ``sid`` to be accepted unchecked.  Now such a JWT is
        refused, and one whose ``sid`` names alice's active login session is
        accepted.
        """
        with app.app_context():
            no_sid = create_access_token(identity="alice")
        assert _call(app, no_sid) == 401
        sid = get_token_storage().create_login_session("alice", "local", timedelta(hours=1))
        with app.app_context():
            with_sid = create_access_token(identity="alice", additional_claims={"sid": sid})
        assert _call(app, with_sid) == 200

    def test_store_failure_fails_closed(self, app, monkeypatch) -> None:
        _, token = _mint(app)

        def boom(*_args, **_kwargs):
            raise RuntimeError("database unavailable")

        monkeypatch.setattr(get_token_storage(), "_get_session", boom)
        assert _call(app, token) == 401


class TestEveryTokenExpires:
    def _claims(self, token: str) -> dict:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])

    def test_blank_expiry_gets_the_default(self, app) -> None:
        token_id, token = _mint(app, expires_days=None)
        claims = self._claims(token)
        lifetime = claims["exp"] - claims["iat"]
        assert lifetime == DEFAULT_EXPIRES_DAYS * 86400
        stored = get_token_storage().list_tokens("alice")
        row = next(t for t in stored if t["id"] == token_id)
        assert row["expires_at"] is not None

    def test_over_the_cap_is_refused(self, app) -> None:
        client = app.test_client()
        sign_in(client, "alice")
        resp = client.post(
            "/auth/tokens/create",
            data={"token_name": "too-long", "expires_days": str(MAX_EXPIRES_DAYS + 1)},
        )
        assert b"Expiration must be between 1 and" in resp.data
        assert get_token_storage().list_tokens("alice") == []

    def test_token_carries_the_recorded_jti(self, app) -> None:
        token_id, token = _mint(app)
        jti = self._claims(token)["jti"]
        with get_token_storage()._get_session() as session:  # pylint: disable=protected-access
            assert session.get(StoredToken, token_id).jti == jti


class TestLegacyMigration:
    """Databases written before the jti column existed are upgraded in place."""

    def _legacy_db(self, path, rows: list[tuple]) -> None:
        conn = sqlite3.connect(path)
        conn.execute(
            """CREATE TABLE tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT, username VARCHAR(255),
                token_name VARCHAR(255), token_hash VARCHAR(64) UNIQUE,
                encrypted_token TEXT, created_at DATETIME, expires_at DATETIME,
                last_used_at DATETIME, is_revoked BOOLEAN, description TEXT)"""
        )
        conn.executemany(
            "INSERT INTO tokens (username, token_name, token_hash, encrypted_token,"
            " created_at, expires_at, is_revoked) VALUES (?,?,?,?,?,?,?)",
            rows,
        )
        conn.commit()
        conn.close()

    def test_backfills_jti_and_bounds_no_expiry_tokens(self, app, tmp_path) -> None:
        with app.app_context():
            good = create_access_token(
                identity="alice",
                expires_delta=False,
                additional_claims={"type": "api_token"},
            )
        bad = jwt.encode({"sub": "alice", "jti": "x"}, "some-other-key", algorithm="HS256")
        cfg = DatabaseConfig(path=str(tmp_path / "legacy.db"), encryption_key="enc")
        helper = TokenStorageService(config=cfg)
        now = datetime.now(UTC).replace(tzinfo=None).isoformat(" ")
        rows = [
            ("alice", n, helper._hash_token(t), helper._encrypt_token(t), now, None, 0)  # pylint: disable=protected-access
            for n, t in (("old-ci", good), ("unverifiable", bad))
        ]
        self._legacy_db(cfg.path, rows)

        with app.app_context():
            migrated = TokenStorageService(config=cfg)
            good_jti = jwt.decode(
                good, JWT_SECRET, algorithms=["HS256"], options={"verify_exp": False}
            )["jti"]
            assert migrated.is_api_token_active(good_jti, "alice")
            assert not migrated.is_api_token_active("x", "alice")
            listed = {t["token_name"]: t for t in migrated.list_tokens("alice")}
        expires = datetime.fromisoformat(listed["old-ci"]["expires_at"])
        expected = datetime.now(UTC).replace(tzinfo=None) + timedelta(
            days=LEGACY_NO_EXPIRY_GRACE_DAYS
        )
        assert abs((expires - expected).total_seconds()) < 120

    def test_migration_is_idempotent(self, app, tmp_path) -> None:
        cfg = DatabaseConfig(path=str(tmp_path / "again.db"), encryption_key="enc")
        self._legacy_db(cfg.path, [])
        with app.app_context():
            TokenStorageService(config=cfg)._get_session().close()  # pylint: disable=protected-access
            TokenStorageService(config=cfg)._get_session().close()  # pylint: disable=protected-access
        conn = sqlite3.connect(cfg.path)
        cols = [r[1] for r in conn.execute("PRAGMA table_info(tokens)")]
        idx = [r[1] for r in conn.execute("PRAGMA index_list(tokens)")]
        conn.close()
        assert cols.count("jti") == 1
        assert "ix_tokens_jti" in idx
