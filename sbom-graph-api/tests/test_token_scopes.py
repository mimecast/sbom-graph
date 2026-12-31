"""API tokens carry scopes, enforced from the token store (threat model IA1).

A token may only make requests its stored scopes allow, and only while its
owner still holds the right behind the scope.  Session users are not
affected.  Legacy tokens (no stored scopes) get read and ingest.
"""

import logging
import secrets
import sqlite3
from unittest.mock import MagicMock, patch

import jwt
import pytest
from flask_jwt_extended import create_access_token

from sbom_graph_api.config import DatabaseConfig
from sbom_graph_api.services.token_storage import TokenStorageService, get_token_storage
from sbom_graph_api.services.user_storage import UserStorageService, get_user_storage
from sbom_graph_api.utils import token_scopes
from sbom_graph_api.utils.token_scopes import (
    LEGACY_SCOPES,
    NON_SAFE_ENDPOINT_SCOPES,
    SAFE_METHODS,
    is_endpoint_mapped,
    parse_scopes,
    required_scope,
    serialise_scopes,
)
from tests._auth_app import JWT_SECRET, auth_app, sign_in

JSON = {"Accept": "application/json"}
AID = "550e8400-e29b-41d4-a716-446655440000"


@pytest.fixture
def app(tmp_path):
    with auth_app(tmp_path) as application:
        users = get_user_storage()
        users.create_user("alice", password=secrets.token_urlsafe(16), must_change_password=False)
        users.create_user("vexy", password=secrets.token_urlsafe(16), is_vex_author=True)
        users.create_user("root", password=secrets.token_urlsafe(16), is_admin=True)
        yield application


def _create(app, username: str, scopes: list[str] | None, name: str | None = None):
    """POST the token form as a signed-in user; return the response."""
    client = app.test_client()
    sign_in(client, username, is_admin=username == "root")
    data: dict = {"token_name": name or f"t-{username}-{secrets.token_hex(4)}"}
    if scopes is not None:
        data["scopes"] = scopes
    return client, data["token_name"], client.post("/auth/tokens/create", data=data)


def _mint(app, username: str, scopes: list[str] | None = None) -> tuple[int, str, list[str]]:
    """Create a token through the real route; return (id, token, listed scopes)."""
    client, name, resp = _create(app, username, scopes)
    assert resp.status_code == 200
    listed = client.get("/auth/tokens?format=json").get_json()["tokens"]
    row = next(t for t in listed if t["token_name"] == name)
    token = client.get(f"/auth/tokens/{row['id']}").get_json()["token"]
    return row["id"], token, row["scopes"]


def _bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}", **JSON}


def _not_blocked(status: int) -> bool:
    """The request got past authentication and authorisation."""
    return status not in (401, 403)


# --------------------------------------------------------------------------
# The map
# --------------------------------------------------------------------------


def test_every_non_safe_route_is_mapped(app) -> None:
    """A new POST/PUT/PATCH/DELETE route must get a scope (or be refused)."""
    unmapped = [
        (rule.endpoint, method)
        for rule in app.url_map.iter_rules()
        for method in (rule.methods or set()) - SAFE_METHODS
        if not is_endpoint_mapped(rule.endpoint, method)
    ]
    assert unmapped == []


def test_map_has_no_stale_entries(app) -> None:
    assert set(NON_SAFE_ENDPOINT_SCOPES) <= set(app.view_functions)


def test_unmapped_non_safe_request_is_refused() -> None:
    assert required_scope("api_v1.some_new_write", "POST") is None
    assert required_scope("api_v1.some_new_read", "GET") == "read"


def test_vex_endpoints_are_the_vex_scope() -> None:
    assert token_scopes.VEX_WRITE_ENDPOINTS == {"ingest.upload_vex", "api_v1.vex_auto_stub"}


def test_parse_and_serialise() -> None:
    assert parse_scopes(None) is None
    assert parse_scopes("read bogus vex") == {"read", "vex"}
    assert serialise_scopes(["vex", "read", "read", "bogus"]) == "read vex"


# --------------------------------------------------------------------------
# Creation
# --------------------------------------------------------------------------


class TestCreation:
    def test_default_is_read_only(self, app) -> None:
        _, token, scopes = _mint(app, "alice")
        assert scopes == ["read"]
        claims = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        assert claims["scopes"] == ["read"]

    def test_chosen_scopes_are_stored(self, app) -> None:
        _, _, scopes = _mint(app, "alice", ["read", "ingest", "annotate"])
        assert scopes == ["annotate", "ingest", "read"]

    @pytest.mark.parametrize("scope", ["vex", "admin"])
    def test_plain_user_cannot_grant_privileged_scope(self, app, scope) -> None:
        client, name, resp = _create(app, "alice", ["read", scope])
        assert b"You cannot grant a scope you do not hold" in resp.data
        listed = client.get("/auth/tokens?format=json").get_json()["tokens"]
        assert all(t["token_name"] != name for t in listed)

    def test_vex_author_can_grant_vex_not_admin(self, app) -> None:
        assert _mint(app, "vexy", ["vex"])[2] == ["vex"]
        _, _, resp = _create(app, "vexy", ["admin"])
        assert b"You cannot grant a scope you do not hold" in resp.data

    def test_admin_can_grant_everything(self, app) -> None:
        assert _mint(app, "root", list(token_scopes.ALL_SCOPES))[2] == sorted(
            token_scopes.ALL_SCOPES
        )

    def test_unknown_scope_is_rejected(self, app) -> None:
        _, _, resp = _create(app, "root", ["superuser"])
        assert b"Unknown scope requested" in resp.data

    def test_form_offers_only_held_scopes(self, app) -> None:
        client = app.test_client()
        sign_in(client, "alice")
        page = client.get("/auth/tokens/create").data
        assert b'value="annotate"' in page
        assert b'value="vex"' not in page
        assert b'value="admin"' not in page

    def test_creation_is_audited(self, app, caplog) -> None:
        with caplog.at_level(logging.INFO, logger="sbom_graph_api.audit"):
            _mint(app, "alice", ["read", "ingest"])
        records = [r.getMessage() for r in caplog.records if r.name == "sbom_graph_api.audit"]
        assert any(
            m.startswith("api_token_created")
            and "scopes='ingest read'" in m
            and "actor='alice'" in m
            for m in records
        )


# --------------------------------------------------------------------------
# Use
# --------------------------------------------------------------------------


class TestEnforcement:
    def test_read_token_reads(self, app) -> None:
        _, token, _ = _mint(app, "alice")
        assert (
            app.test_client().get("/auth/tokens?format=json", headers=_bearer(token)).status_code
            == 200
        )

    @pytest.mark.parametrize(
        ("method", "url", "scope"),
        [
            ("post", "/ingest/cyclonedx", "ingest"),
            ("post", "/ingest/sbom", "ingest"),
            # The enrich route was removed on 2026-12-30 (maintainer decision, L11).
            ("post", "/api/v1/policy/annotate", "annotate"),
            ("delete", f"/api/v1/policy/annotate/{AID}", "annotate"),
            ("post", "/api/v1/contacts", "annotate"),
            ("put", "/api/v1/config/internal-prefixes/overlay", "admin"),
            ("post", "/api/v1/graph/apply-internal-label", "admin"),
        ],
    )
    def test_read_token_cannot_write(self, app, method, url, scope) -> None:
        _, token, _ = _mint(app, "root")
        resp = getattr(app.test_client(), method)(url, json=[], headers=_bearer(token))
        assert resp.status_code == 403
        assert resp.get_json() == {
            "error": "API token lacks the required scope",
            "required_scope": scope,
        }

    def test_read_token_cannot_write_vex(self, app) -> None:
        _, token, _ = _mint(app, "root")
        resp = app.test_client().post("/ingest/vex", json=[], headers=_bearer(token))
        assert resp.status_code == 403
        assert resp.get_json()["required_scope"] == "vex"

    def test_patch_plan_evaluate_needs_only_read(self, app) -> None:
        _, token, _ = _mint(app, "alice")
        resp = app.test_client().post(
            "/api/v1/patch-plan/evaluate", json=[], headers=_bearer(token)
        )
        assert _not_blocked(resp.status_code)

    def test_ingest_scope_allows_ingest_only(self, app) -> None:
        _, token, _ = _mint(app, "alice", ["ingest"])
        client = app.test_client()
        assert _not_blocked(
            client.post("/ingest/cyclonedx", json=[], headers=_bearer(token)).status_code
        )
        assert (
            client.post("/api/v1/policy/annotate", json=[], headers=_bearer(token)).status_code
            == 403
        )
        # Without read, even GETs are refused.
        assert client.get("/auth/tokens?format=json", headers=_bearer(token)).status_code == 403

    def test_annotate_scope_allows_annotation(self, app) -> None:
        _, token, _ = _mint(app, "alice", ["annotate"])
        resp = app.test_client().post("/api/v1/policy/annotate", json=[], headers=_bearer(token))
        assert _not_blocked(resp.status_code)

    def test_vex_scope_allows_vex(self, app) -> None:
        _, token, _ = _mint(app, "vexy", ["vex"])
        resp = app.test_client().post("/ingest/vex", json=[], headers=_bearer(token))
        assert _not_blocked(resp.status_code)

    def test_admin_scope_allows_admin(self, app) -> None:
        _, token, _ = _mint(app, "root", ["admin"])
        resp = app.test_client().put(
            "/api/v1/config/internal-prefixes/overlay", json=[], headers=_bearer(token)
        )
        assert _not_blocked(resp.status_code)

    def test_admins_annotate_token_has_no_admin_rights(self, app) -> None:
        """Deleting someone else's annotation needs admin (E2); the token must carry it."""
        _, token, _ = _mint(app, "root", ["annotate"])
        service = MagicMock()
        service.get_policy_annotation_owner.return_value = "someone-else"
        with patch("sbom_graph_api.routes.api_v1.get_falkordb_service", return_value=service):
            resp = app.test_client().delete(
                f"/api/v1/policy/annotate/{AID}", headers=_bearer(token)
            )
        assert resp.status_code == 403
        service.delete_policy_annotation.assert_not_called()

    def test_vex_scope_stops_when_role_is_removed(self, app) -> None:
        _, token, _ = _mint(app, "vexy", ["vex"])
        assert get_user_storage().set_vex_author("vexy", False, "root")
        resp = app.test_client().post("/ingest/vex", json=[], headers=_bearer(token))
        assert resp.status_code == 403

    def test_admin_scope_stops_when_admin_is_removed(self, app) -> None:
        _, token, _ = _mint(app, "root", ["admin"])
        get_user_storage().create_user("other", password=secrets.token_urlsafe(16), is_admin=True)
        assert get_user_storage().set_admin("root", False, "other")
        resp = app.test_client().put(
            "/api/v1/config/internal-prefixes/overlay", json=[], headers=_bearer(token)
        )
        assert resp.status_code == 403

    def test_scopes_claim_is_not_trusted(self, app) -> None:
        """Only the store's scopes count, not the JWT's claim."""
        with app.app_context():
            token = create_access_token(
                identity="root",
                additional_claims={"type": "api_token", "jti": "j-forged", "scopes": ["admin"]},
            )
        get_token_storage().store_token("root", token, "claims", jti="j-forged", scopes=["read"])
        resp = app.test_client().put(
            "/api/v1/config/internal-prefixes/overlay", json=[], headers=_bearer(token)
        )
        assert resp.status_code == 403

    def test_legacy_token_gets_read_and_ingest(self, app) -> None:
        with app.app_context():
            token = create_access_token(
                identity="root", additional_claims={"type": "api_token", "jti": "j-legacy"}
            )
        get_token_storage().store_token("root", token, "legacy", jti="j-legacy")
        client = app.test_client()
        listed = next(
            t for t in get_token_storage().list_tokens("root") if t["token_name"] == "legacy"
        )
        assert listed["scopes"] == sorted(LEGACY_SCOPES)
        assert listed["legacy_scopes"] is True
        assert client.get("/auth/tokens?format=json", headers=_bearer(token)).status_code == 200
        assert _not_blocked(
            client.post("/ingest/sbom", json=[], headers=_bearer(token)).status_code
        )
        for url in ("/api/v1/policy/annotate", "/ingest/vex"):
            assert client.post(url, json=[], headers=_bearer(token)).status_code == 403

    def test_session_users_are_not_scoped(self, app) -> None:
        client = app.test_client()
        sign_in(client, "alice")
        resp = client.post("/api/v1/policy/annotate", json=[], headers=JSON)
        assert _not_blocked(resp.status_code)

    def test_denial_is_audited(self, app, caplog) -> None:
        _, token, _ = _mint(app, "alice")
        with caplog.at_level(logging.WARNING, logger="sbom_graph_api.audit"):
            app.test_client().post("/ingest/cyclonedx", json=[], headers=_bearer(token))
        assert any(
            r.getMessage().startswith("api_token_scope_denied")
            and "actor='alice'" in r.getMessage()
            for r in caplog.records
        )


class TestTokenManagementNeedsASession:
    """A narrow token must not read or mint a wider one."""

    def test_token_cannot_read_token_values(self, app) -> None:
        _, read_token, _ = _mint(app, "root")
        admin_id, _, _ = _mint(app, "root", ["admin"])
        resp = app.test_client().get(f"/auth/tokens/{admin_id}", headers=_bearer(read_token))
        assert resp.status_code == 403
        assert "token" not in (resp.get_json() or {})

    @pytest.mark.parametrize("method", ["get", "post"])
    def test_token_cannot_create_tokens(self, app, method) -> None:
        _, token, _ = _mint(app, "root", list(token_scopes.ALL_SCOPES))
        client = app.test_client()
        resp = getattr(client, method)(
            "/auth/tokens/create",
            data={"token_name": "x", "scopes": ["admin"]},
            headers=_bearer(token),
        )
        assert resp.status_code == 403
        assert all(t["token_name"] != "x" for t in get_token_storage().list_tokens("root"))

    def test_token_cannot_revoke_or_delete(self, app) -> None:
        token_id, token, _ = _mint(app, "alice", ["read", "ingest", "annotate"])
        client = app.test_client()
        for action in ("revoke", "delete"):
            resp = client.post(f"/auth/tokens/{token_id}/{action}", headers=_bearer(token))
            assert resp.status_code == 403

    def test_health_needs_no_scope(self, app) -> None:
        _, token, _ = _mint(app, "alice", ["ingest"])
        assert app.test_client().get("/health", headers=_bearer(token)).status_code == 200


# --------------------------------------------------------------------------
# Migration
# --------------------------------------------------------------------------


def test_old_databases_are_migrated_in_place(tmp_path) -> None:
    """``tokens.scopes`` and ``local_users.is_vex_author`` are added; old rows stay legacy."""
    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.executescript(
        """
        CREATE TABLE tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT, username VARCHAR(255),
            token_name VARCHAR(255), token_hash VARCHAR(64) UNIQUE,
            encrypted_token TEXT, created_at DATETIME, expires_at DATETIME,
            last_used_at DATETIME, is_revoked BOOLEAN, description TEXT,
            jti VARCHAR(64)
        );
        INSERT INTO tokens (username, token_name, token_hash, encrypted_token,
                            created_at, is_revoked, jti)
        VALUES ('alice', 'old', 'h', 'x', '2026-01-01 00:00:00', 0, 'j-old');
        CREATE TABLE local_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, username VARCHAR(255) UNIQUE,
            password_hash VARCHAR(255), email VARCHAR(255), display_name VARCHAR(255),
            is_admin BOOLEAN, is_active BOOLEAN, must_change_password BOOLEAN,
            created_at DATETIME, updated_at DATETIME, last_login_at DATETIME,
            created_by VARCHAR(255)
        );
        INSERT INTO local_users (username, password_hash, is_admin, is_active,
                                 must_change_password, created_at)
        VALUES ('alice', 'x:y', 0, 1, 0, '2026-01-01 00:00:00');
        """
    )
    conn.commit()
    conn.close()

    cfg = DatabaseConfig(path=str(db), encryption_key=secrets.token_urlsafe(16))
    tokens = TokenStorageService(config=cfg)
    users = UserStorageService(config=cfg)
    with patch("sbom_graph_api.services.token_storage.get_config", side_effect=RuntimeError):
        assert tokens.get_active_api_token_scopes("j-old", "alice") == LEGACY_SCOPES
    user = users.get_user_by_username("alice")
    assert user is not None and user.is_vex_author is False

    conn = sqlite3.connect(db)
    token_cols = {row[1] for row in conn.execute("PRAGMA table_info(tokens)")}
    user_cols = {row[1] for row in conn.execute("PRAGMA table_info(local_users)")}
    conn.close()
    assert "scopes" in token_cols
    assert "is_vex_author" in user_cols
