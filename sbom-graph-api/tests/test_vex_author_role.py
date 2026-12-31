"""Writing VEX needs an admin or a VEX author (threat model T7).

VEX-author status is resolved at request time, like admin status (E3): from
the user store for local users, from ``LDAP_VEX_AUTHOR_GROUPS`` via the
service bind for LDAP.  No configured group means only admins (fail closed).
Every accepted upload is audited with the actor.
"""

import logging
import secrets
from dataclasses import replace
from unittest.mock import MagicMock, patch

import pytest
from flask import jsonify
from flask_jwt_extended import create_access_token

from sbom_graph_api.config import LDAPConfig
from sbom_graph_api.routes import auth
from sbom_graph_api.services.ldap_service import DirectoryState, DirectoryStatus, LDAPService
from sbom_graph_api.services.token_storage import get_token_storage
from sbom_graph_api.services.user_storage import get_user_storage
from tests._auth_app import TEST_DIRECTORY_ID, auth_app, make_config, sign_in

JSON = {"Accept": "application/json"}
VEX_DOC = {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "statements": [
        {"vulnerability": {"name": "CVE-2026-0001"}, "status": "not_affected"},
        {"vulnerability": {"name": "CVE-2026-0002"}, "status": "affected"},
    ],
}


def _fake_enqueue(**_kwargs):
    return jsonify({"status": "accepted", "job_id": "job-1"}), 202


@pytest.fixture
def app(tmp_path):
    with auth_app(tmp_path) as application:
        users = get_user_storage()
        users.create_user("alice", password=secrets.token_urlsafe(16), must_change_password=False)
        users.create_user("vexy", password=secrets.token_urlsafe(16), is_vex_author=True)
        users.create_user("root", password=secrets.token_urlsafe(16), is_admin=True)
        yield application


def _upload(app, client=None, headers=None):
    client = client or app.test_client()
    with patch("sbom_graph_api.routes.ingest._enqueue_async", side_effect=_fake_enqueue):
        return client.post("/ingest/vex", json=VEX_DOC, headers={**JSON, **(headers or {})})


def _session(app, username: str):
    client = app.test_client()
    sign_in(client, username, is_admin=username == "root")
    return client


def _token(app, username: str, scopes: list[str] | None) -> dict:
    jti = f"j-{username}-{secrets.token_hex(4)}"
    with app.app_context():
        token = create_access_token(
            identity=username, additional_claims={"type": "api_token", "jti": jti}
        )
    # Requirement change (maintainer decision, Brett Crawley, 2026-12-30, S7
    # residual 3): an LDAP API token without a recorded directory identity is
    # refused, so the test token records one, as tokens minted after the
    # upgrade do (ignored for local users).
    get_token_storage().store_token(
        username, token, jti, jti=jti, scopes=scopes, directory_id=TEST_DIRECTORY_ID
    )
    return {"Authorization": f"Bearer {token}"}


def _audit_lines(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == "sbom_graph_api.audit"]


class TestLocalUsers:
    def test_plain_user_is_refused(self, app, caplog) -> None:
        with caplog.at_level(logging.WARNING, logger="sbom_graph_api.audit"):
            resp = _upload(app, _session(app, "alice"))
        assert resp.status_code == 403
        assert resp.get_json() == {"error": "VEX author role required"}
        assert any(
            m.startswith("vex_write_denied") and "actor='alice'" in m for m in _audit_lines(caplog)
        )

    @pytest.mark.parametrize("username", ["vexy", "root"])
    def test_vex_author_and_admin_may_upload(self, app, username, caplog) -> None:
        with caplog.at_level(logging.INFO, logger="sbom_graph_api.audit"):
            resp = _upload(app, _session(app, username))
        assert resp.status_code == 202
        uploaded = [m for m in _audit_lines(caplog) if m.startswith("vex_uploaded")]
        assert len(uploaded) == 1
        assert f"actor='{username}'" in uploaded[0]
        assert "via='session'" in uploaded[0]
        assert "statements=2" in uploaded[0] and "not_affected=1" in uploaded[0]
        assert "job_id='job-1'" in uploaded[0]

    def test_unauthenticated_is_401(self, app) -> None:
        assert _upload(app).status_code == 401

    def test_role_removal_takes_effect_on_next_request(self, app) -> None:
        client = _session(app, "vexy")
        assert _upload(app, client).status_code == 202
        assert get_user_storage().set_vex_author("vexy", False, "root")
        assert _upload(app, client).status_code == 403

    def test_disabled_vex_author_is_refused(self, app) -> None:
        # Requirement change (threat model S7, design §2 goal 2): disabling a
        # user now ends their session, so the upload is refused as signed out
        # (401) before the role check (which answered 403) is reached.
        client = _session(app, "vexy")
        assert get_user_storage().set_active("vexy", False, "root")
        assert _upload(app, client).status_code == 401

    def test_session_flag_alone_does_not_grant(self, app) -> None:
        """With LDAP off, the store decides; a forged session flag does not count."""
        client = _session(app, "alice")
        with client.session_transaction() as sess:
            sess["is_vex_author"] = True
        assert _upload(app, client).status_code == 403

    def test_api_token_needs_role_and_scope(self, app, caplog) -> None:
        assert _upload(app, headers=_token(app, "vexy", ["read"])).status_code == 403
        assert _upload(app, headers=_token(app, "alice", ["vex"])).status_code == 403
        with caplog.at_level(logging.INFO, logger="sbom_graph_api.audit"):
            assert _upload(app, headers=_token(app, "vexy", ["vex"])).status_code == 202
        assert any("via='api_token'" in m for m in _audit_lines(caplog) if "vex_uploaded" in m)

    def test_rejected_document_is_not_audited_as_upload(self, app, caplog) -> None:
        with caplog.at_level(logging.INFO, logger="sbom_graph_api.audit"):
            resp = _session(app, "vexy").post("/ingest/vex", json=[], headers=JSON)
        assert resp.status_code == 400
        assert not [m for m in _audit_lines(caplog) if m.startswith("vex_uploaded")]


class TestAutoStub:
    URL = "/api/v1/vex/auto-stub"
    BODY = {"purl": "pkg:maven/x/y@1"}

    def _post(self, client):
        service = MagicMock()
        service.execute_query.return_value = [[1]]
        service.generate_vex_auto_stubs.return_value = [
            {"statement_id": "s1", "defect_id": "CVE-1", "status": "not_affected"}
        ]
        with patch("sbom_graph_api.routes.api_v1.get_falkordb_service", return_value=service):
            return client.post(self.URL, json=self.BODY, headers=JSON), service

    def test_plain_user_is_refused(self, app) -> None:
        resp, service = self._post(_session(app, "alice"))
        assert resp.status_code == 403
        service.generate_vex_auto_stubs.assert_not_called()

    def test_vex_author_creates_and_is_audited(self, app, caplog) -> None:
        with caplog.at_level(logging.INFO, logger="sbom_graph_api.audit"):
            resp, _ = self._post(_session(app, "vexy"))
        assert resp.status_code == 201
        assert any(
            m.startswith("vex_auto_stub_created") and "actor='vexy'" in m and "not_affected=1" in m
            for m in _audit_lines(caplog)
        )


class TestAdminUi:
    def test_admin_toggles_vex_author(self, app, caplog) -> None:
        client = _session(app, "root")
        with caplog.at_level(logging.INFO, logger="sbom_graph_api.audit"):
            resp = client.post("/auth/admin/users/alice/toggle-vex-author", json={}, headers=JSON)
        assert resp.get_json() == {"message": "VEX author status updated", "is_vex_author": True}
        assert get_user_storage().get_user_by_username("alice").is_vex_author is True
        assert any(m.startswith("user_vex_author_granted") for m in _audit_lines(caplog))
        client.post("/auth/admin/users/alice/toggle-vex-author", json={}, headers=JSON)
        assert get_user_storage().get_user_by_username("alice").is_vex_author is False

    def test_non_admin_cannot_toggle(self, app) -> None:
        resp = _session(app, "vexy").post(
            "/auth/admin/users/alice/toggle-vex-author", json={}, headers=JSON
        )
        assert resp.status_code == 403
        assert get_user_storage().get_user_by_username("alice").is_vex_author is False

    def test_unknown_user_is_404(self, app) -> None:
        resp = _session(app, "root").post(
            "/auth/admin/users/nobody/toggle-vex-author", json={}, headers=JSON
        )
        assert resp.status_code == 404

    def test_create_user_as_vex_author(self, app) -> None:
        resp = _session(app, "root").post(
            "/auth/admin/users/create", data={"username": "newbie", "is_vex_author": "true"}
        )
        assert resp.status_code == 200
        assert get_user_storage().get_user_by_username("newbie").is_vex_author is True

    def test_users_page_shows_role(self, app) -> None:
        page = _session(app, "root").get("/auth/admin/users").data
        assert b"VEX author" in page
        assert b"toggle-vex-author" in page


@pytest.fixture
def ldap_app(tmp_path, request):
    """LDAP on; ``request.param`` = (service bind?, VEX groups)."""
    bind, groups = request.param
    cfg = make_config(tmp_path)
    ldap = replace(
        cfg.ldap,
        enabled=True,
        admin_groups=["sbom-admins"],
        vex_author_groups=groups,
        bind_dn="cn=svc,dc=test" if bind else None,
        bind_password=secrets.token_urlsafe(8) if bind else None,
    )
    with auth_app(tmp_path, config=replace(cfg, ldap=ldap)) as application:
        auth.reset_admin_status_cache()
        yield application
        auth.reset_admin_status_cache()


def _ldap_session(app, is_vex_author: bool = False):
    client = app.test_client()
    sign_in(client, "dana")
    with client.session_transaction() as sess:
        sess["auth_method"] = "ldap"
        sess["is_vex_author"] = is_vex_author
    return client


# Requirement change (threat model S7, design §4.2 and §11 issue 4): with a
# service bind, every LDAP session and API token also needs an ACTIVE directory
# status, looked up with LDAPService.lookup_user_status.  These tests are about
# roles, so the mocked directory reports the user as active.
# Requirement change (S7 round 4, M1): a directory answer names the entry it
# read, and a credential is accepted only for the entry it belongs to, so
# the mocked answers carry the identifier that sign_in records.
_ACTIVE = DirectoryStatus(DirectoryState.ACTIVE, entry_id=TEST_DIRECTORY_ID)
# Requirement change (S7 implementation review, issue 7): VEX-author and
# admin status now come from the groups of that same cached directory read,
# not from separate lookup_is_vex_author / lookup_is_admin calls, so the
# mocked directory answers with groups.
_ACTIVE_VEX = DirectoryStatus(DirectoryState.ACTIVE, ("vex-authors",), entry_id=TEST_DIRECTORY_ID)
_ACTIVE_ADMIN = DirectoryStatus(
    DirectoryState.ACTIVE, ("sbom-admins", "vex-authors"), entry_id=TEST_DIRECTORY_ID
)


class TestLdap:
    @pytest.mark.parametrize("ldap_app", [(True, ["vex-authors"])], indirect=True)
    def test_group_member_may_upload_and_lookup_is_cached(self, ldap_app) -> None:
        client = _ldap_session(ldap_app)
        with patch.object(auth, "get_ldap_service") as svc:
            svc.return_value.lookup_user_status.return_value = _ACTIVE_VEX
            assert _upload(ldap_app, client).status_code == 202
            assert _upload(ldap_app, client).status_code == 202
            assert svc.return_value.lookup_user_status.call_count == 1

    @pytest.mark.parametrize("ldap_app", [(True, ["vex-authors"])], indirect=True)
    @pytest.mark.parametrize("answer", [False, None])
    def test_non_member_or_lookup_failure_is_refused(self, ldap_app, answer, monkeypatch) -> None:
        # False: not in the group.  None: the lookup failed, which since S7
        # implementation review issue 7 means the one directory read became
        # unknown after an ACTIVE answer: the user stays signed in (stale
        # window) but holds no VEX-author right.
        now = [1000.0]
        monkeypatch.setattr(auth, "_status_clock", lambda: now[0])
        client = _ldap_session(ldap_app, is_vex_author=True)
        with patch.object(auth, "get_ldap_service") as svc:
            if answer is False:
                svc.return_value.lookup_user_status.return_value = _ACTIVE
            else:
                svc.return_value.lookup_user_status.return_value = _ACTIVE_VEX
                assert _upload(ldap_app, client).status_code == 202
                svc.return_value.lookup_user_status.return_value = DirectoryStatus(
                    DirectoryState.UNKNOWN, unreachable=True
                )
                now[0] += auth.LDAP_STATUS_CACHE_SECONDS + 1
            assert _upload(ldap_app, client).status_code == 403

    @pytest.mark.parametrize("ldap_app", [(True, [])], indirect=True)
    def test_no_group_configured_means_admins_only(self, ldap_app) -> None:
        client = _ldap_session(ldap_app, is_vex_author=True)
        with patch.object(auth, "get_ldap_service") as svc:
            # In a VEX-author group, but none is configured: admins only.
            svc.return_value.lookup_user_status.return_value = _ACTIVE_VEX
            assert _upload(ldap_app, client).status_code == 403
            svc.return_value.lookup_user_status.return_value = _ACTIVE_ADMIN
            auth.reset_admin_status_cache()
            assert _upload(ldap_app, client).status_code == 202

    @pytest.mark.parametrize("ldap_app", [(False, ["vex-authors"])], indirect=True)
    def test_without_service_bind_session_login_result_counts(self, ldap_app) -> None:
        assert _upload(ldap_app, _ldap_session(ldap_app, is_vex_author=True)).status_code == 202
        assert _upload(ldap_app, _ldap_session(ldap_app, is_vex_author=False)).status_code == 403

    @pytest.mark.parametrize("ldap_app", [(False, ["vex-authors"])], indirect=True)
    def test_without_service_bind_api_tokens_are_never_vex_authors(self, ldap_app) -> None:
        assert _upload(ldap_app, headers=_token(ldap_app, "dana", ["vex"])).status_code == 403


def _ldap_cfg(**overrides) -> LDAPConfig:
    base = make_config_ldap()
    return replace(base, **overrides)


def make_config_ldap() -> LDAPConfig:
    return LDAPConfig(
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
        user_groups=["users"],
        require_group_membership=False,
        vex_author_groups=["vex-authors"],
    )


def _entry(groups: list[str]) -> MagicMock:
    entry = MagicMock()
    entry.mail = None
    entry.displayName = None
    entry.cn = None
    entry.memberOf = groups
    return entry


class TestLdapService:
    @patch("sbom_graph_api.services.ldap_service.Connection")
    @patch("sbom_graph_api.services.ldap_service.Server")
    def test_lookup_reads_vex_group(self, _server, conn_cls) -> None:
        conn_cls.return_value.entries = [_entry(["CN=vex-authors,OU=g,DC=example,DC=com"])]
        assert LDAPService(config=_ldap_cfg()).lookup_is_vex_author("dana") is True
        conn_cls.return_value.entries = [_entry(["CN=users,OU=g,DC=example,DC=com"])]
        assert LDAPService(config=_ldap_cfg()).lookup_is_vex_author("dana") is False

    def test_lookup_without_groups_is_false(self) -> None:
        assert (
            LDAPService(config=_ldap_cfg(vex_author_groups=[])).lookup_is_vex_author("d") is False
        )

    def test_lookup_without_bind_is_none(self) -> None:
        cfg = _ldap_cfg(bind_dn=None, bind_password=None)
        assert LDAPService(config=cfg).lookup_is_vex_author("dana") is None

    @patch("sbom_graph_api.services.ldap_service.Connection")
    @patch("sbom_graph_api.services.ldap_service.Server")
    def test_authenticate_sets_vex_author(self, _server, conn_cls) -> None:
        conn_cls.return_value.entries = [_entry(["CN=vex-authors,OU=g,DC=example,DC=com"])]
        user = LDAPService(config=_ldap_cfg()).authenticate("dana", secrets.token_urlsafe(8))
        assert user is not None and user.is_vex_author is True and user.is_admin is False


def test_config_reads_vex_author_groups(monkeypatch) -> None:
    monkeypatch.setenv("LDAP_VEX_AUTHOR_GROUPS", " vex-authors , ,sec-team")
    assert LDAPConfig.from_env().vex_author_groups == ["vex-authors", "sec-team"]
    monkeypatch.delenv("LDAP_VEX_AUTHOR_GROUPS")
    assert LDAPConfig.from_env().vex_author_groups == []
