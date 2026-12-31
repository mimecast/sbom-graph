"""Admin rights are resolved at request time, not read from the token (E3).

A token's ``is_admin`` claim is frozen when it is minted; trusting it lets a
demoted admin keep admin rights for the token's whole life.
"""

from dataclasses import replace
from unittest.mock import MagicMock, patch

import pytest
from flask_jwt_extended import create_access_token

from sbom_graph_api.routes import auth
from sbom_graph_api.services.ldap_service import DirectoryState, DirectoryStatus
from sbom_graph_api.services.token_storage import get_token_storage
from sbom_graph_api.services.user_storage import get_user_storage
from tests._auth_app import TEST_DIRECTORY_ID, auth_app, make_config, sign_in

AID = "550e8400-e29b-41d4-a716-446655440000"
DELETE_URL = f"/api/v1/policy/annotate/{AID}"
JSON = {"Accept": "application/json"}


@pytest.fixture
def app(tmp_path):
    with auth_app(tmp_path) as application:
        users = get_user_storage()
        users.create_user("root", password="Root-pass-123!", is_admin=True)
        users.create_user("ops", password="Ops-pass-123!", is_admin=True)
        users.create_user("dev", password="Dev-pass-123!")
        yield application


def _api_token(app, username: str, is_admin_claim: bool) -> str:
    """A recorded API token whose claim says is_admin=<is_admin_claim>.

    Requirement change (threat model IA1): a token now carries only its
    stored scopes, and a legacy token (no scopes) gets read+ingest only.
    These tests verify live admin resolution (E3) on an annotation delete,
    so the token is stored with the annotate and admin scopes; without them
    the scope check, not the admin check, would answer.
    """
    with app.app_context():
        token = create_access_token(
            identity=username,
            additional_claims={
                "type": "api_token",
                "jti": f"jti-{username}",
                "is_admin": is_admin_claim,
            },
        )
    # Requirement change (maintainer decision, Brett Crawley, 2026-12-30, S7
    # residual 3): an LDAP API token without a recorded directory identity is
    # refused, so the test token records one, as tokens minted after the
    # upgrade do (ignored for local users).
    get_token_storage().store_token(
        username,
        token,
        f"t-{username}",
        jti=f"jti-{username}",
        scopes=["annotate", "admin"],
        directory_id=TEST_DIRECTORY_ID,
    )
    return token


def _delete_others_annotation(app, headers: dict, client=None) -> int:
    """Try to delete an annotation created by someone else ("sec")."""
    service = MagicMock()
    service.get_policy_annotation_owner.return_value = "sec"
    service.delete_policy_annotation.return_value = [
        {"annotation_id": AID, "type": "bad", "created_by": "sec", "purl": "pkg:x@1"}
    ]
    client = client or app.test_client()
    with patch("sbom_graph_api.routes.api_v1.get_falkordb_service", return_value=service):
        return client.delete(DELETE_URL, headers={**JSON, **headers}).status_code


class TestLocalUsers:
    def test_demoted_admin_token_loses_admin(self, app) -> None:
        token = _api_token(app, "ops", is_admin_claim=True)
        bearer = {"Authorization": f"Bearer {token}"}
        assert _delete_others_annotation(app, bearer) == 200
        assert get_user_storage().set_admin("ops", False, "root")
        assert _delete_others_annotation(app, bearer) == 403

    def test_claim_alone_does_not_grant_admin(self, app) -> None:
        token = _api_token(app, "dev", is_admin_claim=True)
        assert _delete_others_annotation(app, {"Authorization": f"Bearer {token}"}) == 403

    def test_promoted_user_token_gains_admin(self, app) -> None:
        token = _api_token(app, "dev", is_admin_claim=False)
        assert get_user_storage().set_admin("dev", True, "root")
        assert _delete_others_annotation(app, {"Authorization": f"Bearer {token}"}) == 200

    def test_demoted_admin_session_loses_admin(self, app) -> None:
        client = app.test_client()
        sign_in(client, "ops", is_admin=True)
        assert client.get("/auth/admin/users", headers=JSON).status_code == 200
        assert get_user_storage().set_admin("ops", False, "root")
        assert client.get("/auth/admin/users", headers=JSON).status_code == 403
        assert _delete_others_annotation(app, {}, client=client) == 403

    def test_disabled_admin_session_loses_admin(self, app) -> None:
        # Requirement change (threat model S7, design §2 goal 2): disabling a
        # user now ends their session, so the request is refused as signed
        # out (401) rather than as a non-admin (403).
        client = app.test_client()
        sign_in(client, "ops", is_admin=True)
        assert get_user_storage().set_active("ops", False, "root")
        assert _delete_others_annotation(app, {}, client=client) == 401


@pytest.fixture
def ldap_app(tmp_path, request):
    """App with LDAP on; ``request.param`` is True when a service bind is set."""
    cfg = make_config(tmp_path)
    bind = request.param
    ldap = replace(
        cfg.ldap,
        enabled=True,
        admin_groups=["sbom-admins"],
        bind_dn="cn=svc,dc=test" if bind else None,
        bind_password="svc-pass" if bind else None,
    )
    with auth_app(tmp_path, config=replace(cfg, ldap=ldap)) as application:
        auth.reset_admin_status_cache()
        yield application
        auth.reset_admin_status_cache()


# Requirement change (threat model S7, design §4.2 and §11 issue 4): with a
# service bind, every LDAP session and API token also needs an ACTIVE directory
# status, looked up with LDAPService.lookup_user_status.  These tests are about
# roles, so the mocked directory reports the user as active.
# Requirement change (S7 round 4, M1): a directory answer names the entry it
# read, and a credential is accepted only for the entry it belongs to, so
# the mocked answers carry the identifier that sign_in records.
_ACTIVE = DirectoryStatus(DirectoryState.ACTIVE, entry_id=TEST_DIRECTORY_ID)
# Requirement change (S7 implementation review, issue 7): admin status now
# comes from the groups of that same cached directory read, not from a
# separate lookup_is_admin call, so the mocked directory answers with groups.
_ACTIVE_ADMIN = DirectoryStatus(DirectoryState.ACTIVE, ("sbom-admins",), entry_id=TEST_DIRECTORY_ID)


class TestLdapUsers:
    @pytest.mark.parametrize("ldap_app", [True], indirect=True)
    def test_api_token_uses_live_group_lookup(self, ldap_app) -> None:
        token = _api_token(ldap_app, "ops", is_admin_claim=True)
        bearer = {"Authorization": f"Bearer {token}"}
        with patch.object(auth, "get_ldap_service") as svc:
            svc.return_value.lookup_user_status.return_value = _ACTIVE
            assert _delete_others_annotation(ldap_app, bearer) == 403
            svc.return_value.lookup_user_status.assert_called_once_with("ops")

    @pytest.mark.parametrize("ldap_app", [True], indirect=True)
    def test_lookup_is_cached_briefly(self, ldap_app) -> None:
        token = _api_token(ldap_app, "ops", is_admin_claim=False)
        bearer = {"Authorization": f"Bearer {token}"}
        with patch.object(auth, "get_ldap_service") as svc:
            svc.return_value.lookup_user_status.return_value = _ACTIVE_ADMIN
            assert _delete_others_annotation(ldap_app, bearer) == 200
            assert _delete_others_annotation(ldap_app, bearer) == 200
            assert svc.return_value.lookup_user_status.call_count == 1

    @pytest.mark.parametrize("ldap_app", [True], indirect=True)
    def test_lookup_failure_is_not_admin(self, ldap_app, monkeypatch) -> None:
        # Requirement change (S7 implementation review, issue 7): there is no
        # separate admin lookup to fail any more.  The same requirement, as
        # it now reads: when the directory becomes unknown, an admin inside
        # the stale window stays signed in but holds no admin right.
        now = [1000.0]
        monkeypatch.setattr(auth, "_status_clock", lambda: now[0])
        token = _api_token(ldap_app, "ops", is_admin_claim=True)
        bearer = {"Authorization": f"Bearer {token}"}
        with patch.object(auth, "get_ldap_service") as svc:
            svc.return_value.lookup_user_status.return_value = _ACTIVE_ADMIN
            assert _delete_others_annotation(ldap_app, bearer) == 200
            svc.return_value.lookup_user_status.return_value = DirectoryStatus(
                DirectoryState.UNKNOWN, unreachable=True
            )
            now[0] += auth.LDAP_STATUS_CACHE_SECONDS + 1
            assert _delete_others_annotation(ldap_app, bearer) == 403

    @pytest.mark.parametrize("ldap_app", [False], indirect=True)
    def test_without_service_bind_api_tokens_are_not_admin(self, ldap_app) -> None:
        token = _api_token(ldap_app, "ops", is_admin_claim=True)
        assert _delete_others_annotation(ldap_app, {"Authorization": f"Bearer {token}"}) == 403

    @pytest.mark.parametrize("ldap_app", [False], indirect=True)
    def test_without_service_bind_session_uses_login_result(self, ldap_app) -> None:
        """The session flag was set by an interactive LDAP login, at most 8 h ago."""
        client = ldap_app.test_client()
        sign_in(client, "ops", is_admin=True)
        with client.session_transaction() as sess:
            sess["auth_method"] = "ldap"
        assert _delete_others_annotation(ldap_app, {}, client=client) == 200
