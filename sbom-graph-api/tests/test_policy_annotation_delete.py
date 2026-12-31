"""Policy annotation deletion: owner-or-admin (E2), tombstone and audit (R1)."""

import logging
from unittest.mock import MagicMock, patch

import pytest

from sbom_graph_api.services.user_storage import get_user_storage
from tests._auth_app import auth_app, sign_in

AID = "550e8400-e29b-41d4-a716-446655440000"
URL = f"/api/v1/policy/annotate/{AID}"
TOMBSTONE = [{"annotation_id": AID, "type": "bad", "created_by": "sec", "purl": "pkg:x@1"}]


@pytest.fixture
def app(tmp_path):
    with auth_app(tmp_path) as application:
        # Admin rights come from the user store (E3), so the admin is a real
        # admin account, not just a session flag.
        get_user_storage().create_user("boss", password="Boss-pass-123!", is_admin=True)
        # Requirement change (threat model S7, design §4.1): a local session
        # counts only while its user exists and is enabled, so the plain
        # users these tests sign in as are real accounts too.
        for name in ("dev", "sec"):
            get_user_storage().create_user(name, password=f"{name.title()}-pass-123!")
        yield application


def _service(owner: str | None, deleted: list | None = None) -> MagicMock:
    service = MagicMock()
    service.get_policy_annotation_owner.return_value = owner
    service.delete_policy_annotation.return_value = TOMBSTONE if deleted is None else deleted
    return service


def _delete(app, service: MagicMock, user: str, is_admin: bool = False):
    client = app.test_client()
    sign_in(client, user, is_admin=is_admin)
    with patch("sbom_graph_api.routes.api_v1.get_falkordb_service", return_value=service):
        return client.delete(URL, headers={"Accept": "application/json"})


class TestOwnerOrAdmin:
    def test_other_user_cannot_delete_security_ban(self, app, caplog) -> None:
        """The KC1 step: a blocked developer deletes the security team's ban."""
        service = _service(owner="sec")
        with caplog.at_level(logging.WARNING, logger="sbom_graph_api.audit"):
            resp = _delete(app, service, "dev")
        assert resp.status_code == 403
        service.delete_policy_annotation.assert_not_called()
        assert "policy_annotation_delete_denied" in caplog.text
        assert "actor='dev'" in caplog.text

    def test_creator_can_delete(self, app) -> None:
        service = _service(owner="sec")
        resp = _delete(app, service, "sec")
        assert resp.status_code == 200
        service.delete_policy_annotation.assert_called_once_with(AID, "sec", False)

    def test_admin_can_delete_anyones(self, app) -> None:
        service = _service(owner="sec")
        resp = _delete(app, service, "boss", is_admin=True)
        assert resp.status_code == 200
        service.delete_policy_annotation.assert_called_once_with(AID, "boss", True)

    def test_legacy_api_owner_needs_admin(self, app) -> None:
        """Annotations from before this fix say created_by='api': admin only."""
        assert _delete(app, _service(owner="api"), "dev").status_code == 403

    def test_unknown_id_is_404(self, app) -> None:
        assert _delete(app, _service(owner=None), "sec").status_code == 404

    def test_concurrent_change_is_404(self, app) -> None:
        """Owner check passed, but the atomic write matched nothing."""
        assert _delete(app, _service(owner="sec", deleted=[]), "sec").status_code == 404

    def test_unauthenticated_is_401(self, app) -> None:
        resp = app.test_client().delete(URL, headers={"Accept": "application/json"})
        assert resp.status_code == 401


class TestAuditTrail:
    def test_delete_is_audited_with_actor_and_content(self, app, caplog) -> None:
        with caplog.at_level(logging.INFO, logger="sbom_graph_api.audit"):
            _delete(app, _service(owner="sec"), "sec")
        line = next(r.getMessage() for r in caplog.records if "deleted" in r.getMessage())
        for part in (
            "policy_annotation_deleted",
            "actor='sec'",
            f"annotation_id='{AID}'",
            "created_by='sec'",
            "type='bad'",
            "purl='pkg:x@1'",
        ):
            assert part in line

    def test_create_records_real_identity(self, app, caplog) -> None:
        service = MagicMock()
        service.execute_query.return_value = [[1]]
        client = app.test_client()
        sign_in(client, "sec")
        with (
            patch("sbom_graph_api.routes.api_v1.get_falkordb_service", return_value=service),
            caplog.at_level(logging.INFO, logger="sbom_graph_api.audit"),
        ):
            resp = client.post(
                "/api/v1/policy/annotate",
                json={
                    "purl": "pkg:maven/org/lib@1.0",
                    "type": "bad",
                    "justification": "CVE-2022-42889",
                },
            )
        assert resp.status_code == 201
        params = service.execute_write.call_args_list[0].args[1]
        assert params["created_by"] == "sec"
        assert "policy_annotation_created" in caplog.text

    def test_audit_values_cannot_forge_lines(self, caplog) -> None:
        from sbom_graph_api.utils.audit import audit

        with caplog.at_level(logging.INFO, logger="sbom_graph_api.audit"):
            audit("x", actor="eve\nfake_event actor='admin'")
        assert "\n" not in caplog.records[-1].getMessage()
