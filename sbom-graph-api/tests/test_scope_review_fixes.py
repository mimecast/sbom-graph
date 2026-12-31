"""Fixes from the independent review of the T7/IA1 change, 2026-12-30.

- S1: requests refused by the central authorisation hook carry a request ID,
  in the response and in the audit record (AGENTS.md rule 10).
- S4: audit records for API-token requests name the token (its ``jti``).
- T1/T2: the hook's own checks are proven on routes that have no route-level
  check of their own.
- T3: a bearer token together with a session cookie, and tokens on the role
  toggle routes.
- N1: the token form offers only scopes a token could use.
- N2: ``admin.*`` (policy admin UI, session only) is refused for tokens.
- N4: unauthenticated VEX attempts are audited; ``vex_uploaded`` names the
  document.
"""

import logging

import pytest
from flask import jsonify

from sbom_graph_api.logging_setup import REQUEST_ID_HEADER, RequestIdFilter
from sbom_graph_api.utils import token_scopes
from tests._auth_app import sign_in
from tests.test_token_scopes import JSON, _bearer, _mint, app  # noqa: F401

VEX_DOC = {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": "https://example.invalid/vex/review-fixes-1",
    "author": "test",
    "timestamp": "2026-12-30T00:00:00Z",
    "version": 1,
    "statements": [],
}


def _audit_records(caplog) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.name == "sbom_graph_api.audit"]


@pytest.fixture
def audit_caplog(caplog):
    """caplog with the request-ID filter, as the real handlers have."""
    request_filter = RequestIdFilter()
    caplog.handler.addFilter(request_filter)
    with caplog.at_level(logging.INFO, logger="sbom_graph_api.audit"):
        yield caplog
    caplog.handler.removeFilter(request_filter)


def _throwaway_route(application, endpoint: str):
    """Register a POST route with no auth decorator, under ``endpoint``."""

    def view():
        return jsonify({"reached": True})

    application.add_url_rule(f"/__test/{endpoint}", endpoint, view, methods=["POST"])
    return f"/__test/{endpoint}"


# S1 ---------------------------------------------------------------------


def test_scope_denial_carries_request_id(app, audit_caplog) -> None:  # noqa: F811
    _, token, _ = _mint(app, "alice", ["read"])
    resp = app.test_client().post("/ingest/vex", json=VEX_DOC, headers=_bearer(token))

    assert resp.status_code == 403
    request_id = resp.headers.get(REQUEST_ID_HEADER)
    assert request_id
    denial = [r for r in _audit_records(audit_caplog) if "api_token_scope_denied" in r.getMessage()]
    assert denial and all(r.request_id == request_id for r in denial)


def test_refused_endpoint_carries_request_id(app) -> None:  # noqa: F811
    _, token, _ = _mint(app, "alice", ["read"])
    resp = app.test_client().post("/auth/tokens/create", headers=_bearer(token))
    assert resp.status_code == 403
    assert resp.headers.get(REQUEST_ID_HEADER)


# S4 ---------------------------------------------------------------------


def test_token_audit_records_name_the_token(app, audit_caplog) -> None:  # noqa: F811
    _, token, _ = _mint(app, "alice", ["read"])
    client = app.test_client()
    client.post("/ingest/vex", json=VEX_DOC, headers=_bearer(token))
    client.post("/auth/tokens/create", headers=_bearer(token))

    messages = [r.getMessage() for r in _audit_records(audit_caplog)]
    for event in ("api_token_scope_denied", "api_token_refused"):
        hits = [m for m in messages if m.startswith(event)]
        assert hits, event
        assert all("token_jti='" in m for m in hits), hits
    assert token not in "\n".join(messages)


def test_vex_upload_by_token_names_token_and_document(app, audit_caplog, monkeypatch) -> None:  # noqa: F811
    from sbom_graph_api.routes import ingest as ingest_routes

    monkeypatch.setattr(ingest_routes, "_should_run_sync", lambda: False)
    monkeypatch.setattr(
        ingest_routes,
        "_enqueue_async",
        lambda **_kw: (jsonify({"job_id": "job-1"}), 202),
    )
    _, token, _ = _mint(app, "vexy", ["vex"])
    with app.app_context():
        resp = app.test_client().post("/ingest/vex", json=VEX_DOC, headers=_bearer(token))
    assert resp.status_code == 202
    uploaded = [r.getMessage() for r in _audit_records(audit_caplog)]
    uploaded = [m for m in uploaded if m.startswith("vex_uploaded")]
    assert uploaded
    assert "token_jti='" in uploaded[0]
    assert "document_id='https://example.invalid/vex/review-fixes-1'" in uploaded[0]


# T1 / T2 -----------------------------------------------------------------


def test_hook_rechecks_admin_role_at_use(app, monkeypatch) -> None:  # noqa: F811
    """An admin-scope token stops at the hook once admin is removed, even on a
    route that has no admin decorator of its own."""
    path = _throwaway_route(app, "review_admin_only")
    monkeypatch.setitem(token_scopes.NON_SAFE_ENDPOINT_SCOPES, "review_admin_only", "admin")
    _, token, _ = _mint(app, "root", ["admin"])

    assert app.test_client().post(path, headers=_bearer(token)).status_code == 200

    from sbom_graph_api.services.user_storage import get_user_storage

    assert get_user_storage().set_admin("root", False, "test")
    assert app.test_client().post(path, headers=_bearer(token)).status_code == 403


def test_hook_answers_401_for_unauthenticated_vex_write(app, monkeypatch, audit_caplog) -> None:  # noqa: F811
    """The hook itself refuses, without relying on @auth_required."""
    path = _throwaway_route(app, "review_vex_write")
    monkeypatch.setattr(
        token_scopes,
        "VEX_WRITE_ENDPOINTS",
        token_scopes.VEX_WRITE_ENDPOINTS | {"review_vex_write"},
    )
    resp = app.test_client().post(path, headers=JSON)

    assert resp.status_code == 401
    assert any(
        r.getMessage().startswith("vex_write_denied") and "actor=None" in r.getMessage()
        for r in _audit_records(audit_caplog)
    )


# T3 ---------------------------------------------------------------------


def test_read_token_with_admin_session_cookie_gets_no_admin(app) -> None:  # noqa: F811
    _, token, _ = _mint(app, "alice", ["read"])
    client = app.test_client()
    sign_in(client, "root", is_admin=True)

    resp = client.post("/auth/admin/users/alice/toggle-vex-author", headers=_bearer(token))
    assert resp.status_code == 403
    resp = client.post("/ingest/vex", json=VEX_DOC, headers=_bearer(token))
    assert resp.status_code == 403


@pytest.mark.parametrize("route", ["toggle-vex-author", "toggle-admin", "toggle-active"])
def test_admin_token_cannot_toggle_roles(app, route) -> None:  # noqa: F811
    _, token, _ = _mint(app, "root", ["read", "admin"])
    resp = app.test_client().post(f"/auth/admin/users/alice/{route}", headers=_bearer(token))
    assert resp.status_code == 403


# N1 ---------------------------------------------------------------------


def test_form_offers_only_scopes_a_token_could_use(app, monkeypatch) -> None:  # noqa: F811
    """If the session says admin but a token would never be (for example LDAP
    without a service bind), the form must not offer ``admin``."""
    from sbom_graph_api.routes import auth as auth_routes

    monkeypatch.setattr(
        auth_routes,
        "current_admin_status",
        lambda username, login_flag: bool(login_flag),  # sessions only
    )
    client = app.test_client()
    sign_in(client, "root", is_admin=True)
    form = client.get("/auth/tokens/create")
    assert form.status_code == 200
    assert b'value="admin"' not in form.data
    assert b'value="read"' in form.data


# N2 ---------------------------------------------------------------------


def test_admin_blueprint_is_refused_for_tokens() -> None:
    assert token_scopes.required_scope("admin.policy_admin", "GET") is None
    assert token_scopes.required_scope("admin.policy_admin", "POST") is None
