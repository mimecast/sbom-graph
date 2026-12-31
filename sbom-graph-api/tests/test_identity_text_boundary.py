"""Identity text is normalised at the API boundary (maintainer decision F3,
Brett Crawley, 2026-12-31).

FalkorDB v4.24.1's range index trims ASCII whitespace when it indexes a
string but not when it looks one up, so a padded purl, group, name or
version from a request found nothing, and ``'a'`` also matched ``' a'``.
The model stores identity text normalised with
``sbom_graph_model.identity_text.normalise_identity``; the API applies the
same normaliser to every identity value it receives: path arguments (one
URL-value preprocessor for the whole app), JSON bodies and form fields.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from sbom_graph_api.utils.validation import (
    normalise_identity_fields,
    validate_project_group,
    validate_project_name,
    validate_purl,
    validate_version_name,
)

PURL = "pkg:npm/left-pad@1.3.0"


@pytest.mark.parametrize("pad", [" ", "\t", "\r", "\x0b", "\x0c"])
def test_path_purl_reaches_the_service_stripped(client, pad: str) -> None:
    from urllib.parse import quote

    service = MagicMock()
    service.get_package_licenses.return_value = []
    with patch("sbom_graph_api.routes.api_v1.get_falkordb_service", return_value=service):
        resp = client.get(f"/api/v1/package/{quote(pad + PURL + pad)}/licenses")
    assert resp.status_code == 200
    service.get_package_licenses.assert_called_once_with(PURL)
    assert resp.get_json()["purl"] == PURL


def test_newline_in_a_path_purl_never_reaches_the_service(client) -> None:
    """Werkzeug's ``path`` converter does not match a newline: 404 before any view."""
    service = MagicMock()
    with patch("sbom_graph_api.routes.api_v1.get_falkordb_service", return_value=service):
        resp = client.get(f"/api/v1/package/%0A{PURL}%0A/licenses")
    assert resp.status_code == 404
    service.get_package_licenses.assert_not_called()


def test_blank_path_purl_is_refused(client) -> None:
    resp = client.get("/api/v1/package/%20%09/licenses")
    assert resp.status_code == 400


def test_padded_project_name_path_argument_is_stripped(app) -> None:
    seen: dict[str, str] = {}

    @app.route("/_probe/<project_name>/<version>")
    def _probe(project_name: str, version: str) -> str:
        seen.update(project_name=project_name, version=version)
        return "ok"

    resp = app.test_client().get("/_probe/%20lodash%09/4.17.21%0A")
    assert resp.status_code == 200
    assert seen == {"project_name": "lodash", "version": "4.17.21"}


def test_json_body_purl_is_stripped(client) -> None:
    service = MagicMock()
    service.execute_query.return_value = []  # package not found: stops after lookup
    with patch("sbom_graph_api.routes.api_v1.get_falkordb_service", return_value=service):
        resp = client.post(
            "/api/v1/policy/annotate",
            json={"purl": f" {PURL}\t", "type": "hold", "justification": "review"},
        )
    assert resp.status_code == 404
    assert service.execute_query.call_args[0][1] == {"purl": PURL}


def test_normalise_identity_fields_copies_and_strips() -> None:
    body = {"purl": f"\n{PURL} ", "email": " a@example.test ", "team": " t "}
    out = normalise_identity_fields(body)
    assert out == {"purl": PURL, "email": "a@example.test", "team": " t "}
    assert body["purl"] == f"\n{PURL} "  # the caller's dict is not changed


def test_blank_body_identity_stays_a_string_for_the_schema() -> None:
    assert normalise_identity_fields({"purl": " \t "}) == {"purl": ""}


@pytest.mark.parametrize(
    "validator,value",
    [
        (validate_purl, PURL),
        (validate_project_name, "lodash"),
        (validate_project_group, "org.acme"),
        (validate_version_name, "1.0.0"),
    ],
)
def test_validators_use_the_model_rule(validator, value: str) -> None:
    """ASCII whitespace is stripped; other spaces (NBSP, em space) are not,
    as the model keeps them, so such input is refused instead of being
    silently changed into another identity."""
    assert validator(f" \t{value}\n") == value
    assert validator(f"{value}\u00a0") is None
    assert validator(f"\u2003{value}") is None


# Review findings L3 and L4 (2026-12-31): the remaining identity inputs.


def test_patch_plan_versions_are_normalised(client) -> None:
    service = MagicMock()
    service.evaluate_patch_plan.return_value = {}
    with patch("sbom_graph_api.routes.api_v1.get_falkordb_service", return_value=service):
        resp = client.post(
            "/api/v1/patch-plan/evaluate",
            json={"purl": PURL, "current_version": " 1.3.0\t", "target_version": "\n1.3.1 "},
        )
    assert resp.status_code == 200
    service.evaluate_patch_plan.assert_called_once_with(
        purl=PURL, current_version="1.3.0", target_version="1.3.1"
    )


def test_blank_patch_plan_version_is_refused(client) -> None:
    service = MagicMock()
    with patch("sbom_graph_api.routes.api_v1.get_falkordb_service", return_value=service):
        resp = client.post(
            "/api/v1/patch-plan/evaluate",
            json={"purl": PURL, "current_version": " ", "target_version": "1.3.1"},
        )
    assert resp.status_code == 400
    service.evaluate_patch_plan.assert_not_called()


REPO = "https://github.com/acme/left-pad"


def test_source_repo_url_uses_the_model_rule(client) -> None:
    """ASCII padding is stripped; a trailing NBSP is not, so the URL is refused."""
    service = MagicMock()
    service.get_packages_by_source_repo.return_value = []
    service.version_flags_complete.return_value = True
    with patch("sbom_graph_api.routes.api_v1.get_falkordb_service", return_value=service):
        ok = client.get("/api/v1/source/packages", query_string={"repo_url": f"\t{REPO} "})
        nbsp = client.get("/api/v1/source/packages", query_string={"repo_url": f"{REPO}\u00a0"})
    assert ok.status_code == 200
    assert service.get_packages_by_source_repo.call_args[0][0] == REPO
    assert nbsp.status_code == 400


def test_admin_delete_uses_the_normalised_purl(client) -> None:
    service = MagicMock()
    service.remove_policy_annotation.return_value = [{"annotation_id": "a"}]
    with (
        patch("sbom_graph_api.routes.admin.get_falkordb_service", return_value=service),
        patch("sbom_graph_api.routes.admin.get_current_user", return_value="admin"),
        patch("sbom_graph_api.routes.admin.audit"),
    ):
        ok = client.delete("/admin/policies/%20pkg%3Anpm%2Fleft-pad%401.3.0%09")
        nbsp = client.delete("/admin/policies/pkg%3Anpm%2Fleft-pad%401.3.0%C2%A0")
    assert ok.status_code == 200
    assert service.remove_policy_annotation.call_args[0][0] == PURL
    assert nbsp.status_code == 400
