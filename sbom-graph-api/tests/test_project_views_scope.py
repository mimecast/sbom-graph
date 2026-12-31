"""Project and application views default to the latest version (design §9, R2)."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

DEPS = "sbom_graph_api.routes.reports.dependencies.get_falkordb_service"
INV = "sbom_graph_api.routes.reports.inventory.get_falkordb_service"
TRUST = "sbom_graph_api.routes.reports.trust_scores.get_falkordb_service"


def _service():
    s = MagicMock()
    s.version_flags_complete.return_value = True
    s.get_all_projects.return_value = []
    s.count_all_projects.return_value = 0
    s.count_unique_projects.return_value = 0
    s.find_snapshot_dependencies.return_value = []
    s.count_snapshot_dependencies.return_value = 0
    s.count_snapshot_applications.return_value = 0
    s.count_snapshot_dependency_versions.return_value = 0
    s.get_unreleased_in_production.return_value = []
    s.count_unreleased_in_production.return_value = 0
    s.get_application_risk_dashboard.return_value = []
    s.get_library_version_usage.return_value = {
        "library": {"project_name": "lib", "total_versions": 1},
        "total_dependants": 0,
        "versions": [{"version": "1.0", "dependant_count": 0, "dependants": []}],
    }
    s.get_target_version_recency.return_value = ("2.0", "1.0")
    s.get_direct_dependants.return_value = []
    return s


CASES = [
    ("/reports/projects?format=json", INV, ["get_all_projects", "count_all_projects"]),
    (
        "/reports/snapshots?format=json",
        DEPS,
        ["find_snapshot_dependencies", "count_snapshot_dependencies"],
    ),
    (
        "/reports/unreleased-in-prod?format=json",
        DEPS,
        ["get_unreleased_in_production", "count_unreleased_in_production"],
    ),
    ("/reports/multi-version-deps/lib?format=json", DEPS, ["get_library_version_usage"]),
    ("/reports/bipartite/lib?format=json", DEPS, ["get_direct_dependants"]),
    (
        "/reports/application-risk-dashboard?format=json",
        TRUST,
        ["get_application_risk_dashboard"],
    ),
]


def _scope_of(call):
    if "version_scope" in call.kwargs:
        return call.kwargs["version_scope"]
    return call.args[-1]


@pytest.mark.parametrize("url,target,methods", CASES)
def test_default_is_latest(client, url, target, methods):
    service = _service()
    with patch(target, return_value=service):
        resp = client.get(url)
        body = resp.get_data(as_text=True)  # streamed: consume inside the patch
    assert resp.status_code == 200, body[:300]
    for method in methods:
        assert _scope_of(getattr(service, method).call_args) == "latest", method


@pytest.mark.parametrize("url,target,methods", CASES)
def test_explicit_scope_and_validation(client, url, target, methods):
    service = _service()
    with patch(target, return_value=service):
        client.get(f"{url}&version_scope=all").get_data()
        for method in methods:
            assert _scope_of(getattr(service, method).call_args) == "all", method
        assert client.get(f"{url}&version_scope=bogus").status_code == 400


@pytest.mark.parametrize("url,target,methods", CASES)
def test_internal_only_default_unchanged(client, url, target, methods):
    """R2 changes the version default only; internal_only keeps its default (false)."""
    service = _service()
    with patch(target, return_value=service):
        client.get(url).get_data()
    call = getattr(service, methods[0]).call_args
    internal = call.kwargs.get("internal_only", call.args[1] if len(call.args) > 1 else None)
    assert internal is False


def test_bipartite_visualization_defaults_to_latest_dependants(client):
    """Review finding MEDIUM 4: the bipartite graph lists latest dependants by default."""
    service = _service()
    service.get_all_versions_of_project.return_value = ["1.0", "2.0"]
    with patch("sbom_graph_api.routes.visualizations.get_falkordb_service", return_value=service):
        assert client.get("/visualizations/bipartite/lib").status_code == 200
        assert service.get_direct_dependants.call_args.kwargs["version_scope"] == "latest"
        client.get("/visualizations/bipartite/lib?version_scope=all")
        assert service.get_direct_dependants.call_args.kwargs["version_scope"] == "all"
        assert client.get("/visualizations/bipartite/lib?version_scope=x").status_code == 400
