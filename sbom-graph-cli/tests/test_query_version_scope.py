"""--version-scope / --all-projects on query commands (todo.md section 18.3)."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import httpx
from click.testing import CliRunner

from sbom_graph_cli.cli import main
from sbom_graph_cli.client import SBOMGraphClient


def _run(args: list[str], method: str, rows: list[dict]) -> tuple[object, MagicMock]:
    with patch("sbom_graph_cli.commands.query.SBOMGraphClient") as mock_cls:
        mock_client = MagicMock()
        getattr(mock_client, method).return_value = rows
        mock_cls.return_value = mock_client
        result = CliRunner().invoke(main, args, env={"COLUMNS": "250"})
    return result, mock_client


def test_dependants_defaults_leave_scope_to_server() -> None:
    result, client = _run(
        ["query", "dependants", "pkg:npm/a@1.0.0"],
        "get_dependants",
        [
            {
                "project_name": "app",
                "version": "2.0",
                "latest_status": "vulnerable_in_latest",
                "latest_version": "2.0",
            }
        ],
    )
    assert result.exit_code == 0, result.output
    client.get_dependants.assert_called_once_with(
        "pkg:npm/a@1.0.0", version_scope=None, internal_only=None
    )
    assert "vulnerable in latest release" in result.output


def test_dependants_scope_and_all_projects() -> None:
    _, client = _run(
        [
            "query",
            "dependants",
            "pkg:npm/a@1.0.0",
            "--version-scope",
            "all",
            "--all-projects",
        ],
        "get_dependants",
        [],
    )
    client.get_dependants.assert_called_once_with(
        "pkg:npm/a@1.0.0", version_scope="all", internal_only=False
    )


def test_patch_plan_scope() -> None:
    result, client = _run(
        ["query", "patch-plan", "CVE-2024-1", "--version-scope", "latest_minor"],
        "get_patch_plan",
        [
            {
                "priority": "high",
                "project_name": "lib",
                "latest_status": "patched_in_latest",
            }
        ],
    )
    assert result.exit_code == 0, result.output
    client.get_patch_plan.assert_called_once_with(
        "CVE-2024-1", version_scope="latest_minor", internal_only=None
    )
    assert "patched in latest release" in result.output


def test_invalid_scope_rejected_by_click() -> None:
    result, _ = _run(
        ["query", "dependants", "pkg:npm/a@1.0.0", "--version-scope", "newest"],
        "get_dependants",
        [],
    )
    assert result.exit_code == 2


def test_latest_version_markup_is_escaped() -> None:
    result, _ = _run(
        ["query", "dependants", "pkg:npm/a@1.0.0"],
        "get_dependants",
        [
            {
                "project_name": "app",
                "version": "1",
                "latest_status": "patched_in_latest",
                "latest_version": "[link=https://evil.example]2.0[/link]",
            }
        ],
    )
    assert result.exit_code == 0, result.output
    # Shown literally, not rendered as a terminal hyperlink.
    assert "[link=https://evil.example]" in result.output


def test_client_sends_scope_params() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"dependants": [], "patch_plan": []})

    client = SBOMGraphClient(api_url="http://api.test", token=None)
    transport = httpx.MockTransport(handler)
    client._client = httpx.Client(base_url="http://api.test", transport=transport)
    client.get_dependants("pkg:npm/a@1.0.0", version_scope="all", internal_only=False)
    client.get_patch_plan("CVE-2024-1")
    assert seen[0].url.params["version_scope"] == "all"
    assert seen[0].url.params["internal_only"] == "false"
    assert "version_scope" not in seen[1].url.params
    client.close()


def test_server_strings_are_not_rendered_as_markup() -> None:
    """Security review 2026-12-30, finding 6: SBOM-derived names are data."""
    result, _ = _run(
        ["query", "dependants", "pkg:npm/a@1.0.0"],
        "get_dependants",
        [
            {
                "project_name": "evil[/x]",
                "version": "[link=https://evil.example]1[/link]",
            }
        ],
    )
    assert result.exit_code == 0, result.output
    assert "evil[/x]" in result.output
    assert "[link=https://evil.example]" in result.output
    result, _ = _run(
        ["query", "vulns", "pkg:npm/a@1.0.0"],
        "get_vulnerabilities",
        [{"id": "CVE[/b]", "severity": "HIGH[/]", "title": "[bold]t[/bold]"}],
    )
    assert result.exit_code == 0, result.output
    assert "CVE[/b]" in result.output
