"""Query commands: vulns, deps, dependants, patch-plan, cve-impact."""

from __future__ import annotations

import json

import click
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from sbom_graph_cli.client import SBOMGraphClient


def _severity_style(severity: str) -> str:
    """Return rich style for severity badge."""
    s = (severity or "UNKNOWN").upper()
    if s == "CRITICAL":
        return "red bold"
    if s == "HIGH":
        return "orange1"
    if s == "MEDIUM":
        return "yellow1"
    if s == "LOW":
        return "blue"
    return "dim"


#: Labels say "latest release", never "safe": nothing records what is
#: deployed (threat model SF5).
_STATUS_LABELS = {
    "vulnerable_in_latest": "[red]vulnerable in latest release[/]",
    "patched_in_latest": "[blue]patched in latest release[/]",
    "unknown": "[dim]unknown[/]",
}

_scope_option = click.option(
    "--version-scope",
    type=click.Choice(["latest", "latest_minor", "all"]),
    default=None,
    help=(
        "Which versions of each dependant project to list: its latest release "
        "(server default), the latest of each minor line, or all versions."
    ),
)
_all_projects_option = click.option(
    "--all-projects",
    is_flag=True,
    default=False,
    help="Include external projects (the server default is internal projects only).",
)


def _cell(value: object) -> str:
    """Server data as a table cell: escaped, so SBOM-derived text such as
    ``[link=...]`` or ``[/x]`` is shown literally, never parsed as Rich markup
    (security review 2026-12-30, finding 6)."""
    return escape(str(value))


def _status_cell(item: dict) -> str:
    """Rich cell for an item's latest_status (and latest version, escaped)."""
    label = _STATUS_LABELS.get(item.get("latest_status") or "", "-")
    latest = item.get("latest_version")
    return f"{label} ({escape(str(latest))})" if latest else label


@click.group("query")
def query() -> None:
    """Query vulnerabilities, dependencies, and patch plans."""


@query.command("vulns")
@click.argument("purl", type=str)
@click.pass_context
def vulns(ctx: click.Context, purl: str) -> None:
    """List vulnerabilities for a package (by PURL)."""
    if not purl.startswith("pkg:"):
        click.echo(click.style("PURL must start with 'pkg:'", fg="red"), err=True)
        raise SystemExit(2)

    client = SBOMGraphClient(api_url=ctx.obj["api_url"], token=ctx.obj["token"])
    try:
        vulns_list = client.get_vulnerabilities(purl)
        if ctx.obj["output_format"] == "json":
            out = {"purl": purl, "vulnerabilities": vulns_list}
            click.echo(json.dumps(out, indent=2))
        else:
            table = Table(title=f"Vulnerabilities: {_cell(purl[:60])}...")
            table.add_column("ID", style="cyan")
            table.add_column("Severity", style="bold")
            table.add_column("CVSS", justify="right")
            table.add_column("Title", style="dim")
            table.add_column("Latest release")
            for v in vulns_list:
                vid = v.get("id") or v.get("defect_id", "-")
                sev = v.get("severity", "UNKNOWN")
                cvss = v.get("cvss") or v.get("cvss_score", "-")
                if isinstance(cvss, (int, float)):
                    cvss = str(cvss)
                title = (v.get("title") or v.get("description") or "-")[:50]
                style = _severity_style(sev)
                table.add_row(
                    _cell(vid),
                    f"[{style}]{_cell(sev)}[/]",
                    _cell(cvss),
                    _cell(title),
                    _status_cell(v),
                )
            Console().print(table)
    finally:
        client.close()


@query.command("deps")
@click.argument("purl", type=str)
@click.pass_context
def deps(ctx: click.Context, purl: str) -> None:
    """List dependencies (direct and transitive) for a package."""
    if not purl.startswith("pkg:"):
        click.echo(click.style("PURL must start with 'pkg:'", fg="red"), err=True)
        raise SystemExit(2)

    client = SBOMGraphClient(api_url=ctx.obj["api_url"], token=ctx.obj["token"])
    try:
        deps_list = client.get_dependencies(purl)
        if ctx.obj["output_format"] == "json":
            click.echo(json.dumps({"purl": purl, "dependencies": deps_list}, indent=2))
        else:
            table = Table(title=f"Dependencies: {_cell(purl[:60])}...")
            table.add_column("Package", style="cyan")
            table.add_column("Version", style="green")
            table.add_column("Type", style="dim")
            for d in deps_list:
                if d.get("dependency_project") == "(no dependencies)":
                    table.add_row("(no dependencies)", "-", "-")
                    break
                pkg = d.get("dependency_project", d.get("project_name", "-"))
                ver = d.get("dependency_version", d.get("version", "-"))
                depth = d.get("depth", 1)
                dep_type = "direct" if depth == 1 else "transitive"
                table.add_row(_cell(pkg), _cell(ver), dep_type)
            Console().print(table)
    finally:
        client.close()


@query.command("dependants")
@click.argument("purl", type=str)
@_scope_option
@_all_projects_option
@click.pass_context
def dependants(
    ctx: click.Context, purl: str, version_scope: str | None, all_projects: bool
) -> None:
    """List dependants (reverse dependencies) for a package.

    By default the server lists only the latest release of each internal
    dependant project; use --version-scope all and --all-projects to widen.
    """
    if not purl.startswith("pkg:"):
        click.echo(click.style("PURL must start with 'pkg:'", fg="red"), err=True)
        raise SystemExit(2)

    client = SBOMGraphClient(api_url=ctx.obj["api_url"], token=ctx.obj["token"])
    try:
        deps_list = client.get_dependants(
            purl,
            version_scope=version_scope,
            internal_only=False if all_projects else None,
        )
        if ctx.obj["output_format"] == "json":
            click.echo(json.dumps({"purl": purl, "dependants": deps_list}, indent=2))
        else:
            table = Table(title=f"Dependants: {_cell(purl[:60])}...")
            table.add_column("Package", style="cyan")
            table.add_column("Version", style="green")
            table.add_column("Partition", justify="right")
            table.add_column("Latest release")
            for d in deps_list:
                pkg = d.get("project_name", d.get("project", "-"))
                ver = d.get("version", d.get("version_name", "-"))
                part = d.get("partition", d.get("max_partition", "-"))
                table.add_row(_cell(pkg), _cell(ver), _cell(part), _status_cell(d))
            Console().print(table)
    finally:
        client.close()


@query.command("patch-plan")
@click.argument("defect_id", type=str)
@_scope_option
@_all_projects_option
@click.pass_context
def patch_plan(
    ctx: click.Context, defect_id: str, version_scope: str | None, all_projects: bool
) -> None:
    """Show patch plan for a vulnerability (CVE/GHSA/OSV ID).

    By default the server lists only the latest release of each internal
    dependant project (the affected versions are always listed).
    """
    client = SBOMGraphClient(api_url=ctx.obj["api_url"], token=ctx.obj["token"])
    try:
        plan = client.get_patch_plan(
            defect_id,
            version_scope=version_scope,
            internal_only=False if all_projects else None,
        )
        if ctx.obj["output_format"] == "json":
            out = {"defect_id": defect_id, "patch_plan": plan}
            click.echo(json.dumps(out, indent=2))
        else:
            table = Table(title=f"Patch Plan: {_cell(defect_id)}")
            table.add_column("Priority", style="cyan")
            table.add_column("Package", style="green")
            table.add_column("Version", style="dim")
            table.add_column("Direct?", justify="center")
            table.add_column("Dependants", justify="right")
            table.add_column("Action", style="yellow")
            table.add_column("Latest release")
            for p in plan:
                prio = p.get("priority", p.get("level", "-"))
                pkg = p.get("project_name", p.get("package", "-"))
                ver = p.get("version_name", p.get("version", "-"))
                direct = "Yes" if p.get("is_direct", False) else "No"
                count = p.get("dependant_count", p.get("dependants", 0))
                action = p.get("recommended_action", p.get("action", "-"))
                table.add_row(
                    _cell(prio),
                    _cell(pkg),
                    _cell(ver),
                    direct,
                    _cell(count),
                    _cell(action),
                    _status_cell(p),
                )
            Console().print(table)
    finally:
        client.close()


@query.command("cve-impact")
@click.argument("defect_id", type=str)
@_scope_option
@_all_projects_option
@click.pass_context
def cve_impact(
    ctx: click.Context, defect_id: str, version_scope: str | None, all_projects: bool
) -> None:
    """Show a CVE's direct dependants and affected applications.

    By default the server lists the latest release of each internal project
    that depends directly on an affected version, and of each internal
    application that reaches one over any path (with an example path).
    """
    client = SBOMGraphClient(api_url=ctx.obj["api_url"], token=ctx.obj["token"])
    try:
        impact = client.get_cve_impact(
            defect_id,
            version_scope=version_scope,
            internal_only=False if all_projects else None,
        )
        if ctx.obj["output_format"] == "json":
            click.echo(json.dumps(impact, indent=2))
            return
        console = Console()
        direct = Table(title=f"Direct dependants: {_cell(defect_id)}")
        direct.add_column("Project", style="green")
        direct.add_column("Version", style="dim")
        direct.add_column("Depends on")
        direct.add_column("Latest release")
        for d in impact.get("direct_dependants", []):
            direct.add_row(
                _cell(d.get("project_name", "-")),
                _cell(d.get("version", "-")),
                _cell(", ".join(d.get("via") or [])),
                _status_cell(d),
            )
        console.print(direct)
        apps = Table(title=f"Affected applications: {_cell(defect_id)}")
        apps.add_column("Application", style="green")
        apps.add_column("Version", style="dim")
        apps.add_column("Example path")
        apps.add_column("Latest release")
        for a in impact.get("affected_applications", []):
            apps.add_row(
                _cell(a.get("project_name", "-")),
                _cell(a.get("version", "-")),
                _cell(" -> ".join(a.get("path") or [])),
                _status_cell(a),
            )
        console.print(apps)
        if (impact.get("stats") or {}).get("truncated"):
            console.print(
                "[yellow]The walk stopped at its depth, node or edge limit; "
                "statuses beyond it are unknown.[/]"
            )
        if impact.get("version_flags_complete") is False:
            console.print(
                "[yellow]Latest-release flags or dependant counts are not up to "
                "date; results may include older releases until the daily "
                "reconcile runs.[/]"
            )
    finally:
        client.close()
