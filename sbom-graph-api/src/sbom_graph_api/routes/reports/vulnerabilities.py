"""Vulnerability reports: listing, dependants, freshness, VEX."""

from urllib.parse import urlencode

from flask import (
    Response,
    jsonify,
    render_template,
    request,
    url_for,
)
from markupsafe import escape

from sbom_graph_api.exports.json_format import (
    enrichment_coverage_json,
    incident_response_json,
    vex_coverage_json,
    vulnerability_dependants_json,
)
from sbom_graph_api.exports.streaming import (
    SheetSpec,
    stream_json_response,
    stream_multi_sheet_workbook_response,
)
from sbom_graph_api.routes.auth import auth_required
from sbom_graph_api.routes.reports import bp
from sbom_graph_api.routes.reports._common import (
    _safe_int,
    get_internal_title,
    parse_pagination,
    render_paged_report,
    ts,
)
from sbom_graph_api.services.falkordb_service import get_falkordb_service, iterate_pages
from sbom_graph_api.utils.validation import (
    build_url_with_params,
    validate_boolean,
    validate_defect_id,
    validate_defect_id_match_filter,
    validate_format,
    validate_max_depth,
    validate_vex_filter,
)
from sbom_graph_api.utils.version_scope import (
    STATUS_LABELS,
    ScopeArgs,
    parse_scope_args,
)
from sbom_graph_api.visualizations.blast_radius import create_blast_radius_graph


def _scope_title(base: str, scope: ScopeArgs) -> str:
    """Report title naming both filters, e.g. "Internal Vulnerabilities (latest release per project)"."""
    return f"{get_internal_title(base, scope.internal_only)} ({scope.label.lower()})"


def _status_label(status: str | None) -> str:
    """Excel/HTML label for a latest_status value ("" when absent)."""
    return STATUS_LABELS.get(status or "", "")


# ------------------------------------------------------------------
# All vulnerabilities
# ------------------------------------------------------------------


@bp.route("/vulnerabilities")
@auth_required
def all_vulnerabilities() -> Response | tuple[Response, int]:
    """Report of all vulnerabilities ordered by severity.

    Query Parameters:
        format: 'excel' or 'json' to download (default: html)
        internal_only: 'true' (default) for internal-labeled nodes only;
            'false' for all projects
        version_scope: 'latest' (default), 'latest_minor' or 'all'; filters
            the affected versions in the query (todo.md section 18)
        vex_filter: 'all' (default), 'hide_not_affected', or
            'under_investigation'
        defect_id_match: Optional defect id prefix or ``*`` glob
            (e.g. ``CVE-2024``, ``GHSA-*-abc``). Matched case-insensitively.

    Returns:
        HTML table, Excel download, or JSON. Each row carries
        ``project_status`` (vulnerable / patched in latest release).
    """
    output_format = validate_format(request.args.get("format"))
    scope = parse_scope_args(request.args)
    if not isinstance(scope, ScopeArgs):
        return scope
    internal_only = scope.internal_only
    version_scope = scope.version_scope
    vex_filter = validate_vex_filter(request.args.get("vex_filter"))
    defect_id_match = validate_defect_id_match_filter(request.args.get("defect_id_match"))
    req = parse_pagination()
    service = get_falkordb_service()
    flags_complete = bool(service.version_flags_complete())
    base_url = "/reports/vulnerabilities"
    params: dict = {
        **scope.url_params(),
        "vex_filter": vex_filter if vex_filter != "all" else None,
        "defect_id_match": defect_id_match,
    }
    title = _scope_title("Vulnerabilities", scope)
    filename = "vulnerabilities_internal.xlsx" if internal_only else "vulnerabilities.xlsx"

    def fetch_page(offset: int, limit: int) -> list[dict]:
        return service.get_all_vulnerabilities_paged(
            internal_only,
            defect_id_match,
            vex_filter,
            offset=offset,
            limit=limit,
            version_scope=version_scope,
        )

    def count() -> int:
        return service.count_all_vulnerabilities(
            internal_only, defect_id_match, vex_filter, version_scope=version_scope
        )

    def _stats() -> dict:
        return service.get_vulnerability_summary_stats(
            internal_only, defect_id_match, version_scope=version_scope
        )

    def _status_cell(v: dict, status: str) -> str:
        return ", ".join(
            p["project_name"] for p in v.get("project_status", []) if p.get("status") == status
        )

    def to_export_cells(v: dict) -> list:
        return [
            v.get("defect_id", ""),
            v.get("severity", ""),
            v.get("cvss_score", ""),
            v.get("title", ""),
            v.get("cwe_id", ""),
            v.get("published_date", ""),
            v.get("vex_status", ""),
            len(v.get("affected_versions", [])),
            _status_cell(v, "vulnerable_in_latest"),
            _status_cell(v, "patched_in_latest"),
            _status_label(v.get("consumer_status")),
            ", ".join(v.get("consuming_apps") or []),
            v.get("consuming_apps_min_count", 0),
            "Yes" if v.get("consumers_approximate") else "No",
            _status_label(v.get("direct_status")),
            ", ".join(v.get("direct_dependants") or []),
            v.get("direct_dependants_min_count", 0),
        ]

    export_headers = [
        "Defect ID",
        "Severity",
        "CVSS",
        "Title",
        "CWE",
        "Published",
        "VEX Status",
        "Affected Count",
        "Vulnerable in latest release",
        "Patched in latest release",
        "Latest applications",
        "Consuming applications (sample)",
        "Consuming applications (at least)",
        "Consumer counts approximate",
        "Latest direct dependants",
        "Direct dependants (sample)",
        "Direct dependants (at least)",
    ]

    if output_format == "excel":
        stats_v = _stats()
        sc = stats_v.get("severity_counts", {})
        _total_v = stats_v.get("total", 0)
        _with_vex = stats_v.get("with_vex", 0)
        _vex_pct = round(_with_vex / _total_v * 100, 1) if _total_v else 0.0
        summary_rows = [
            ["Total Vulnerabilities", _total_v],
            ["Critical", sc.get("CRITICAL", 0)],
            ["High", sc.get("HIGH", 0)],
            ["Medium", sc.get("MEDIUM", 0)],
            ["Low", sc.get("LOW", 0)],
            ["VEX Coverage", f"{_vex_pct}%"],
            ["Version Scope", scope.label],
            ["Filter Mode", "Internal Only" if internal_only else "All"],
            ["Version Flags Complete", "Yes" if flags_complete else "No"],
        ]
        rows = (to_export_cells(r) for page in iterate_pages(fetch_page) for r in page)
        return stream_multi_sheet_workbook_response(
            [
                SheetSpec(title=title[:31] or "Vulnerabilities", headers=export_headers, rows=rows),
                SheetSpec(title="Summary", headers=["Metric", "Value"], rows=iter(summary_rows)),
            ],
            filename,
        )

    if output_format == "json":
        stats_v = _stats()
        total_v = stats_v["total"]
        severity_counts = stats_v["severity_counts"]
        total_affected = stats_v["total_affected"]
        with_vex = stats_v["with_vex"]
        vex_coverage_pct = round(with_vex / total_v * 100, 1) if total_v else 0.0
        meta = {
            "report_type": "vulnerabilities",
            "generated_at": ts(),
            "filter": "internal_only" if internal_only else "all",
            **scope.meta(flags_complete),
        }
        stats = {
            "total_vulnerabilities": total_v,
            "total_affected_versions": total_affected,
            "by_severity": severity_counts,
            "vex_coverage_pct": vex_coverage_pct,
        }
        fn = "vulnerabilities_internal.json" if internal_only else "vulnerabilities.json"
        json_rows = (r for page in iterate_pages(fetch_page) for r in page)
        return stream_json_response(meta, json_rows, fn, stats=stats)

    # HTML — paginated custom template
    def _stats_builder(total: int) -> dict:
        _s = _stats()
        _total = _safe_int(_s.get("total"), total)
        _with_vex = _safe_int(_s.get("with_vex"), 0)
        _vex_pct = round(_with_vex / _total * 100, 1) if _total else 0.0
        sc = _s.get("severity_counts", {})
        return {
            "Total Vulnerabilities": _total,
            "Total Affected Versions": _safe_int(_s.get("total_affected"), 0),
            "Critical": sc.get("CRITICAL", 0),
            "High": sc.get("HIGH", 0),
            "Medium": sc.get("MEDIUM", 0),
            "Low": sc.get("LOW", 0),
            "VEX Coverage": f"{_vex_pct}%",
        }

    def _page_ctx(page: list[dict]) -> dict:
        return {"vulnerabilities": page}

    return render_paged_report(
        req=req,
        output_format="html",
        fetch_page=fetch_page,
        count=count,
        headers=[],
        to_cells=lambda v: [],
        title=title,
        base_url=base_url,
        params=params,
        filename_stem="vulnerabilities_internal" if internal_only else "vulnerabilities",
        report_type="vulnerabilities",
        schema_url="/schemas/vulnerabilities",
        stats_builder=_stats_builder,
        template="vulnerabilities.html",
        internal_only=internal_only,
        extra_context={
            "vex_filter": vex_filter,
            "defect_id_match": defect_id_match or "",
            "version_scope": version_scope,
            "version_flags_complete": flags_complete,
            "scope_query": urlencode(scope.url_params()),
            "excel_url": build_url_with_params(
                base_url,
                format="excel",
                internal_only=internal_only,
                vex_filter=vex_filter,
                defect_id_match=defect_id_match,
                version_scope=version_scope,
                internal_only_default=True,
            ),
            "json_url": build_url_with_params(
                base_url,
                format="json",
                internal_only=internal_only,
                vex_filter=vex_filter,
                defect_id_match=defect_id_match,
                version_scope=version_scope,
                internal_only_default=True,
            ),
        },
        page_context_fn=_page_ctx,
    )


# ------------------------------------------------------------------
# Vulnerability dependants
# ------------------------------------------------------------------


@bp.route("/vulnerability-dependants/<defect_id>")
@auth_required
def vulnerability_dependants(
    defect_id: str,
) -> Response | tuple[Response, int]:
    """Report of all dependants affected by a vulnerability.

    Path Parameters:
        defect_id: The vulnerability ID (e.g. CVE-2021-44228)

    Query Parameters:
        format: 'excel' or 'json' to download (default: html)
        max_depth: Maximum traversal depth (default: 50)
        internal_only: 'true' (default) for internal-labeled nodes only;
            'false' for all projects
        version_scope: 'latest' (default), 'latest_minor' or 'all'. The walk
            visits every version; the scope selects the listed dependants.

    Returns:
        HTML table, Excel download, or JSON. Each dependant carries
        ``latest_status``.
    """
    if not validate_defect_id(defect_id):
        return jsonify({"error": "Invalid defect ID"}), 400

    output_format = validate_format(request.args.get("format"))
    max_depth = validate_max_depth(request.args.get("max_depth", type=int))
    scope = parse_scope_args(request.args)
    if not isinstance(scope, ScopeArgs):
        return scope
    internal_only = scope.internal_only

    service = get_falkordb_service()
    flags_complete = bool(service.version_flags_complete())

    vuln = service.get_vulnerability_by_id(defect_id, internal_only=False)
    if not vuln:
        return Response(
            f"Vulnerability not found: {escape(defect_id)}",
            status=404,
        )

    deps = service.get_vulnerability_dependants(
        defect_id=defect_id,
        max_depth=max_depth,
        internal_only=internal_only,
        version_scope=scope.version_scope,
    )

    max_partition = max((d.get("partition", 0) for d in deps), default=0)
    unique_projects = len({d["project_name"] for d in deps})
    partition_counts: dict[int, int] = {}
    for dep in deps:
        p = dep.get("partition", 0)
        partition_counts[p] = partition_counts.get(p, 0) + 1

    if output_format == "excel":
        fn = f"vulnerability_dependants_{defect_id}.xlsx"
        main_headers = [
            "Partition",
            "Project Name",
            "Version",
            "Is Internal",
            "Affected Via (Project)",
            "Affected Via (Version)",
            "Latest Version",
            "Latest Release Status",
        ]
        main_rows = []
        for d in deps:
            affected_by = d.get("affected_by", [])
            main_rows.append(
                [
                    d.get("partition", 0),
                    d.get("project_name", ""),
                    d.get("version", ""),
                    "Yes" if d.get("is_internal") else "No",
                    ", ".join(a.get("project_name", "") for a in affected_by),
                    ", ".join(a.get("version", "") for a in affected_by),
                    d.get("latest_version") or "",
                    _status_label(d.get("latest_status")),
                ]
            )
        vuln_rows = [
            ["ID", vuln.get("defect_id", "")],
            ["Severity", vuln.get("severity", "")],
            ["CVSS Score", vuln.get("cvss_score", 0)],
            ["Title", vuln.get("title", "")],
            ["CWE", vuln.get("cwe_id", "")],
            ["Published Date", vuln.get("published_date", "")],
            ["Description", vuln.get("description", "")],
        ]
        summary_rows: list[list] = [
            ["Total Dependants", len(deps)],
            ["Max Partition", max_partition],
            ["Unique Projects", unique_projects],
            ["Filter Mode", "Internal Only" if internal_only else "All"],
            ["Version Scope", scope.label],
            ["Version Flags Complete", "Yes" if flags_complete else "No"],
            ["By Partition", ""],
        ]
        for partition in sorted(partition_counts):
            summary_rows.append([f"Partition {partition}", partition_counts[partition]])
        sheets = [
            SheetSpec(title="Affected Dependants", headers=main_headers, rows=main_rows),
            SheetSpec(title="Vulnerability", headers=["Field", "Value"], rows=vuln_rows),
            SheetSpec(title="Summary", headers=["Metric", "Value"], rows=summary_rows),
        ]
        return stream_multi_sheet_workbook_response(sheets, fn)

    if output_format == "json":
        payload, fn = vulnerability_dependants_json(
            vuln,
            deps,
            internal_only,
            defect_id,
            max_partition,
            unique_projects,
            partition_counts,
            scope_meta=scope.meta(flags_complete),
        )
        meta = {k: v for k, v in payload.items() if k != "dependants"}
        return stream_json_response(
            meta, iter(payload.get("dependants", [])), fn, data_key="dependants"
        )

    # HTML table
    title = f"Dependants Affected by {defect_id} ({scope.label.lower()})"
    base_url = f"/reports/vulnerability-dependants/{defect_id}"

    html = render_template(
        "vulnerability_dependants.html",
        title=title,
        vulnerability=vuln,
        internal_only=internal_only,
        version_scope=scope.version_scope,
        version_flags_complete=flags_complete,
        dependants=deps,
        stats={
            "Total Dependants": len(deps),
            "Max Partition": max_partition,
            "Unique Projects": unique_projects,
        },
        excel_url=build_url_with_params(
            base_url,
            format="excel",
            max_depth=max_depth,
            internal_only=internal_only,
            version_scope=scope.version_scope,
            internal_only_default=True,
        ),
        json_url=build_url_with_params(
            base_url,
            format="json",
            max_depth=max_depth,
            internal_only=internal_only,
            version_scope=scope.version_scope,
            internal_only_default=True,
        ),
        schema_url="/schemas/vulnerability-dependants",
    )

    return Response(html, mimetype="text/html")


# ------------------------------------------------------------------
# CVE impact (design §9, R3/R4)
# ------------------------------------------------------------------

#: Default and bound of the CVE impact walk depth.
CVE_IMPACT_DEFAULT_DEPTH = 25
#: Rows per section on the HTML page; Excel and JSON carry every row (the
#: walk itself is capped by FalkorDBService.MAX_IMPACT_NODES; review finding
#: MEDIUM 3).
CVE_IMPACT_HTML_ROWS = 1000


def cve_impact_excel_sheets(defect_id: str, impact: dict, meta: dict) -> list[SheetSpec]:
    """Excel sheets for a CVE impact result (shared by the report route)."""
    direct_rows = [
        [
            d["project_name"],
            d["project_group"],
            d["version"],
            "Yes" if d["is_internal"] else "No",
            ", ".join(d.get("via") or []),
            d.get("latest_version") or "",
            _status_label(d.get("latest_status")),
        ]
        for d in impact["direct_dependants"]
    ]
    app_rows = [
        [
            a["project_name"],
            a["project_group"],
            a["version"],
            "Yes" if a["is_internal"] else "No",
            a["depth"],
            " -> ".join(a.get("path") or []),
            a.get("latest_version") or "",
            _status_label(a.get("latest_status")),
        ]
        for a in impact["affected_applications"]
    ]
    affected_rows = [
        [
            a["project_name"],
            a["project_group"],
            a["version"],
            a.get("vex_status") or "",
            "Yes" if a["exposed"] else "No",
        ]
        for a in impact["affected_versions"]
    ]
    stats = impact["stats"]
    summary_rows = [
        ["Defect", defect_id],
        ["Version Scope", meta["version_scope"]],
        ["Internal Only", "Yes" if meta["internal_only"] else "No"],
        ["Version Flags Complete", "Yes" if meta.get("version_flags_complete") else "No"],
        ["Direct Dependants", stats["direct_dependants"]],
        ["Affected Applications", stats["affected_applications"]],
        ["Affected Versions", stats["affected_versions"]],
        ["Exposed Versions (VEX)", stats["exposed_versions"]],
        ["Max Depth", stats["max_depth"]],
        ["Walk Truncated", "Yes" if stats["truncated"] else "No"],
    ]
    return [
        SheetSpec(
            title="Direct Dependants",
            headers=[
                "Project",
                "Group",
                "Version",
                "Internal",
                "Depends On",
                "Latest Version",
                "Latest Release Status",
            ],
            rows=direct_rows,
        ),
        SheetSpec(
            title="Affected Applications",
            headers=[
                "Application",
                "Group",
                "Version",
                "Internal",
                "Depth",
                "Example Path",
                "Latest Version",
                "Latest Release Status",
            ],
            rows=app_rows,
        ),
        SheetSpec(
            title="Affected Versions",
            headers=["Project", "Group", "Version", "VEX Status", "Exposed"],
            rows=affected_rows,
        ),
        SheetSpec(title="Summary", headers=["Metric", "Value"], rows=summary_rows),
    ]


@bp.route("/cve-impact/<defect_id>")
@auth_required
def cve_impact(defect_id: str) -> Response | tuple[Response, int]:
    """CVE impact: direct dependants and affected applications.

    Path Parameters:
        defect_id: The vulnerability ID (validated; 400 otherwise).

    Query Parameters:
        format: 'excel' or 'json' to download (default: html)
        version_scope: 'latest' (default), 'latest_minor' or 'all'. Filters
            the reported endpoints (the direct dependant, the application);
            paths may pass through older versions.
        internal_only: 'true' (default) lists internal endpoints only; the
            walk still crosses external packages.
        max_depth: Walk depth bound for the applications section
            (default 25, max 100). A cut-off sets ``truncated`` and makes
            statuses ``unknown``, never ``patched_in_latest``.

    Returns:
        HTML page, Excel download or JSON; 404 when the defect is unknown.
    """
    if not validate_defect_id(defect_id):
        return jsonify({"error": "Invalid defect ID"}), 400
    output_format = validate_format(request.args.get("format"))
    max_depth = validate_max_depth(
        request.args.get("max_depth", type=int), default=CVE_IMPACT_DEFAULT_DEPTH
    )
    scope = parse_scope_args(request.args)
    if not isinstance(scope, ScopeArgs):
        return scope
    service = get_falkordb_service()
    impact = service.get_cve_impact(
        defect_id,
        version_scope=scope.version_scope,
        internal_only=scope.internal_only,
        max_depth=max_depth or CVE_IMPACT_DEFAULT_DEPTH,
    )
    if impact is None:
        return jsonify({"error": "Vulnerability not found"}), 404
    flags_complete = bool(service.version_flags_complete())
    meta = scope.meta(flags_complete)

    if output_format == "json":
        return jsonify(
            {
                "report_type": "cve-impact",
                "generated_at": ts(),
                "defect_id": defect_id,
                **meta,
                **impact,
            }
        )
    if output_format == "excel":
        return stream_multi_sheet_workbook_response(
            cve_impact_excel_sheets(defect_id, impact, meta),
            f"cve_impact_{defect_id}.xlsx",
        )

    base_url = f"/reports/cve-impact/{defect_id}"
    params = {
        "max_depth": max_depth,
        "internal_only": scope.internal_only,
        "version_scope": scope.version_scope,
        "internal_only_default": True,
    }
    html = render_template(
        "cve_impact.html",
        title=f"Impact of {defect_id} ({scope.label.lower()})",
        defect_id=defect_id,
        vulnerability=service.get_vulnerability_by_id(defect_id) or {},
        impact=impact,
        internal_only=scope.internal_only,
        version_scope=scope.version_scope,
        version_flags_complete=flags_complete,
        status_labels=STATUS_LABELS,
        html_rows=CVE_IMPACT_HTML_ROWS,
        excel_url=build_url_with_params(base_url, format="excel", **params),
        json_url=build_url_with_params(base_url, format="json", **params),
    )
    return Response(html, mimetype="text/html")


# ------------------------------------------------------------------
# Incident response
# ------------------------------------------------------------------


@bp.route("/incident-response/<defect_id>")
@auth_required
def incident_response(defect_id: str) -> Response | tuple[Response, int]:
    """Incident response page: blast radius graph and patch plan table.

    Path Parameters:
        defect_id: The vulnerability ID (e.g., CVE-2021-44228)

    Query Parameters:
        format: 'html', 'excel', or 'json' (default: html)
        internal_only: 'true' (default) for internal-labeled nodes only
        version_scope: 'latest' (default), 'latest_minor' or 'all'; selects
            the listed dependants and patch-plan levels 1..N
        max_depth: Maximum traversal depth (default: 50)

    Returns:
        HTML page, Excel download, or JSON
    """
    if not validate_defect_id(defect_id):
        return jsonify({"error": "Invalid defect ID"}), 400

    output_format = validate_format(request.args.get("format"))
    max_depth = validate_max_depth(request.args.get("max_depth", type=int))
    scope = parse_scope_args(request.args)
    if not isinstance(scope, ScopeArgs):
        return scope
    internal_only = scope.internal_only

    service = get_falkordb_service()
    flags_complete = bool(service.version_flags_complete())

    vuln = service.get_vulnerability_by_id(defect_id, internal_only=False)
    if not vuln:
        return Response(
            f"Vulnerability not found: {escape(defect_id)}",
            status=404,
        )

    blast_radius = service.get_blast_radius(
        defect_id=defect_id,
        max_depth=max_depth or 50,
        internal_only=internal_only,
        version_scope=scope.version_scope,
    )
    patch_plan = service.get_patch_plan(
        defect_id=defect_id,
        internal_only=internal_only,
        version_scope=scope.version_scope,
    )

    base_url = f"/reports/incident-response/{defect_id}"

    if output_format == "excel":
        fn = f"incident_response_{defect_id}.xlsx"
        patch_headers = [
            "Package",
            "Version",
            "PURL",
            "Fix Version",
            "Severity",
            "Latest Version",
            "Latest Release Status",
        ]
        blast_headers = ["Affected Application", "Partition", "Latest Release Status"]

        def _patch_rows():
            for item in patch_plan:
                yield [
                    item.get("project_name", ""),
                    item.get("version_name", ""),
                    item.get("purl", ""),
                    item.get("fix_version", ""),
                    item.get("severity", ""),
                    item.get("latest_version") or "",
                    _status_label(item.get("latest_status")),
                ]

        def _blast_rows():
            for app in blast_radius.get("affected_applications", []):
                if isinstance(app, dict):
                    yield [
                        app.get("project_name", str(app)),
                        app.get("partition", ""),
                        _status_label(app.get("latest_status")),
                    ]
                else:
                    yield [str(app), "", ""]

        short_id = defect_id[:28]
        return stream_multi_sheet_workbook_response(
            [
                SheetSpec(
                    title=f"Blast Radius - {short_id}", headers=blast_headers, rows=_blast_rows()
                ),
                SheetSpec(title="Patch Plan", headers=patch_headers, rows=_patch_rows()),
            ],
            fn,
        )

    if output_format == "json":
        payload, fn = incident_response_json(
            defect_id,
            blast_radius,
            patch_plan,
            internal_only,
            scope_meta=scope.meta(flags_complete),
        )
        meta = {k: v for k, v in payload.items() if k not in ("patch_plan",)}
        return stream_json_response(
            meta, iter(payload.get("patch_plan", [])), fn, data_key="patch_plan"
        )

    graph_url = (
        url_for("reports.incident_response_graph", defect_id=defect_id)
        + "?"
        + urlencode({"max_depth": max_depth or 50, **scope.url_params()})
    )

    html = render_template(
        "incident_response.html",
        title=f"Incident Response: {defect_id} ({scope.label.lower()})",
        defect_id=defect_id,
        vulnerability=vuln,
        blast_radius=blast_radius,
        patch_plan=patch_plan,
        internal_only=internal_only,
        version_scope=scope.version_scope,
        version_flags_complete=flags_complete,
        graph_url=graph_url,
        stats={
            "Total Affected Packages": len(patch_plan),
            "Affected Applications": len(blast_radius.get("affected_applications", [])),
            "Blast Radius Depth": blast_radius.get("max_partition", 0),
        },
        excel_url=build_url_with_params(
            base_url,
            format="excel",
            max_depth=max_depth,
            internal_only=internal_only,
            version_scope=scope.version_scope,
            internal_only_default=True,
        ),
        json_url=build_url_with_params(
            base_url,
            format="json",
            max_depth=max_depth,
            internal_only=internal_only,
            version_scope=scope.version_scope,
            internal_only_default=True,
        ),
        schema_url="/schemas/incident-response",
    )

    return Response(html, mimetype="text/html")


@bp.route("/incident-response/<defect_id>/graph")
@auth_required
def incident_response_graph(defect_id: str) -> Response | tuple[Response, int]:
    """Return the blast radius graph as standalone HTML for iframe embedding."""
    if not validate_defect_id(defect_id):
        return jsonify({"error": "Invalid defect ID"}), 400

    max_depth = validate_max_depth(request.args.get("max_depth", type=int))
    scope = parse_scope_args(request.args)
    if not isinstance(scope, ScopeArgs):
        return scope

    service = get_falkordb_service()
    blast_radius = service.get_blast_radius(
        defect_id=defect_id,
        max_depth=max_depth or 50,
        internal_only=scope.internal_only,
        version_scope=scope.version_scope,
    )

    graph_html = create_blast_radius_graph(
        blast_radius.get("graph_nodes", []),
        blast_radius.get("graph_edges", []),
        height="600px",
        width="100%",
    )

    return Response(graph_html, mimetype="text/html")


# ------------------------------------------------------------------
# Vulnerability freshness
# ------------------------------------------------------------------


@bp.route("/vulnerability-freshness")
@auth_required
def vulnerability_freshness() -> Response | tuple[str | Response, int]:
    """Report showing enrichment freshness for all packages."""
    internal_only = validate_boolean(request.args.get("internal_only"))
    output_format = validate_format(request.args.get("format", "html"))
    req = parse_pagination(request.args)
    service = get_falkordb_service()

    def fetch_page(offset: int, limit: int) -> list:
        return service.get_vulnerability_freshness(
            internal_only=internal_only, limit=limit, offset=offset
        )

    def count() -> int:
        return service.count_vulnerability_freshness(internal_only=internal_only)

    def to_cells(d: dict) -> list:
        return [
            d.get("project_group", ""),
            d.get("project_name", ""),
            d.get("version_name", ""),
            d.get("purl", ""),
            d.get("last_enriched_at") or "Never",
        ]

    def stats_builder(total: int) -> dict:
        return {"Total Packages": total}

    return render_paged_report(
        req=req,
        output_format=output_format,
        fetch_page=fetch_page,
        count=count,
        headers=["Project Group", "Project Name", "Version", "PURL", "Last Enriched At"],
        to_cells=to_cells,
        title=get_internal_title("Vulnerability Enrichment Freshness", internal_only),
        base_url=url_for("reports.vulnerability_freshness"),
        params={"internal_only": internal_only},
        filename_stem="vulnerability_freshness",
        report_type="vulnerability-freshness",
        schema_url="/schemas/vulnerability-freshness",
        stats_builder=stats_builder,
        internal_only=internal_only,
    )


# ------------------------------------------------------------------
# Enrichment coverage
# ------------------------------------------------------------------


@bp.route("/enrichment-coverage")
@auth_required
def enrichment_coverage() -> Response:
    """Report showing enrichment coverage: recent vs stale vs never-scanned.

    Query Parameters:
        format: 'excel' or 'json' to download (default: html)
        internal_only: Set to 'true' to show only internal-labeled nodes

    Returns:
        HTML dashboard, Excel download, or JSON
    """
    output_format = validate_format(request.args.get("format"))
    internal_only = validate_boolean(request.args.get("internal_only"))

    service = get_falkordb_service()
    base_url = "/reports/enrichment-coverage"

    if output_format == "excel":
        data = service.get_enrichment_coverage(internal_only)
        main_headers = ["PURL", "Project Name", "Version Name", "Last Enriched At", "Status"]
        fn = "enrichment_coverage_internal.xlsx" if internal_only else "enrichment_coverage.xlsx"
        main_rows = [
            [
                p.get("purl", ""),
                p.get("project_name", ""),
                p.get("version_name", ""),
                p.get("last_enriched_at", "") or "",
                p.get("status", ""),
            ]
            for p in data["packages"]
        ]
        summary_rows = [
            ["Total Packages", data.get("total", 0)],
            ["Recent", f"{data.get('recent', 0)} ({data.get('recent_pct', 0)}%)"],
            ["Stale", f"{data.get('stale', 0)} ({data.get('stale_pct', 0)}%)"],
            ["Never", f"{data.get('never', 0)} ({data.get('never_pct', 0)}%)"],
            ["Filter", "Internal Only" if internal_only else "All"],
        ]
        sheets = [
            SheetSpec(title="Enrichment Coverage", headers=main_headers, rows=main_rows),
            SheetSpec(title="Summary", headers=["Metric", "Value"], rows=summary_rows),
        ]
        return stream_multi_sheet_workbook_response(sheets, fn)

    if output_format == "json":
        data = service.get_enrichment_coverage(internal_only)
        payload, fn = enrichment_coverage_json(data, internal_only)
        meta = {k: v for k, v in payload.items() if k != "packages"}
        return stream_json_response(meta, iter(data.get("packages", [])), fn, data_key="packages")

    # HTML template — dashboard (bounded aggregate)
    data = service.get_enrichment_coverage(internal_only)
    title = get_internal_title("Enrichment Coverage", internal_only)

    html = render_template(
        "enrichment_coverage.html",
        title=title,
        internal_only=internal_only,
        data=data,
        excel_url=build_url_with_params(
            base_url,
            format="excel",
            internal_only=internal_only,
        ),
        json_url=build_url_with_params(
            base_url,
            format="json",
            internal_only=internal_only,
        ),
        schema_url="/schemas/enrichment-coverage",
    )

    return Response(html, mimetype="text/html")


# ------------------------------------------------------------------
# VEX coverage
# ------------------------------------------------------------------


@bp.route("/vex-coverage")
@auth_required
def vex_coverage() -> Response | tuple[str | Response, int]:
    """Report showing VEX coverage statistics."""
    internal_only = validate_boolean(request.args.get("internal_only"))
    output_format = validate_format(request.args.get("format", "html"))
    req = parse_pagination(request.args)
    service = get_falkordb_service()

    def fetch_page(offset: int, limit: int) -> list:
        return service.get_vulnerabilities_with_vex(
            internal_only=internal_only, limit=limit, offset=offset
        )

    def count() -> int:
        return service.count_vulnerabilities_with_vex(internal_only=internal_only)

    def to_cells(v: dict) -> list:
        return [
            v.get("defect_id", ""),
            v.get("severity", ""),
            (v.get("description", "")[:100] if v.get("description") else ""),
            v.get("vex_status") or "No VEX",
            v.get("vex_count", 0),
        ]

    if output_format == "json":
        coverage = service.get_vex_coverage(internal_only=internal_only)
        vulns = service.get_vulnerabilities_with_vex(internal_only=internal_only)
        payload, fn = vex_coverage_json(coverage, vulns, internal_only)
        meta = {k: v for k, v in payload.items() if k != "data"}
        return stream_json_response(meta, iter(vulns), fn)

    if output_format == "excel":
        vulns = service.get_vulnerabilities_with_vex(internal_only=internal_only)
        coverage = service.get_vex_coverage(internal_only=internal_only)
        main_headers = ["Defect ID", "Severity", "Description", "VEX Status", "VEX Statements"]
        main_rows = [to_cells(v) for v in vulns]
        summary_rows = [
            ["Total Vulnerabilities", coverage.get("total_vulnerabilities", 0)],
            ["With VEX", coverage.get("with_vex", 0)],
            ["Without VEX", coverage.get("without_vex", 0)],
            ["Coverage Percent", f"{coverage.get('coverage_percent', 0)}%"],
            ["Filter", "Internal Only" if internal_only else "All"],
        ]
        sheets = [
            SheetSpec(title="VEX Coverage", headers=main_headers, rows=main_rows),
            SheetSpec(title="Summary", headers=["Metric", "Value"], rows=summary_rows),
        ]
        return stream_multi_sheet_workbook_response(sheets, "vex_coverage.xlsx")

    coverage = service.get_vex_coverage(internal_only=internal_only)

    def stats_builder(total: int) -> dict:
        return {
            "Total Vulnerabilities": coverage.get("total_vulnerabilities", 0),
            "With VEX": coverage.get("with_vex", 0),
            "Without VEX": coverage.get("without_vex", 0),
            "Coverage": f"{coverage.get('coverage_percent', 0)}%",
        }

    return render_paged_report(
        req=req,
        output_format=output_format,
        fetch_page=fetch_page,
        count=count,
        headers=["Vulnerability", "Severity", "Description", "VEX Status", "VEX Statements"],
        to_cells=to_cells,
        title=get_internal_title("VEX Coverage", internal_only),
        base_url=url_for("reports.vex_coverage"),
        params={"internal_only": internal_only},
        filename_stem="vex_coverage",
        report_type="vex-coverage",
        schema_url="/schemas/vex-coverage",
        stats_builder=stats_builder,
        internal_only=internal_only,
    )
