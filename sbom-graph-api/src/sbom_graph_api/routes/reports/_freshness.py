"""Request parsing and cells for ``/reports/dependency-freshness`` (latest scopes).

Design: ``docs/design/dependency-freshness-upstream.md`` §4.5 and §6. The
route is in :mod:`sbom_graph_api.routes.reports.dependencies`; the queries in
:mod:`sbom_graph_api.services.dependency_freshness`.

Output encoding (AGENTS.md rule 8): every cell is plain text, so Jinja
autoescapes it in HTML and the CWE-1236 guard of ``exports/streaming.py``
writes ``=`` strings as text in Excel. Nothing from upstream is linked.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

from flask import Response, jsonify

from sbom_graph_api.logging_setup import current_request_id
from sbom_graph_api.routes.reports._common import PageRequest, PageView, _clean_params
from sbom_graph_api.services.dependency_freshness import (
    EXPORT_ROW_ORDER,
    STATUS_LABELS,
    UNKNOWN_REASONS,
    FreshnessQuery,
    FreshnessSource,
)
from sbom_graph_api.utils.validation import (
    ALLOWED_FRESHNESS_CONSUMER_TYPES,
    ALLOWED_FRESHNESS_GAPS,
    ALLOWED_FRESHNESS_STATUSES,
    validate_choice,
    validate_library_glob,
    validate_page,
)

#: Column heading for the upstream version: what deps.dev (or, for internal
#: libraries, our own ingest) reports, never an upgrade instruction (§6).
LATEST_HEADER = "Latest (deps.dev reports)"

HTML_HEADERS = [
    "Consumer",
    "Consumer version",
    "Library",
    "Version used",
    LATEST_HEADER,
    "Status",
    "Gap",
    "Releases behind",
    "Days behind",
    "Flags",
    "Source",
    "Checked",
]

EXPORT_HEADERS = [
    "Consumer group",
    "Consumer name",
    "Consumer version",
    "Consumer purl",
    "Library group",
    "Library name",
    "Version used",
    "Library purl",
    "Library key",
    "Internal library",
    LATEST_HEADER,
    "Status",
    "Unknown reason",
    "Relation",
    "Gap",
    "Releases behind",
    "Days behind",
    "Outdated since",
    "Variant",
    "Version deprecated",
    "Package deprecated",
    "Multiple versions",
    "Direct approximate",
    "Order approximate",
    "Source",
    "Upstream status",
    "Checked at",
    "Consumer node id",
    "Library node id",
]

SUMMARY_HEADERS = [
    "Library",
    LATEST_HEADER,
    "Source",
    "Consumers",
    "Behind",
    "Major behind",
    "Minor behind",
    "Patch behind",
    "Other behind",
    "On latest",
    "Ahead",
    "Deprecated",
    "Unknown",
]

SUMMARY_EXPORT_HEADERS = ["Library key", "Library group", "Library name", *SUMMARY_HEADERS[1:]]

_SUMMARY_COUNT_KEYS = [
    "consumers",
    "behind",
    "behind_major",
    "behind_minor",
    "behind_patch",
    "behind_other",
    "on_latest",
    "ahead",
    "deprecated",
    "unknown",
]

#: Shown with the report (design §9).
LIMITATIONS = [
    "Direct dependencies only, over one dependency edge. 'Direct' is approximate where "
    "the consumer's SBOM had no dependency graph (flagged per row).",
    "Upstream data is up to one refresh TTL old, and shown as unknown after three.",
    "Internal libraries: releases behind counts only ingested versions.",
    "'Latest' is the version the registry installs by default, which deps.dev "
    "reports; renames, relocations and Go major-version modules are not followed.",
    "consumer_type=application uses the SBOM root's type, which is not always right.",
]


@dataclass(frozen=True)
class FreshnessArgs:
    """A validated latest-scope request."""

    query: FreshnessQuery
    consumer_type: str
    summary_page: int

    def url_params(self) -> dict[str, Any]:
        """Query parameters that reproduce this view (``None`` values are dropped)."""
        return {
            "scope": self.query.version_scope,
            "consumer_type": self.consumer_type,
            "library": self.query.library_glob,
            "status": self.query.status,
            "gap": self.query.gap,
        }


def bad_request(message: str) -> tuple[Response, int]:
    """A 400 with a fixed message and the request ID (AGENTS.md rule 10)."""
    return jsonify({"error": message, "request_id": current_request_id() or "-"}), 400


def _given(args: Mapping[str, Any], name: str) -> bool:
    value = args.get(name)
    return value is not None and bool(str(value).strip())


def parse_freshness_args(
    args: Mapping[str, Any], version_scope: str, ttl_seconds: int
) -> FreshnessArgs | tuple[Response, int]:
    """Validate the latest-scope parameters (design §4.5 table).

    Every value is checked against an allow-list; an invalid one gets a
    fixed-message 400 that does not echo it. ``internal_only`` is not used by
    the latest scopes and is ignored there.
    """
    consumer_type = validate_choice(
        args.get("consumer_type"), ALLOWED_FRESHNESS_CONSUMER_TYPES, "any"
    )
    if consumer_type is None:
        return bad_request("Invalid consumer_type; use any or application")
    status = validate_choice(args.get("status"), ALLOWED_FRESHNESS_STATUSES, None)
    if status is None and _given(args, "status"):
        return bad_request("Invalid status; use on_latest, behind, ahead, deprecated or unknown")
    gap = validate_choice(args.get("gap"), ALLOWED_FRESHNESS_GAPS, None)
    if gap is None and _given(args, "gap"):
        return bad_request("Invalid gap; use major, minor or patch")
    library = validate_library_glob(args.get("library")) if _given(args, "library") else None
    if library is None and _given(args, "library"):
        return bad_request(
            "Invalid library; use a package name with optional * wildcards"
            " (letters, digits and . _ - @ / : + ~, at most 200 characters)"
        )
    summary_page = validate_page(args.get("summary_page"))
    return FreshnessArgs(
        query=FreshnessQuery(
            version_scope=version_scope,
            application_only=consumer_type == "application",
            status=status,
            gap=gap,
            library_glob=library,
            ttl_seconds=ttl_seconds,
        ),
        consumer_type=consumer_type,
        summary_page=summary_page,
    )


def _project(group: str, name: str) -> str:
    return f"{group}:{name}" if group else name


def shown_latest(row: Mapping[str, Any]) -> str:
    """The upstream version to show, or ``""``.

    Never for a version that is not listed upstream, or for a package whose
    lookup did not succeed (design §4.5, §6 dependency confusion). The
    service already returns none in those cases; this repeats the rule at
    the point of rendering, for every format.
    """
    if row.get("upstream_relation") == "not_listed" or row.get("upstream_status") != "ok":
        return ""
    value = row.get("upstream_latest_version")
    return value if isinstance(value, str) else ""


def status_text(row: Mapping[str, Any]) -> str:
    """Status label, with the reason for ``unknown``."""
    label = STATUS_LABELS.get(row.get("status") or "", "Unknown")
    reason = row.get("unknown_reason")
    if row.get("status") == "unknown" and reason:
        return f"{label}: {UNKNOWN_REASONS.get(reason, UNKNOWN_REASONS['other'])}"
    return label


def _flags(row: Mapping[str, Any]) -> str:
    flags = [
        ("variant", "variant"),
        ("version_deprecated", "this version deprecated"),
        ("multiple_versions", "several versions used"),
        ("direct_approximate", "direct is approximate"),
        ("order_approximate", "order approximate"),
    ]
    return ", ".join(text for key, text in flags if row.get(key) is True)


def _blank(value: Any) -> Any:
    return "" if value is None else value


def html_cells(row: Mapping[str, Any]) -> list[Any]:
    """HTML table cells (plain text; Jinja escapes them)."""
    return [
        _project(row.get("consumer_group") or "", row.get("consumer_name") or ""),
        row.get("consumer_version") or "",
        _project(row.get("library_group") or "", row.get("library_name") or ""),
        row.get("library_version") or "",
        shown_latest(row),
        status_text(row),
        row.get("gap") or "",
        _blank(row.get("releases_behind")),
        _blank(row.get("days_behind")),
        _flags(row),
        row.get("upstream_source") or "",
        row.get("upstream_checked_at") or "",
    ]


def export_cells(row: Mapping[str, Any]) -> list[Any]:
    """Excel cells, matching :data:`EXPORT_HEADERS`."""
    return [
        row.get("consumer_group") or "",
        row.get("consumer_name") or "",
        row.get("consumer_version") or "",
        row.get("consumer_purl") or "",
        row.get("library_group") or "",
        row.get("library_name") or "",
        row.get("library_version") or "",
        row.get("library_purl") or "",
        row.get("library_key") or "",
        "yes" if row.get("library_internal") else "no",
        shown_latest(row),
        status_text(row),
        row.get("unknown_reason") or "",
        row.get("upstream_relation") or "",
        row.get("gap") or "",
        _blank(row.get("releases_behind")),
        _blank(row.get("days_behind")),
        row.get("outdated_since") or "",
        "yes" if row.get("variant") else "no",
        "yes" if row.get("version_deprecated") else "no",
        "yes" if row.get("package_deprecated") else "no",
        "yes" if row.get("multiple_versions") else "no",
        "yes" if row.get("direct_approximate") else "no",
        "yes" if row.get("order_approximate") else "no",
        row.get("upstream_source") or "",
        row.get("upstream_status") or "",
        row.get("upstream_checked_at") or "",
        row.get("consumer_id"),
        row.get("library_id"),
    ]


def json_row(row: Mapping[str, Any]) -> dict[str, Any]:
    """JSON row, with the upstream version withheld where it must not be shown."""
    out = dict(row)
    if not shown_latest(row):
        out["upstream_latest_version"] = None
        out["upstream_latest_published_at"] = None
    return out


def _summary_latest(row: Mapping[str, Any]) -> str:
    value = row.get("upstream_latest_version")
    return value if isinstance(value, str) else ""


def summary_html_cells(row: Mapping[str, Any]) -> list[Any]:
    """Summary table cells, matching :data:`SUMMARY_HEADERS`."""
    return [
        _project(row.get("library_group") or "", row.get("library_name") or ""),
        _summary_latest(row),
        row.get("upstream_source") or "",
        *[int(row.get(key) or 0) for key in _SUMMARY_COUNT_KEYS],
    ]


def summary_export_cells(row: Mapping[str, Any]) -> list[Any]:
    """Summary Excel cells, matching :data:`SUMMARY_EXPORT_HEADERS`."""
    return [
        row.get("library_key") or "",
        row.get("library_group") or "",
        row.get("library_name") or "",
        _summary_latest(row),
        row.get("upstream_source") or "",
        *[int(row.get(key) or 0) for key in _SUMMARY_COUNT_KEYS],
    ]


def stats_from_totals(totals: Mapping[str, int], ttl_seconds: int) -> dict[str, Any]:
    """Key/value stats for the HTML page and the Excel ``Summary`` sheet."""
    behind = sum(
        int(totals.get(k) or 0)
        for k in ("behind_major", "behind_minor", "behind_patch", "behind_other")
    )
    return {
        "Rows": totals.get("rows", 0),
        "Consumers": totals.get("consumers", 0),
        "Libraries": totals.get("libraries", 0),
        "Consumer-library pairs": totals.get("pairs", 0),
        "Behind": behind,
        "Major behind": totals.get("behind_major", 0),
        "On latest": totals.get("on_latest", 0),
        "Ahead": totals.get("ahead", 0),
        "Deprecated": totals.get("deprecated", 0),
        "Unknown": totals.get("unknown", 0),
        "Upstream TTL (s)": ttl_seconds,
    }


def summary_page_view(
    req: PageRequest,
    summary_page: int,
    total: int,
    base_url: str,
    params: dict[str, Any],
) -> PageView:
    """Prev/next links for the summary table; they keep the row page."""
    pages = max(1, math.ceil(total / req.page_size)) if req.page_size else 1

    def _url(page: int) -> str:
        merged = dict(params)
        merged.update({"page": req.page, "page_size": req.page_size, "summary_page": page})
        return f"{base_url}?{urlencode(_clean_params(merged))}"

    return PageView(
        page=summary_page,
        pages=pages,
        total=total,
        page_size=req.page_size,
        prev_url=_url(summary_page - 1) if summary_page > 1 else None,
        next_url=_url(summary_page + 1) if summary_page < pages else None,
    )


ROW_ORDER_NOTE = f"Export rows are ordered by {EXPORT_ROW_ORDER}."


#: Why the report ran the live query instead of the precomputed rows (§15).
LIVE_REASONS = {
    "not_built": "the precomputed rows have not been built yet",
    "too_old": "the precomputed rows are older than FRESHNESS_PRECOMPUTED_MAX_AGE",
    "label_mismatch": "the precomputed rows were built for another internal label",
    "disabled": "precomputed rows are turned off (FRESHNESS_PRECOMPUTED_MAX_AGE=0)",
    "unreadable": "the precomputed rows could not be read",
    "empty": "the precomputed rows are missing from the graph",
}


def source_note(source: FreshnessSource) -> str:
    """One sentence for the page: where the rows came from, and how old they are."""
    if source.source == "precomputed":
        return (
            f"Rows precomputed at {source.computed_at} by the enrichment worker; graph "
            "changes since then appear after its next run. Staleness and days behind "
            "are computed now."
        )
    reason = LIVE_REASONS.get(source.reason or "", "precomputed rows are not available")
    return f"Rows computed live for this request: {reason}."


def source_stats(source: FreshnessSource) -> dict[str, Any]:
    """Key/value stats naming the row source (HTML stats and the Excel sheet)."""
    if source.source == "precomputed":
        return {"Rows computed at": source.computed_at or ""}
    return {"Rows computed at": "live (this request)"}
