"""Version-scope filtering helpers (todo.md section 18).

Design: ``docs/design/version-scope-filtering.md``. The ingest paths keep
``is_latest``, ``is_latest_minor``, ``latest_version`` and
``latest_approximate`` on every ``Version`` node (``sbom_graph_model``); this
module turns a request's ``version_scope`` / ``internal_only`` into a Cypher
predicate with a bound parameter, and derives the per-project status shown in
reports.

Status values (never "safe": nothing records what is deployed, threat model
SF5):

* ``vulnerable_in_latest`` — the project's latest release is affected.
* ``patched_in_latest`` — only older releases are affected.
* ``unknown`` — the project's flags have not been computed yet.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from flask import Response, jsonify

from sbom_graph_api.utils.validation import (
    DEFAULT_VERSION_SCOPE,
    VERSION_SCOPE_ALL,
    VERSION_SCOPE_LATEST,
    VERSION_SCOPE_LATEST_MINOR,
    parse_tristate_boolean,
    validate_version_scope,
)

STATUS_VULNERABLE_IN_LATEST = "vulnerable_in_latest"
STATUS_PATCHED_IN_LATEST = "patched_in_latest"
STATUS_UNKNOWN = "unknown"

#: Human labels for HTML and Excel. "latest release", never "safe" (SF5).
STATUS_LABELS = {
    STATUS_VULNERABLE_IN_LATEST: "Vulnerable in latest release",
    STATUS_PATCHED_IN_LATEST: "Patched in latest release",
    STATUS_UNKNOWN: "Unknown (version flags not computed)",
}

SCOPE_LABELS = {
    VERSION_SCOPE_ALL: "All versions",
    VERSION_SCOPE_LATEST: "Latest release per project",
    VERSION_SCOPE_LATEST_MINOR: "Latest release per minor line",
}

#: VEX statuses that mean the latest release is not exposed. Matches the
#: existing ``vex_filter=hide_not_affected`` rule, extended with ``fixed``.
NOT_EXPOSED_VEX = frozenset({"not_affected", "fixed"})

_CYPHER_VAR = re.compile(r"^[a-z][a-z0-9_]{0,30}$")


def scope_predicate(var: str) -> str:
    """Return the version-scope predicate for node variable ``var``.

    The text is constant for a given variable and reads the scope from the
    ``$version_scope`` parameter, so one query plan serves all three scopes and
    no request data is ever formatted into Cypher (AGENTS.md rule 9). A node
    whose flags have not been computed counts as in scope (``coalesce(…,
    true)``): before the backfill, the latest view shows more rows, never
    fewer (design §5).

    Args:
        var: A Cypher variable name chosen by the caller (a code constant).

    Raises:
        ValueError: If ``var`` is not a plain lowercase identifier.
    """
    _checked_var(var)
    return (
        f"($version_scope = 'all'"
        f" OR ($version_scope = 'latest' AND coalesce({var}.is_latest, true))"
        f" OR ($version_scope = 'latest_minor' AND coalesce({var}.is_latest_minor, true)))"
    )


def _checked_var(var: str) -> str:
    if not _CYPHER_VAR.match(var):
        raise ValueError(f"unsafe Cypher variable name: {var!r}")
    return var


def _count_predicate(v: str, kind: str) -> str:
    """Scope / internal_only CASE over ``<variant>_<kind>_count`` properties."""
    return (
        "CASE"
        f" WHEN $version_scope = 'latest' AND $internal_only"
        f" THEN coalesce({v}.latest_internal_{kind}_count, 1) > 0"
        f" WHEN $version_scope = 'latest' THEN coalesce({v}.latest_{kind}_count, 1) > 0"
        f" WHEN $version_scope = 'latest_minor' AND $internal_only"
        f" THEN coalesce({v}.latest_minor_internal_{kind}_count, 1) > 0"
        f" WHEN $version_scope = 'latest_minor'"
        f" THEN coalesce({v}.latest_minor_{kind}_count, 1) > 0"
        f" WHEN $internal_only THEN coalesce({v}.internal_{kind}_count, 1) > 0"
        " ELSE true END"
    )


def consumer_predicate(var: str) -> str:
    """Is vulnerable version ``var`` used by something in scope?

    Maintainer decisions 2026-12-30 (review finding 2; design §9, R3): the
    vulnerability views apply ``version_scope`` and ``internal_only`` to what
    *uses* a vulnerable version, not to the version's own flags. A version is
    listed when it is

    * consumed, directly or transitively, by an application in scope
      (``*_app_count``, ``sbom_graph_model.consumer_flags``), **or**
    * depended on over one edge by a project version in scope
      (``*_direct_count``, ``sbom_graph_model.direct_flags``).

    Constant text for a given variable; the scope and ``internal_only`` come
    from the ``$version_scope`` and ``$internal_only`` parameters. A missing
    count means "not computed" and counts as used (``coalesce(…, 1)``): more
    rows, never fewer. An unknown scope matches nothing (routes validate it
    first).

    ======================  ==============  ====================================
    version_scope           internal_only   listed when used by
    ======================  ==============  ====================================
    latest                  true            an internal latest release
    latest                  false           any latest release
    latest_minor            true            an internal latest-minor release
    latest_minor            false           any latest-minor release
    all                     true            any internal version
    all                     false           (no filter)
    ======================  ==============  ====================================

    Raises:
        ValueError: If ``var`` is not a plain lowercase identifier.
    """
    v = _checked_var(var)
    return (
        "($version_scope IN ['all', 'latest', 'latest_minor'] AND"
        f" (({_count_predicate(v, 'app')}) OR ({_count_predicate(v, 'direct')})))"
    )


def consumer_columns(var: str) -> str:
    """Map entries describing ``var``'s consuming latest applications.

    For use inside a Cypher map literal. ``consumer_count`` and
    ``consumer_sample`` follow the request's scope (``latest_minor`` uses
    latest-minor consumers; ``latest`` and ``all`` use latest consumers) and
    ``internal_only``; ``latest_consumer_count`` always counts latest-release
    consumers and drives the "vulnerable / patched in latest release" status.
    """
    v = _checked_var(var)

    def pick(suffix: str) -> str:
        return (
            "CASE WHEN $version_scope = 'latest_minor' AND $internal_only"
            f" THEN {v}.latest_minor_internal_app_{suffix}"
            f" WHEN $version_scope = 'latest_minor' THEN {v}.latest_minor_app_{suffix}"
            f" WHEN $internal_only THEN {v}.latest_internal_app_{suffix}"
            f" ELSE {v}.latest_app_{suffix} END"
        )

    return (
        f"consumer_count: {pick('count')}, consumer_sample: {pick('sample')}, "
        f"latest_consumer_count: CASE WHEN $internal_only"
        f" THEN {v}.latest_internal_app_count ELSE {v}.latest_app_count END, "
        f"consumers_approximate: {v}.consumers_approximate"
    )


def direct_columns(var: str) -> str:
    """Map entries describing ``var``'s direct dependants in scope (design §9).

    ``direct_count`` / ``direct_sample`` follow the scope and
    ``internal_only`` like :func:`consumer_columns`; ``latest_direct_count``
    always counts latest-release dependants and drives ``direct_status``.
    """
    v = _checked_var(var)

    def pick(suffix: str) -> str:
        return (
            "CASE WHEN $version_scope = 'latest_minor' AND $internal_only"
            f" THEN {v}.latest_minor_internal_direct_{suffix}"
            f" WHEN $version_scope = 'latest_minor' THEN {v}.latest_minor_direct_{suffix}"
            f" WHEN $internal_only THEN {v}.latest_internal_direct_{suffix}"
            f" ELSE {v}.latest_direct_{suffix} END"
        )

    return (
        f"direct_count: {pick('count')}, direct_sample: {pick('sample')}, "
        f"latest_direct_count: CASE WHEN $internal_only"
        f" THEN {v}.latest_internal_direct_count ELSE {v}.latest_direct_count END"
    )


#: Most consuming-application names shown per vulnerability row.
CONSUMER_SAMPLE_SIZE = 5


def _status_from_counts(entries: Iterable[Mapping[str, Any]], key: str) -> str:
    unknown = False
    for entry in entries:
        if entry.get("vex_status") in NOT_EXPOSED_VEX:
            continue
        count = entry.get(key)
        if count is None:
            unknown = True
        elif count > 0:
            return STATUS_VULNERABLE_IN_LATEST
    return STATUS_UNKNOWN if unknown else STATUS_PATCHED_IN_LATEST


def consumer_status(entries: Iterable[Mapping[str, Any]]) -> str:
    """Is any exposed affected version consumed by a latest application release?

    ``vulnerable_in_latest``: some affected version whose VEX does not say
    ``not_affected``/``fixed`` is consumed by the latest release of an
    application in scope (``latest_consumer_count > 0``). ``unknown``: none
    is, but some exposed version's count is not computed. Otherwise
    ``patched_in_latest``: only older application releases consume it.
    """
    return _status_from_counts(entries, "latest_consumer_count")


def direct_status(entries: Iterable[Mapping[str, Any]]) -> str:
    """Does a latest project release depend directly on an exposed affected version?

    Same rules as :func:`consumer_status` over ``latest_direct_count``
    (design §9, R3a).
    """
    return _status_from_counts(entries, "latest_direct_count")


def consumer_summary(entries: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Row-level explanation from the listed affected versions.

    Returns ``consuming_apps`` (up to :data:`CONSUMER_SAMPLE_SIZE` names),
    ``consuming_apps_min_count`` (a lower bound: the largest per-version
    count, since one application can consume several affected versions) and
    ``consumers_approximate`` (counts from an ingest-time refresh or not yet
    computed; exact after the daily backfill).
    """
    names: list[str] = []
    minimum = 0
    approximate = False
    for entry in entries:
        count = entry.get("consumer_count")
        if count is None:
            approximate = True
        else:
            minimum = max(minimum, int(count))
        if entry.get("consumers_approximate"):
            approximate = True
        for name in entry.get("consumer_sample") or []:
            if name not in names and len(names) < CONSUMER_SAMPLE_SIZE:
                names.append(name)
    return {
        "consuming_apps": sorted(names),
        "consuming_apps_min_count": max(minimum, len(names)),
        "consumers_approximate": approximate,
    }


def direct_summary(entries: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Row-level direct-dependant explanation from the listed affected versions.

    Returns ``direct_dependants`` (up to :data:`CONSUMER_SAMPLE_SIZE`
    ``name@version``) and ``direct_dependants_min_count`` (a lower bound: the
    largest per-version count, since one dependant can use several affected
    versions). ``direct_counts_missing`` is true when some listed version has
    no computed count yet.
    """
    names: list[str] = []
    minimum = 0
    missing = False
    for entry in entries:
        count = entry.get("direct_count")
        if count is None:
            missing = True
        else:
            minimum = max(minimum, int(count))
        for name in entry.get("direct_sample") or []:
            if name not in names and len(names) < CONSUMER_SAMPLE_SIZE:
                names.append(name)
    return {
        "direct_dependants": sorted(names),
        "direct_dependants_min_count": max(minimum, len(names)),
        "direct_counts_missing": missing,
    }


def in_scope(props: Mapping[str, Any], version_scope: str) -> bool:
    """Python twin of :func:`scope_predicate` for traversal results.

    Used where the graph walk must visit every version (design §4) and the
    scope selects which visited nodes are listed.
    """
    if version_scope == VERSION_SCOPE_LATEST:
        return props.get("is_latest") is not False
    if version_scope == VERSION_SCOPE_LATEST_MINOR:
        return props.get("is_latest_minor") is not False
    return True


def flag_fields(props: Mapping[str, Any]) -> dict[str, Any]:
    """The four version-flag fields of a node, for a response row."""
    return {
        "is_latest": props.get("is_latest"),
        "is_latest_minor": props.get("is_latest_minor"),
        "latest_version": props.get("latest_version"),
        "latest_approximate": props.get("latest_approximate"),
    }


def project_key(row: Mapping[str, Any]) -> tuple[str, str]:
    """``(project_group or "", project_name)`` of a row or node property map."""
    return (row.get("project_group") or "", row.get("project_name") or "")


#: Status precedence: "patched in latest release" is a positive claim, so it
#: only wins when every version seen for the project carries flags and none
#: is the latest (security review 2026-12-30, finding 4).
_PRECEDENCE = {STATUS_PATCHED_IN_LATEST: 0, STATUS_UNKNOWN: 1, STATUS_VULNERABLE_IN_LATEST: 2}


def _stronger(current: str | None, candidate: str) -> str:
    """The status with the higher precedence (vulnerable > unknown > patched)."""
    if current is None or _PRECEDENCE[candidate] > _PRECEDENCE[current]:
        return candidate
    return current


def reached_project_statuses(
    nodes: Iterable[Mapping[str, Any]],
    truncated: bool = False,
) -> dict[tuple[str, str], str]:
    """Per-project status from the set of nodes a traversal reached.

    A project is ``vulnerable_in_latest`` if its latest version was reached.
    It is ``patched_in_latest`` only if every reached version carries flags
    and none is the latest; any unflagged reached version makes it
    ``unknown`` (the unflagged one may be a new, vulnerable release).

    Args:
        nodes: Property maps of every reached node (before scope filtering).
        truncated: True when the walk stopped early (depth or node cap). The
            latest release may lie beyond the cut-off, so projects that are
            not vulnerable are reported ``unknown``.
    """
    statuses: dict[tuple[str, str], str] = {}
    for props in nodes:
        key = project_key(props)
        flag = props.get("is_latest")
        if flag is True:
            candidate = STATUS_VULNERABLE_IN_LATEST
        elif flag is False and not truncated:
            candidate = STATUS_PATCHED_IN_LATEST
        else:
            candidate = STATUS_UNKNOWN
        statuses[key] = _stronger(statuses.get(key), candidate)
    return statuses


def affected_project_statuses(
    affected: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Per-project status for one defect from its full affected-version list.

    Each entry needs ``project_name``, ``project_group``, ``is_latest``,
    ``latest_version``, ``latest_approximate`` and ``vex_status`` (the
    version's own latest VEX status for the defect).

    Returns:
        One dict per project: ``project_name``, ``project_group``,
        ``latest_version``, ``latest_approximate``, ``status``.
    """
    projects: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in affected:
        key = project_key(entry)
        if not key[1]:
            continue
        proj = projects.setdefault(
            key,
            {
                "project_name": key[1],
                "project_group": entry.get("project_group") or "",
                "latest_version": entry.get("latest_version"),
                "latest_approximate": bool(entry.get("latest_approximate")),
                "status": None,
            },
        )
        flag = entry.get("is_latest")
        exposed = entry.get("vex_status") not in NOT_EXPOSED_VEX
        if flag is True and exposed:
            candidate = STATUS_VULNERABLE_IN_LATEST
        elif flag is None:
            candidate = STATUS_UNKNOWN  # unflagged: may be the latest release
        else:
            candidate = STATUS_PATCHED_IN_LATEST
        proj["status"] = _stronger(proj["status"], candidate)
        if proj["latest_version"] is None:
            proj["latest_version"] = entry.get("latest_version")
    return sorted(projects.values(), key=lambda p: (p["project_group"], p["project_name"]))


def summarise_statuses(project_statuses: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """Count projects per status."""
    counts = {STATUS_VULNERABLE_IN_LATEST: 0, STATUS_PATCHED_IN_LATEST: 0, STATUS_UNKNOWN: 0}
    for p in project_statuses:
        counts[p.get("status") or STATUS_UNKNOWN] = (
            counts.get(p.get("status") or STATUS_UNKNOWN, 0) + 1
        )
    return counts


@dataclass(frozen=True)
class ScopeArgs:
    """A request's validated ``version_scope`` and ``internal_only``."""

    version_scope: str
    internal_only: bool

    def url_params(self) -> dict[str, str]:
        """Query parameters that reproduce this scope on any endpoint.

        ``internal_only`` is always written, because an absent value means
        ``true`` on the endpoints that take a version scope.
        """
        return {
            "internal_only": "true" if self.internal_only else "false",
            "version_scope": self.version_scope,
        }

    def meta(self, flags_complete: bool | None = None) -> dict[str, Any]:
        """Metadata recorded in responses and exports."""
        meta: dict[str, Any] = {
            "version_scope": self.version_scope,
            "internal_only": self.internal_only,
        }
        if flags_complete is not None:
            meta["version_flags_complete"] = flags_complete
        return meta

    @property
    def label(self) -> str:
        """Human label for titles and the Excel summary sheet."""
        return SCOPE_LABELS.get(self.version_scope, self.version_scope)


def parse_scope_args(
    args: Mapping[str, Any],
    *,
    default_scope: str = DEFAULT_VERSION_SCOPE,
    default_internal_only: bool = True,
    latest_only_alias: bool = False,
) -> ScopeArgs | tuple[Response, int]:
    """Parse ``version_scope`` and ``internal_only`` from request arguments.

    Args:
        args: ``request.args`` (or any mapping).
        default_scope: Scope when ``version_scope`` is absent.
        default_internal_only: ``internal_only`` when absent. Explicit
            ``false``/``0``/``no``/``off`` turns it off.
        latest_only_alias: Accept ``latest_only=true|false`` as an alias for
            ``version_scope=latest|all`` (``/reports/applications``). An
            explicit ``version_scope`` wins.

    Returns:
        :class:`ScopeArgs`, or a ``(400 response, 400)`` tuple for an invalid
        value. Error messages are fixed strings (no request data echoed).
    """
    raw_scope = args.get("version_scope")
    if latest_only_alias and (raw_scope is None or not str(raw_scope).strip()):
        alias = parse_tristate_boolean(args.get("latest_only"), default=None)
        if alias is not None:
            raw_scope = VERSION_SCOPE_LATEST if alias else VERSION_SCOPE_ALL
    scope = validate_version_scope(raw_scope, default=default_scope)
    if scope is None:
        return (
            jsonify({"error": "Invalid version_scope; use all, latest or latest_minor"}),
            400,
        )
    internal_only = parse_tristate_boolean(args.get("internal_only"), default_internal_only)
    if internal_only is None:
        return jsonify({"error": "Invalid internal_only; use true or false"}), 400
    return ScopeArgs(version_scope=scope, internal_only=internal_only)
