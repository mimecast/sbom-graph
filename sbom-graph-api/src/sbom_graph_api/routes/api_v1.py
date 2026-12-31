"""Programmatic JSON API (v1) for machine consumption.

All endpoints return JSON and require JWT authentication.
"""

import logging
import os
import uuid
from datetime import UTC, datetime

from flask import Blueprint, Response, jsonify, request
from sbom_graph_model import Persistence
from sbom_graph_model.identity_text import normalise_identity

from sbom_graph_api.config import get_config
from sbom_graph_api.logging_setup import current_request_id
from sbom_graph_api.routes.auth import (
    api_admin_required,
    audit_principal_fields,
    auth_required,
    caller_is_admin,
    get_current_user,
)
from sbom_graph_api.schemas.inbound import (
    CONTACT_CREATE_SCHEMA,
    INTERNAL_APPLY_INTERNAL_LABEL_SCHEMA,
    INTERNAL_PREFIX_OVERLAY_EXTEND_SCHEMA,
    INTERNAL_PREFIX_OVERLAY_PUT_SCHEMA,
    PATCH_PLAN_EVALUATE_SCHEMA,
    POLICY_ANNOTATION_SCHEMA,
    VEX_AUTO_STUB_SCHEMA,
)
from sbom_graph_api.services.falkordb_service import get_falkordb_service
from sbom_graph_api.services.ingestion_persistence import create_ingestion_persistence
from sbom_graph_api.services.internal_packages import get_internal_guard
from sbom_graph_api.utils.api_helpers import (
    api_response,
    make_pagination,
    paginate_params,
)
from sbom_graph_api.utils.audit import audit
from sbom_graph_api.utils.validation import (
    VERSION_SCOPE_ALL,
    VERSION_SCOPE_LATEST,
    normalise_identity_fields,
    parse_tristate_boolean,
    validate_annotation_id,
    validate_boolean,
    validate_defect_id,
    validate_float_param,
    validate_int_param,
    validate_json_body,
    validate_purl,
    validate_record_id,
    validate_sort_param,
    validate_url,
    validate_version_scope,
)
from sbom_graph_api.utils.version_scope import ScopeArgs, parse_scope_args

bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")


logger = logging.getLogger(__name__)

# Recorded as the actor when AUTH_ENABLED=false and nobody is signed in.
ANONYMOUS_ACTOR = "anonymous"


def _purl_error(purl: str) -> tuple[Response, int] | None:
    """Return 400 if purl is invalid; otherwise None."""
    validated = validate_purl(purl)
    if not validated:
        return jsonify({"error": "Invalid purl"}), 400
    return None


@bp.route("/package/<path:purl>/licenses")
@auth_required
def package_licenses(purl: str) -> tuple[Response, int]:
    """Return licenses for a specific package identified by purl.

    Returns:
        JSON: ``{purl, licenses: [{spdx_id, name, risk_category, url}]}``.
    """
    err = _purl_error(purl)
    if err:
        return err

    service = get_falkordb_service()
    licenses = service.get_package_licenses(purl)

    return jsonify(
        {
            "purl": purl,
            "licenses": licenses,
            "count": len(licenses),
        }
    ), 200


@bp.route("/package/<path:purl>/vulns")
@auth_required
def package_vulnerabilities(purl: str) -> tuple[Response, int]:
    """Return vulnerabilities for a package, optionally including transitive deps.

    Query params:
        include_dependencies: "true" to include transitive dep vulns.

    A purl names one version, so there is no version filter here; instead
    each direct vulnerability carries ``latest_status`` (is the package's
    latest release still affected?) and the response carries
    ``latest_version`` / ``is_latest`` (todo.md section 18.3).
    """
    err = _purl_error(purl)
    if err:
        return err

    include_deps = validate_boolean(request.args.get("include_dependencies"))
    service = get_falkordb_service()
    result = service.get_package_vulnerabilities(purl, include_dependencies=include_deps)
    result = service.annotate_package_vulns_latest_status(result)

    return jsonify(result), 200


# POST /enrich/vulnerabilities was removed on 2026-12-30 (maintainer decision,
# threat model L11): it never worked under Helm, and making it work would have
# given the API write access to the enrichment queue. Beat schedules enrichment.


def _normalise_expiry(value: object) -> str | None:
    """A future ISO 8601 date-time with a time zone, as UTC ``+00:00``; else ``None``.

    Normalising makes stored expiries compare as strings in time order, which
    the policy readers rely on (``FalkorDBService._ACTIVE_ANNOTATION``, L2).
    """
    if not isinstance(value, str) or "T" not in value:
        return None
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        return None
    if when.tzinfo is None:
        return None
    when = when.astimezone(UTC)
    if when <= datetime.now(UTC):
        return None
    return when.isoformat()


@bp.route("/policy/annotate", methods=["POST"])
@auth_required
def create_policy_annotation() -> tuple[Response, int]:
    """Create a policy annotation on a package.

    Body: ``{purl, type: "bad"|"good"|"hold", justification, expires_at?}``.
    """
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    body = normalise_identity_fields(body)
    errors = validate_json_body(body, POLICY_ANNOTATION_SCHEMA)
    if errors:
        return jsonify({"error": "Validation failed", "details": errors}), 400

    purl = body["purl"]
    policy_type = body["type"]
    justification = body["justification"]
    expires_at = None
    if "expires_at" in body:
        expires_at = _normalise_expiry(body["expires_at"])
        if expires_at is None:
            return jsonify(
                {
                    "error": "expires_at must be a future ISO 8601 date-time with a time zone",
                    "request_id": current_request_id() or "-",
                }
            ), 400

    annotation_id = str(uuid.uuid4())
    created_at = datetime.now(UTC).isoformat()
    # The real identity, not a constant: deletion rights (E2) and the audit
    # trail (R1) both depend on it.
    created_by = get_current_user() or ANONYMOUS_ACTOR

    service = get_falkordb_service()
    version_exists = service.execute_query(
        "MATCH (v:Version {package_url: $purl}) RETURN 1 LIMIT 1",
        {"purl": purl},
    )
    if not version_exists:
        return jsonify({"error": "Package not found in graph"}), 404

    service.execute_write(
        """
        MERGE (a:PolicyAnnotation {annotation_id: $annotation_id})
        ON CREATE SET
            a.type = $policy_type,
            a.justification = $justification,
            a.created_by = $created_by,
            a.created_at = $created_at
        ON MATCH SET
            a.type = $policy_type,
            a.justification = $justification
        """,
        {
            "annotation_id": annotation_id,
            "policy_type": policy_type,
            "justification": justification,
            "created_by": created_by,
            "created_at": created_at,
        },
    )
    if expires_at:
        service.execute_write(
            "MATCH (a:PolicyAnnotation {annotation_id: $aid}) SET a.expires_at = $ea",
            {"aid": annotation_id, "ea": expires_at},
        )

    service.execute_write(
        """
        MATCH (v:Version {package_url: $purl})
        MATCH (a:PolicyAnnotation {annotation_id: $annotation_id})
        MERGE (v)-[:HAS_POLICY]->(a)
        """,
        {"purl": purl, "annotation_id": annotation_id},
    )

    audit(
        "policy_annotation_created",
        actor=created_by,
        annotation_id=annotation_id,
        purl=purl,
        type=policy_type,
    )
    return jsonify(
        {
            "annotation_id": annotation_id,
            "purl": purl,
            "type": policy_type,
            "created_at": created_at,
        }
    ), 201


@bp.route("/policy/annotate/<annotation_id>", methods=["DELETE"])
@auth_required
def delete_policy_annotation(annotation_id: str) -> tuple[Response, int]:
    """Delete a policy annotation by ID.

    Only the annotation's creator or an admin may delete it (finding E2):
    otherwise anyone blocked by a ``bad`` annotation could delete it and pass
    the policy gate.  Deletion is a soft delete that keeps a tombstone and
    writes an audit record (finding R1).

    Returns:
        200 when deleted, 400 for a malformed ID, 403 when the caller is
        neither the creator nor an admin, 404 when no live annotation has
        this ID.
    """
    if not validate_annotation_id(annotation_id):
        return jsonify({"error": "Invalid annotation_id (expected UUID)"}), 400

    actor = get_current_user() or ANONYMOUS_ACTOR
    is_admin = caller_is_admin()
    service = get_falkordb_service()

    owner = service.get_policy_annotation_owner(annotation_id)
    if owner is None:
        return jsonify({"error": "Annotation not found"}), 404
    if not is_admin and owner != actor:
        audit(
            "policy_annotation_delete_denied",
            level=logging.WARNING,
            actor=actor,
            annotation_id=annotation_id,
            created_by=owner,
        )
        return jsonify({"error": "Only the annotation's creator or an admin can delete it"}), 403

    deleted = service.delete_policy_annotation(annotation_id, actor, is_admin)
    if not deleted:
        # Deleted or changed between the two queries.
        return jsonify({"error": "Annotation not found"}), 404

    for row in deleted:
        audit("policy_annotation_deleted", actor=actor, is_admin=is_admin, **row)
    return jsonify({"status": "deleted", "annotation_id": annotation_id}), 200


@bp.route("/patch-plan/<path:defect_id>")
@auth_required
def get_patch_plan(defect_id: str) -> tuple[Response, int]:
    """Return frontier-level patch plan for a vulnerability.

    Query params:
        max_depth: Maximum BFS depth (default 10, max 50).
        internal_only: "true" (default) to restrict to internal packages;
            "false" for all.
        version_scope: "latest" (default), "latest_minor" or "all". Selects
            the listed packages at levels 1..N; level 0 is always listed.
    """
    if not validate_defect_id(defect_id):
        return jsonify({"error": "Invalid defect_id"}), 400

    max_depth = validate_int_param(
        request.args.get("max_depth"),
        default=10,
        min_val=1,
        max_val=50,
    )
    scope = parse_scope_args(request.args)
    if not isinstance(scope, ScopeArgs):
        return scope

    service = get_falkordb_service()
    result = service.compute_patch_plan(
        defect_id=defect_id,
        max_depth=max_depth,
        internal_only=scope.internal_only,
        version_scope=scope.version_scope,
    )

    if result.get("defect") is None:
        return jsonify({"error": "Vulnerability not found"}), 404

    result.update(scope.meta(bool(service.version_flags_complete())))
    return jsonify(result), 200


@bp.route("/vulnerability/<defect_id>/impact")
@auth_required
def get_vulnerability_impact(defect_id: str) -> tuple[Response, int]:
    """CVE impact: direct dependants and affected applications (design §9, R4).

    Query params:
        version_scope: "latest" (default), "latest_minor" or "all"; filters
            the reported endpoints, not the paths.
        internal_only: "true" (default) or "false".
        max_depth: Walk depth bound (default 25, max 100). A cut-off sets
            ``stats.truncated`` and makes statuses ``unknown``.

    Returns:
        JSON with ``affected_versions``, ``direct_dependants``,
        ``affected_applications``, ``stats`` and the scope metadata; 400 for
        an invalid id, 404 when the defect is unknown.
    """
    if not validate_defect_id(defect_id):
        return jsonify({"error": "Invalid defect_id"}), 400
    max_depth = validate_int_param(
        request.args.get("max_depth"), default=25, min_val=1, max_val=100
    )
    scope = parse_scope_args(request.args)
    if not isinstance(scope, ScopeArgs):
        return scope
    service = get_falkordb_service()
    impact = service.get_cve_impact(
        defect_id,
        version_scope=scope.version_scope,
        internal_only=scope.internal_only,
        max_depth=max_depth,
    )
    if impact is None:
        return jsonify({"error": "Vulnerability not found"}), 404
    return jsonify(
        {"defect_id": defect_id, **scope.meta(bool(service.version_flags_complete())), **impact}
    ), 200


@bp.route("/blast-radius/<path:purl>")
@auth_required
def get_blast_radius(purl: str) -> tuple[Response, int]:
    """Return blast radius for a compromised package.

    Query params:
        max_depth: Maximum BFS depth (default 10).
        internal_only: "true" (default) to restrict to internal packages;
            "false" for all.
        version_scope: "latest" (default), "latest_minor" or "all". Selects
            the listed dependants; every version is walked.
    """
    err = _purl_error(purl)
    if err:
        return err

    max_depth = validate_int_param(
        request.args.get("max_depth"),
        default=10,
        min_val=1,
        max_val=50,
    )
    scope = parse_scope_args(request.args)
    if not isinstance(scope, ScopeArgs):
        return scope

    service = get_falkordb_service()
    result = service.compute_blast_radius(
        purl=purl,
        max_depth=max_depth,
        internal_only=scope.internal_only,
        version_scope=scope.version_scope,
    )
    result.update(scope.meta(bool(service.version_flags_complete())))

    return jsonify(result), 200


@bp.route("/contacts", methods=["POST"])
@auth_required
def create_contact() -> tuple[Response, int]:
    """Create a PointOfContact linked to a package.

    Body: ``{email, purl, team?, slack_channel?}``.
    """
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    body = normalise_identity_fields(body)
    errors = validate_json_body(body, CONTACT_CREATE_SCHEMA)
    if errors:
        return jsonify({"error": "Validation failed", "details": errors}), 400

    email = body["email"]
    purl = body["purl"]
    team = body.get("team")
    slack_channel = body.get("slack_channel")

    service = get_falkordb_service()
    version_exists = service.execute_query(
        "MATCH (v:Version {package_url: $purl}) RETURN 1 LIMIT 1",
        {"purl": purl},
    )
    if not version_exists:
        return jsonify({"error": "Package not found in graph"}), 404

    service.execute_write(
        """
        MERGE (c:PointOfContact {email: $email})
        ON CREATE SET c.team = $team, c.slack_channel = $slack_channel
        ON MATCH SET c.team = $team, c.slack_channel = $slack_channel
        """,
        {"email": email, "team": team, "slack_channel": slack_channel},
    )
    service.execute_write(
        """
        MATCH (c:PointOfContact {email: $email})
        MATCH (v:Version {package_url: $purl})
        MERGE (c)-[:CONTACT_FOR]->(v)
        """,
        {"email": email, "purl": purl},
    )

    return jsonify(
        {
            "email": email,
            "purl": purl,
            "team": team,
            "slack_channel": slack_channel,
        }
    ), 201


@bp.route("/package/<path:purl>/vex")
@auth_required
def package_vex(purl: str) -> tuple[Response, int]:
    """Return VEX statements for a package's vulnerabilities."""
    err = _purl_error(purl)
    if err:
        return err

    service = get_falkordb_service()
    statements = service.get_vex_for_package(purl)

    return jsonify(
        {
            "purl": purl,
            "statements": statements,
            "count": len(statements),
        }
    ), 200


@bp.route("/package/<path:purl>/dependencies")
@auth_required
def package_dependencies(purl: str) -> tuple[Response, int]:
    """Return dependency tree for a package (direct + transitive).

    Response ``data``: ``purl``, ``dependencies`` (one page of purl strings)
    and ``truncated`` (the walk stopped at ``max_depth`` or the node cap, so
    the list may be incomplete).
    """
    err = _purl_error(purl)
    if err:
        return err

    max_depth = validate_int_param(request.args.get("max_depth"), default=10, min_val=1, max_val=50)
    offset, limit = paginate_params(request.args.get("offset"), request.args.get("limit"))

    service = get_falkordb_service()
    deps, truncated = service.walk_transitive_dependency_purls(purl, max_depth=max_depth)

    total = len(deps)
    page = deps[offset : offset + limit]

    return api_response(
        {"purl": purl, "dependencies": page, "truncated": truncated},
        pagination=make_pagination(offset, limit, total),
    )


@bp.route("/package/<path:purl>/dependants")
@auth_required
def package_dependants(purl: str) -> tuple[Response, int]:
    """Return reverse dependency tree (packages that depend on this one).

    Query params:
        max_depth: Maximum depth (default 10, max 50).
        offset, limit: Pagination over the dependant list.
        internal_only: "true" (default) walks internal packages only;
            "false" walks all.
        version_scope: "latest" (default), "latest_minor" or "all". Selects
            the listed dependants after the walk; ``pagination.total``
            counts the selected ones.

    Response ``data``: ``dependants`` (purl strings, as before) and
    ``dependant_details`` (the same page with project, version, version
    flags and ``latest_status``), plus ``version_scope`` and
    ``internal_only``.
    """
    err = _purl_error(purl)
    if err:
        return err

    max_depth = validate_int_param(request.args.get("max_depth"), default=10, min_val=1, max_val=50)
    offset, limit = paginate_params(request.args.get("offset"), request.args.get("limit"))
    scope = parse_scope_args(request.args)
    if not isinstance(scope, ScopeArgs):
        return scope

    service = get_falkordb_service()
    details = service.get_transitive_dependants_scoped(
        purl,
        max_depth=max_depth,
        internal_only=scope.internal_only,
        version_scope=scope.version_scope,
    )

    total = len(details)
    page = details[offset : offset + limit]

    return api_response(
        {
            "purl": purl,
            "dependants": [d["purl"] for d in page],
            "dependant_details": page,
            **scope.meta(bool(service.version_flags_complete())),
        },
        pagination=make_pagination(offset, limit, total),
    )


@bp.route("/package/<path:purl>/policy")
@auth_required
def check_package_policy(purl: str) -> tuple[Response, int]:
    """CI/CD gate: check policy status for a package.

    Returns: ``{purl, status: "pass"|"fail"|"hold", annotations: [...]}``.
    """
    err = _purl_error(purl)
    if err:
        return err

    service = get_falkordb_service()
    result = service.check_policy(purl)

    return jsonify(result), 200


# --- Source repository endpoints ---


@bp.route("/source/packages")
@auth_required
def source_repo_packages() -> tuple[Response, int]:
    """Return the package versions built from a given repository URL.

    Query Parameters:
        repo_url (str): Required. The source repository URL (http/https).
        version_scope: "all" (default): every version. "latest": only each
            project's latest release; "latest_minor": the latest of each
            minor line (maintainer decision 2026-12-30).
        latest_only: "true"/"false", an alias for version_scope=latest/all;
            an explicit version_scope wins.

    Each package carries ``is_latest`` and ``is_latest_minor`` (null until
    the version flags are computed). An invalid scope is a fixed-message 400.
    """
    # SourceRepository.url is an identity key: the model's rule (decision F3).
    repo_url = validate_url(normalise_identity(request.args.get("repo_url", "")) or "")
    if not repo_url:
        return jsonify({"error": "Missing or invalid repo_url (must be http/https URL)"}), 400
    # The endpoint has no internal_only, so the scope is parsed here rather
    # than with parse_scope_args (which would also validate internal_only).
    raw_scope = request.args.get("version_scope")
    if raw_scope is None or not raw_scope.strip():
        alias = parse_tristate_boolean(request.args.get("latest_only"), default=None)
        if alias is not None:
            raw_scope = VERSION_SCOPE_LATEST if alias else VERSION_SCOPE_ALL
    version_scope = validate_version_scope(raw_scope, default=VERSION_SCOPE_ALL)
    if version_scope is None:
        return jsonify({"error": "Invalid version_scope; use all, latest or latest_minor"}), 400

    service = get_falkordb_service()
    packages = service.get_packages_by_source_repo(repo_url, version_scope=version_scope)

    return jsonify(
        {
            "repo_url": repo_url,
            "version_scope": version_scope,
            "packages": packages,
            "count": len(packages),
        }
    ), 200


@bp.route("/source/vulnerabilities")
@auth_required
def source_repo_vulnerabilities() -> tuple[Response, int]:
    """Return all vulnerabilities in packages sourced from a repository.

    Query Parameters:
        repo_url (str): Required. The source repository URL (http/https).
        internal_only: "true" (default) for internal packages only.
        version_scope: "latest" (default), "latest_minor" or "all"; applied
            to what uses an affected version (consuming applications or
            direct dependants in scope; design §9, R3), not to the version
            itself.

    Each vulnerability carries ``latest_status`` (is the project's latest
    release affected?).
    """
    # SourceRepository.url is an identity key: the model's rule (decision F3).
    repo_url = validate_url(normalise_identity(request.args.get("repo_url", "")) or "")
    if not repo_url:
        return jsonify({"error": "Missing or invalid repo_url (must be http/https URL)"}), 400
    scope = parse_scope_args(request.args)
    if not isinstance(scope, ScopeArgs):
        return scope

    service = get_falkordb_service()
    vulns = service.get_vulnerabilities_by_source_repo(
        repo_url, internal_only=scope.internal_only, version_scope=scope.version_scope
    )

    return jsonify(
        {
            "repo_url": repo_url,
            "vulnerabilities": vulns,
            "count": len(vulns),
            **scope.meta(bool(service.version_flags_complete())),
        }
    ), 200


@bp.route("/package/<path:purl>/trust-score")
@auth_required
def package_trust_score(purl: str) -> tuple[Response, int]:
    """Return full trust score breakdown for a package.

    Returns:
        JSON: full trust score object with all category scores.
    """
    err = _purl_error(purl)
    if err:
        return err

    service = get_falkordb_service()
    score = service.get_trust_score_for_purl(purl)

    if score is None:
        return jsonify({"error": "No trust score found for this package"}), 404

    return jsonify(score), 200


@bp.route("/package/<path:purl>/trust-score/risk-path")
@auth_required
def package_risk_path(purl: str) -> tuple[Response, int]:
    """Return dependency risk path analysis for a package.

    Query params:
        limit: Maximum dependencies to return (default 10, max 50).
    """
    err = _purl_error(purl)
    if err:
        return err

    limit = validate_int_param(request.args.get("limit"), default=10, min_val=1, max_val=50)
    service = get_falkordb_service()
    paths = service.get_trust_score_risk_path(purl, limit=limit)

    return jsonify(
        {
            "purl": purl,
            "risk_path": paths,
            "count": len(paths),
        }
    ), 200


@bp.route("/application/<path:purl>/supply-chain-risk")
@auth_required
def application_supply_chain_risk(purl: str) -> tuple[Response, int]:
    """Return aggregate supply-chain risk for an application.

    Returns:
        JSON: effective_score, min_path_score, dep_count, weakest_links.
    """
    err = _purl_error(purl)
    if err:
        return err

    service = get_falkordb_service()
    risk = service.get_application_supply_chain_risk(purl)

    if "error" in risk:
        return jsonify(risk), 404

    return jsonify(risk), 200


@bp.route("/analysis/trust-score-distribution")
@auth_required
def trust_score_distribution() -> tuple[Response, int]:
    """Return histogram of effective trust scores across all packages."""
    service = get_falkordb_service()
    distribution = service.get_trust_score_distribution()

    return jsonify(
        {
            "distribution": distribution,
        }
    ), 200


@bp.route("/analysis/critical-dependencies")
@auth_required
def critical_dependencies() -> tuple[Response, int]:
    """Return most critical dependencies (high fan-in or low scorecard).

    Query params:
        sort: "fan_in" (default) or "trust_score"
        limit: max results (default 20, max 100)
    """
    sort_by = validate_sort_param(
        request.args.get("sort"),
        allowed=frozenset({"fan_in", "trust_score"}),
        default="fan_in",
    )

    limit = validate_int_param(request.args.get("limit"), default=20, min_val=1, max_val=100)

    service = get_falkordb_service()

    if sort_by == "trust_score":
        results = service.get_remediation_priorities(limit=limit)
    else:
        results = service.get_most_depended_packages(limit=limit)

    return api_response(
        {"dependencies": results, "sort": sort_by},
    )


@bp.route("/analysis/risk-summary")
@auth_required
def risk_summary() -> tuple[Response, int]:
    """Return aggregate risk metrics: vuln counts by severity, license risk, policy violations."""
    service = get_falkordb_service()

    vuln_result = service.execute_query(
        "MATCH (d:Defect) RETURN d.severity AS severity, count(d) AS count ORDER BY count DESC",
        {},
    )
    vuln_by_severity = {
        (row[0] if row else "unknown"): (row[1] if row and len(row) > 1 else 0)
        for row in vuln_result
    }

    license_result = service.execute_query(
        "MATCH (l:License) "
        "RETURN l.risk_category AS category, count(l) AS count "
        "ORDER BY count DESC",
        {},
    )
    license_by_risk = {
        (row[0] if row else "unknown"): (row[1] if row and len(row) > 1 else 0)
        for row in license_result
    }

    policy_result = service.execute_query(
        "MATCH (a:PolicyAnnotation) RETURN a.type AS type, count(a) AS count ORDER BY count DESC",
        {},
    )
    policy_by_type = {
        (row[0] if row else "unknown"): (row[1] if row and len(row) > 1 else 0)
        for row in policy_result
    }

    pkg_result = service.execute_query(
        "MATCH (v:Version) WHERE v.package_url IS NOT NULL "
        "RETURN count(DISTINCT v.package_url) AS total",
        {},
    )
    total_packages = pkg_result[0][0] if pkg_result and pkg_result[0] else 0

    data = {
        "total_packages": total_packages,
        "vulnerabilities_by_severity": vuln_by_severity,
        "licenses_by_risk_category": license_by_risk,
        "policy_annotations_by_type": policy_by_type,
    }

    return api_response(data)


@bp.route("/analysis/remediation-priorities")
@auth_required
def remediation_priorities() -> tuple[Response, int]:
    """Return packages ranked by remediation priority.

    Query params:
        limit: Maximum packages to return (default 20, max 100).
        internal_only: "true" (default) counts internal dependants only.
        version_scope: "latest" (default), "latest_minor" or "all"; counts
            only dependants in scope (applied in the query).
    """
    limit = validate_int_param(request.args.get("limit"), default=20, min_val=1, max_val=100)
    scope = parse_scope_args(request.args)
    if not isinstance(scope, ScopeArgs):
        return scope
    service = get_falkordb_service()
    priorities = service.get_remediation_priorities(
        limit=limit, internal_only=scope.internal_only, version_scope=scope.version_scope
    )

    return jsonify(
        {
            "priorities": priorities,
            "count": len(priorities),
            **scope.meta(bool(service.version_flags_complete())),
        }
    ), 200


@bp.route("/analysis/risk-propagation-impact")
@auth_required
def risk_propagation_impact() -> tuple[Response, int]:
    """What-if simulation: if package X drops to score Y, what apps are impacted?

    Query params:
        purl: Required. Package URL to simulate.
        simulated_score: Required. Simulated trust score (0-10).

    Returns:
        JSON: list of {purl, current_effective, simulated_effective, impact}.
    """
    purl = normalise_identity(request.args.get("purl", "")) or ""
    err = _purl_error(purl)
    if err:
        return err

    if "simulated_score" not in request.args:
        return jsonify({"error": "simulated_score query parameter is required"}), 400

    simulated_score = validate_float_param(
        request.args.get("simulated_score"),
        default=0.0,
        min_val=0.0,
        max_val=10.0,
    )

    service = get_falkordb_service()
    impacts = service.simulate_risk_propagation(purl, simulated_score)

    return jsonify(
        {
            "purl": purl,
            "simulated_score": simulated_score,
            "impacts": impacts,
            "count": len(impacts),
        }
    ), 200


@bp.route("/sbom/<record_id>")
@auth_required
def get_sbom_record(record_id: str) -> tuple[Response, int]:
    """Return a single SBOM record by ID with linked version purls."""
    if not validate_record_id(record_id):
        return jsonify({"error": "Invalid record_id (expected UUID)"}), 400

    service = get_falkordb_service()
    record = service.get_sbom_record_by_id(record_id)

    if record is None:
        return jsonify({"error": "SBOM record not found"}), 404

    return jsonify(record), 200


@bp.route("/patch-plan/evaluate", methods=["POST"])
@auth_required
def evaluate_patch_plan() -> tuple[Response, int]:
    """Evaluate a proposed dependency update for vulnerability impact.

    Body: {purl, current_version, target_version}.
    Returns which vulnerabilities are resolved and which are added.
    """
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    body = normalise_identity_fields(body)
    errors = validate_json_body(body, PATCH_PLAN_EVALUATE_SCHEMA)
    if errors:
        return jsonify({"error": "Validation failed", "details": errors}), 400

    purl = body["purl"]
    current_version = body["current_version"]
    target_version = body["target_version"]

    service = get_falkordb_service()
    result = service.evaluate_patch_plan(
        purl=purl,
        current_version=current_version,
        target_version=target_version,
    )

    return jsonify(result), 200


@bp.route("/vex/auto-stub", methods=["POST"])
@auth_required
def vex_auto_stub() -> tuple[Response, int]:
    """Auto-generate VEX not_affected stubs for packages with vulns but no VEX.

    Body: {purl, justification?}.
    """
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    body = normalise_identity_fields(body)
    errors = validate_json_body(body, VEX_AUTO_STUB_SCHEMA)
    if errors:
        return jsonify({"error": "Validation failed", "details": errors}), 400

    purl = body["purl"]
    justification = body.get("justification")

    service = get_falkordb_service()
    version_exists = service.execute_query(
        "MATCH (v:Version {package_url: $purl}) RETURN 1 LIMIT 1",
        {"purl": purl},
    )
    if not version_exists:
        return jsonify({"error": "Package not found in graph"}), 404

    created = service.generate_vex_auto_stubs(purl, justification)
    # VEX role and token scope are enforced before this view runs
    # (routes.auth.enforce_request_authorisation, threat model T7/IA1).
    audit(
        "vex_auto_stub_created",
        actor=get_current_user() or "anonymous",
        **audit_principal_fields(),
        purl=purl,
        not_affected=len(created),
    )

    return jsonify(
        {
            "purl": purl,
            "created": created,
            "count": len(created),
        }
    ), 201


@bp.route("/package/<path:purl>/trust-check")
@auth_required
def package_trust_check(purl: str) -> tuple[Response, int]:
    """CI/CD gate: check if a package meets minimum trust score thresholds.

    Query params:
        min_score: Minimum effective_score (default 5.0).
        min_confidence: Minimum confidence (default 0.25).
        min_path_score: Minimum score on the weakest dependency path
            (default 4.0, the enrichment alert threshold; 0 turns it off).
        allow_internal: ``true`` lets an internal package pass (default
            ``false``).

    Internal packages are never sent to an external enrichment service, so
    nothing scores them. The gate reports them as ``"internal": true`` with
    a reason, ignores any stored score (one written before 2026-12-30 came
    from looking up the public name, which may be a squatted package) and
    passes them only with ``allow_internal=true``. "Internal" is decided by
    the same guard the workers use (``services/internal_packages.py``); if
    its rules cannot be read, the package fails whatever ``allow_internal``
    says, so an outage never lets a package through.

    ``effective_score`` averages the dependencies, so one very weak
    dependency among healthy ones is diluted (99 healthy plus one at 0 still
    gives 8.95). ``min_path_score`` is the lowest score on any path below the
    package, so it fails the gate whatever the average. A score written
    before propagation ran has no ``min_path_score``; the package's own
    ``direct_score`` stands in, which is its value for a package with no
    scored dependencies.

    Returns:
        JSON: {pass: bool, purl, internal, reason}, plus effective_score,
        direct_score, min_path_score and confidence for an external package.
    """
    err = _purl_error(purl)
    if err:
        return err

    min_score = validate_float_param(
        request.args.get("min_score"), default=5.0, min_val=0.0, max_val=10.0
    )
    min_confidence = validate_float_param(
        request.args.get("min_confidence"), default=0.25, min_val=0.0, max_val=1.0
    )
    min_path_threshold = validate_float_param(
        request.args.get("min_path_score"), default=4.0, min_val=0.0, max_val=10.0
    )
    allow_internal = validate_boolean(request.args.get("allow_internal"))

    guard = get_internal_guard()
    if not guard.ready():
        return jsonify(
            {
                # "pass" is the gate verdict field, not a password (B105 false positive).
                "pass": False,  # nosec B105
                "purl": purl,
                "internal": None,
                "reason": "Could not determine whether the package is internal",
            }
        ), 200
    if guard.refuses(purl):
        reason = "Internal package: not scored by external services"
        return jsonify(
            {
                "pass": allow_internal,
                "purl": purl,
                "internal": True,
                "reason": f"{reason}; allowed by allow_internal" if allow_internal else reason,
            }
        ), 200

    service = get_falkordb_service()
    score = service.get_trust_score_for_purl(purl)

    if score is None:
        return jsonify(
            {
                # "pass" is the gate verdict field, not a password (B105 false positive).
                "pass": False,  # nosec B105
                "purl": purl,
                "internal": False,
                "reason": "No trust score available",
            }
        ), 200

    effective = score.get("effective_score") or score.get("direct_score") or 0
    confidence = score.get("confidence") or 0
    min_path = score.get("min_path_score")
    if min_path is None:
        min_path = score.get("direct_score") or 0

    passed = (
        effective >= min_score and confidence >= min_confidence and min_path >= min_path_threshold
    )
    if passed:
        reason = "OK"
    else:
        reason_parts: list[str] = []
        if effective < min_score:
            reason_parts.append(f"effective_score {effective:.1f} < {min_score:.1f}")
        if confidence < min_confidence:
            reason_parts.append(f"confidence {confidence:.2f} < {min_confidence:.2f}")
        if min_path < min_path_threshold:
            reason_parts.append(f"min_path_score {min_path:.1f} < {min_path_threshold:.1f}")
        reason = "; ".join(reason_parts)

    return jsonify(
        {
            "pass": passed,
            "purl": purl,
            "internal": False,
            "effective_score": effective,
            "direct_score": score.get("direct_score"),
            "min_path_score": min_path,
            "confidence": confidence,
            "reason": reason,
        }
    ), 200


@bp.route("/package/<path:purl>")
@auth_required
def package_metadata(purl: str) -> tuple[Response, int]:
    """Return all metadata for a package: versions, vulns, licenses, scorecard, policy."""
    err = _purl_error(purl)
    if err:
        return err

    service = get_falkordb_service()
    version_info = service.find_version_by_purl(purl)
    if not version_info:
        return jsonify({"error": "Package not found"}), 404

    vulns = service.get_package_vulnerabilities(purl, include_dependencies=False)
    licenses = service.get_package_licenses(purl)
    trust_score = service.get_trust_score_for_purl(purl)
    policy = service.check_policy(purl)
    vex = service.get_vex_for_package(purl)

    data = {
        "purl": purl,
        "vulnerabilities": vulns,
        "licenses": licenses,
        "trust_score": trust_score,
        "policy": policy,
        "vex_statements": vex,
    }

    return api_response(data)


def _serialize_internal_rules(
    rules: list[tuple[str, str]],
) -> list[dict[str, str]]:
    return [{"field": field, "prefix": prefix} for field, prefix in rules]


@bp.route("/config/internal-prefixes", methods=["GET"])
@auth_required
def internal_prefixes_get() -> tuple[Response, int]:
    """Return INTERNAL_PREFIXES split into env overlay and merged effective rule list."""
    env_csv = os.environ.get("INTERNAL_PREFIXES", "") or ""

    try:
        env_rules = Persistence.parse_internal_prefixes(env_csv.strip())
        persistence = create_ingestion_persistence()
    except ValueError:
        return jsonify({"error": "INTERNAL_PREFIXES environment configuration is invalid"}), 503

    overlay_raw = persistence.get_internal_prefixes_overlay_raw()
    overlay_rules: list[tuple[str, str]] = []
    overlay_parse_error = False
    if overlay_raw.strip():
        try:
            overlay_rules = Persistence.parse_internal_prefixes(
                overlay_raw.strip(),
            )
        except ValueError:
            overlay_parse_error = True

    return jsonify(
        {
            "env_csv": env_csv.strip(),
            "env_rules": _serialize_internal_rules(env_rules),
            "overlay_csv": overlay_raw,
            "overlay_rules": _serialize_internal_rules(overlay_rules),
            "overlay_parse_error": overlay_parse_error,
            "effective_rules": _serialize_internal_rules(persistence.internal_prefixes),
            "effective_csv": Persistence.format_internal_prefixes_csv(
                persistence.internal_prefixes,
            ),
        }
    ), 200


@bp.route("/config/internal-prefixes/overlay", methods=["PUT"])
@auth_required
@api_admin_required
def internal_prefix_overlay_put() -> tuple[Response, int]:
    """Replace the FalkorDB-only prefix overlay (Helm INTERNAL_PREFIXES is unchanged)."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    errors = validate_json_body(body, INTERNAL_PREFIX_OVERLAY_PUT_SCHEMA)
    if errors:
        return jsonify({"error": "Validation failed", "details": errors}), 400

    try:
        persistence = create_ingestion_persistence()
        persistence.set_internal_prefixes_overlay_raw(body["overlay"])
    except ValueError:
        logger.warning("Rejected internal-prefix overlay (validation failed)")
        return jsonify({"error": "Invalid overlay format or constraints"}), 400
    except Exception:
        logger.exception("Failed storing internal-prefix overlay")
        return jsonify({"error": "Failed updating internal-prefix overlay"}), 500

    refreshed = create_ingestion_persistence()
    return jsonify(
        {
            "overlay_csv": refreshed.get_internal_prefixes_overlay_raw(),
            "effective_rules": _serialize_internal_rules(refreshed.internal_prefixes),
            "effective_csv": Persistence.format_internal_prefixes_csv(
                refreshed.internal_prefixes,
            ),
        }
    ), 200


@bp.route("/config/internal-prefixes/overlay", methods=["POST"])
@auth_required
@api_admin_required
def internal_prefix_overlay_extend() -> tuple[Response, int]:
    """Append ``field:prefix`` tokens onto the FalkorDB overlay CSV."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    errors = validate_json_body(body, INTERNAL_PREFIX_OVERLAY_EXTEND_SCHEMA)
    if errors:
        return jsonify({"error": "Validation failed", "details": errors}), 400

    try:
        additional_rules = Persistence.parse_internal_prefixes(
            body["additional"].strip(),
        )
        persistence = create_ingestion_persistence()
    except ValueError:
        return jsonify({"error": "Invalid additional overlay tokens"}), 400
    except Exception:
        logger.exception("Failed extending internal-prefix overlay")
        return jsonify({"error": "Unable to extend internal-prefix overlay"}), 500

    overlay_raw = persistence.get_internal_prefixes_overlay_raw()
    try:
        current = (
            Persistence.parse_internal_prefixes(overlay_raw.strip()) if overlay_raw.strip() else []
        )
    except ValueError:
        current = []

    merged_only = Persistence.merge_internal_prefix_rule_lists(
        current,
        additional_rules,
    )

    try:
        persistence.set_internal_prefixes_overlay_raw(
            Persistence.format_internal_prefixes_csv(merged_only),
        )
    except ValueError:
        return jsonify({"error": "Merged overlay violates size or format limits"}), 400
    except Exception:
        logger.exception("Persisting extended overlay failed")
        return jsonify({"error": "Failed saving extended overlay"}), 500

    refreshed = create_ingestion_persistence()
    return jsonify(
        {
            "overlay_csv": refreshed.get_internal_prefixes_overlay_raw(),
            "effective_rules": _serialize_internal_rules(refreshed.internal_prefixes),
            "effective_csv": Persistence.format_internal_prefixes_csv(
                refreshed.internal_prefixes,
            ),
        }
    ), 200


@bp.route("/graph/apply-internal-label", methods=["POST"])
@auth_required
@api_admin_required
def apply_internal_graph_label() -> tuple[Response, int]:
    """Add the configured internal secondary label onto existing Version rows.

    Matches each ``(field, prefix)`` against Version properties (same as ingest).
    """
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    errors = validate_json_body(body, INTERNAL_APPLY_INTERNAL_LABEL_SCHEMA)
    if errors:
        return jsonify({"error": "Validation failed", "details": errors}), 400

    cfg = get_config()
    internal_label_raw = body.get("internal_label")
    internal_label = (
        internal_label_raw.strip() if isinstance(internal_label_raw, str) else None
    ) or cfg.falkordb.internal_label

    use_effective = body.get("use_effective_prefixes") is True
    raw_rules = body.get("prefixes")
    prefixes: list[tuple[str, str]]

    try:
        if use_effective:
            persistence_snapshot = create_ingestion_persistence()
            prefixes = list(persistence_snapshot.internal_prefixes)
        else:
            if not isinstance(raw_rules, list) or not raw_rules:
                return jsonify(
                    {"error": "prefixes required unless use_effective_prefixes is true"},
                ), 400
            prefixes = [
                (
                    str(item["field"]),
                    str(item["prefix"]),
                )
                for item in raw_rules
            ]
            for field, _ in prefixes:
                if field not in {"group", "name", "purl"}:
                    return jsonify({"error": "Invalid prefix field"}), 400
        persistence = create_ingestion_persistence()
        result = persistence.apply_internal_label_for_prefix_rules(
            internal_label,
            prefixes,
        )
    except ValueError:
        logger.warning("apply-internal-label rejected (bad label or prefixes)")
        return jsonify({"error": "Invalid label or prefix specification"}), 400
    except Exception:
        logger.exception("Failed applying internal label in graph batch")
        return jsonify({"error": "Unable to apply internal label"}), 500

    result["effective_prefixes_used"] = _serialize_internal_rules(prefixes)
    return jsonify(result), 200


@bp.route("/openapi.json")
@auth_required
def openapi_spec() -> tuple[Response, int]:
    """Return OpenAPI 3.1 specification for the v1 API."""
    spec = {
        "openapi": "3.1.0",
        "info": {
            "title": "SBOM Graph API",
            "version": "1.0.0",
            "description": (
                "Programmatic API for querying SBOM dependency graphs, "
                "vulnerabilities, licenses, trust scores, and policy annotations."
            ),
        },
        "servers": [{"url": "/api/v1"}],
        "security": [{"bearerAuth": []}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT",
                }
            }
        },
        "paths": _build_openapi_paths(),
    }
    return jsonify(spec), 200


def _build_openapi_paths() -> dict:
    """Build OpenAPI paths from documented endpoints."""
    return {
        "/package/{purl}": {
            "get": {
                "summary": "Get all metadata for a package",
                "parameters": [
                    {
                        "name": "purl",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {"200": {"description": "Package metadata"}},
            }
        },
        "/package/{purl}/vulns": {
            "get": {
                "summary": "Get vulnerabilities for a package",
                "parameters": [
                    {
                        "name": "purl",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    },
                    {
                        "name": "include_dependencies",
                        "in": "query",
                        "schema": {
                            "type": "string",
                            "enum": ["true", "false"],
                        },
                    },
                ],
                "responses": {"200": {"description": "Vulnerability list"}},
            }
        },
        "/package/{purl}/licenses": {
            "get": {
                "summary": "Get licenses for a package",
                "parameters": [
                    {
                        "name": "purl",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {"200": {"description": "License list"}},
            }
        },
        "/package/{purl}/dependencies": {
            "get": {
                "summary": "Get dependency tree for a package",
                "parameters": [
                    {
                        "name": "purl",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    },
                    {
                        "name": "max_depth",
                        "in": "query",
                        "schema": {"type": "integer", "default": 10},
                    },
                    {
                        "name": "offset",
                        "in": "query",
                        "schema": {"type": "integer", "default": 0},
                    },
                    {
                        "name": "limit",
                        "in": "query",
                        "schema": {"type": "integer", "default": 100},
                    },
                ],
                "responses": {"200": {"description": "Dependency tree with pagination"}},
            }
        },
        "/package/{purl}/dependants": {
            "get": {
                "summary": "Get reverse dependency tree",
                "parameters": [
                    {
                        "name": "purl",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    },
                    {
                        "name": "max_depth",
                        "in": "query",
                        "schema": {"type": "integer", "default": 10},
                    },
                    {
                        "name": "offset",
                        "in": "query",
                        "schema": {"type": "integer", "default": 0},
                    },
                    {
                        "name": "limit",
                        "in": "query",
                        "schema": {"type": "integer", "default": 100},
                    },
                ],
                "responses": {"200": {"description": "Dependants list with pagination"}},
            }
        },
        "/package/{purl}/trust-score": {
            "get": {
                "summary": "Get trust score breakdown",
                "parameters": [
                    {
                        "name": "purl",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {"200": {"description": "Trust score data"}},
            }
        },
        "/package/{purl}/trust-check": {
            "get": {
                "summary": "CI/CD gate: check trust score thresholds",
                "parameters": [
                    {
                        "name": "purl",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    },
                    {
                        "name": "min_score",
                        "in": "query",
                        "schema": {"type": "number", "default": 5.0},
                    },
                    {
                        "name": "min_confidence",
                        "in": "query",
                        "schema": {"type": "number", "default": 0.25},
                    },
                    {
                        "name": "min_path_score",
                        "in": "query",
                        "description": "Minimum score on the weakest dependency path; 0 turns it off",
                        "schema": {"type": "number", "default": 4.0},
                    },
                ],
                "responses": {"200": {"description": "Trust check result"}},
            }
        },
        "/package/{purl}/policy": {
            "get": {
                "summary": "Check policy status for CI/CD gate",
                "parameters": [
                    {
                        "name": "purl",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {"200": {"description": "Policy check result"}},
            }
        },
        "/package/{purl}/vex": {
            "get": {
                "summary": "Get VEX statements for a package",
                "parameters": [
                    {
                        "name": "purl",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {"200": {"description": "VEX statements"}},
            }
        },
        "/analysis/critical-dependencies": {
            "get": {
                "summary": "Get most critical dependencies",
                "parameters": [
                    {
                        "name": "sort",
                        "in": "query",
                        "schema": {
                            "type": "string",
                            "enum": ["fan_in", "trust_score"],
                            "default": "fan_in",
                        },
                    },
                    {
                        "name": "limit",
                        "in": "query",
                        "schema": {"type": "integer", "default": 20},
                    },
                ],
                "responses": {"200": {"description": "Critical dependency list"}},
            }
        },
        "/analysis/risk-summary": {
            "get": {
                "summary": "Get aggregate risk metrics",
                "responses": {"200": {"description": "Risk summary data"}},
            }
        },
        "/analysis/trust-score-distribution": {
            "get": {
                "summary": "Get trust score histogram",
                "responses": {"200": {"description": "Distribution data"}},
            }
        },
        "/analysis/remediation-priorities": {
            "get": {
                "summary": "Get remediation priority ranking",
                "parameters": [
                    {
                        "name": "limit",
                        "in": "query",
                        "schema": {"type": "integer", "default": 20},
                    },
                ],
                "responses": {"200": {"description": "Priority list"}},
            }
        },
        "/analysis/risk-propagation-impact": {
            "get": {
                "summary": "What-if risk propagation simulation",
                "parameters": [
                    {
                        "name": "purl",
                        "in": "query",
                        "required": True,
                        "schema": {"type": "string"},
                    },
                    {
                        "name": "simulated_score",
                        "in": "query",
                        "required": True,
                        "schema": {"type": "number"},
                    },
                ],
                "responses": {"200": {"description": "Propagation impact data"}},
            }
        },
    }
