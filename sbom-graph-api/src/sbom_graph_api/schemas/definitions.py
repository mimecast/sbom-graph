"""JSON Schema definitions for all reports and exports.

Each schema follows JSON Schema Draft-07 specification.
"""

from typing import Any

# Base schema metadata
SCHEMA_VERSION = "http://json-schema.org/draft-07/schema#"

# ============================================================================
# Projects Report Schema
# ============================================================================
PROJECTS_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/projects",
    "title": "Projects Report",
    "description": "List of all projects with their versions",
    "type": "object",
    "required": ["report_type", "generated_at", "stats", "data"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "projects",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "filter": {
            "type": "string",
            "enum": ["all", "internal_only"],
            "description": "Filter applied to the data",
        },
        "stats": {
            "type": "object",
            "properties": {
                "total_project_versions": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total count of project-version pairs",
                },
                "unique_projects": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Count of unique project names",
                },
            },
            "required": ["total_project_versions", "unique_projects"],
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["project_name", "version"],
                "properties": {
                    "project_name": {
                        "type": "string",
                        "description": "Name of the project",
                    },
                    "version": {
                        "type": "string",
                        "description": "Version string of the project",
                    },
                    "project_group": {
                        "type": ["string", "null"],
                        "description": "Group/namespace coordinate (e.g. Maven groupId)",
                    },
                    "package_url": {
                        "type": ["string", "null"],
                        "description": "Package URL (purl) identifying the component",
                    },
                    "language": {
                        "type": "string",
                        "description": "Language/ecosystem derived from the purl type",
                    },
                },
            },
        },
    },
}

# ============================================================================
# Applications Report Schema
# ============================================================================
APPLICATIONS_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/applications",
    "title": "Applications Report",
    "description": "List of all applications with their versions and metadata",
    "type": "object",
    "required": ["report_type", "generated_at", "stats", "data"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "applications",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "filter": {
            "type": "string",
            "enum": ["all", "internal_only"],
            "description": "Filter applied to the data",
        },
        "version_mode": {
            "type": "string",
            "enum": ["all_versions", "latest_only", "latest_minor"],
            "description": "Version filter applied to the data",
        },
        "stats": {
            "type": "object",
            "properties": {
                "total_application_versions": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total count of application-version pairs",
                },
                "unique_applications": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Count of unique application names",
                },
            },
            "required": ["total_application_versions", "unique_applications"],
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["project_name", "version"],
                "properties": {
                    "project_name": {
                        "type": "string",
                        "description": "Name of the application",
                    },
                    "version": {
                        "type": "string",
                        "description": "Version string of the application",
                    },
                    "scan_id": {
                        "type": ["string", "null"],
                        "description": "SCA scan ID from CycloneDX",
                    },
                    "app_id": {
                        "type": ["string", "null"],
                        "description": "App ID within the SCA platform",
                    },
                    "public_id": {
                        "type": ["string", "null"],
                        "description": "Human-readable identifier in the SCA platform",
                    },
                    "repo_url": {
                        "type": ["string", "null"],
                        "description": "VCS repository URL for the project",
                    },
                    "labels": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Node labels (e.g., Application, internal label)",
                    },
                    "is_internal": {
                        "type": "boolean",
                        "description": "Whether this is an internal application",
                    },
                    "project_group": {
                        "type": ["string", "null"],
                        "description": "Group/namespace coordinate (e.g. Maven groupId)",
                    },
                    "package_url": {
                        "type": ["string", "null"],
                        "description": "Package URL (purl) identifying the application",
                    },
                    "language": {
                        "type": "string",
                        "description": "Language/ecosystem derived from the purl type",
                    },
                },
            },
        },
    },
}

# ============================================================================
# SNAPSHOT Dependencies Report Schema
# ============================================================================
SNAPSHOTS_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/snapshots",
    "title": "SNAPSHOT Dependencies Report",
    "description": "Applications with SNAPSHOT dependencies",
    "type": "object",
    "required": ["report_type", "generated_at", "stats", "data"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "snapshots",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "stats": {
            "type": "object",
            "properties": {
                "total_snapshot_dependencies": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total count of SNAPSHOT dependencies",
                },
                "affected_applications": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Count of applications with SNAPSHOT dependencies",
                },
                "unique_snapshot_dependencies": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Count of unique SNAPSHOT dependency projects",
                },
            },
            "required": [
                "total_snapshot_dependencies",
                "affected_applications",
                "unique_snapshot_dependencies",
            ],
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["application", "app_version", "dependency", "dep_version"],
                "properties": {
                    "application": {
                        "type": "string",
                        "description": "Name of the application",
                    },
                    "app_version": {
                        "type": "string",
                        "description": "Version of the application",
                    },
                    "dependency": {
                        "type": "string",
                        "description": "Name of the SNAPSHOT dependency",
                    },
                    "dep_version": {
                        "type": "string",
                        "description": "Version of the SNAPSHOT dependency",
                    },
                },
            },
        },
    },
}

# ============================================================================
# Self Dependencies Report Schema
# ============================================================================
SELF_DEPENDENCIES_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/self-dependencies",
    "title": "Self Dependencies Report",
    "description": "Nodes that depend on themselves",
    "type": "object",
    "required": ["report_type", "generated_at", "stats", "data"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "self-dependencies",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "stats": {
            "type": "object",
            "properties": {
                "total_self_dependencies": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total count of self-dependency relationships",
                },
                "affected_projects": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Count of unique projects with self-dependencies",
                },
            },
            "required": ["total_self_dependencies", "affected_projects"],
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["project_name", "version", "relationship_type"],
                "properties": {
                    "project_name": {
                        "type": "string",
                        "description": "Name of the project",
                    },
                    "version": {
                        "type": "string",
                        "description": "Version of the project",
                    },
                    "relationship_type": {
                        "type": "string",
                        "description": "Type of the self-dependency relationship",
                    },
                },
            },
        },
    },
}

# ============================================================================
# Multi-Version Dependency Sources Report Schema
# ============================================================================
MULTI_VERSION_SOURCES_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/multi-version-sources",
    "title": "Multi-Version Dependency Sources Report",
    "description": (
        "Report showing dependencies with multiple versions and their contributing applications"
    ),
    "type": "object",
    "required": ["report_type", "generated_at", "target", "stats", "multi_version_dependencies"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "multi-version-sources",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "target": {
            "type": ["object", "null"],
            "description": "The target project being analyzed",
            "properties": {
                "project_name": {
                    "type": "string",
                    "description": "Name of the target project",
                },
                "version": {
                    "type": "string",
                    "description": "Version of the target project",
                },
                "scan_ids_count": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Number of scan IDs associated with this version",
                },
            },
        },
        "stats": {
            "type": "object",
            "properties": {
                "dependencies_with_multiple_versions": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Count of dependencies that have multiple versions",
                },
                "total_conflicting_versions": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total count of version conflicts",
                },
                "contributing_applications": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Count of unique applications contributing versions",
                },
            },
            "required": [
                "dependencies_with_multiple_versions",
                "total_conflicting_versions",
                "contributing_applications",
            ],
        },
        "multi_version_dependencies": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["dependency_project", "version_count", "versions"],
                "properties": {
                    "dependency_project": {
                        "type": "string",
                        "description": "Name of the dependency project",
                    },
                    "version_count": {
                        "type": "integer",
                        "minimum": 2,
                        "description": "Number of different versions of this dependency",
                    },
                    "versions": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": [
                                "version",
                                "scan_ids_intersection",
                                "contributing_applications",
                            ],
                            "properties": {
                                "version": {
                                    "type": "string",
                                    "description": "The dependency version",
                                },
                                "scan_ids_intersection": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                    "description": "Scan IDs where this version appears",
                                },
                                "contributing_applications": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "required": ["project_name", "version"],
                                        "properties": {
                                            "project_name": {
                                                "type": "string",
                                                "description": "Application project name",
                                            },
                                            "version": {
                                                "type": "string",
                                                "description": "Application version",
                                            },
                                            "scan_id": {
                                                "type": "string",
                                                "description": "Scan ID of the application",
                                            },
                                        },
                                    },
                                    "description": "Applications that contribute this version",
                                },
                            },
                        },
                    },
                },
            },
        },
    },
}

# ============================================================================
# Multi-Version Dependencies Report Schema (Library Version Usage)
# ============================================================================
MULTI_VERSION_DEPS_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/multi-version-deps",
    "title": "Multi-Version Dependencies Report",
    "description": "Report showing all versions of a library and who uses each version",
    "type": "object",
    "required": ["report_type", "generated_at", "library", "stats", "versions"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "multi-version-deps",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "library": {
            "type": "object",
            "description": "The library being analyzed",
            "properties": {
                "project_name": {
                    "type": "string",
                    "description": "Name of the library",
                },
                "total_versions": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total count of versions found",
                },
            },
            "required": ["project_name", "total_versions"],
        },
        "stats": {
            "type": "object",
            "properties": {
                "total_versions": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Number of distinct versions",
                },
                "total_dependants": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total count of direct dependants across all versions",
                },
            },
            "required": ["total_versions", "total_dependants"],
        },
        "versions": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["version", "dependant_count", "dependants"],
                "properties": {
                    "version": {
                        "type": "string",
                        "description": "The version string",
                    },
                    "project_group": {
                        "type": ["string", "null"],
                        "description": "Maven-style project group",
                    },
                    "is_internal": {
                        "type": "boolean",
                        "description": "Whether this version is internal",
                    },
                    "dependant_count": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of direct dependants",
                    },
                    "dependants": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["project_name", "version"],
                            "properties": {
                                "project_name": {
                                    "type": "string",
                                    "description": "Dependant project name",
                                },
                                "version": {
                                    "type": "string",
                                    "description": "Dependant version",
                                },
                                "project_group": {
                                    "type": ["string", "null"],
                                    "description": "Dependant project group",
                                },
                                "is_internal": {
                                    "type": "boolean",
                                    "description": "Whether dependant is internal",
                                },
                            },
                        },
                        "description": "List of projects that depend on this version",
                    },
                },
            },
        },
    },
}

# ============================================================================
# Non-SemVer Versions Report Schema
# ============================================================================
NON_SEMVER_VERSIONS_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/non-semver-versions",
    "title": "Non-SemVer Versions Report",
    "description": "Report of versions not following SemVer naming convention",
    "type": "object",
    "required": ["report_type", "generated_at", "stats", "data"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "non-semver-versions",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "filter": {
            "type": "string",
            "enum": ["all", "internal_only"],
            "description": "Filter applied to the data",
        },
        "stats": {
            "type": "object",
            "properties": {
                "total_non_semver_versions": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total count of non-SemVer versions",
                },
                "affected_projects": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Count of unique projects with non-SemVer versions",
                },
                "reason_breakdown": {
                    "type": "object",
                    "additionalProperties": {
                        "type": "integer",
                        "minimum": 0,
                    },
                    "description": "Count of versions by reason category",
                },
            },
            "required": ["total_non_semver_versions", "affected_projects"],
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["project_name", "version", "reason"],
                "properties": {
                    "project_name": {
                        "type": "string",
                        "description": "Name of the project",
                    },
                    "version": {
                        "type": "string",
                        "description": "The non-SemVer version string",
                    },
                    "reason": {
                        "type": "string",
                        "description": "Category/reason for non-SemVer or suspect classification",
                    },
                    "semver_compliant": {
                        "type": "boolean",
                        "description": "Whether the version matches the SemVer pattern",
                    },
                    "released": {
                        "type": "boolean",
                        "description": (
                            "Whether it is a clean release (no pre-release/SNAPSHOT marker)"
                        ),
                    },
                    "labels": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Node labels (e.g., internal organization label)",
                    },
                },
            },
        },
    },
}

# ============================================================================
# Duplicate / Provenance-Split Version Nodes Report Schema
# ============================================================================
DUPLICATE_NODES_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/duplicate-nodes",
    "title": "Duplicate / Provenance-Split Version Nodes Report",
    "description": (
        "Version nodes grouped by (project_name, version) that span multiple"
        " (project_group, package_url) coordinates or duplicate a single one"
    ),
    "type": "object",
    "required": ["report_type", "generated_at", "stats", "data"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "duplicate-nodes",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "stats": {
            "type": "object",
            "properties": {
                "affected_groups": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Count of (project_name, version) groups flagged",
                },
                "provenance_splits": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Groups spanning >1 (project_group, package_url) coordinate",
                },
                "genuine_duplicates": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Groups with >1 node for a single coordinate",
                },
            },
            "required": ["affected_groups"],
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["project_name", "version", "classification"],
                "properties": {
                    "project_name": {
                        "type": "string",
                        "description": "Name of the project",
                    },
                    "version": {
                        "type": "string",
                        "description": "Version string",
                    },
                    "classification": {
                        "type": "string",
                        "description": ("Provenance split, Genuine duplicate, or both"),
                    },
                    "distinct_coordinates": {
                        "type": "integer",
                        "minimum": 1,
                        "description": ("Distinct (project_group, package_url) coordinates"),
                    },
                    "total_nodes": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Total Version nodes across all coordinates",
                    },
                    "max_node_count": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Largest node count for a single coordinate",
                    },
                    "is_genuine_duplicate": {
                        "type": "boolean",
                        "description": "A single coordinate is backed by >1 node",
                    },
                    "is_provenance_split": {
                        "type": "boolean",
                        "description": "The group spans >1 distinct coordinate",
                    },
                    "project_groups": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Distinct project_group values in the group",
                    },
                    "package_urls": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Distinct package_url values in the group",
                    },
                },
            },
        },
    },
}

# ============================================================================
# Bipartite Dependants Report Schema
# ============================================================================
BIPARTITE_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/bipartite",
    "title": "Bipartite Dependants Report",
    "description": ("Dependants of a project's versions with latest / latest-1 classification"),
    "type": "object",
    "required": ["report_type", "generated_at", "stats", "data"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "bipartite",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "project_name": {
            "type": "string",
            "description": "The project whose dependants are reported",
        },
        "filter": {
            "type": "string",
            "enum": ["all", "internal_only"],
            "description": "Filter applied to the data",
        },
        "stats": {
            "type": "object",
            "properties": {
                "total_dependants": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total dependant rows after filtering",
                },
                "latest_version": {
                    "type": ["string", "null"],
                    "description": "Latest version of the target project",
                },
                "previous_version": {
                    "type": ["string", "null"],
                    "description": "Previous (latest-1) version of the target project",
                },
            },
            "required": ["total_dependants"],
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["target_project", "target_version"],
                "properties": {
                    "target_project": {
                        "type": ["string", "null"],
                        "description": "The depended-on project",
                    },
                    "target_version": {
                        "type": ["string", "null"],
                        "description": "The depended-on version",
                    },
                    "is_latest": {
                        "type": "boolean",
                        "description": "Whether target_version is the latest version",
                    },
                    "is_latest_or_prev": {
                        "type": "boolean",
                        "description": "Whether target_version is the latest or latest-1",
                    },
                    "dependant_project": {
                        "type": ["string", "null"],
                        "description": "The dependant project",
                    },
                    "dependant_version": {
                        "type": ["string", "null"],
                        "description": "The dependant version",
                    },
                },
            },
        },
    },
}

# ============================================================================
# Version Dependencies Export Schema
# ============================================================================
VERSION_DEPENDENCIES_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/version-dependencies",
    "title": "Version Dependencies Report",
    "description": (
        "Report of transitive dependencies for a project version,"
        " showing what the version depends ON at all depths"
    ),
    "type": "object",
    "required": ["report_type", "generated_at", "project_name", "version", "summary", "data"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "version-dependencies",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "project_name": {
            "type": "string",
            "description": "The project being analyzed",
        },
        "version": {
            "type": "string",
            "description": "The version being analyzed",
        },
        "filter": {
            "type": "string",
            "enum": ["all", "internal_only"],
            "description": "Filter mode applied to the data",
        },
        "max_depth": {
            "type": "integer",
            "minimum": 1,
            "description": "Maximum depth used for traversal",
        },
        "semver_compliance": {
            "type": "object",
            "description": "SemVer compliance information for the project",
            "properties": {
                "is_compliant": {
                    "type": "boolean",
                    "description": "Whether all versions follow SemVer naming convention",
                },
                "latest_version": {
                    "type": ["string", "null"],
                    "description": "Latest SemVer version if compliant, null otherwise",
                },
                "non_compliant_count": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Number of non-SemVer compliant versions",
                },
            },
            "required": ["is_compliant", "latest_version", "non_compliant_count"],
        },
        "summary": {
            "type": "object",
            "properties": {
                "total_dependencies": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total number of transitive dependencies found",
                },
                "unique_dependencies": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Number of unique dependency project versions",
                },
                "direct_dependencies": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Number of direct (depth 1) dependencies",
                },
                "max_depth_reached": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Maximum depth level reached in the traversal",
                },
            },
            "required": [
                "total_dependencies",
                "unique_dependencies",
                "direct_dependencies",
                "max_depth_reached",
            ],
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["depth", "dependency_project", "dependency_version"],
                "properties": {
                    "depth": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Depth level of this dependency (1 = direct)",
                    },
                    "dependency_project": {
                        "type": "string",
                        "description": "Name of the dependency project",
                    },
                    "dependency_version": {
                        "type": "string",
                        "description": "Version of the dependency project",
                    },
                    "is_internal": {
                        "type": "boolean",
                        "description": "Whether this is an internal-labeled library",
                    },
                },
            },
        },
    },
}

# ============================================================================
# Dependants Report Schema
# ============================================================================
DEPENDANTS_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/dependants",
    "title": "Dependants Report",
    "description": "Report of all dependants with partition levels and dependency paths",
    "type": "object",
    "required": ["report_type", "generated_at", "target", "stats", "dependants"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "dependants",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "filter": {
            "type": "string",
            "enum": ["all", "internal_only"],
            "description": "Filter applied to the data",
        },
        "longest_only": {
            "type": "boolean",
            "description": (
                "If true, only longest paths are included"
                " (default for vulnerability prioritization)"
            ),
        },
        "target": {
            "type": "object",
            "description": "The target project being analyzed",
            "properties": {
                "project_name": {
                    "type": "string",
                    "description": "Name of the target project",
                },
                "version": {
                    "type": "string",
                    "description": "Version of the target project",
                },
                "labels": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Node labels",
                },
            },
            "required": ["project_name", "version"],
        },
        "stats": {
            "type": "object",
            "properties": {
                "total_dependants": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total count of dependant nodes",
                },
                "max_partition": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Maximum partition level (longest path from target)",
                },
                "unique_projects": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Count of unique dependant projects",
                },
            },
            "required": ["total_dependants", "max_partition", "unique_projects"],
        },
        "dependants": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["id", "project_name", "version", "partition"],
                "properties": {
                    "id": {
                        "type": "string",
                        "description": "Unique node identifier (project:version)",
                    },
                    "project_name": {
                        "type": "string",
                        "description": "Name of the dependant project",
                    },
                    "version": {
                        "type": "string",
                        "description": "Version of the dependant project",
                    },
                    "partition": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Longest path from target (number of edges)",
                    },
                    "max_path_edges": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Edges in longest path from dependant to target",
                    },
                    "labels": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Node labels (e.g., internal organization label)",
                    },
                    "paths": {
                        "type": "array",
                        "items": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Path from dependant to target",
                        },
                        "description": "Alternative dependency paths (up to 50, longest first)",
                    },
                    "path_count": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of alternative paths found",
                    },
                },
            },
        },
    },
}

# ============================================================================
# Vulnerabilities Report Schema
# ============================================================================
VULNERABILITIES_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/vulnerabilities",
    "title": "Vulnerabilities Report",
    "description": "List of all vulnerabilities with affected versions",
    "type": "object",
    "required": ["report_type", "generated_at", "stats", "data"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "vulnerabilities",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "filter": {
            "type": "string",
            "enum": ["all", "internal_only"],
            "description": "Filter applied to the data",
        },
        "stats": {
            "type": "object",
            "properties": {
                "total_vulnerabilities": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total count of vulnerabilities",
                },
                "total_affected_versions": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total count of affected version entries",
                },
                "by_severity": {
                    "type": "object",
                    "additionalProperties": {"type": "integer"},
                    "description": "Count of vulnerabilities by severity",
                },
            },
            "required": ["total_vulnerabilities", "total_affected_versions"],
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["defect_id", "severity"],
                "properties": {
                    "defect_id": {
                        "type": "string",
                        "description": "Vulnerability identifier (e.g., CVE-2021-44228)",
                    },
                    "title": {
                        "type": "string",
                        "description": "Short description of the vulnerability",
                    },
                    "description": {
                        "type": "string",
                        "description": "Detailed description",
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                        "description": "Vulnerability severity level",
                    },
                    "cvss_score": {
                        "type": "number",
                        "minimum": 0,
                        "maximum": 10,
                        "description": "CVSS v3 score",
                    },
                    "cwe_id": {
                        "type": "string",
                        "description": "CWE identifier (e.g., CWE-79)",
                    },
                    "published_date": {
                        "type": "string",
                        "description": "Date vulnerability was published",
                    },
                    "affected_versions": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "project_name": {"type": "string"},
                                "version": {"type": "string"},
                                "project_group": {"type": ["string", "null"]},
                            },
                        },
                        "description": "List of directly affected library versions",
                    },
                },
            },
        },
    },
}

# ============================================================================
# Vulnerability Dependants Report Schema
# ============================================================================
VULNERABILITY_DEPENDANTS_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/vulnerability-dependants",
    "title": "Vulnerability Dependants Report",
    "description": "All dependants affected by a specific vulnerability",
    "type": "object",
    "required": ["report_type", "generated_at", "vulnerability", "stats", "dependants"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "vulnerability-dependants",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "filter": {
            "type": "string",
            "enum": ["all", "internal_only"],
            "description": "Filter applied to the data",
        },
        "vulnerability": {
            "type": "object",
            "properties": {
                "defect_id": {"type": "string"},
                "title": {"type": "string"},
                "description": {"type": "string"},
                "severity": {"type": "string"},
                "cvss_score": {"type": "number"},
                "cwe_id": {"type": "string"},
                "published_date": {"type": "string"},
                "affected_versions": {"type": "array"},
            },
            "description": "The vulnerability details",
        },
        "stats": {
            "type": "object",
            "properties": {
                "total_dependants": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total count of affected dependants",
                },
                "max_partition": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Maximum partition depth",
                },
                "unique_projects": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Count of unique project names",
                },
                "by_partition": {
                    "type": "object",
                    "additionalProperties": {"type": "integer"},
                    "description": "Count of dependants by partition",
                },
            },
            "required": ["total_dependants", "max_partition", "unique_projects"],
        },
        "dependants": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["project_name", "version", "partition"],
                "properties": {
                    "project_name": {
                        "type": "string",
                        "description": "Name of the dependant project",
                    },
                    "version": {
                        "type": "string",
                        "description": "Version of the dependant project",
                    },
                    "partition": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Distance from vulnerable library (1 = direct dependency)",
                    },
                    "is_internal": {
                        "type": "boolean",
                        "description": "Whether this is an internal project",
                    },
                    "affected_by": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "project_name": {"type": "string"},
                                "version": {"type": "string"},
                            },
                        },
                        "description": "Which vulnerable versions this dependant uses",
                    },
                },
            },
        },
    },
}

# ============================================================================
# Centrality Schema
# ============================================================================
CENTRALITY_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/centrality",
    "title": "Internal Library Centrality Report",
    "description": (
        "Dependency centrality for internal projects. Only dependency edges count;"
        " neighbours are counted as distinct projects."
    ),
    "type": "object",
    "required": ["report_type", "generated_at", "mode", "stats", "data"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "centrality",
            "description": "Report type identifier",
        },
        "mode": {
            "type": "string",
            "enum": ["latest", "library"],
            "description": (
                "latest: each internal project's latest released version (default);"
                " library: the library as a whole, across all its versions"
            ),
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "Timestamp when the report was generated",
        },
        "stats": {
            "type": "object",
            "properties": {
                "total_libraries": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Number of rows in this mode (not just this page)",
                },
                "total_in_degree": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Sum of all inDegree values",
                },
                "total_out_degree": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Sum of all outDegree values",
                },
                "max_in_degree": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Maximum inDegree value in the dataset",
                },
                "max_out_degree": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Maximum outDegree value in the dataset",
                },
            },
            "required": ["total_libraries", "max_in_degree", "max_out_degree"],
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": [
                    "project_group",
                    "project_name",
                    "version_name",
                    "inDegree",
                    "outDegree",
                ],
                "properties": {
                    "project_group": {
                        "type": "string",
                        "description": "Maven/Gradle group identifier",
                    },
                    "project_name": {
                        "type": "string",
                        "description": "Name of the project/artifact",
                    },
                    "version_name": {
                        "type": "string",
                        "description": (
                            "latest mode: the version; library mode: the latest release,"
                            " for reference (empty if no version is flagged latest)"
                        ),
                    },
                    "purl": {"type": "string", "description": "Package URL of that version"},
                    "versions": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of versions (1 in latest mode)",
                    },
                    "inDegree": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Distinct projects that depend on it",
                    },
                    "outDegree": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Distinct libraries it depends on",
                    },
                    "dependant_versions": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Versions of other projects that depend on it",
                    },
                },
            },
        },
    },
}


# ============================================================================
# Licenses Report Schema
# ============================================================================
LICENSES_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/licenses",
    "title": "Licenses Report",
    "description": "All licenses grouped by risk category with usage counts",
    "type": "object",
    "required": ["report_type", "generated_at", "total", "licenses"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "licenses",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "filter": {
            "type": "string",
            "enum": ["all", "internal_only"],
            "description": "Filter applied to the data",
        },
        "total": {
            "type": "integer",
            "minimum": 0,
            "description": "Total count of licenses",
        },
        "licenses": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["spdx_id", "name", "risk_category"],
                "properties": {
                    "spdx_id": {
                        "type": "string",
                        "description": "SPDX license identifier",
                    },
                    "name": {
                        "type": "string",
                        "description": "Full license name",
                    },
                    "risk_category": {
                        "type": "string",
                        "description": (
                            "Risk category (Copyleft, Weak Copyleft, Permissive, Unknown)"
                        ),
                    },
                    "usage_count": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of packages using this license",
                    },
                },
            },
        },
    },
}

# ============================================================================
# License Summary Report Schema
# ============================================================================
LICENSE_SUMMARY_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/license-summary",
    "title": "License Summary Report",
    "description": "License BOM for a specific project version including transitive dependencies",
    "type": "object",
    "required": [
        "report_type",
        "generated_at",
        "project_name",
        "version_name",
        "total",
        "licenses",
    ],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "license-summary",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "project_name": {
            "type": "string",
            "description": "The project being analyzed",
        },
        "version_name": {
            "type": "string",
            "description": "The version being analyzed",
        },
        "total": {
            "type": "integer",
            "minimum": 0,
            "description": "Total count of license entries",
        },
        "licenses": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["project_name", "version"],
                "properties": {
                    "project_group": {
                        "type": ["string", "null"],
                        "description": "Maven-style project group",
                    },
                    "project_name": {
                        "type": "string",
                        "description": "Dependency project name",
                    },
                    "version": {
                        "type": "string",
                        "description": "Dependency version",
                    },
                    "purl": {
                        "type": ["string", "null"],
                        "description": "Package URL",
                    },
                    "spdx_id": {
                        "type": ["string", "null"],
                        "description": "SPDX license identifier",
                    },
                    "license_name": {
                        "type": ["string", "null"],
                        "description": "Full license name",
                    },
                    "risk_category": {
                        "type": ["string", "null"],
                        "description": (
                            "Risk category (Copyleft, Weak Copyleft, Permissive, Unknown)"
                        ),
                    },
                },
            },
        },
    },
}

# ============================================================================
# License Conflicts Report Schema
# ============================================================================
LICENSE_CONFLICTS_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/license-conflicts",
    "title": "License Conflicts Report",
    "description": "Projects mixing incompatible license categories in their dependency tree",
    "type": "object",
    "required": ["report_type", "generated_at", "total", "conflicts"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "license-conflicts",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "filter": {
            "type": "string",
            "enum": ["all", "internal_only"],
            "description": "Filter applied to the data",
        },
        "total": {
            "type": "integer",
            "minimum": 0,
            "description": "Total count of conflicting projects",
        },
        "conflicts": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "project_name": {
                        "type": "string",
                        "description": "Project with license conflicts",
                    },
                    "version": {
                        "type": "string",
                        "description": "Project version",
                    },
                    "categories": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "License categories found in the dependency tree",
                    },
                    "conflicting_licenses": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "spdx_id": {"type": "string"},
                                "risk_category": {"type": "string"},
                                "package": {"type": "string"},
                            },
                        },
                        "description": "Specific license conflicts",
                    },
                },
            },
        },
    },
}

# ============================================================================
# License Dashboard Report Schema
# ============================================================================
LICENSE_DASHBOARD_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/license-dashboard",
    "title": "License Compliance Dashboard",
    "description": (
        "Licence compliance dashboard with counts by risk category and "
        "drill-down to affected packages"
    ),
    "type": "object",
    "required": ["report_type", "generated_at", "stats", "data"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "license-dashboard",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "filter": {
            "type": "string",
            "enum": ["all", "internal_only"],
            "description": "Filter applied to the data",
        },
        "stats": {
            "type": "object",
            "properties": {
                "total_packages": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total count of packages",
                },
                "categories": {
                    "type": "object",
                    "additionalProperties": {
                        "type": "object",
                        "properties": {
                            "count": {"type": "integer"},
                            "pct": {"type": "number"},
                        },
                    },
                },
            },
        },
        "data": {
            "type": "array",
            "description": (
                "Flat, streamed list of packages; each row is tagged with its "
                "risk category so the document serialises incrementally"
            ),
            "items": {
                "type": "object",
                "properties": {
                    "category": {"type": "string"},
                    "purl": {"type": "string"},
                    "project_name": {"type": "string"},
                    "version_name": {"type": "string"},
                    "spdx_id": {"type": "string"},
                    "license_name": {"type": "string"},
                },
            },
        },
    },
}

# ============================================================================
# Vulnerability Freshness Report Schema
# ============================================================================
VULNERABILITY_FRESHNESS_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/vulnerability-freshness",
    "title": "Vulnerability Freshness Report",
    "description": (
        "Enrichment freshness showing when each package was last scanned for vulnerabilities"
    ),
    "type": "object",
    "required": ["report_type", "generated_at", "stats", "data"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "vulnerability-freshness",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "filter": {
            "type": "string",
            "enum": ["all", "internal_only"],
            "description": "Filter applied to the data",
        },
        "stats": {
            "type": "object",
            "properties": {
                "total_packages": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total count of packages",
                },
                "never_enriched": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Count of packages never enriched",
                },
            },
            "required": ["total_packages", "never_enriched"],
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["project_name", "version_name"],
                "properties": {
                    "project_group": {
                        "type": ["string", "null"],
                        "description": "Maven-style project group",
                    },
                    "project_name": {
                        "type": "string",
                        "description": "Package name",
                    },
                    "version_name": {
                        "type": "string",
                        "description": "Package version",
                    },
                    "purl": {
                        "type": ["string", "null"],
                        "description": "Package URL",
                    },
                    "last_enriched_at": {
                        "type": ["string", "null"],
                        "format": "date-time",
                        "description": "ISO 8601 timestamp of last enrichment, null if never",
                    },
                },
            },
        },
    },
}

# ============================================================================
# Policy Violations Report Schema
# ============================================================================
POLICY_VIOLATIONS_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/policy-violations",
    "title": "Policy Violations Report",
    "description": "Packages with 'bad' policy annotations that are still in use",
    "type": "object",
    "required": ["report_type", "generated_at", "stats", "data"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "policy-violations",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "filter": {
            "type": "string",
            "enum": ["all", "internal_only"],
            "description": "Filter applied to the data",
        },
        "stats": {
            "type": "object",
            "properties": {
                "total_violations": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total count of policy violations",
                },
                "total_affected_dependants": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total count of dependants affected by violations",
                },
            },
            "required": ["total_violations", "total_affected_dependants"],
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["project_name", "version_name"],
                "properties": {
                    "purl": {
                        "type": ["string", "null"],
                        "description": "Package URL",
                    },
                    "project_name": {
                        "type": "string",
                        "description": "Package name",
                    },
                    "version_name": {
                        "type": "string",
                        "description": "Package version",
                    },
                    "justification": {
                        "type": ["string", "null"],
                        "description": "Reason for the policy annotation",
                    },
                    "created_by": {
                        "type": ["string", "null"],
                        "description": "User who created the annotation",
                    },
                    "created_at": {
                        "type": ["string", "null"],
                        "format": "date-time",
                        "description": "When the annotation was created",
                    },
                    "dependant_count": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of dependants using this package",
                    },
                },
            },
        },
    },
}

# ============================================================================
# VEX Coverage Report Schema
# ============================================================================
VEX_COVERAGE_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/vex-coverage",
    "title": "VEX Coverage Report",
    "description": "VEX coverage statistics across all vulnerabilities",
    "type": "object",
    "required": ["report_type", "generated_at", "stats", "data"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "vex-coverage",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "filter": {
            "type": "string",
            "enum": ["all", "internal_only"],
            "description": "Filter applied to the data",
        },
        "stats": {
            "type": "object",
            "properties": {
                "total_vulnerabilities": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total count of vulnerabilities",
                },
                "with_vex": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Vulnerabilities with VEX statements",
                },
                "without_vex": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Vulnerabilities without VEX statements",
                },
                "coverage_percent": {
                    "type": "number",
                    "minimum": 0,
                    "maximum": 100,
                    "description": "Percentage of vulnerabilities with VEX statements",
                },
            },
            "required": ["total_vulnerabilities", "with_vex", "without_vex"],
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["defect_id", "severity"],
                "properties": {
                    "defect_id": {
                        "type": "string",
                        "description": "Vulnerability identifier (e.g., CVE-2021-44228)",
                    },
                    "severity": {
                        "type": "string",
                        "description": "Vulnerability severity level",
                    },
                    "description": {
                        "type": ["string", "null"],
                        "description": "Description of the vulnerability",
                    },
                    "vex_status": {
                        "type": ["string", "null"],
                        "description": "VEX status (e.g., not_affected, affected)",
                    },
                    "vex_count": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of VEX statements for this vulnerability",
                    },
                },
            },
        },
    },
}

# ============================================================================
# Source Repositories Report Schema
# ============================================================================
SOURCE_REPOS_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/source-repos",
    "title": "Source Repositories Report",
    "description": "All tracked source repositories with linked package counts",
    "type": "object",
    "required": ["report_type", "generated_at", "total", "data"],
    "properties": {
        "report_type": {
            "type": "string",
            "const": "source-repos",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "filter": {
            "type": "string",
            "enum": ["all", "internal_only"],
            "description": "Filter applied to the data",
        },
        "total": {
            "type": "integer",
            "minimum": 0,
            "description": "Total count of repositories",
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "Repository URL",
                    },
                    "vcs_type": {
                        "type": ["string", "null"],
                        "description": "Version control system type (e.g., git)",
                    },
                    "namespace": {
                        "type": ["string", "null"],
                        "description": "Repository namespace or organization",
                    },
                    "name": {
                        "type": ["string", "null"],
                        "description": "Repository name",
                    },
                    "package_count": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of packages sourced from this repository",
                    },
                },
            },
        },
    },
}

# ============================================================================
# Enrichment Coverage Report Schema
# ============================================================================
ENRICHMENT_COVERAGE_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/enrichment-coverage",
    "title": "Enrichment Coverage Report",
    "description": ("Enrichment coverage: recent vs stale vs never-scanned packages"),
    "type": "object",
    "required": ["report_type", "generated_at", "stats", "packages"],
    "additionalProperties": False,
    "properties": {
        "report_type": {
            "type": "string",
            "const": "enrichment-coverage",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "filter": {
            "type": "string",
            "enum": ["all", "internal_only"],
            "description": "Filter applied to the data",
        },
        "stats": {
            "type": "object",
            "properties": {
                "total": {"type": "integer", "minimum": 0},
                "recent": {"type": "integer", "minimum": 0},
                "stale": {"type": "integer", "minimum": 0},
                "never": {"type": "integer", "minimum": 0},
                "recent_pct": {"type": "number"},
                "stale_pct": {"type": "number"},
                "never_pct": {"type": "number"},
            },
            "required": ["total", "recent", "stale", "never"],
        },
        "packages": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "purl": {"type": ["string", "null"]},
                    "project_name": {"type": "string"},
                    "version_name": {"type": "string"},
                    "last_enriched_at": {"type": ["string", "null"]},
                    "status": {"type": "string"},
                },
            },
        },
    },
}

# ============================================================================
# Incident Response Report Schema
# ============================================================================
INCIDENT_RESPONSE_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/incident-response",
    "title": "Incident Response Report",
    "description": ("Incident response with blast radius and patch plan for a vulnerability"),
    "type": "object",
    "required": [
        "report_type",
        "generated_at",
        "defect_id",
        "blast_radius",
        "patch_plan",
        "stats",
    ],
    "additionalProperties": False,
    "properties": {
        "report_type": {
            "type": "string",
            "const": "incident-response",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "filter": {
            "type": "string",
            "enum": ["all", "internal_only"],
            "description": "Filter applied to the data",
        },
        "defect_id": {"type": "string", "description": "Vulnerability ID"},
        "blast_radius": {
            "type": "object",
            "properties": {
                "affected_versions": {"type": "array"},
                "affected_applications": {"type": "array"},
                "graph_nodes": {"type": "array"},
                "graph_edges": {"type": "array"},
                "max_partition": {"type": "integer"},
            },
        },
        "patch_plan": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "purl": {"type": ["string", "null"]},
                    "project_name": {"type": "string"},
                    "version_name": {"type": "string"},
                    "is_direct": {"type": "boolean"},
                    "dependant_count": {"type": "integer"},
                    "priority": {"type": "string"},
                    "recommended_action": {"type": "string"},
                },
            },
        },
        "stats": {
            "type": "object",
            "properties": {
                "affected_versions": {"type": "integer"},
                "affected_applications": {"type": "integer"},
                "patch_plan_items": {"type": "integer"},
            },
            "required": [
                "affected_versions",
                "affected_applications",
                "patch_plan_items",
            ],
        },
    },
}

# ============================================================================
# Source Impact Report Schema
# ============================================================================
SOURCE_IMPACT_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/source-impact",
    "title": "Source Impact Report",
    "description": ("Packages from a source repo and downstream consumers"),
    "type": "object",
    "required": [
        "report_type",
        "generated_at",
        "repo_url",
        "stats",
        "packages",
        "dependants",
        "affected_applications",
        "graph_nodes",
        "graph_edges",
    ],
    "additionalProperties": False,
    "properties": {
        "report_type": {
            "type": "string",
            "const": "source-impact",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "repo_url": {"type": "string", "description": "Source repository URL"},
        "stats": {
            "type": "object",
            "properties": {
                "packages_from_repo": {"type": "integer"},
                "total_downstream_consumers": {"type": "integer"},
                "affected_applications": {"type": "integer"},
                "truncated": {
                    "type": "boolean",
                    "description": "The walk stopped at max_depth or its node/edge cap; "
                    "statuses are then unknown rather than patched_in_latest",
                },
                "nodes_visited": {"type": "integer"},
                "edges_read": {"type": "integer"},
            },
        },
        "packages": {"type": "array"},
        "dependants": {"type": "array"},
        "affected_applications": {"type": "array"},
        "graph_nodes": {"type": "array"},
        "graph_edges": {"type": "array"},
    },
}

# ============================================================================
# Trust Scores Report Schema
# ============================================================================
TRUST_SCORES_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/trust-scores",
    "title": "Trust Scores Report",
    "description": "All packages with trust score columns",
    "type": "object",
    "required": ["report_type", "generated_at", "trust_scores", "count"],
    "additionalProperties": False,
    "properties": {
        "report_type": {
            "type": "string",
            "const": "trust-scores",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "trust_scores": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "purl": {"type": "string"},
                    "project_name": {"type": ["string", "null"]},
                    "version": {"type": ["string", "null"]},
                    "direct_score": {"type": ["number", "null"]},
                    "effective_score": {"type": ["number", "null"]},
                    "confidence": {"type": ["number", "null"]},
                    "sources_used": {
                        "type": "array",
                        "items": {"type": "string"},
                    },
                },
            },
        },
        "count": {"type": "integer", "minimum": 0},
        "internal_only": {"type": "boolean"},
        "min_score": {"type": "number"},
        "sort_by": {"type": "string"},
    },
}

# ============================================================================
# Trust Score Gaps Report Schema
# ============================================================================
TRUST_SCORE_GAPS_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/trust-score-gaps",
    "title": "Trust Score Gaps Report",
    "description": "Packages with low confidence (gaps in trust score data)",
    "type": "object",
    "required": ["report_type", "generated_at", "gaps", "count"],
    "additionalProperties": False,
    "properties": {
        "report_type": {
            "type": "string",
            "const": "trust-score-gaps",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "gaps": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "purl": {"type": "string"},
                    "project_name": {"type": ["string", "null"]},
                    "version": {"type": ["string", "null"]},
                    "confidence": {"type": ["number", "null"]},
                    "sources_used": {
                        "type": "array",
                        "items": {"type": "string"},
                    },
                    "direct_score": {"type": ["number", "null"]},
                    "dependents_count": {"type": "integer"},
                },
            },
        },
        "count": {"type": "integer", "minimum": 0},
        "limit": {"type": "integer", "minimum": 1},
    },
}

# ============================================================================
# SBOM Inventory Report Schema
# ============================================================================
SBOM_INVENTORY_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/sbom-inventory",
    "title": "SBOM Inventory Report",
    "description": "All ingested SBOM records with metadata",
    "type": "object",
    "required": ["report_type", "generated_at", "inventory", "count"],
    "additionalProperties": False,
    "properties": {
        "report_type": {
            "type": "string",
            "const": "sbom-inventory",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "inventory": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "record_id": {"type": "string"},
                    "format": {"type": "string"},
                    "ingested_at": {"type": ["string", "null"]},
                    "source": {"type": ["string", "null"]},
                    "tool_name": {"type": ["string", "null"]},
                    "tool_version": {"type": ["string", "null"]},
                    "serial_number": {"type": ["string", "null"]},
                    "document_hash": {"type": ["string", "null"]},
                    "version_count": {"type": "integer"},
                },
            },
        },
        "count": {"type": "integer", "minimum": 0},
    },
}

# ============================================================================
# SBOM Coverage Report Schema
# ============================================================================
SBOM_COVERAGE_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/sbom-coverage",
    "title": "SBOM Coverage Report",
    "description": "SBOM coverage statistics and per-project details",
    "type": "object",
    "required": [
        "report_type",
        "generated_at",
        "recent_days",
        "internal_only",
        "stats",
        "projects",
    ],
    "additionalProperties": False,
    "properties": {
        "report_type": {
            "type": "string",
            "const": "sbom-coverage",
            "description": "Type identifier for this report",
        },
        "generated_at": {
            "type": "string",
            "format": "date-time",
            "description": "ISO 8601 timestamp when report was generated",
        },
        "recent_days": {"type": "integer"},
        "internal_only": {"type": "boolean"},
        "stats": {
            "type": "object",
            "properties": {
                "total_projects": {"type": "integer"},
                "fresh": {"type": "integer"},
                "stale": {"type": "integer"},
                "never": {"type": "integer"},
                "fresh_pct": {"type": "number"},
                "stale_pct": {"type": "number"},
                "never_pct": {"type": "number"},
            },
        },
        "projects": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "project_name": {"type": "string"},
                    "version_name": {"type": "string"},
                    "project_group": {"type": "string"},
                    "status": {"type": "string"},
                    "last_ingested": {"type": "string"},
                    "tool_name": {"type": "string"},
                },
            },
        },
    },
}

# ============================================================================
# Phase 7 reporting-gap report schemas
# ============================================================================
ECOSYSTEM_BREAKDOWN_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/ecosystem-breakdown",
    "title": "Ecosystem Breakdown Report",
    "description": "Component counts per purl ecosystem (package type)",
    "type": "object",
    "required": ["report_type", "generated_at", "stats", "data"],
    "properties": {
        "report_type": {"type": "string", "const": "ecosystem-breakdown"},
        "generated_at": {"type": "string", "format": "date-time"},
        "stats": {
            "type": "object",
            "properties": {"ecosystems": {"type": "integer", "minimum": 0}},
            "required": ["ecosystems"],
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["ecosystem", "language", "components", "projects"],
                "properties": {
                    "ecosystem": {"type": "string", "description": "purl package type"},
                    "language": {"type": "string", "description": "Ecosystem/language label"},
                    "components": {"type": "integer", "minimum": 0},
                    "projects": {"type": "integer", "minimum": 0},
                    "pct": {
                        "type": "number",
                        "minimum": 0,
                        "description": "Share of components (%)",
                    },
                },
            },
        },
    },
}

PURL_COVERAGE_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/purl-coverage",
    "title": "PURL Identity Coverage Report",
    "description": "Version nodes carrying a package_url vs the name/group fallback bucket",
    "type": "object",
    "required": ["report_type", "generated_at", "stats", "data"],
    "properties": {
        "report_type": {"type": "string", "const": "purl-coverage"},
        "generated_at": {"type": "string", "format": "date-time"},
        "stats": {
            "type": "object",
            "properties": {
                "total": {"type": "integer", "minimum": 0},
                "with_purl": {"type": "integer", "minimum": 0},
                "without_purl": {"type": "integer", "minimum": 0},
                "coverage_pct": {"type": "number", "minimum": 0},
            },
            "required": ["total", "with_purl", "without_purl", "coverage_pct"],
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["bucket", "count"],
                "properties": {
                    "bucket": {"type": "string"},
                    "count": {"type": "integer", "minimum": 0},
                    "pct": {"type": "number", "minimum": 0},
                },
            },
        },
    },
}

UNRELEASED_IN_PROD_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/unreleased-in-prod",
    "title": "Unreleased Dependencies In Production Report",
    "description": "Applications depending on unreleased (SNAPSHOT/pre-release/non-SemVer) versions",
    "type": "object",
    "required": ["report_type", "generated_at", "stats", "data"],
    "properties": {
        "report_type": {"type": "string", "const": "unreleased-in-prod"},
        "generated_at": {"type": "string", "format": "date-time"},
        "stats": {
            "type": "object",
            "properties": {"unreleased_in_use": {"type": "integer", "minimum": 0}},
            "required": ["unreleased_in_use"],
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": [
                    "application",
                    "application_version",
                    "dependency",
                    "dependency_version",
                    "reason",
                ],
                "properties": {
                    "application": {"type": "string"},
                    "application_version": {"type": "string"},
                    "dependency": {"type": "string"},
                    "dependency_version": {"type": "string"},
                    "reason": {"type": "string"},
                },
            },
        },
    },
}

DEPENDENCY_FRESHNESS_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/dependency-freshness",
    "title": "Dependency Freshness (Fleet) Report",
    "description": "Per-library consumer counts on latest / latest-1 / stale, ranked by fan-in",
    "type": "object",
    "required": ["report_type", "generated_at", "stats", "data"],
    "properties": {
        "report_type": {"type": "string", "const": "dependency-freshness"},
        "generated_at": {"type": "string", "format": "date-time"},
        "stats": {
            "type": "object",
            "properties": {"libraries": {"type": "integer", "minimum": 0}},
            "required": ["libraries"],
        },
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["target_project", "consumers", "stale"],
                "properties": {
                    "target_project": {"type": "string"},
                    "project_group": {
                        "type": "string",
                        "description": "Library group; libraries are grouped by group and name",
                    },
                    "latest": {"type": "string"},
                    "prev": {"type": "string", "description": "Latest-1 version"},
                    "consumers": {"type": "integer", "minimum": 0},
                    "on_latest": {"type": "integer", "minimum": 0},
                    "on_latest_or_prev": {"type": "integer", "minimum": 0},
                    "stale": {"type": "integer", "minimum": 0},
                    "pct_stale": {"type": "number", "minimum": 0},
                },
            },
        },
    },
}


_FRESHNESS_STATUS_ENUM = ["on_latest", "behind", "ahead", "deprecated", "unknown"]
_FRESHNESS_COUNT = {"type": "integer", "minimum": 0}
_NULLABLE_STRING = {"type": ["string", "null"]}

DEPENDENCY_FRESHNESS_V2_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/dependency-freshness-v2",
    "title": "Dependency Freshness Against Upstream Latest",
    "description": (
        "One row per (latest release of an internal project, direct dependency version), "
        "compared with the upstream latest release (deps.dev for external libraries, the "
        "latest ingested release for internal ones), plus a per-library summary. "
        "docs/design/dependency-freshness-upstream.md section 4.5."
    ),
    "type": "object",
    "required": [
        "report_type",
        "generated_at",
        "scope",
        "consumer_type",
        "filters",
        "totals",
        "data",
        "summary",
    ],
    "properties": {
        "report_type": {"type": "string", "const": "dependency-freshness-v2"},
        "generated_at": {"type": "string", "format": "date-time"},
        "scope": {"type": "string", "enum": ["latest", "latest_minor"]},
        "consumer_type": {"type": "string", "enum": ["any", "application"]},
        "filters": {
            "type": "object",
            "properties": {
                "library": _NULLABLE_STRING,
                "status": {"type": ["string", "null"], "enum": [*_FRESHNESS_STATUS_ENUM, None]},
                "gap": {"type": ["string", "null"], "enum": ["major", "minor", "patch", None]},
            },
        },
        "row_order": {
            "type": "string",
            "description": "Order of data rows in the export (keyset on node ids)",
        },
        "upstream_ttl_seconds": {"type": "integer", "minimum": 1},
        "precomputed": {
            "type": "object",
            "description": (
                "Where the rows came from: the enrichment worker's precomputed rows "
                "(computed_at says when they were read from the graph) or the live query "
                "(live_reason says why). Design section 15."
            ),
            "properties": {
                "source": {"type": "string", "enum": ["precomputed", "live"]},
                "computed_at": _NULLABLE_STRING,
                "generation": {"type": ["integer", "null"]},
                "live_reason": {
                    "type": ["string", "null"],
                    "enum": [
                        "not_built",
                        "too_old",
                        "label_mismatch",
                        "disabled",
                        "unreadable",
                        "empty",
                        None,
                    ],
                },
            },
        },
        "totals": {
            "type": "object",
            "description": "One aggregate over every (consumer, library) pair",
            "required": ["rows", "pairs", "consumers", "libraries"],
            "properties": dict.fromkeys(
                (
                    "rows",
                    "pairs",
                    "consumers",
                    "libraries",
                    "on_latest",
                    "behind_major",
                    "behind_minor",
                    "behind_patch",
                    "behind_other",
                    "ahead",
                    "deprecated",
                    "unknown",
                ),
                _FRESHNESS_COUNT,
            ),
        },
        "stats": {"type": "object"},
        "data": {
            "type": "array",
            "items": {
                "type": "object",
                "required": [
                    "consumer_group",
                    "consumer_name",
                    "consumer_version",
                    "library_group",
                    "library_name",
                    "library_version",
                    "status",
                    "multiple_versions",
                    "direct_approximate",
                ],
                "properties": {
                    "consumer_id": {"type": "integer"},
                    "library_id": {"type": "integer"},
                    "consumer_group": {"type": "string"},
                    "consumer_name": {"type": "string"},
                    "consumer_version": {"type": "string"},
                    "consumer_purl": {"type": "string"},
                    "library_group": {"type": "string"},
                    "library_name": {"type": "string"},
                    "library_version": {"type": "string"},
                    "library_purl": {"type": "string"},
                    "library_key": {"type": "string"},
                    "library_internal": {"type": "boolean"},
                    "upstream_key": _NULLABLE_STRING,
                    "upstream_latest_version": {
                        "type": ["string", "null"],
                        "description": (
                            "What deps.dev reports as the default version (or the latest "
                            "ingested release of an internal library). Never given for a "
                            "version that is not listed upstream"
                        ),
                    },
                    "upstream_latest_published_at": _NULLABLE_STRING,
                    "status": {"type": "string", "enum": _FRESHNESS_STATUS_ENUM},
                    "unknown_reason": _NULLABLE_STRING,
                    "upstream_relation": _NULLABLE_STRING,
                    "gap": {
                        "type": "string",
                        "enum": ["major", "minor", "patch", "prerelease", "none", "unknown"],
                    },
                    "releases_behind": {"type": ["integer", "null"], "minimum": 0},
                    "days_behind": {"type": ["integer", "null"], "minimum": 0},
                    "outdated_since": _NULLABLE_STRING,
                    "variant": {"type": "boolean"},
                    "version_deprecated": {"type": "boolean"},
                    "package_deprecated": {"type": "boolean"},
                    "upstream_source": _NULLABLE_STRING,
                    "upstream_checked_at": _NULLABLE_STRING,
                    "upstream_status": _NULLABLE_STRING,
                    "order_approximate": {"type": "boolean"},
                    "multiple_versions": {"type": "boolean"},
                    "direct_approximate": {"type": "boolean"},
                },
            },
        },
        "summary": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["library_key", "consumers", "behind", "on_latest", "unknown"],
                "properties": {
                    "library_key": {"type": "string"},
                    "library_group": {"type": "string"},
                    "library_name": {"type": "string"},
                    "library_internal": {"type": "boolean"},
                    "upstream_latest_version": _NULLABLE_STRING,
                    "upstream_source": _NULLABLE_STRING,
                    **dict.fromkeys(
                        (
                            "consumers",
                            "behind",
                            "on_latest",
                            "behind_major",
                            "behind_minor",
                            "behind_patch",
                            "behind_other",
                            "ahead",
                            "deprecated",
                            "unknown",
                        ),
                        _FRESHNESS_COUNT,
                    ),
                },
            },
        },
    },
}


# ============================================================================
# Schema Index - list of all available schemas
# ============================================================================
# ============================================================================
# Version-scope fields (todo.md section 18, docs/design/version-scope-filtering.md)
# ============================================================================
_LATEST_STATUS_PROPERTY: dict[str, Any] = {
    "type": ["string", "null"],
    "enum": ["vulnerable_in_latest", "patched_in_latest", "unknown", None],
    "description": (
        "Whether the project's latest release is affected. 'patched_in_latest' "
        "means only older releases are; it says nothing about what is deployed."
    ),
}
_VERSION_FLAG_PROPERTIES: dict[str, Any] = {
    "is_latest": {"type": ["boolean", "null"], "description": "Project's latest release"},
    "is_latest_minor": {
        "type": ["boolean", "null"],
        "description": "Latest release of its major.minor line",
    },
    "latest_version": {"type": ["string", "null"], "description": "Project's latest release"},
    "latest_approximate": {
        "type": ["boolean", "null"],
        "description": "Ordering by SBOM ingest time (project has non-SemVer versions)",
    },
    "latest_status": _LATEST_STATUS_PROPERTY,
}
_SCOPE_META_PROPERTIES: dict[str, Any] = {
    "version_scope": {
        "type": "string",
        "enum": ["all", "latest", "latest_minor"],
        "description": "Version scope applied to the listed versions",
    },
    "internal_only": {"type": "boolean", "description": "Internal projects only"},
    "version_flags_complete": {
        "type": "boolean",
        "description": (
            "False until the version-flag backfill has run; unflagged versions are "
            "then included in the latest views"
        ),
    },
}


def _add_version_scope_fields(schema: dict[str, Any], *item_paths: tuple[str, ...]) -> None:
    """Add the scope metadata and per-row version-flag properties to a schema.

    Args:
        schema: A report schema defined above.
        item_paths: Property paths (from the top level) of arrays whose items
            gain the version-flag properties, e.g. ``("data",)``.
    """
    schema["properties"].update(_SCOPE_META_PROPERTIES)
    for path in item_paths:
        node = schema
        for key in path:
            node = node["properties"][key]
        node["items"].setdefault("properties", {}).update(_VERSION_FLAG_PROPERTIES)


_add_version_scope_fields(APPLICATIONS_SCHEMA, ("data",))
_add_version_scope_fields(DEPENDANTS_SCHEMA, ("dependants",))
_add_version_scope_fields(VULNERABILITY_DEPENDANTS_SCHEMA, ("dependants",))
_add_version_scope_fields(VULNERABILITIES_SCHEMA)
VULNERABILITIES_SCHEMA["properties"]["data"]["items"]["properties"].update(
    {
        "project_status": {
            "type": "array",
            "description": "Per affected project: is its latest release affected?",
            "items": {
                "type": "object",
                "properties": {
                    "project_name": {"type": "string"},
                    "project_group": {"type": "string"},
                    "latest_version": {"type": ["string", "null"]},
                    "latest_approximate": {"type": "boolean"},
                    "status": _LATEST_STATUS_PROPERTY,
                },
            },
        },
        "vulnerable_in_latest_count": {"type": "integer", "minimum": 0},
        "patched_in_latest_count": {"type": "integer", "minimum": 0},
    }
)
VULNERABILITIES_SCHEMA["properties"]["data"]["items"]["properties"]["affected_versions"]["items"][
    "properties"
].update({**_VERSION_FLAG_PROPERTIES, "vex_status": {"type": ["string", "null"]}})
_add_version_scope_fields(INCIDENT_RESPONSE_SCHEMA)
_add_version_scope_fields(SOURCE_IMPACT_SCHEMA)
# Design §9, R2: project and application views take a version scope.
for _schema in (
    PROJECTS_SCHEMA,
    SNAPSHOTS_SCHEMA,
    MULTI_VERSION_DEPS_SCHEMA,
    BIPARTITE_SCHEMA,
    UNRELEASED_IN_PROD_SCHEMA,
):
    _add_version_scope_fields(_schema)

# Design §9, R3: vulnerability rows explain why they are listed.
VULNERABILITIES_SCHEMA["properties"]["data"]["items"]["properties"].update(
    {
        "consumer_status": _LATEST_STATUS_PROPERTY,
        "consuming_apps": {"type": "array", "items": {"type": "string"}},
        "consuming_apps_min_count": {"type": "integer", "minimum": 0},
        "consumers_approximate": {"type": "boolean"},
        "direct_status": _LATEST_STATUS_PROPERTY,
        "direct_dependants": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Up to 5 latest project releases in scope that depend directly on it",
        },
        "direct_dependants_min_count": {"type": "integer", "minimum": 0},
        "direct_counts_missing": {"type": "boolean"},
    }
)

_IMPACT_NODE: dict[str, Any] = {
    "type": "object",
    "properties": {
        "project_name": {"type": "string"},
        "project_group": {"type": "string"},
        "version": {"type": "string"},
        "purl": {"type": "string"},
        "is_internal": {"type": "boolean"},
        "is_application": {"type": "boolean"},
        **_VERSION_FLAG_PROPERTIES,
    },
}

#: /reports/cve-impact/<defect_id>?format=json and /api/v1/vulnerability/<id>/impact.
CVE_IMPACT_SCHEMA: dict[str, Any] = {
    "$schema": SCHEMA_VERSION,
    "$id": "/schemas/cve-impact",
    "title": "CVE Impact Report",
    "description": (
        "Direct dependants and affected applications of a vulnerability; the version "
        "scope filters the reported endpoints, not the paths (design §9)"
    ),
    "type": "object",
    "required": [
        "defect_id",
        "affected_versions",
        "direct_dependants",
        "affected_applications",
        "stats",
    ],
    "properties": {
        "report_type": {"type": "string", "const": "cve-impact"},
        "generated_at": {"type": "string", "format": "date-time"},
        "defect_id": {"type": "string"},
        **_SCOPE_META_PROPERTIES,
        "affected_versions": {
            "type": "array",
            "items": {
                **_IMPACT_NODE,
                "properties": {
                    **_IMPACT_NODE["properties"],
                    "vex_status": {"type": ["string", "null"]},
                    "exposed": {
                        "type": "boolean",
                        "description": "False when VEX says not_affected or fixed; not walked",
                    },
                },
            },
        },
        "direct_dependants": {
            "type": "array",
            "items": {
                **_IMPACT_NODE,
                "properties": {
                    **_IMPACT_NODE["properties"],
                    "via": {"type": "array", "items": {"type": "string"}},
                },
            },
        },
        "affected_applications": {
            "type": "array",
            "items": {
                **_IMPACT_NODE,
                "properties": {
                    **_IMPACT_NODE["properties"],
                    "depth": {"type": "integer", "minimum": 0},
                    "path": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Application first, affected version last",
                    },
                },
            },
        },
        "stats": {
            "type": "object",
            "properties": {
                "affected_versions": {"type": "integer", "minimum": 0},
                "exposed_versions": {"type": "integer", "minimum": 0},
                "direct_dependants": {"type": "integer", "minimum": 0},
                "affected_applications": {"type": "integer", "minimum": 0},
                "nodes_visited": {"type": "integer", "minimum": 0},
                "max_depth": {"type": "integer", "minimum": 1},
                "truncated": {"type": "boolean"},
            },
        },
    },
}


SCHEMA_INDEX: dict[str, dict[str, Any]] = {
    "cve-impact": {
        "schema": CVE_IMPACT_SCHEMA,
        "endpoint": "/reports/cve-impact/{defect_id}",
        "description": "Direct dependants and affected applications of a vulnerability",
    },
    "projects": {
        "schema": PROJECTS_SCHEMA,
        "endpoint": "/reports/projects",
        "description": "All projects with their versions",
    },
    "applications": {
        "schema": APPLICATIONS_SCHEMA,
        "endpoint": "/reports/applications",
        "description": "All applications with their versions and metadata",
    },
    "snapshots": {
        "schema": SNAPSHOTS_SCHEMA,
        "endpoint": "/reports/snapshots",
        "description": "Applications with SNAPSHOT dependencies",
    },
    "self-dependencies": {
        "schema": SELF_DEPENDENCIES_SCHEMA,
        "endpoint": "/reports/self-dependencies",
        "description": "Nodes that depend on themselves",
    },
    "multi-version-sources": {
        "schema": MULTI_VERSION_SOURCES_SCHEMA,
        "endpoint": "/reports/multi-version-sources/{project_name}/{version_name}",
        "description": "Dependencies with multiple versions and their sources (diamond deps)",
    },
    "multi-version-deps": {
        "schema": MULTI_VERSION_DEPS_SCHEMA,
        "endpoint": "/reports/multi-version-deps/{project_name}",
        "description": "All versions of a library and who uses each version",
    },
    "non-semver-versions": {
        "schema": NON_SEMVER_VERSIONS_SCHEMA,
        "endpoint": "/reports/non-semver-versions",
        "description": "Versions not following SemVer naming",
    },
    "duplicate-nodes": {
        "schema": DUPLICATE_NODES_SCHEMA,
        "endpoint": "/reports/duplicate-nodes",
        "description": "Version nodes that duplicate or split on provenance",
    },
    "ecosystem-breakdown": {
        "schema": ECOSYSTEM_BREAKDOWN_SCHEMA,
        "endpoint": "/reports/ecosystem-breakdown",
        "description": "Component counts per purl ecosystem (package type)",
    },
    "purl-coverage": {
        "schema": PURL_COVERAGE_SCHEMA,
        "endpoint": "/reports/purl-coverage",
        "description": "Version nodes carrying a package_url vs the fallback bucket",
    },
    "unreleased-in-prod": {
        "schema": UNRELEASED_IN_PROD_SCHEMA,
        "endpoint": "/reports/unreleased-in-prod",
        "description": "Applications depending on unreleased dependency versions",
    },
    "dependency-freshness": {
        "schema": DEPENDENCY_FRESHNESS_SCHEMA,
        "endpoint": "/reports/dependency-freshness",
        "description": "Per-library consumers on latest / latest-1 / stale, ranked by fan-in",
    },
    "dependency-freshness-v2": {
        "schema": DEPENDENCY_FRESHNESS_V2_SCHEMA,
        "endpoint": "/reports/dependency-freshness",
        "description": (
            "Latest release of every internal project vs the upstream latest of each "
            "direct dependency, with a per-library summary"
        ),
    },
    "bipartite": {
        "schema": BIPARTITE_SCHEMA,
        "endpoint": "/reports/bipartite/{project_name}",
        "description": "Dependants with latest / latest-1 target-version classification",
    },
    "version-dependencies": {
        "schema": VERSION_DEPENDENCIES_SCHEMA,
        "endpoint": "/reports/version-dependencies/{project_name}/{version_name}",
        "description": (
            "Version-to-dependant relationships with SemVer compliance and 'latest' support"
        ),
    },
    "dependants": {
        "schema": DEPENDANTS_SCHEMA,
        "endpoint": "/reports/dependants/{project_name}/{version_name}",
        "description": "Dependants with partition levels and paths",
    },
    "vulnerabilities": {
        "schema": VULNERABILITIES_SCHEMA,
        "endpoint": "/reports/vulnerabilities",
        "description": "All vulnerabilities with affected versions",
    },
    "vulnerability-dependants": {
        "schema": VULNERABILITY_DEPENDANTS_SCHEMA,
        "endpoint": "/reports/vulnerability-dependants/{defect_id}",
        "description": "Dependants affected by a specific vulnerability",
    },
    "centrality": {
        "schema": CENTRALITY_SCHEMA,
        "endpoint": "/reports/centrality",
        "description": "Centrality metrics for internal libraries",
    },
    "licenses": {
        "schema": LICENSES_SCHEMA,
        "endpoint": "/reports/licenses",
        "description": "All licenses grouped by risk category",
    },
    "license-summary": {
        "schema": LICENSE_SUMMARY_SCHEMA,
        "endpoint": "/reports/license-summary",
        "description": "License BOM for a specific project version",
    },
    "license-conflicts": {
        "schema": LICENSE_CONFLICTS_SCHEMA,
        "endpoint": "/reports/license-conflicts",
        "description": "Projects mixing incompatible license categories",
    },
    "license-dashboard": {
        "schema": LICENSE_DASHBOARD_SCHEMA,
        "endpoint": "/reports/license-dashboard",
        "description": "Licence compliance dashboard by risk category with drill-down",
    },
    "vulnerability-freshness": {
        "schema": VULNERABILITY_FRESHNESS_SCHEMA,
        "endpoint": "/reports/vulnerability-freshness",
        "description": "Enrichment freshness for vulnerability data",
    },
    "policy-violations": {
        "schema": POLICY_VIOLATIONS_SCHEMA,
        "endpoint": "/reports/policy-violations",
        "description": "Packages with bad policy annotations still in use",
    },
    "vex-coverage": {
        "schema": VEX_COVERAGE_SCHEMA,
        "endpoint": "/reports/vex-coverage",
        "description": "VEX coverage statistics across vulnerabilities",
    },
    "source-repos": {
        "schema": SOURCE_REPOS_SCHEMA,
        "endpoint": "/reports/source-repos",
        "description": "Tracked source repositories with package counts",
    },
    "enrichment-coverage": {
        "schema": ENRICHMENT_COVERAGE_SCHEMA,
        "endpoint": "/reports/enrichment-coverage",
        "description": "Enrichment coverage: recent vs stale vs never-scanned",
    },
    "incident-response": {
        "schema": INCIDENT_RESPONSE_SCHEMA,
        "endpoint": "/reports/incident-response/{defect_id}",
        "description": "Incident response with blast radius and patch plan",
    },
    "source-impact": {
        "schema": SOURCE_IMPACT_SCHEMA,
        "endpoint": "/reports/source-impact",
        "description": "Packages from a source repo and downstream consumers",
    },
    "trust-scores": {
        "schema": TRUST_SCORES_SCHEMA,
        "endpoint": "/reports/trust-scores",
        "description": "All packages with trust score columns",
    },
    "trust-score-gaps": {
        "schema": TRUST_SCORE_GAPS_SCHEMA,
        "endpoint": "/reports/trust-score-gaps",
        "description": "Packages with low confidence (trust score gaps)",
    },
    "sbom-inventory": {
        "schema": SBOM_INVENTORY_SCHEMA,
        "endpoint": "/reports/sbom-inventory",
        "description": "All ingested SBOM records with metadata",
    },
    "sbom-coverage": {
        "schema": SBOM_COVERAGE_SCHEMA,
        "endpoint": "/reports/coverage",
        "description": "SBOM coverage statistics and per-project details",
    },
}


def _register_inbound_schemas() -> None:
    """Register inbound request schemas into SCHEMA_INDEX at import time.

    Kept as a function to avoid circular-import issues with inbound.py
    importing SCHEMA_VERSION from this module.
    """
    from sbom_graph_api.schemas.inbound import INBOUND_SCHEMA_INDEX

    SCHEMA_INDEX.update(INBOUND_SCHEMA_INDEX)


_register_inbound_schemas()


def get_schema(schema_name: str) -> dict[str, Any] | None:
    """Get a schema by name.

    Args:
        schema_name: The schema identifier (e.g., 'projects', 'snapshots')

    Returns:
        The schema dict or None if not found
    """
    entry = SCHEMA_INDEX.get(schema_name)
    return entry["schema"] if entry else None


def get_schema_list() -> list[dict[str, str]]:
    """Get a list of all available schemas.

    Returns:
        List of schema metadata dicts with name, endpoint, and description
    """
    return [
        {
            "name": name,
            "schema_url": f"/schemas/{name}",
            "endpoint": entry["endpoint"],
            "description": entry["description"],
        }
        for name, entry in SCHEMA_INDEX.items()
    ]
