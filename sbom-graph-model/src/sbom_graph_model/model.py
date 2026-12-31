"""
Data models for AppSec data ingestion.

This module contains Pydantic-style data classes representing nodes and edges
in the dependency graph, including Projects, Versions, Defects, and their relationships.
"""

from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum


class RiskStatus(IntEnum):
    """Risk status for defects."""

    ACCEPTED = 2
    MITIGATED = 1
    UNKNOWN = 0


class DefectType(IntEnum):
    """Type of security defect."""

    SAST = 0
    SCA = 1


class ProjectType(IntEnum):
    """Type of project."""

    Application = 0
    Library = 1


# Nodes


class Version:
    """Represents a specific version of a project."""

    def __init__(self):
        self.version: str | None = None
        self.project: Project | None = None
        self.scan_id: str | None = None
        self.sbom_format: str | None = None  # "cyclonedx" or "spdx"

    def __str__(self):
        return_value = "Version {"
        for key, value in self.__dict__.items():
            return_value += f"'{key}': '{value}', "
        return_value += "}"
        return return_value


class Project:
    """Represents a software project (application or library)."""

    def __init__(self):
        self.application_id: str | None = None
        self.public_app_id: str | None = None
        self.name: str | None = None
        self.group: str | None = None

        self.type: ProjectType | None = None

        self.purl: str | None = None
        self.modified: bool | None = None

        self.licenses: list[License] = []

        self.repo: str | None = None
        self.team: str | None = None

        self.gitlab_project_url: str | None = None
        self.scan_id: str | None = None

    def __str__(self):
        return_value = "Project {"
        for key, value in self.__dict__.items():
            return_value += f"'{key}': '{value}', "
        return_value += "}"
        return return_value


class Defect:
    """Represents a security defect/vulnerability."""

    def __init__(self):
        self.id: str | None = None
        self.type: DefectType | None = None
        self.discovered: datetime | None = None
        self.description: str | None = None
        self.cwes: list[int] = []
        self.severity: str | None = None
        self.cvss: float | None = None
        self.cvss_string: str | None = None
        self.source: tuple[str, str] | None = None
        self.last_enriched_at: str | None = None  # ISO timestamp
        self.enrichment_source: str | None = None  # "osv", "nvd", "sbom"
        self.aliases: list[str] = []  # CVE/GHSA/OSV cross-references


class PolicyType(str):
    """Policy annotation type for packages."""

    BAD = "bad"
    GOOD = "good"
    HOLD = "hold"

    _VALID: frozenset[str] = frozenset({BAD, GOOD, HOLD})

    @classmethod
    def from_str(cls, value: str | None) -> str:
        if value and value in cls._VALID:
            return value
        raise ValueError(
            f"Invalid policy type {value!r}: must be one of {sorted(cls._VALID)}"
        )


class PolicyAnnotation:
    """Represents a policy annotation (CertifyBad/CertifyGood/Hold).

    Attributes:
        annotation_id: Unique identifier (auto-generated UUID).
        type: One of "bad", "good", "hold".
        justification: Reason for the annotation.
        created_by: Username of creator.
        created_at: ISO timestamp of creation.
        expires_at: Optional ISO timestamp of expiration.
    """

    def __init__(self):
        self.annotation_id: str | None = None
        self.type: str | None = None  # PolicyType value
        self.justification: str | None = None
        self.created_by: str | None = None
        self.created_at: str | None = None
        self.expires_at: str | None = None


class VersionPolicy:
    """Edge linking a Version to a PolicyAnnotation (HAS_POLICY)."""

    def __init__(self):
        self.version: Version | None = None
        self.annotation: PolicyAnnotation | None = None


class PointOfContact:
    """Represents a team or individual responsible for a package.

    Attributes:
        email: Contact email address.
        team: Team name responsible for the package.
        slack_channel: Slack channel for notifications.
    """

    def __init__(self):
        self.email: str | None = None
        self.team: str | None = None
        self.slack_channel: str | None = None


class ContactFor:
    """Edge linking a PointOfContact to a Version (CONTACT_FOR)."""

    def __init__(self):
        self.contact: PointOfContact | None = None
        self.version: Version | None = None


class VexStatus(str):
    """VEX statement status values."""

    NOT_AFFECTED = "not_affected"
    AFFECTED = "affected"
    FIXED = "fixed"
    UNDER_INVESTIGATION = "under_investigation"

    _VALID: frozenset[str] = frozenset(
        {
            NOT_AFFECTED,
            AFFECTED,
            FIXED,
            UNDER_INVESTIGATION,
        }
    )

    @classmethod
    def from_str(cls, value: str | None) -> str:
        if value and value in cls._VALID:
            return value
        raise ValueError(
            f"Invalid VEX status {value!r}: must be one of {sorted(cls._VALID)}"
        )


class VexStatement:
    """Represents a VEX (Vulnerability Exploitability eXchange) statement.

    Attributes:
        statement_id: Unique identifier (auto-generated UUID).
        status: One of not_affected, affected, fixed, under_investigation.
        justification: Reason for the status determination.
        impact_statement: Description of the impact.
        action_statement: Recommended action.
        source_document: URI or identifier of the source VEX document.
        timestamp: ISO timestamp of the statement.
    """

    def __init__(self):
        self.statement_id: str | None = None
        self.status: str | None = None  # VexStatus value
        self.justification: str | None = None
        self.impact_statement: str | None = None
        self.action_statement: str | None = None
        self.source_document: str | None = None
        self.timestamp: str | None = None


class VersionVex:
    """Edge linking a Version to a VexStatement (HAS_VEX)."""

    def __init__(self):
        self.version: Version | None = None
        self.statement: VexStatement | None = None


class VexRefersTo:
    """Edge linking a VexStatement to a Defect (REFERS_TO)."""

    def __init__(self):
        self.statement: VexStatement | None = None
        self.defect: Defect | None = None


class LicenseRiskCategory(str):
    """Risk category for software licenses.

    Values are the canonical strings stored in the graph database.
    Use :meth:`from_str` to safely convert an arbitrary string to a
    known category (falling back to :attr:`UNKNOWN`).
    """

    PERMISSIVE = "permissive"
    WEAK_COPYLEFT = "weak_copyleft"
    STRONG_COPYLEFT = "strong_copyleft"
    PROPRIETARY = "proprietary"
    UNKNOWN = "unknown"

    _VALID: frozenset[str] = frozenset(
        {
            PERMISSIVE,
            WEAK_COPYLEFT,
            STRONG_COPYLEFT,
            PROPRIETARY,
            UNKNOWN,
        }
    )

    @classmethod
    def from_str(cls, value: str | None) -> str:
        """Convert an arbitrary string to a valid risk category.

        Returns :attr:`UNKNOWN` for ``None`` or unrecognised values.
        """
        if value and value in cls._VALID:
            return value
        return cls.UNKNOWN


class License:
    """Represents a software license.

    Attributes:
        spdx_id: SPDX identifier (e.g. ``"MIT"``, ``"Apache-2.0"``).
            Used as the MERGE key in the graph.
        name: Human-readable license name.
        url: URL to the license text.
        risk_category: Copyleft risk classification -- must be a value
            from :class:`LicenseRiskCategory`.
    """

    def __init__(self):
        self.spdx_id: str | None = None
        self.name: str | None = None
        self.url: str | None = None
        self.risk_category: str = LicenseRiskCategory.UNKNOWN


class TrustScore:
    """Composite supply-chain trust score for a package version.

    Combines signals from OpenSSF Scorecard, OSV, Sonatype OSS Index,
    and deps.dev into a single 0--10 score per package, then propagates
    inherited risk through the dependency graph to produce an effective
    score that reflects the aggregate health of a package and all of
    its transitive dependencies.

    Attributes:
        purl: Package URL (MERGE key -- one score per package version).
        direct_score: Per-package composite from the 4-category formula.
        effective_score: Blended own + inherited risk.
        inherited_score: Weighted aggregate from dependency scores.
        min_path_score: Lowest direct_score on any dependency path.
        confidence: Data source coverage (0--1).
        dep_count: Distinct direct + transitive deps within the propagation
            depth limit.
        security_practices_score: Category breakdown (0--10).
        vulnerability_profile_score: Category breakdown (0--10).
        maintenance_health_score: Category breakdown (0--10).
        supply_chain_hygiene_score: Category breakdown (0--10).
        sources_used: List of source names that contributed data.
        scored_at: ISO timestamp of last scoring run.
        scorecard_raw: Raw Scorecard JSON response (nullable).
        depsdev_raw: Raw deps.dev JSON response (nullable).
    """

    def __init__(self):
        self.purl: str | None = None
        self.direct_score: float | None = None
        self.effective_score: float | None = None
        self.inherited_score: float | None = None
        self.min_path_score: float | None = None
        self.confidence: float | None = None
        self.dep_count: int | None = None
        self.security_practices_score: float | None = None
        self.vulnerability_profile_score: float | None = None
        self.maintenance_health_score: float | None = None
        self.supply_chain_hygiene_score: float | None = None
        self.sources_used: list[str] = []
        self.scored_at: str | None = None
        self.scorecard_raw: str | None = None
        self.depsdev_raw: str | None = None


class HasTrustScore:
    """Edge linking a Version to its TrustScore (HAS_TRUST_SCORE)."""

    def __init__(self):
        self.version: Version | None = None
        self.trust_score: TrustScore | None = None


class SourceRepository:
    """Represents a source code repository linked to a package.

    Attributes:
        url: Canonical repository URL (used as the MERGE key).
        vcs_type: Version control system type (e.g. "git", "svn").
        namespace: Hosting platform (e.g. "github.com", "gitlab.com").
        name: Repository path within the namespace (e.g. "org/repo").
        tag: Tag associated with the linked version.
        commit: Commit hash associated with the linked version.
    """

    def __init__(self):
        self.url: str | None = None
        self.vcs_type: str | None = None
        self.namespace: str | None = None
        self.name: str | None = None
        self.tag: str | None = None
        self.commit: str | None = None


class VersionSource:
    """Edge linking a Version to a SourceRepository (HAS_SOURCE)."""

    def __init__(self):
        self.version: Version | None = None
        self.repository: SourceRepository | None = None


class SBOMRecord:
    """Represents an ingested SBOM document's provenance metadata.

    Attributes:
        record_id: Unique identifier (UUID, MERGE key).
        format: SBOM format ("cyclonedx" or "spdx").
        tool_name: Optional tool that generated the SBOM (e.g. "trivy", "syft").
        tool_version: Optional tool version.
        serial_number: Optional CycloneDX serialNumber.
        ingested_at: ISO timestamp of ingestion.
        source: Ingestion source ("webhook", "api_upload", "cli").
        document_hash: Optional SHA-256 hash of the SBOM document.
        root_purl: The root component's purl (see :class:`SbomDependencyGraph`).
        root_project_group: The root's ``project_group`` (``""`` when none).
        root_project_name: The root's ``project_name``.
        root_version: The root's version (the ``Version`` node's ``name``).
        unlinked_count: Components attached to the root only because nothing
            else mentioned them.
        has_dependency_graph: Whether the document carried a dependency graph
            for its root. ``None`` (records ingested before 2026-12-30) means
            unknown, which readers treat as approximate.
    """

    def __init__(self):
        self.record_id: str | None = None
        self.format: str | None = None
        self.tool_name: str | None = None
        self.tool_version: str | None = None
        self.serial_number: str | None = None
        self.ingested_at: str | None = None
        self.source: str | None = None
        self.document_hash: str | None = None
        self.root_purl: str | None = None
        self.root_project_group: str | None = None
        self.root_project_name: str | None = None
        self.root_version: str | None = None
        self.unlinked_count: int | None = None
        self.has_dependency_graph: bool | None = None


@dataclass(frozen=True)
class SbomDependencyGraph:
    """How much of an SBOM's "direct dependency" edges can be trusted.

    Computed by the CycloneDX and SPDX processors during ingest and written to
    the ``SBOMRecord`` (``docs/design/dependency-freshness-upstream.md`` §4.5,
    "Direct is approximate"). A report marks a consumer's rows
    ``direct_approximate`` when any record whose root is that consumer version
    lacks ``has_dependency_graph``.

    Attributes:
        root_purl: The root component's purl, or ``None``.
        root_project_group: The root's group, ``""`` when it has none (the
            convention of ``Persistence.version_keys_from_processed``).
        root_project_name: The root's name, or ``None`` when the document has
            no identifiable root (SPDX without ``DESCRIBES``).
        root_version: The root's version string as stored on its ``Version``
            node (``name``), or ``None``.
        unlinked_count: CycloneDX components that the ``dependencies`` section
            does not mention, which ingest attaches to the root. Always 0 for
            SPDX, which attaches nothing.
        has_dependency_graph: CycloneDX: ``unlinked_count`` is 0 and the root
            has its own ``dependencies`` entry. SPDX: the root has at least
            one ``DEPENDS_ON`` relationship to a package in the document
            (``DESCRIBES`` and ``CONTAINS`` do not count).
    """

    root_purl: str | None
    root_project_group: str
    root_project_name: str | None
    root_version: str | None
    unlinked_count: int
    has_dependency_graph: bool


class ProducedBySBOM:
    """Edge linking a Version to an SBOMRecord (PRODUCED_BY_SBOM)."""

    def __init__(self):
        self.version: Version | None = None
        self.sbom_record: SBOMRecord | None = None


# Edges


class VersionDefect:
    """Edge linking a Version to a Defect it contains."""

    def __init__(self):
        self.project_version: Version | None = None
        self.defect: Defect | None = None
        self.description: str | None = None
        self.risk_status: RiskStatus | None = None
        self.justification: str | None = None
        self.review_date: datetime | None = None


class DependencyVersion:
    """Edge representing a dependency relationship between versions."""

    def __init__(self):
        self.parent_version: Version | None = None
        self.child_version: Version | None = None
        self.chosen_license: License | None = None
        self.vex_information: dict | None = None


class VersionLicense:
    """Edge linking a Version to a License it uses (HAS_LICENSE)."""

    def __init__(self):
        self.version: Version | None = None
        self.license: License | None = None


class HasVersion:
    """Edge linking a Project to its Version."""

    def __init__(self):
        self.project: Project | None = None
        self.version: Version | None = None
