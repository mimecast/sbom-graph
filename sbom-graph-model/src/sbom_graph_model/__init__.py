"""
Core package for AppSec data models, persistence, and CycloneDX processing.

This package is designed to be extractable as a standalone library for reuse
by other projects such as webhooks that process SonaType release scans.
"""

from .model import (
    ContactFor,
    Defect,
    DefectType,
    DependencyVersion,
    HasTrustScore,
    HasVersion,
    License,
    LicenseRiskCategory,
    PointOfContact,
    PolicyAnnotation,
    PolicyType,
    ProducedBySBOM,
    Project,
    ProjectType,
    RiskStatus,
    SBOMRecord,
    SourceRepository,
    TrustScore,
    Version,
    VersionDefect,
    VersionLicense,
    VersionPolicy,
    VersionSource,
    VersionVex,
    VexRefersTo,
    VexStatement,
    VexStatus,
)
from .persistence import Persistence
from .vcs import KNOWN_GIT_HOSTS, is_known_git_host, parse_repo_url

__all__ = [
    # VCS utilities
    "KNOWN_GIT_HOSTS",
    "ContactFor",
    "Defect",
    "DefectType",
    "DependencyVersion",
    "HasTrustScore",
    "HasVersion",
    "License",
    "LicenseRiskCategory",
    # Persistence
    "Persistence",
    "PointOfContact",
    "PolicyAnnotation",
    "PolicyType",
    "ProducedBySBOM",
    "Project",
    "ProjectType",
    # Enums
    "RiskStatus",
    "SBOMRecord",
    "SourceRepository",
    "TrustScore",
    # Nodes
    "Version",
    # Edges
    "VersionDefect",
    "VersionLicense",
    "VersionPolicy",
    "VersionSource",
    "VersionVex",
    "VexRefersTo",
    "VexStatement",
    "VexStatus",
    "is_known_git_host",
    "parse_repo_url",
]
