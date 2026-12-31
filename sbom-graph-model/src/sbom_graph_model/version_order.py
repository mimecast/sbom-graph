"""Version ordering rules for the ``is_latest`` / ``is_latest_minor`` flags.

This module is the single place that decides which versions of a project are
its *latest* release and the latest release of each ``major.minor`` line. The
ingest paths and the backfill write the result onto ``Version`` nodes
(:meth:`sbom_graph_model.Persistence.refresh_version_flags`), and report
queries filter on the stored flags, because Cypher cannot order SemVer strings
(design: ``docs/design/version-scope-filtering.md``).

Everything here is pure: no graph access, no I/O.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# SemVer, loosely: optional ``v`` prefix, two- or three-part numeric core,
# optional pre-release and build metadata, and the Maven suffixes RELEASE,
# Final, GA and SNAPSHOT. Kept identical to the API's ``SEMVER_PATTERN`` so
# the flags agree with the ``/reports/non-semver-versions`` report.
# Linear on adversarial input: anchored, no nested quantifiers over
# overlapping classes; proven by tests/test_version_order_redos.py.
# nosemgrep: regex_dos -- linear-time pattern, see tests/test_version_order_redos.py
SEMVER_PATTERN = re.compile(
    r"^v?"
    r"(0|[1-9]\d*)"
    r"\.(0|[1-9]\d*)"
    r"(?:\.(0|[1-9]\d*))?"
    r"(?:-("
    r"(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*"
    r"))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?"
    r"(?:[.\-](?:RELEASE|FINAL|GA|SNAPSHOT))?"
    r"$",
    re.IGNORECASE,
)

_SNAPSHOT_SUFFIX = re.compile(r"[.\-]SNAPSHOT$", re.IGNORECASE)
_MAVEN_SUFFIX = re.compile(r"[.\-](?:RELEASE|FINAL|GA|SNAPSHOT)$", re.IGNORECASE)
# Pre-release words for versions that are not SemVer (``2024.01-beta``,
# ``nightly-dev``). Matched as whole words so ``prefix`` or ``release`` do not
# count.
_NON_SEMVER_PRERELEASE = re.compile(
    r"(?:^|[^a-z0-9])(?:snapshot|alpha|beta|rc\d*|dev|preview|pre)(?:$|[^a-z])",
    re.IGNORECASE,
)

# Inputs longer than this are not versions; they are never parsed, so the
# regexes above only ever see bounded input.
MAX_VERSION_LENGTH = 256


@dataclass(frozen=True)
class VersionFlags:
    """Flags for one version string of a project."""

    is_latest: bool
    is_latest_minor: bool
    latest_version: str
    latest_approximate: bool


def is_semver(version: str) -> bool:
    """Return True if ``version`` matches :data:`SEMVER_PATTERN`."""
    return (
        bool(version)
        and len(version) <= MAX_VERSION_LENGTH
        and SEMVER_PATTERN.match(version) is not None
    )


def _prerelease_part(version: str) -> str:
    """Return the SemVer pre-release identifier of ``version`` ('' if none)."""
    core = _MAVEN_SUFFIX.sub("", version.lstrip("vV"))
    core = core.split("+", 1)[0]
    parts = core.split("-", 1)
    return parts[1] if len(parts) > 1 else ""


def is_prerelease(version: str) -> bool:
    """Return True if ``version`` is a pre-release.

    SemVer: a non-empty pre-release part, or a ``SNAPSHOT`` suffix. Not SemVer:
    the version contains a pre-release word (snapshot, alpha, beta, rc, dev,
    preview, pre).
    """
    if not version:
        return False
    if is_semver(version):
        return bool(_SNAPSHOT_SUFFIX.search(version)) or bool(_prerelease_part(version))
    return bool(_NON_SEMVER_PRERELEASE.search(version[:MAX_VERSION_LENGTH]))


def _prerelease_key(prerelease: str) -> tuple[tuple[int, int, str], ...]:
    """SemVer §11 precedence for pre-release identifiers.

    Numeric identifiers compare numerically and sort below alphanumeric ones.
    """
    key: list[tuple[int, int, str]] = []
    for ident in prerelease.split("."):
        if ident.isdigit():
            key.append((0, int(ident), ""))
        else:
            key.append((1, 0, ident))
    return tuple(key)


def semver_key(
    version: str,
) -> tuple[int, int, int, int, tuple[tuple[int, int, str], ...]]:
    """Sort key giving SemVer precedence (higher sorts later).

    A release sorts above all its pre-releases; ``SNAPSHOT`` counts as a
    pre-release. Build metadata is ignored. Missing parts are ``0``.
    """
    core = _MAVEN_SUFFIX.sub("", version.lstrip("vV")).split("+", 1)[0]
    parts = core.split("-", 1)
    nums = parts[0].split(".")
    major, minor, patch = (
        int(nums[i]) if len(nums) > i and nums[i].isdigit() else 0 for i in range(3)
    )
    prerelease = parts[1] if len(parts) > 1 else ""
    if _SNAPSHOT_SUFFIX.search(version) and not prerelease:
        prerelease = "SNAPSHOT"
    if not prerelease:
        return major, minor, patch, 1, ()
    return major, minor, patch, 0, _prerelease_key(prerelease)


def compute_version_flags(
    versions: dict[str, str | None],
) -> dict[str, VersionFlags]:
    """Compute latest / latest-minor flags for every version of one project.

    Args:
        versions: version string -> first SBOM ingest time (ISO-8601, or
            ``None`` when no SBOM record is linked). Empty strings are ignored.

    Returns:
        version string -> :class:`VersionFlags`. Empty when ``versions`` has no
        usable version strings.

    Rules (``docs/design/version-scope-filtering.md`` §2): pre-releases are
    excluded unless the project has nothing else; if every version is SemVer,
    order by SemVer precedence and take the top of each ``major.minor`` line;
    otherwise order by ingest time (ties and missing times by descending
    string), mark the result approximate, and treat only the latest as a
    latest minor.
    """
    names = [v for v in versions if v and len(v) <= MAX_VERSION_LENGTH]
    if not names:
        return {}

    releases = [v for v in names if not is_prerelease(v)]
    candidates = releases or names
    all_semver = all(is_semver(v) for v in names)

    latest: set[str]
    latest_minor: set[str]
    if all_semver:
        top = max(semver_key(v) for v in candidates)
        latest = {v for v in candidates if semver_key(v) == top}
        best_per_line: dict[tuple[int, int], tuple] = {}
        for v in candidates:
            key = semver_key(v)
            line = (key[0], key[1])
            if line not in best_per_line or key > best_per_line[line]:
                best_per_line[line] = key
        latest_minor = {
            v for v in candidates if semver_key(v) == best_per_line[semver_key(v)[:2]]
        }
    else:
        # Missing ingest times sort first (oldest); ISO-8601 UTC strings from
        # one producer compare correctly as strings.
        newest = max(candidates, key=lambda v: (versions.get(v) or "", v))
        latest = {newest}
        latest_minor = {newest}

    # Several equal-precedence strings can be latest; report one of them,
    # chosen deterministically.
    latest_name = max(latest)
    approximate = not all_semver
    return {
        v: VersionFlags(
            is_latest=v in latest,
            is_latest_minor=v in latest_minor,
            latest_version=latest_name,
            latest_approximate=approximate,
        )
        for v in names
    }
