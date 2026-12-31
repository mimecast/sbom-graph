"""The stored ``upstream_*`` fields of one Version node (design §4.4).

Pure: no graph access and no I/O. :class:`PackageIndex` orders a validated
GetPackage answer once, so each of our version strings is placed with two
binary searches instead of a scan of the upstream list.

The rules (``docs/design/dependency-freshness-upstream.md`` §4.4, §6):

* ``upstream_latest_version`` is deps.dev's ``isDefault`` version, even a
  pre-release; none marked gives status ``no_default`` and no latest.
* ``upstream_relation``: ``equal``, ``behind``, ``ahead``, ``not_listed``
  (our version is not in the upstream list) or ``unknown`` (no order).
  **``not_listed`` stores no upstream version, date or deprecation at all**,
  so a squatted public name can never show as an upgrade target (§6).
* ``upstream_releases_behind`` (``behind`` only): distinct non-pre-release
  upstream versions ``v`` with ``ours < v <= latest``; the latest counts,
  deprecated versions count, flavours of one release count once.
* ``upstream_gap``: ``major``/``minor``/``patch``/``prerelease`` when
  ``behind``, ``none`` when ``equal``, otherwise ``unknown``.
* ``upstream_outdated_since`` (``behind`` only): the earliest ``publishedAt``
  among non-pre-release upstream versions newer than ours, so a later
  backport does not move it.
* ``upstream_variant``: the versions differ only in flavour, or our flavour
  has no upstream counterpart of the latest.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sbom_graph_model import version_order

from .versions import (
    normalise_version,
    sort_key,
    split_flavour,
    upstream_prerelease,
    version_gap,
)

#: Every property one write sets, so a write never leaves a stale value from
#: an earlier answer (for example a latest version after ``not_listed``).
#: ``upstream_key`` is not here: it is the node's identity, set at ingest or
#: by the backfill.
FIELDS: tuple[str, ...] = (
    "upstream_latest_version",
    "upstream_latest_published_at",
    "upstream_relation",
    "upstream_releases_behind",
    "upstream_gap",
    "upstream_variant",
    "upstream_outdated_since",
    "upstream_deprecated",
    "upstream_package_deprecated",
    "upstream_source",
    "upstream_status",
    "upstream_order_approximate",
    "upstream_checked_at",
)

SOURCE_DEPSDEV = "deps.dev"
SOURCE_INGESTED = "ingested"


@dataclass(frozen=True, slots=True)
class UpstreamVersion:
    """One validated entry of a GetPackage ``versions[]`` list."""

    version: str
    published_at: datetime | None
    is_default: bool
    is_deprecated: bool


@dataclass(frozen=True, slots=True)
class UpstreamPackage:
    """A validated GetPackage answer (see :mod:`.client`)."""

    system: str
    name: str
    versions: tuple[UpstreamVersion, ...]


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def empty_fields(status: str, checked_at: str, source: str | None) -> dict[str, Any]:
    """All fields null except the status, source and check time.

    Used for ``not_found``, ``invalid`` and ``unsupported``: nothing from a
    response is kept.
    """
    row: dict[str, Any] = dict.fromkeys(FIELDS)
    row.update(
        upstream_status=status, upstream_source=source, upstream_checked_at=checked_at
    )
    return row


class PackageIndex:
    """One upstream package, ordered once for repeated lookups."""

    def __init__(self, package: UpstreamPackage) -> None:
        self.system = package.system
        self.versions = package.versions
        defaults = [v for v in package.versions if v.is_default]
        self.default: UpstreamVersion | None = defaults[0] if defaults else None
        self.package_deprecated = bool(package.versions) and (
            all(v.is_deprecated for v in package.versions)
            or (self.default is not None and self.default.is_deprecated)
        )
        self._by_match: dict[str, list[UpstreamVersion]] = {}
        for entry in package.versions:
            for match_key in self._match_keys(entry.version):
                self._by_match.setdefault(match_key, []).append(entry)
        self._build_release_index()
        self._default_key = (
            sort_key(self.system, self.default.version) if self.default else None
        )
        # Flavours the latest release exists in (Guava: jre and android).
        self._default_flavours: set[str] = set()
        if self.default is not None and self._default_key is not None:
            for entry in package.versions:
                key = sort_key(self.system, entry.version)
                if key is not None and key == self._default_key:
                    self._default_flavours.add(
                        split_flavour(self.system, entry.version)[1]
                    )

    def _match_keys(self, version: str) -> tuple[str, ...]:
        """Keys under which ``version`` matches an upstream entry (§4.1).

        The raw string always matches itself; the system's normal form (PyPI
        public part, NuGet normal form) matches equivalent spellings.
        """
        base = (
            split_flavour(self.system, version)[0] if self.system == "PYPI" else version
        )
        normal = normalise_version(self.system, base)
        return (version,) if normal is None or normal == version else (version, normal)

    def _build_release_index(self) -> None:
        """Distinct non-pre-release keys in order, with earliest dates."""
        keyed = []
        for entry in self.versions:
            if upstream_prerelease(self.system, entry.version):
                continue
            key = sort_key(self.system, entry.version)
            if key is not None:
                keyed.append((key, entry.published_at))
        keyed.sort(key=lambda pair: pair[0])
        self._release_keys: list[Any] = []
        dates: list[datetime | None] = []
        for key, published in keyed:
            if self._release_keys and self._release_keys[-1] == key:
                if published is not None and (
                    dates[-1] is None or published < dates[-1]
                ):
                    dates[-1] = published
                continue
            self._release_keys.append(key)
            dates.append(published)
        # suffix_min[i]: earliest date among release keys i.. (None if none).
        self._suffix_min: list[datetime | None] = [None] * (len(dates) + 1)
        for i in range(len(dates) - 1, -1, -1):
            nxt = self._suffix_min[i + 1]
            here = dates[i]
            if here is None:
                self._suffix_min[i] = nxt
            elif nxt is None or here < nxt:
                self._suffix_min[i] = here
            else:
                self._suffix_min[i] = nxt

    def listed(self, version: str) -> list[UpstreamVersion]:
        """Upstream entries that ``version`` matches (empty: not listed)."""
        for match_key in self._match_keys(version):
            found = self._by_match.get(match_key)
            if found:
                return found
        return []

    def fields_for(self, version: str, checked_at: str) -> dict[str, Any]:
        """The §4.4 fields for our ``version`` of this package."""
        row = empty_fields(
            "ok" if self.default is not None else "no_default",
            checked_at,
            SOURCE_DEPSDEV,
        )
        matches = self.listed(version)
        if not matches:
            # §6 dependency confusion: nothing from upstream is stored.
            row.update(upstream_relation="not_listed", upstream_gap="unknown")
            return row
        row.update(
            upstream_deprecated=any(m.is_deprecated for m in matches),
            upstream_package_deprecated=self.package_deprecated,
            upstream_variant=False,
        )
        if self.default is None:
            row.update(upstream_relation="unknown", upstream_gap="unknown")
            return row
        latest = self.default.version
        row.update(
            upstream_latest_version=latest,
            upstream_latest_published_at=_iso(self.default.published_at),
        )
        ours_key = sort_key(self.system, version)
        if ours_key is None or self._default_key is None:
            # §5: a version that does not parse is equal only by string.
            equal = version == latest
            row.update(
                upstream_relation="equal" if equal else "unknown",
                upstream_gap="none" if equal else "unknown",
            )
            return row
        ours_flavour = split_flavour(self.system, version)[1]
        latest_flavour = split_flavour(self.system, latest)[1]
        if ours_key == self._default_key:
            relation = "equal"
        elif ours_key < self._default_key:
            relation = "behind"
        else:
            relation = "ahead"
        if ours_flavour != latest_flavour:
            no_counterpart = ours_flavour not in self._default_flavours
            row["upstream_variant"] = relation == "equal" or no_counterpart
        row["upstream_relation"] = relation
        if relation == "equal":
            row["upstream_gap"] = "none"
            return row
        if relation == "ahead":
            row["upstream_gap"] = "unknown"
            return row
        lo = bisect.bisect_right(self._release_keys, ours_key)
        hi = bisect.bisect_right(self._release_keys, self._default_key)
        row.update(
            upstream_releases_behind=max(0, hi - lo),
            upstream_gap=version_gap(self.system, version, latest) or "unknown",
            upstream_outdated_since=_iso(self._suffix_min[lo]),
        )
        return row


def internal_fields(
    versions: dict[str, str | None],
    latest_version: str,
    latest_approximate: bool,
    checked_at: str,
) -> dict[str, dict[str, Any]]:
    """The §4.4 fields for every version of one internal library (§4.3).

    "Latest" is the project's stored ``latest_version``, and the order is the
    version-flags order (:mod:`sbom_graph_model.version_order`): SemVer
    precedence when every version is SemVer, otherwise first-ingest time.
    The data comes from our own graph, so the source is ``ingested``; the
    count covers only ingested versions (a documented limitation, §9).
    ``upstream_outdated_since`` is the first ingest time of the earliest
    newer release, the graph's nearest equivalent of a publish date.

    Args:
        versions: version string -> earliest SBOM ingest time (ISO-8601 or
            ``None``), for every version of the project.
        latest_version: The project's ``latest_version`` flag value.
        latest_approximate: The project's ``latest_approximate`` flag value.
        checked_at: ISO-8601 UTC time of this computation.

    Returns:
        version string -> fields (every key of :data:`FIELDS`).
    """
    names = [v for v in versions if v and len(v) <= version_order.MAX_VERSION_LENGTH]
    all_semver = bool(names) and all(version_order.is_semver(v) for v in names)

    def key(v: str) -> tuple[Any, ...]:
        if all_semver:
            return version_order.semver_key(v)
        return (versions.get(v) or "", v)

    releases = sorted(
        {key(v): v for v in names if not version_order.is_prerelease(v)}.items()
    )
    release_keys = [k for k, _v in releases]
    latest_key = key(latest_version) if latest_version in versions else None
    out: dict[str, dict[str, Any]] = {}
    for v in names:
        row = empty_fields("ok", checked_at, SOURCE_INGESTED)
        row.update(
            upstream_latest_version=latest_version,
            upstream_variant=False,
            upstream_deprecated=False,
            upstream_package_deprecated=False,
            upstream_order_approximate=bool(latest_approximate),
        )
        own = key(v)
        if v == latest_version or (latest_key is not None and own == latest_key):
            row.update(upstream_relation="equal", upstream_gap="none")
        elif latest_key is None:
            row.update(upstream_relation="unknown", upstream_gap="unknown")
        elif own > latest_key:
            row.update(upstream_relation="ahead", upstream_gap="unknown")
        else:
            lo = bisect.bisect_right(release_keys, own)
            hi = bisect.bisect_right(release_keys, latest_key)
            newer = [versions.get(name) for _k, name in releases[lo:]]
            dated = [d for d in newer if d]
            gap = "unknown"
            if all_semver:
                gap = version_gap("NPM", _semver_core(v), _semver_core(latest_version))
                gap = gap or "unknown"
            row.update(
                upstream_relation="behind",
                upstream_releases_behind=max(0, hi - lo),
                upstream_gap=gap,
                upstream_outdated_since=min(dated) if dated else None,
            )
        out[v] = row
    return out


def _semver_core(version: str) -> str:
    """``major.minor.patch[-pre]`` of a version_order SemVer string.

    version_order accepts a ``v`` prefix, two-part cores and Maven suffixes;
    the gap needs only the numeric core and whether a pre-release is there.
    """
    major, minor, patch, is_release, _pre = version_order.semver_key(version)
    return f"{major}.{minor}.{patch}" + ("" if is_release else "-pre")
