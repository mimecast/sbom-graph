"""Package identity for upstream (deps.dev) lookups.

A ``Version`` node's ``upstream_key`` is ``"<SYSTEM>:<canonical name>"``, for
example ``MAVEN:org.apache.logging.log4j:log4j-core``, ``NPM:@babel/core`` or
``PYPI:zope-interface``. It is computed here and nowhere else, at ingest and by
the enrichment task that asks deps.dev for each package's latest release
(``docs/design/dependency-freshness-upstream.md`` §4.1, §4.2).

The parser is deliberately strict, because its output names a package to an
external service and identifies packages in the graph:

- the ``pkg`` scheme and the type are case-insensitive;
- qualifiers (``?...``) and the subpath (``#...``) are stripped;
- each path segment is percent-decoded exactly once, as UTF-8;
- a segment that is empty, ``.`` or ``..``, or that contains ``/`` or a
  control or format character (Unicode category ``C*``, e.g. U+202E) after
  decoding, rejects the purl;
- a ``repository_url`` qualifier (a private registry) rejects the purl, so its
  name is never sent (design §6);
- a type deps.dev does not cover rejects the purl.

Rejected purls give ``None``. The module is pure: no I/O and no logging.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote

__all__ = [
    "UPSTREAM_SYSTEMS",
    "IdentityForms",
    "UpstreamPurl",
    "identity_forms",
    "matches_internal_rules",
    "normalise_purl_prefix",
    "parse_upstream_purl",
    "rule_matches",
    "upstream_key_for_purl",
    "upstream_version_for_purl",
]

#: purl type (lowercase) -> deps.dev system.
UPSTREAM_SYSTEMS: dict[str, str] = {
    "golang": "GO",
    "gem": "RUBYGEMS",
    "npm": "NPM",
    "cargo": "CARGO",
    "maven": "MAVEN",
    "pypi": "PYPI",
    "nuget": "NUGET",
}

# Systems whose purls carry no namespace. A namespace there is malformed, and
# accepting it would give a name deps.dev does not know.
_NO_NAMESPACE = frozenset({"RUBYGEMS", "CARGO", "PYPI", "NUGET"})

_PEP503_SEPARATORS = re.compile(r"[-_.]+")


@dataclass(frozen=True)
class UpstreamPurl:
    """A purl parsed for deps.dev.

    Attributes:
        system: deps.dev system, one of the values of :data:`UPSTREAM_SYSTEMS`.
        name: The canonical, decoded package name as deps.dev names it:
            ``group:artifact`` for Maven, ``@scope/name`` for npm, the PEP 503
            name for PyPI, lowercase for NuGet, the module path (with ``/``)
            for Go. To put it in a deps.dev path, encode it once with
            ``urllib.parse.quote(name, safe="")``.
        version: The decoded version, or ``None`` when the purl has none.
    """

    system: str
    name: str
    version: str | None

    @property
    def key(self) -> str:
        """The ``upstream_key``: ``"<system>:<name>"``."""
        return f"{self.system}:{self.name}"


def _decode(segment: str) -> str | None:
    """Percent-decode once; ``None`` if invalid UTF-8 or a control character."""
    try:
        decoded = unquote(segment, errors="strict")
    except UnicodeDecodeError:
        return None
    if any(unicodedata.category(ch).startswith("C") for ch in decoded):
        return None
    return decoded


def _decode_segment(segment: str) -> str | None:
    """Decode a path segment, rejecting empty, dot and slash-bearing ones."""
    decoded = _decode(segment)
    if decoded is None or decoded in ("", ".", "..") or "/" in decoded:
        return None
    return decoded


def _has_repository_url(qualifiers: str) -> bool:
    """Whether the qualifier string names a ``repository_url`` (any value)."""
    for pair in qualifiers.split("&"):
        key = pair.split("=", 1)[0]
        if key.strip().lower() == "repository_url":
            return True
    return False


def _split(purl: str) -> tuple[str, str, str | None, str] | None:
    """Split a purl into (type, path, raw version, raw qualifiers).

    The version's ``@`` is the first one after the path's last ``/``, so an
    unencoded npm scope (``pkg:npm/@babel/core@7``) is not mistaken for it
    (the same rule as ``Persistence._get_purl_prefix``).
    """
    if not isinstance(purl, str) or purl[:4].lower() != "pkg:":
        return None
    rest = purl[4:].split("#", 1)[0]
    rest, _, qualifiers = rest.partition("?")
    # The purl spec tolerates "pkg://type/...": strip leading slashes.
    rest = rest.lstrip("/")
    purl_type, slash, path = rest.partition("/")
    if not slash:
        return None
    at = path.find("@", path.rfind("/") + 1)
    if at == -1:
        return purl_type.lower(), path.rstrip("/"), None, qualifiers
    return purl_type.lower(), path[:at], path[at + 1 :], qualifiers


def _canonical_name(system: str, segments: list[str]) -> str | None:
    """Build deps.dev's canonical name from decoded path segments."""
    *namespace, name = segments
    if system == "GO":
        return "/".join(segments)
    if system == "MAVEN":
        # Maven needs exactly one group segment: "group:artifact".
        return f"{namespace[0]}:{name}" if len(namespace) == 1 else None
    if system == "NPM":
        if not namespace:
            return name
        if len(namespace) != 1:
            return None
        scope = namespace[0]
        # The scope's "@" is sometimes left out; npm scopes always have it.
        if not scope.startswith("@"):
            scope = "@" + scope
        return None if scope == "@" or "@" in scope[1:] else f"{scope}/{name}"
    if system in _NO_NAMESPACE and namespace:
        return None
    if system == "PYPI":
        return _PEP503_SEPARATORS.sub("-", name).lower()
    if system == "NUGET":
        return name.lower()
    return name  # RUBYGEMS, CARGO


def parse_upstream_purl(purl: str) -> UpstreamPurl | None:
    """Parse a purl into its deps.dev system, canonical name and version.

    Args:
        purl: A package URL, e.g. ``pkg:npm/%40babel/core@7.0.0?x=y#sub``.

    Returns:
        The parsed purl, or ``None`` when the purl is malformed, its type is
        not in :data:`UPSTREAM_SYSTEMS`, it has a ``repository_url`` qualifier,
        or a path segment is empty, ``.``, ``..`` or otherwise rejected (see
        the module docstring). A malformed version alone does not reject the
        purl: the version is then ``None``.
    """
    split = _split(purl)
    if split is None:
        return None
    purl_type, path, raw_version, qualifiers = split
    system = UPSTREAM_SYSTEMS.get(purl_type)
    if system is None or _has_repository_url(qualifiers):
        return None
    segments = [_decode_segment(s) for s in path.split("/")]
    if not segments or any(s is None for s in segments):
        return None
    name = _canonical_name(system, [s for s in segments if s is not None])
    if not name:
        return None
    version = _decode(raw_version) if raw_version else None
    return UpstreamPurl(system=system, name=name, version=version or None)


def upstream_key_for_purl(purl: str) -> str | None:
    """Return the ``upstream_key`` for a purl, or ``None`` if unsupported.

    Args:
        purl: A package URL.

    Returns:
        ``"<SYSTEM>:<canonical name>"`` (see :class:`UpstreamPurl`), or
        ``None`` under the rules of :func:`parse_upstream_purl`.
    """
    parsed = parse_upstream_purl(purl)
    return parsed.key if parsed is not None else None


def upstream_version_for_purl(purl: str, fallback_name: str | None) -> str | None:
    """Return the version string to compare with upstream's list.

    It is the purl's version, percent-decoded once, without qualifiers or
    subpath. It does not depend on the purl's type being supported.

    Args:
        purl: A package URL.
        fallback_name: Used when the purl has no usable version; normally the
            ``Version`` node's ``name``.

    Returns:
        The decoded version, or ``fallback_name`` when the purl does not parse,
        has no version, or its version is not valid UTF-8 or contains a
        control or format character.
    """
    split = _split(purl)
    raw_version = split[2] if split is not None else None
    version = _decode(raw_version) if raw_version else None
    return version or fallback_name


# --------------------------------------------------------------------------
# Internal prefix rules over the canonical identity (review finding H1).
#
# ``upstream_key`` names a package by its canonical identity, so a rule that
# compares only the raw strings an SBOM happened to use misses spellings of
# the same package: ``%40acme`` for ``@acme``, an npm scope without ``@``,
# ``pkg:NPM/``, or an SPDX group that is the supplier's name rather than the
# purl's namespace. Rules are therefore checked against the raw values and
# against every canonical spelling below; a rule over a purl is also
# normalised the same way. Matching stays a case-sensitive prefix match
# (as before) on each spelling: the canonical forms themselves fold case
# only where the ecosystem does (the purl type, PyPI and NuGet names).


@dataclass(frozen=True)
class IdentityForms:
    """Every spelling of a package's group, name and purl to match rules on.

    Attributes:
        groups: The raw group and the purl's decoded namespace (an npm scope
            with and without its ``@``).
        names: The raw name, the purl's decoded name and, for PyPI and
            NuGet, the canonical (PEP 503, lower-case) name.
        purls: The raw purl and ``pkg:<lower type>/<decoded path>[@version]``
            in the decoded and the canonical spelling.
    """

    groups: frozenset[str]
    names: frozenset[str]
    purls: frozenset[str]


def _decoded_path(purl: str) -> tuple[str, list[str], str | None] | None:
    """(lower type, decoded segments, decoded version), any purl type."""
    split = _split(purl)
    if split is None:
        return None
    purl_type, path, raw_version, _qualifiers = split
    segments = [_decode_segment(s) for s in path.split("/")]
    if not segments or any(s is None for s in segments):
        return None
    version = _decode(raw_version) if raw_version else None
    return purl_type, [s for s in segments if s is not None], version


def identity_forms(
    group: str | None, name: str | None, purl: str | None
) -> IdentityForms:
    """The spellings :func:`matches_internal_rules` checks rules against.

    Args:
        group: The node's ``project_group`` (may be a supplier name in SPDX).
        name: The node's ``project_name``.
        purl: The node's ``package_url``.

    Returns:
        The forms; only the raw values when the purl does not parse.
    """
    groups = {group} if group else set()
    names = {name} if name else set()
    purls = {purl} if purl else set()
    parts = _decoded_path(purl) if purl else None
    if parts is not None:
        purl_type, segments, version = parts
        if (
            purl_type == "npm"
            and len(segments) == 2
            and not segments[0].startswith("@")
        ):
            # npm scopes always have "@"; upstream_key adds it too.
            segments = ["@" + segments[0], segments[1]]
        *namespace, last = segments
        names.add(last)
        if namespace:
            joined = "/".join(namespace)
            groups.update({joined, joined.lstrip("@")})
        suffix = f"@{version}" if version else ""
        purls.add(f"pkg:{purl_type}/{'/'.join(segments)}{suffix}")
        system = UPSTREAM_SYSTEMS.get(purl_type)
        canonical = _canonical_name(system, segments) if system else None
        if canonical:
            path = canonical.replace(":", "/", 1) if system == "MAVEN" else canonical
            purls.add(f"pkg:{purl_type}/{path}{suffix}")
            if system in ("PYPI", "NUGET"):
                names.add(canonical)
    return IdentityForms(frozenset(groups), frozenset(names), frozenset(purls))


def normalise_purl_prefix(prefix: str) -> str:
    """Spell a ``purl:`` rule prefix canonically, as far as a prefix allows.

    Lower-cases the type, percent-decodes the path once, adds ``@`` to an
    npm scope that is followed by ``/``, and applies PEP 503 to a PyPI name
    (lower-case for NuGet). A prefix that is not a purl, or does not decode,
    keeps its spelling (with the type lower-cased).
    """
    if prefix[:4].lower() != "pkg:":
        return prefix
    purl_type, slash, path = prefix[4:].partition("/")
    purl_type = purl_type.lower()
    if not slash:
        return f"pkg:{purl_type}"
    decoded = _decode(path)
    if decoded is None:
        return f"pkg:{purl_type}/{path}"
    if purl_type == "npm" and "/" in decoded and not decoded.startswith("@"):
        decoded = "@" + decoded
    elif purl_type == "pypi":
        decoded = _PEP503_SEPARATORS.sub("-", decoded).lower()
    elif purl_type == "nuget":
        decoded = decoded.lower()
    return f"pkg:{purl_type}/{decoded}"


def matches_internal_rules(
    rules: list[tuple[str, str]],
    group: str | None,
    name: str | None,
    purl: str | None,
) -> bool:
    """Whether any ``(field, prefix)`` rule names this package, in any spelling.

    Args:
        rules: ``INTERNAL_PREFIXES`` rules (``group``, ``name`` or ``purl``).
        group: The node's ``project_group``.
        name: The node's ``project_name``.
        purl: The node's ``package_url``.

    Returns:
        ``True`` when a rule's prefix (or, for ``purl``, its normalised
        spelling) starts any form from :func:`identity_forms`.
    """
    forms = identity_forms(group, name, purl)
    return any(rule_matches(forms, field, prefix) for field, prefix in rules)


def rule_matches(forms: IdentityForms, field: str, prefix: str) -> bool:
    """Whether one ``(field, prefix)`` rule names a package with these forms.

    The rule check of :func:`matches_internal_rules`, for a caller that tests
    many rules against one node (compute :func:`identity_forms` once).

    Args:
        forms: The node's :func:`identity_forms`.
        field: ``group``, ``name`` or ``purl`` (any other matches nothing).
        prefix: The rule's prefix.

    Returns:
        ``True`` when the prefix (or, for ``purl``, its normalised spelling;
        for ``name``, its PEP 503 spelling) starts one of the forms.
    """
    by_field = {"group": forms.groups, "name": forms.names, "purl": forms.purls}
    values = by_field.get(field, frozenset())
    prefixes = {prefix}
    if field == "purl":
        prefixes.add(normalise_purl_prefix(prefix))
    elif field == "name":
        prefixes.add(_PEP503_SEPARATORS.sub("-", prefix).lower())
    return any(v.startswith(p) for v in values for p in prefixes)
