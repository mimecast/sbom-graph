"""Per-ecosystem version normalisation, pre-release rule and order.

Our own comparators, with no new dependency (maintainer decision,
``docs/design/dependency-freshness-upstream.md`` §2 item 5 and §11 item 2).
Each system parses a version into a sort key; two versions compare by key, and
a version that does not parse gives ``None`` (shown as ``unknown``, never as
on latest).

=========  ===================================================================
System     Order
=========  ===================================================================
MAVEN      Maven ``ComparableVersion`` (3.6 rules): ``alpha < beta <
           milestone < rc < snapshot < (release) < sp``, an unknown
           qualifier ranks *above* a release, ``ga``/``final``/``release``
           are the release, ``cr`` is ``rc``, ``a1``/``b1``/``m1`` are
           ``alpha-1``/``beta-1``/``milestone-1``
PYPI       PEP 440: epoch, release (trailing zeros ignored), pre-release,
           post-release, dev release
NPM CARGO  SemVer 2.0.0 precedence; build metadata ignored
GO         SemVer with the mandatory ``v``; pseudo-versions are SemVer
           pre-releases, so ``v1.5.1-0.2024…`` sorts between ``v1.5.0`` and
           ``v1.5.1``; ``+incompatible`` is build metadata
NUGET      NuGet: up to four numeric parts (missing = 0), then the release
           label, case-insensitive, by SemVer rules; metadata ignored
RUBYGEMS   ``Gem::Version``: segments split at dots and digit/letter changes,
           a string segment sorts below a number, ``-`` means ``.pre.``
=========  ===================================================================

**Flavours** (§4.4): some qualifiers name a build variant, not a version
(Guava's ``-jre`` and ``-android``, a PyPI local version ``+cu118``).
:func:`split_flavour` splits them off, and :func:`upstream_compare` compares
the versions without their flavours, so ``33.3.1-android`` equals
``33.3.1-jre``. The field computation (:mod:`.fields`) decides ``variant``.

Everything here is pure, and every input is capped at
:data:`MAX_VERSION_LENGTH` characters before any regex sees it, so the
patterns (anchored, no nested overlapping quantifiers) stay linear.
"""

from __future__ import annotations

import re
from functools import cmp_to_key, lru_cache
from typing import Any

#: Longest version string that is parsed (design §6 input validation).
MAX_VERSION_LENGTH = 256

SUPPORTED_SYSTEMS = frozenset(
    {"MAVEN", "PYPI", "NPM", "CARGO", "GO", "NUGET", "RUBYGEMS"}
)

# ---------------------------------------------------------------------------
# SemVer (NPM, CARGO, GO)
# ---------------------------------------------------------------------------

_SEMVER_IDENT = r"(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)"
# nosemgrep: regex_dos -- linear on adversarial input, see tests/test_upstream_versions_redos.py
_SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    rf"(?:-({_SEMVER_IDENT}(?:\.{_SEMVER_IDENT})*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)

# golang.org/x/mod/module.IsPseudoVersion, as a regex: vX.0.0-<14 digits>-<rev>,
# vX.Y.Z-pre.0.<14 digits>-<rev> or vX.Y.(Z+1)-0.<14 digits>-<rev>.
_GO_PSEUDO_RE = re.compile(
    r"^v[0-9]+\.(?:0\.0-|[0-9]+\.[0-9]+-(?:[^+]*\.)?0\.)[0-9]{14}-[A-Za-z0-9]+"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


def _prerelease_key(
    label: str, *, fold_case: bool = False
) -> tuple[tuple[int, int, str], ...]:
    """SemVer §11 precedence for dot-separated pre-release identifiers.

    Numeric identifiers compare numerically and sort below alphanumeric ones;
    a shorter list of equal identifiers sorts first (tuple order gives that).
    """
    key: list[tuple[int, int, str]] = []
    for ident in label.split("."):
        if ident.isdigit():
            key.append((0, int(ident), ""))
        else:
            key.append((1, 0, ident.lower() if fold_case else ident))
    return tuple(key)


def _semver_parts(version: str) -> tuple[tuple[int, int, int], str] | None:
    """Return ``((major, minor, patch), prerelease)`` for strict SemVer."""
    m = _SEMVER_RE.match(version)
    if m is None:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))), m.group(4) or ""


def _semver_key(version: str) -> tuple[Any, ...] | None:
    parts = _semver_parts(version)
    if parts is None:
        return None
    release, pre = parts
    if not pre:
        return (*release, 1, ())
    return (*release, 0, _prerelease_key(pre))


def _go_strip(version: str) -> str | None:
    """Go versions carry a mandatory ``v``; return the SemVer part."""
    return version[1:] if version.startswith("v") else None


# ---------------------------------------------------------------------------
# NuGet
# ---------------------------------------------------------------------------

# nosemgrep: regex_dos -- linear on adversarial input, see tests/test_upstream_versions_redos.py
_NUGET_RE = re.compile(
    r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


def _nuget_parts(version: str) -> tuple[tuple[int, int, int, int], str] | None:
    m = _NUGET_RE.match(version)
    if m is None:
        return None
    nums = tuple(int(m.group(i) or 0) for i in range(1, 5))
    return (nums[0], nums[1], nums[2], nums[3]), (m.group(5) or "").lower()


def _nuget_key(version: str) -> tuple[Any, ...] | None:
    parts = _nuget_parts(version)
    if parts is None:
        return None
    nums, label = parts
    if not label:
        return (*nums, 1, ())
    return (*nums, 0, _prerelease_key(label, fold_case=True))


def _nuget_normal(version: str) -> str | None:
    """NuGet's normalised form: three parts, a fourth only if non-zero."""
    parts = _nuget_parts(version)
    if parts is None:
        return None
    nums, label = parts
    shown = nums if nums[3] else nums[:3]
    text = ".".join(str(n) for n in shown)
    return f"{text}-{label}" if label else text


# ---------------------------------------------------------------------------
# PEP 440 (PyPI)
# ---------------------------------------------------------------------------

# The regex from PEP 440 Appendix B (public version plus local label).
# nosemgrep: regex_dos -- linear on adversarial input, see tests/test_upstream_versions_redos.py
_PEP440_RE = re.compile(
    r"""
    ^\s*v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?P<pre>[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?
    (?P<dev>[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$
    """,
    re.VERBOSE | re.IGNORECASE,
)

_PEP440_PRE = {"a": "a", "alpha": "a", "b": "b", "beta": "b"}
_PEP440_PRE.update({"c": "rc", "rc": "rc", "pre": "rc", "preview": "rc"})
_PEP440_PRE_RANK = {"a": 0, "b": 1, "rc": 2}


class _Pep440:
    """A parsed PEP 440 version (public part plus local label)."""

    __slots__ = ("dev", "epoch", "local", "post", "pre", "release")

    def __init__(self, m: re.Match[str]) -> None:
        self.epoch = int(m.group("epoch") or 0)
        self.release = tuple(int(p) for p in m.group("release").split("."))
        self.pre: tuple[str, int] | None = None
        if m.group("pre_l"):
            self.pre = (
                _PEP440_PRE[m.group("pre_l").lower()],
                int(m.group("pre_n") or 0),
            )
        self.post: int | None = None
        if m.group("post"):
            self.post = int(m.group("post_n1") or m.group("post_n2") or 0)
        self.dev: int | None = int(m.group("dev_n") or 0) if m.group("dev") else None
        local = m.group("local")
        self.local = re.sub(r"[-_]", ".", local.lower()) if local else ""

    def public(self) -> str:
        text = ".".join(str(p) for p in self.release)
        if self.epoch:
            text = f"{self.epoch}!{text}"
        if self.pre is not None:
            text += f"{self.pre[0]}{self.pre[1]}"
        if self.post is not None:
            text += f".post{self.post}"
        if self.dev is not None:
            text += f".dev{self.dev}"
        return text

    def key(self) -> tuple[Any, ...]:
        """Sort key, after ``packaging.version._cmpkey`` (without local)."""
        release = list(self.release)
        while len(release) > 1 and release[-1] == 0:
            release.pop()
        if self.pre is None and self.post is None and self.dev is not None:
            pre: tuple[int, int, int] = (0, 0, 0)  # 1.0.dev0 < 1.0a1
        elif self.pre is None:
            pre = (2, 0, 0)
        else:
            pre = (1, _PEP440_PRE_RANK[self.pre[0]], self.pre[1])
        post = (0, 0) if self.post is None else (1, self.post)
        dev = (1, 0) if self.dev is None else (0, self.dev)
        return (self.epoch, tuple(release), pre, post, dev)


@lru_cache(maxsize=65536)
def _pep440(version: str) -> _Pep440 | None:
    m = _PEP440_RE.match(version)
    return _Pep440(m) if m else None


# ---------------------------------------------------------------------------
# Maven ComparableVersion
# ---------------------------------------------------------------------------

_MAVEN_CHARS_RE = re.compile(r"^[0-9][0-9A-Za-z._+-]*$")
_MAVEN_QUALIFIERS = ("alpha", "beta", "milestone", "rc", "snapshot", "", "sp")
_MAVEN_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
_MAVEN_RELEASE_INDEX = str(_MAVEN_QUALIFIERS.index(""))
_MAVEN_FLAVOURS = frozenset({"jre", "android"})

# A Maven item: ("i", int), ("s", comparable qualifier) or ("l", [items]).
_Item = tuple[str, Any]


def _maven_qualifier(value: str, followed_by_digit: bool) -> str:
    """``ComparableVersion.StringItem`` value, as its comparable string."""
    if followed_by_digit and len(value) == 1:
        value = {"a": "alpha", "b": "beta", "m": "milestone"}.get(value, value)
    value = _MAVEN_ALIASES.get(value, value)
    if value in _MAVEN_QUALIFIERS:
        return str(_MAVEN_QUALIFIERS.index(value))
    # Unknown qualifiers sort after every known one, then lexically.
    return f"{len(_MAVEN_QUALIFIERS)}-{value}"


def _maven_is_null(item: _Item) -> bool:
    kind, value = item
    if kind == "i":
        return value == 0
    if kind == "s":
        return value == _MAVEN_RELEASE_INDEX
    return not value


def _maven_normalise(items: list[_Item]) -> None:
    """Drop trailing null items (``ListItem.normalize``)."""
    for i in range(len(items) - 1, -1, -1):
        if _maven_is_null(items[i]):
            del items[i]
        elif items[i][0] != "l":
            break


def _maven_parse(version: str) -> list[_Item]:
    """Parse like ``ComparableVersion.parseVersion`` (Maven 3.6)."""
    version = version.lower()
    root: list[_Item] = []
    current = root
    stack = [root]
    is_digit = False
    start = 0

    def item(digit: bool, text: str, followed_by_digit: bool = False) -> _Item:
        if digit:
            return ("i", int(text))
        return ("s", _maven_qualifier(text, followed_by_digit))

    def push() -> None:
        nonlocal current
        new: list[_Item] = []
        current.append(("l", new))
        current = new
        stack.append(new)

    for i, ch in enumerate(version):
        if ch in ".-":
            current.append(("i", 0) if i == start else item(is_digit, version[start:i]))
            start = i + 1
            if ch == "-":
                push()
        elif ch.isdigit():
            if not is_digit and i > start:
                current.append(item(False, version[start:i], True))
                start = i
                push()
            is_digit = True
        else:
            if is_digit and i > start:
                current.append(item(True, version[start:i]))
                start = i
                push()
            is_digit = False
    if len(version) > start:
        current.append(item(is_digit, version[start:]))
    for lst in reversed(stack):
        _maven_normalise(lst)
    return root


def _maven_cmp_item(a: _Item | None, b: _Item | None) -> int:
    """``Item.compareTo``; ``None`` is the padding of a shorter list."""
    if a is None:
        return 0 if b is None else -_maven_cmp_item(b, None)
    kind, value = a
    if b is None:
        if kind == "i":
            return 1 if value else 0
        if kind == "s":
            return (value > _MAVEN_RELEASE_INDEX) - (value < _MAVEN_RELEASE_INDEX)
        return _maven_cmp_item(value[0], None) if value else 0
    other_kind, other = b
    if kind == "i":
        if other_kind == "i":
            return (value > other) - (value < other)
        return 1
    if kind == "s":
        if other_kind == "i" or other_kind == "l":
            return -1
        return (value > other) - (value < other)
    if other_kind == "i":
        return -1
    if other_kind == "s":
        return 1
    return _maven_cmp_list(value, other)


def _maven_cmp_list(a: list[_Item], b: list[_Item]) -> int:
    for i in range(max(len(a), len(b))):
        result = _maven_cmp_item(
            a[i] if i < len(a) else None, b[i] if i < len(b) else None
        )
        if result:
            return result
    return 0


def _maven_key(version: str) -> Any:
    if not _MAVEN_CHARS_RE.match(version):
        return None
    return _MavenKey(_maven_parse(version))


class _MavenKey:
    """Orderable wrapper over a parsed Maven version."""

    __slots__ = ("items",)

    def __init__(self, items: list[_Item]) -> None:
        self.items = items

    def _cmp(self, other: _MavenKey) -> int:
        return _maven_cmp_list(self.items, other.items)

    def __lt__(self, other: _MavenKey) -> bool:
        return self._cmp(other) < 0

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _MavenKey) and self._cmp(other) == 0

    __hash__ = None  # type: ignore[assignment]  # ordering only, never a dict key


_MAVEN_TOKEN_RE = re.compile(r"[a-z]+|[0-9]+")
_MAVEN_PRERELEASE_TOKENS = frozenset(
    {
        "alpha",
        "a",
        "beta",
        "b",
        "milestone",
        "m",
        "rc",
        "cr",
        "snapshot",
        "ea",
        "preview",
        "dev",
    }
)


# ---------------------------------------------------------------------------
# RubyGems
# ---------------------------------------------------------------------------

_GEM_RE = re.compile(
    r"^[0-9]+(?:\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
_GEM_SEGMENT_RE = re.compile(r"[0-9]+|[a-z]+", re.IGNORECASE)


def _gem_segments(version: str) -> list[int | str] | None:
    if not _GEM_RE.match(version):
        return None
    version = version.replace("-", ".pre.")
    segments: list[int | str] = [
        int(s) if s.isdigit() else s for s in _GEM_SEGMENT_RE.findall(version)
    ]
    # Gem::Version#canonical_segments: drop trailing zeros of the numeric
    # part and of the string part separately.
    first_str = next(
        (i for i, s in enumerate(segments) if isinstance(s, str)), len(segments)
    )
    numeric, rest = segments[:first_str], segments[first_str:]
    while numeric and numeric[-1] == 0:
        numeric.pop()
    while rest and rest[-1] == 0:
        rest.pop()
    return numeric + rest


def _gem_cmp(a: list[int | str], b: list[int | str]) -> int:
    """``Gem::Version#<=>``: missing segments are 0; strings below numbers."""
    for i in range(max(len(a), len(b))):
        left = a[i] if i < len(a) else 0
        right = b[i] if i < len(b) else 0
        if left == right:
            continue
        if isinstance(left, str) and isinstance(right, int):
            return -1
        if isinstance(left, int) and isinstance(right, str):
            return 1
        return -1 if left < right else 1  # type: ignore[operator]
    return 0


_GemKey = cmp_to_key(_gem_cmp)


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------


def _usable(version: object) -> bool:
    return isinstance(version, str) and 0 < len(version) <= MAX_VERSION_LENGTH


def split_flavour(system: str, version: str) -> tuple[str, str]:
    """Split a build-variant flavour off ``version``: ``(base, flavour)``.

    Maven: a last ``-jre`` or ``-android`` token (Guava). PyPI: the local
    version label (``+cu118``), normalised. Other systems have no flavour.
    """
    if system == "MAVEN":
        head, sep, tail = version.rpartition("-")
        if sep and head and tail.lower() in _MAVEN_FLAVOURS:
            return head, tail.lower()
    elif system == "PYPI":
        parsed = _pep440(version) if _usable(version) else None
        if parsed is not None and parsed.local:
            return parsed.public(), parsed.local
    return version, ""


@lru_cache(maxsize=65536)
def sort_key(system: str, version: str) -> Any:
    """Return a key ordering ``version`` within ``system``, or ``None``.

    Keys of one system are mutually comparable with ``<`` and ``==``.
    Flavours are removed first (:func:`split_flavour`). Cached, because the
    field computation orders whole upstream lists (up to 50,000 versions).
    """
    if not _usable(version) or system not in SUPPORTED_SYSTEMS:
        return None
    base, _flavour = split_flavour(system, version)
    if system in ("NPM", "CARGO"):
        return _semver_key(base)
    if system == "GO":
        stripped = _go_strip(base)
        return _semver_key(stripped) if stripped is not None else None
    if system == "NUGET":
        return _nuget_key(base)
    if system == "PYPI":
        parsed = _pep440(base)
        return parsed.key() if parsed else None
    if system == "MAVEN":
        return _maven_key(base)
    segments = _gem_segments(base)
    return _GemKey(segments) if segments is not None else None


def upstream_compare(system: str, a: str, b: str) -> int | None:
    """Compare two versions of one package: ``-1``, ``0``, ``1`` or ``None``.

    ``None`` when either version does not parse for ``system`` or the system
    is not supported; callers show that as ``unknown``. Flavours are
    compared away (``33.3.1-android`` equals ``33.3.1-jre``).
    """
    ka, kb = sort_key(system, a), sort_key(system, b)
    if ka is None or kb is None:
        return None
    if ka == kb:
        return 0
    return -1 if ka < kb else 1


def upstream_prerelease(system: str, version: str) -> bool:
    """Return True if ``version`` is a pre-release in ``system`` (§4.4 table).

    A version that does not parse is treated as not a pre-release here; it
    never compares, so it never counts towards releases behind either way.
    """
    if not _usable(version):
        return False
    base, _flavour = split_flavour(system, version)
    if system == "MAVEN":
        tokens = _MAVEN_TOKEN_RE.findall(base.lower())
        return any(t in _MAVEN_PRERELEASE_TOKENS for t in tokens)
    if system == "PYPI":
        parsed = _pep440(base)
        return parsed is not None and (parsed.pre is not None or parsed.dev is not None)
    if system == "GO":
        if _GO_PSEUDO_RE.match(base):
            return True
        stripped = _go_strip(base)
        parts = _semver_parts(stripped) if stripped is not None else None
        return parts is not None and bool(parts[1])
    if system in ("NPM", "CARGO"):
        parts = _semver_parts(base)
        return parts is not None and bool(parts[1])
    if system == "NUGET":
        nparts = _nuget_parts(base)
        return nparts is not None and bool(nparts[1])
    if system == "RUBYGEMS":
        return any(ch.isalpha() for ch in base)
    return False


def normalise_version(system: str, version: str) -> str | None:
    """Normalise ``version`` for matching against the upstream list (§4.1).

    NuGet: NuGet's normal form. PyPI: the PEP 440 normal form, local label
    kept. Others, Go included (its ``v`` is kept): unchanged. ``None`` when
    a NuGet or PyPI version does not parse, or the string is unusable.
    """
    if not _usable(version):
        return None
    if system == "NUGET":
        return _nuget_normal(version)
    if system == "PYPI":
        parsed = _pep440(version)
        if parsed is None:
            return None
        return parsed.public() + (f"+{parsed.local}" if parsed.local else "")
    return version


_LEADING_NUMBERS_RE = re.compile(r"^(\d+(?:\.\d+)*)")


def release_tuple(system: str, version: str) -> tuple[int, ...] | None:
    """The numeric release components of ``version``, for the gap (§4.4).

    PyPI's epoch is not included (see :func:`version_gap`).
    """
    if sort_key(system, version) is None:
        return None
    base, _flavour = split_flavour(system, version)
    if system == "PYPI":
        parsed = _pep440(base)
        return parsed.release if parsed else None
    if system == "NUGET":
        nparts = _nuget_parts(base)
        if nparts is None:
            return None
        nums = nparts[0]
        return nums if nums[3] else nums[:3]
    if system == "GO":
        base = base[1:]
    m = _LEADING_NUMBERS_RE.match(base)
    return tuple(int(p) for p in m.group(1).split(".")) if m else None


_GAP_NAMES = ("major", "minor")


def version_gap(system: str, ours: str, latest: str) -> str | None:
    """``major``, ``minor``, ``patch`` or ``prerelease`` between two versions.

    From the first differing release component (a fourth or later component
    counts as ``patch``); ``prerelease`` when the release tuples are equal
    (a pre-release, a Go pseudo-version or a Maven qualifier behind its
    release). A PyPI epoch difference is ``major``. ``None`` if either
    version has no release tuple.
    """
    a, b = release_tuple(system, ours), release_tuple(system, latest)
    if a is None or b is None:
        return None
    if system == "PYPI":
        pa, pb = (
            _pep440(split_flavour(system, ours)[0]),
            _pep440(split_flavour(system, latest)[0]),
        )
        if pa is not None and pb is not None and pa.epoch != pb.epoch:
            return "major"
    width = max(len(a), len(b), 3)
    pa_ = a + (0,) * (width - len(a))
    pb_ = b + (0,) * (width - len(b))
    for index, (x, y) in enumerate(zip(pa_, pb_, strict=True)):
        if x != y:
            return _GAP_NAMES[index] if index < 2 else "patch"
    return "prerelease"
