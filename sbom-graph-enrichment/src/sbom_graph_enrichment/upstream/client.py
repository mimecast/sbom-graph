"""deps.dev GetPackage client, bounded and validating (design §4.3, §5, §6).

``GET https://api.deps.dev/v3/systems/{system}/packages/{name}`` returns a
package's versions. The answer comes from a third party and is untrusted
(threat model T8): it is shown in a report, never used to allow or block
anything, and it is checked here before anything is kept.

Bounds:

* the base URL is fixed (:data:`DEPSDEV_BASE`) and the path is built only
  from our own key (system and canonical name, encoded once with
  ``quote(name, safe="")``); no response value ever reaches a URL;
* per-request ``httpx.Timeout(connect=5, read=15, write=5, pool=5)``, not the
  shared client's 30 s default;
* the body is streamed raw (``client.stream`` + ``iter_raw``) and cut at
  :data:`MAX_BODY_BYTES` decoded. Only ``gzip`` is asked for
  (``Accept-Encoding: gzip``) and accepted besides ``identity``; it is
  inflated here with ``zlib.decompressobj(...).decompress(max_length=...)``,
  never more than the remaining allowance at a time, because httpx's own
  decoder inflates a whole raw chunk before any size check (a 64 KiB chunk
  can become 64 MiB; review finding L4). Any other content coding is
  ``invalid``. httpx's timeouts apply to each read, so a slow-drip body is
  also cut at the caller's ``deadline``, checked inside the loop;
* redirects are not followed.

Outcomes: ``ok``; ``not_found`` (404); ``transient`` (3xx, 429, 5xx,
timeouts, transport errors, deadline): write nothing, retry next run;
``invalid`` (any other status, an oversized or malformed body, or a failed
check): the task stores the status only.

Validation (§6): ``packageKey.system`` and every ``versionKey.system`` must be
the requested system, and every name must equal the requested name after the
system's canonicalisation (PEP 503 for PyPI, lowercase for NuGet, exact
otherwise); version strings 1-256 characters with no control or format
character (Unicode category ``C*``, e.g. U+202E); ``publishedAt`` ISO-8601
between 1990 and now + 1 day, or absent; ``isDefault`` / ``isDeprecated``
booleans or absent (proto3 JSON omits false); at most one default; at most
:data:`MAX_VERSIONS` entries, whose version strings total at most
:data:`MAX_VERSION_CHARS` characters (so a 50,000 x 256-character list, which
took about 6 s to check and index, is refused early; review finding L4).

Logging: the package key and HTTP status only, never the body (AGENTS.md
rule 10).
"""

from __future__ import annotations

import json
import logging
import re
import time
import unicodedata
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

import httpx

from .fields import UpstreamPackage, UpstreamVersion
from .versions import MAX_VERSION_LENGTH, SUPPORTED_SYSTEMS

logger = logging.getLogger(__name__)

#: Fixed base URL; never taken from configuration or a response.
DEPSDEV_BASE = "https://api.deps.dev/v3"
#: Per-request timeouts (design §5).
REQUEST_TIMEOUT = httpx.Timeout(connect=5, read=15, write=5, pool=5)
#: Decoded body cap.
MAX_BODY_BYTES = 10 * 1024 * 1024
#: Most ``versions[]`` entries accepted.
MAX_VERSIONS = 50_000
#: Most characters of version strings accepted, all entries together.
MAX_VERSION_CHARS = 2 * 1024 * 1024
#: Content codings accepted; the request asks for gzip only.
_IDENTITY_CODINGS = frozenset({"", "identity"})
#: Longest package name sent (Maven ``group:artifact`` and Go module paths
#: are the longest in practice, well under this).
MAX_NAME_LENGTH = 512

_EARLIEST = datetime(1990, 1, 1, tzinfo=UTC)
_PEP503 = re.compile(r"[-_.]+")


@dataclass(frozen=True, slots=True)
class FetchResult:
    """The outcome of one GetPackage call.

    Attributes:
        outcome: ``ok``, ``not_found``, ``transient`` or ``invalid``.
        package: The validated package when ``ok``.
        http_status: The HTTP status, when a response arrived.
    """

    outcome: str
    package: UpstreamPackage | None = None
    http_status: int | None = None


class _Invalid(ValueError):
    """A response failed validation; the message is fixed, never the body."""


def _has_control(text: str) -> bool:
    return any(unicodedata.category(ch).startswith("C") for ch in text)


def canonical_name(system: str, name: str) -> str:
    """deps.dev's canonical form of ``name``, for comparing package keys."""
    if system == "PYPI":
        return _PEP503.sub("-", name).lower()
    if system == "NUGET":
        return name.lower()
    return name


def _name_ok(name: object) -> bool:
    return (
        isinstance(name, str)
        and 0 < len(name) <= MAX_NAME_LENGTH
        and name not in (".", "..")
        and not _has_control(name)
    )


def _published(value: object, now: datetime) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise _Invalid("publishedAt is not a string")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise _Invalid("publishedAt is not ISO-8601") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    parsed = parsed.astimezone(UTC)
    if not _EARLIEST <= parsed <= now + timedelta(days=1):
        raise _Invalid("publishedAt out of range")
    return parsed


def _boolean(entry: dict[str, Any], field: str) -> bool:
    if field not in entry:
        return False
    value = entry[field]
    if not isinstance(value, bool):
        raise _Invalid("flag is not a boolean")
    return value


def _key_matches(key: object, system: str, name: str) -> bool:
    if not isinstance(key, dict):
        return False
    got_system, got_name = key.get("system"), key.get("name")
    return (
        got_system == system
        and isinstance(got_name, str)
        and canonical_name(system, got_name) == name
    )


def validate_package(
    body: object, system: str, name: str, now: datetime
) -> UpstreamPackage:
    """Check a decoded GetPackage body and keep only what §4.4 needs.

    Args:
        body: The decoded JSON.
        system: The system that was asked for.
        name: The canonical name that was asked for.
        now: The current time (bounds ``publishedAt``).

    Raises:
        ValueError: The body fails a check (the message is fixed).
    """
    if not isinstance(body, dict) or not _key_matches(
        body.get("packageKey"), system, name
    ):
        raise _Invalid("packageKey does not match the request")
    raw_versions = body.get("versions", [])
    if not isinstance(raw_versions, list) or len(raw_versions) > MAX_VERSIONS:
        raise _Invalid("versions is not a bounded list")
    versions: list[UpstreamVersion] = []
    version_chars = 0
    for entry in raw_versions:
        if not isinstance(entry, dict):
            raise _Invalid("version entry is not an object")
        key = entry.get("versionKey")
        if not _key_matches(key, system, name):
            raise _Invalid("versionKey does not match the request")
        version = key.get("version") if isinstance(key, dict) else None
        if (
            not isinstance(version, str)
            or not 0 < len(version) <= MAX_VERSION_LENGTH
            or _has_control(version)
        ):
            raise _Invalid("version string rejected")
        version_chars += len(version)
        if version_chars > MAX_VERSION_CHARS:
            raise _Invalid("version strings too long in total")
        versions.append(
            UpstreamVersion(
                version=version,
                published_at=_published(entry.get("publishedAt"), now),
                is_default=_boolean(entry, "isDefault"),
                is_deprecated=_boolean(entry, "isDeprecated"),
            )
        )
    if sum(1 for v in versions if v.is_default) > 1:
        raise _Invalid("more than one default version")
    return UpstreamPackage(system=system, name=name, versions=tuple(versions))


def package_url(system: str, name: str) -> str:
    """The GetPackage URL for our own key: fixed base, name encoded once."""
    return f"{DEPSDEV_BASE}/systems/{system}/packages/{quote(name, safe='')}"


def _read_body(
    response: httpx.Response, deadline: float, clock: Callable[[], float]
) -> bytes | str:
    """Read and decode the body under the size cap and the deadline.

    Raw bytes are read (``iter_raw``) and gzip is inflated here, at most the
    remaining allowance plus one byte per step, so no step can produce more
    than :data:`MAX_BODY_BYTES` (review finding L4).

    Returns the body, or ``"transient"`` / ``"invalid"`` when cut, when the
    content coding is neither identity nor gzip, or when gzip is malformed or
    truncated.
    """
    coding = response.headers.get("content-encoding", "").strip().lower()
    if coding not in _IDENTITY_CODINGS and coding != "gzip":
        return "invalid"
    # 16 + MAX_WBITS: a gzip header and trailer, as Content-Encoding: gzip has.
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS) if coding == "gzip" else None
    chunks: list[bytes] = []
    size = 0
    raw_size = 0
    try:
        for raw in response.iter_raw():
            if clock() > deadline:
                return "transient"
            raw_size += len(raw)
            if raw_size > MAX_BODY_BYTES:
                return "invalid"
            data = raw
            while data:
                if inflater is None:
                    out, data = data, b""
                else:
                    # At most one byte past the cap per step, then refuse.
                    out = inflater.decompress(data, MAX_BODY_BYTES - size + 1)
                    tail = b"" if inflater.eof else inflater.unconsumed_tail
                    if not out and tail == data:
                        return "invalid"  # no progress: never loop on it
                    data = tail
                size += len(out)
                if size > MAX_BODY_BYTES:
                    return "invalid"
                chunks.append(out)
        if inflater is not None:
            tail = inflater.flush()
            size += len(tail)
            if size > MAX_BODY_BYTES or not inflater.eof:
                return "invalid"
            chunks.append(tail)
    except zlib.error:
        return "invalid"
    except httpx.StreamConsumed:
        # Only an in-memory response (a test transport) arrives already read,
        # and decoded by httpx; a network response is always a raw stream.
        body = response.content
        return "invalid" if len(body) > MAX_BODY_BYTES else body
    return b"".join(chunks)


def fetch_package(
    client: httpx.Client,
    system: str,
    name: str,
    *,
    deadline: float,
    now: datetime | None = None,
    clock: Callable[[], float] | None = None,
) -> FetchResult:
    """Call GetPackage for one package and validate the answer.

    Args:
        client: The worker's shared ``httpx.Client`` (its own timeout is
            overridden per request).
        system: deps.dev system (``MAVEN``, ``NPM``, ...).
        name: Canonical package name, decoded (from the ``upstream_key``).
        deadline: ``time.monotonic()`` value after which the read is cut.
        now: Current UTC time, for the ``publishedAt`` bound (tests).
        clock: The clock ``deadline`` is on (default ``time.monotonic``).

    Returns:
        A :class:`FetchResult`; never raises for network or response faults.
    """
    key = f"{system}:{name}"
    if system not in SUPPORTED_SYSTEMS or not _name_ok(name):
        logger.warning("deps.dev GetPackage %s: refused before sending", key)
        return FetchResult("invalid")
    clock = clock or time.monotonic
    if clock() >= deadline:
        return FetchResult("transient")
    now = now or datetime.now(UTC)
    status: int | None = None
    try:
        with client.stream(
            "GET",
            package_url(system, name),
            timeout=REQUEST_TIMEOUT,
            follow_redirects=False,
            headers={"Accept-Encoding": "gzip"},
        ) as response:
            status = response.status_code
            if status == 404:
                logger.info("deps.dev GetPackage %s: not found (HTTP 404)", key)
                return FetchResult("not_found", http_status=status)
            if 300 <= status < 400 or status == 429 or status >= 500:
                logger.warning(
                    "deps.dev GetPackage %s: transient (HTTP %d)", key, status
                )
                return FetchResult("transient", http_status=status)
            if status != 200:
                logger.warning("deps.dev GetPackage %s: invalid (HTTP %d)", key, status)
                return FetchResult("invalid", http_status=status)
            body = _read_body(response, deadline, clock)
    except httpx.DecodingError:
        logger.warning(
            "deps.dev GetPackage %s: undecodable body (HTTP %s)", key, status
        )
        return FetchResult("invalid", http_status=status)
    except httpx.HTTPError as exc:
        # The exception type only: its text can carry the URL, which is ours,
        # but nothing from the response is logged.
        logger.warning(
            "deps.dev GetPackage %s: transient (%s, HTTP %s)",
            key,
            type(exc).__name__,
            status,
        )
        return FetchResult("transient", http_status=status)
    if isinstance(body, str):
        logger.warning(
            "deps.dev GetPackage %s: body cut, %s (HTTP %s)", key, body, status
        )
        return FetchResult(body, http_status=status)
    try:
        package = validate_package(json.loads(body), system, name, now)
    except (ValueError, RecursionError) as exc:
        # json.JSONDecodeError and _Invalid are ValueErrors with fixed or
        # position-only messages; only the class is logged.
        logger.warning(
            "deps.dev GetPackage %s: invalid response (%s, HTTP %d)",
            key,
            type(exc).__name__,
            status,
        )
        return FetchResult("invalid", http_status=status)
    return FetchResult("ok", package=package, http_status=status)
