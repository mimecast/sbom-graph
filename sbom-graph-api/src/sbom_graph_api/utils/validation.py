"""Input validation and sanitization utilities.

This module provides functions for validating and sanitizing user input
to prevent security vulnerabilities like XSS and injection attacks.
"""

from __future__ import annotations

import math
import re
from typing import Any
from urllib.parse import quote, urlencode, urlparse, urlunparse

from jsonschema import Draft7Validator, FormatChecker, ValidationError
from sbom_graph_model.identity_text import normalise_identity

# Allowed CSS dimension patterns (e.g., "800px", "100%", "50em", "auto")
CSS_DIMENSION_PATTERN = re.compile(r"^(\d+)(px|%|em|rem|vh|vw|pt)?$|^auto$", re.IGNORECASE)

# Allowed output formats
ALLOWED_FORMATS = frozenset({"html", "excel", "json"})

# Allowed VEX filter values for vulnerabilities report
ALLOWED_VEX_FILTERS = frozenset({"all", "hide_not_affected", "under_investigation"})

# Allowed visualization layouts
ALLOWED_LAYOUTS = frozenset({"spring", "radial", "shell", "bfs", "circular"})

# Version scope for reports and API endpoints that list affected versions
# (todo.md section 18, docs/design/version-scope-filtering.md).
VERSION_SCOPE_ALL = "all"
VERSION_SCOPE_LATEST = "latest"
VERSION_SCOPE_LATEST_MINOR = "latest_minor"
ALLOWED_VERSION_SCOPES = frozenset(
    {VERSION_SCOPE_ALL, VERSION_SCOPE_LATEST, VERSION_SCOPE_LATEST_MINOR}
)
# Default where version_scope applies: the cheapest query first (maintainer
# decision, 2026-12-30).
DEFAULT_VERSION_SCOPE = VERSION_SCOPE_LATEST

_TRUE_STRINGS = frozenset({"true", "1", "yes", "on"})
_FALSE_STRINGS = frozenset({"false", "0", "no", "off"})

# Maximum reasonable values
MAX_DEPTH = 100
# Below FalkorDB's result-set cap (10,000 by default; FALKORDB_RESULTSET_CAP):
# a LIMIT at or above it would be cut by the server without an error, and the
# query helpers now raise there instead (threat model D4,
# docs/design/falkordb-query-limits.md).
MAX_LIMIT = 5000
# Default upper bound of validate_int_param for parameters that are not row
# limits (thresholds, counts); unchanged by the MAX_LIMIT clamp.
MAX_INT_PARAM = 100000
# Pagination bounds (Phase 1)
MAX_PAGE_SIZE = 1000
DEFAULT_PAGE_SIZE = 100
# Upper bound on the SKIP window for interactive/deep paging. Caps the cost of
# a single deep page; full exports stream page-by-page regardless.
MAX_RESULT_WINDOW = 1_000_000
MAX_DIMENSION_VALUE = 10000
MAX_URL_LENGTH = 2048
MAX_USERNAME_LENGTH = 255
MAX_TOKEN_DESCRIPTION_LENGTH = 1000
# API token lifetime (finding S1): every token expires; blank means the default.
MAX_EXPIRES_DAYS = 365
DEFAULT_EXPIRES_DAYS = 90

# Project name pattern - alphanumeric, hyphens, underscores, dots
# This prevents path traversal and injection attacks
PROJECT_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")

# Version name pattern - alphanumeric, hyphens, underscores, dots, plus
# Examples: 1.0.0, 2.0.0-SNAPSHOT, v1, build-123, 1.0.0+build.1
VERSION_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._+\-]*$")

# Defect/vulnerability ID pattern - same safe character class
# Examples: CVE-2021-44228, SNYK-JAVA-LOG4J-2314720
DEFECT_ID_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")

# Vulnerability list filter: CVE/GHSA/SNYK-style tokens plus * glob (no regex metacharacters)
DEFECT_ID_MATCH_FILTER_PATTERN = re.compile(r"^[a-zA-Z0-9*._:\\-]+$")
MAX_DEFECT_ID_MATCH_LENGTH = 200

# Package URL (purl) pattern - https://github.com/package-url/purl-spec
# Format: pkg:<type>/<namespace>/<name>@<version>?<qualifiers>#<subpath>
# At minimum: pkg:<type>/<name>
PURL_PATTERN = re.compile(
    r"^pkg:[a-zA-Z][a-zA-Z0-9._+-]*/"  # scheme + type
    r"[a-zA-Z0-9._~:@!$&'()*+,;=%/-]+"  # path (namespace/name@version)
    r"$"
)

# UUID v4 pattern for annotation IDs
UUID_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)

# Schema name pattern - lowercase alphanumeric, hyphens only
SCHEMA_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9-]*$")

# Username pattern - alphanumeric, hyphens, underscores, dots, @
# Accommodates email-style usernames (LDAP) and simple local usernames
USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._@-]*$")

# URL pattern - must start with http:// or https://
URL_SCHEME_PATTERN = re.compile(r"^https?://", re.IGNORECASE)

# Search term for SBOM inventory - safe chars (alphanumeric, spaces, hyphens, etc.)
SEARCH_TERM_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._\s-]*$")

# Date pattern YYYY-MM-DD for filter params
DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# Allowed SBOM formats for filter
ALLOWED_SBOM_FORMATS = frozenset({"cyclonedx", "spdx"})

# /reports/dependency-freshness (docs/design/dependency-freshness-upstream.md §4.5)
ALLOWED_FRESHNESS_CONSUMER_TYPES = frozenset({"any", "application"})
ALLOWED_FRESHNESS_STATUSES = frozenset({"on_latest", "behind", "ahead", "deprecated", "unknown"})
ALLOWED_FRESHNESS_GAPS = frozenset({"major", "minor", "patch"})
# Library-name glob: package-name characters plus ``*``; no regex or Cypher
# metacharacters, quotes, spaces or control/format characters.
LIBRARY_GLOB_PATTERN = re.compile(r"^[a-z0-9*._@/:+~-]+$")
MAX_LIBRARY_GLOB_LENGTH = 200
MAX_LIBRARY_GLOB_WILDCARDS = 10


def validate_css_dimension(value: str, default: str = "800px") -> str:
    """Validate and sanitize a CSS dimension value.

    Args:
        value: The input dimension string (e.g., "800px", "100%")
        default: Default value if validation fails

    Returns:
        Validated dimension string or default
    """
    if not value:
        return default

    # Normalize input
    value = str(value).strip().lower()

    # Check pattern
    match = CSS_DIMENSION_PATTERN.match(value)
    if not match:
        return default

    # For numeric values, check reasonable bounds
    if match.group(1) and match.group(1) != "auto":
        try:
            num_value = int(match.group(1))
            if num_value > MAX_DIMENSION_VALUE or num_value < 0:
                return default
        except ValueError:
            return default

    return value


def validate_max_depth(value: int | None, default: int | None = None) -> int | None:
    """Validate max_depth parameter.

    Args:
        value: The input max_depth value
        default: Default value if validation fails

    Returns:
        Validated max_depth or default
    """
    if value is None:
        return default

    try:
        value = int(value)
        if value < 1 or value > MAX_DEPTH:
            return default
        return value
    except (ValueError, TypeError):
        return default


def validate_limit(value: int | None, default: int = MAX_LIMIT) -> int:
    """Validate limit parameter.

    Accepts 1..:data:`MAX_LIMIT`, which is below FalkorDB's result-set cap.

    Args:
        value: The input limit value
        default: Default value if validation fails (keep it <= MAX_LIMIT)

    Returns:
        Validated limit or default
    """
    if value is None:
        return default

    try:
        value = int(value)
        if value < 1 or value > MAX_LIMIT:
            return default
        return value
    except (ValueError, TypeError):
        return default


def validate_page(value: int | None, default: int = 1) -> int:
    """Validate the 1-based page number (>= 1). Invalid/out-of-range → default."""
    return validate_int_param(value, default=default, min_val=1, max_val=MAX_RESULT_WINDOW)


def validate_page_size(value: int | None, default: int = DEFAULT_PAGE_SIZE) -> int:
    """Validate page size (1..MAX_PAGE_SIZE). Invalid/oversized → default."""
    return validate_int_param(value, default=default, min_val=1, max_val=MAX_PAGE_SIZE)


def validate_format(value: str | None, default: str = "html") -> str:
    """Validate output format parameter.

    Args:
        value: The input format value
        default: Default value if validation fails

    Returns:
        Validated format or default
    """
    if not value:
        return default

    value = str(value).strip().lower()
    if value in ALLOWED_FORMATS:
        return value
    return default


def validate_vex_filter(value: str | None, default: str = "all") -> str:
    """Validate VEX filter parameter for vulnerabilities report.

    Args:
        value: The input vex_filter value
        default: Default value if validation fails

    Returns:
        Validated vex_filter: 'all', 'hide_not_affected', or
        'under_investigation'
    """
    if not value:
        return default

    value = str(value).strip().lower()
    if value in ALLOWED_VEX_FILTERS:
        return value
    return default


def validate_layout(value: str | None, default: str = "spring") -> str:
    """Validate visualization layout parameter.

    Args:
        value: The input layout value
        default: Default value if validation fails

    Returns:
        Validated layout or default
    """
    if not value:
        return default

    value = str(value).strip().lower()
    if value in ALLOWED_LAYOUTS:
        return value
    return default


def validate_boolean(value: str | None, default: bool = False) -> bool:
    """Validate boolean string parameter.

    Args:
        value: The input boolean string
        default: Default value if not explicitly true

    Returns:
        Boolean value
    """
    if not value:
        return default
    return str(value).strip().lower() == "true"


def validate_version_scope(value: str | None, default: str = DEFAULT_VERSION_SCOPE) -> str | None:
    """Validate the ``version_scope`` parameter against an allow-list.

    Args:
        value: Raw query value (``all``, ``latest`` or ``latest_minor``;
            case-insensitive). ``None`` or blank means "not given".
        default: Returned when the value is not given.

    Returns:
        The normalised scope, or ``None`` when a value was given but is not
        allowed. Callers answer ``None`` with a 400 instead of silently using
        the default, so a typo cannot quietly hide rows.
    """
    if value is None or not str(value).strip():
        return default
    normalised = str(value).strip().lower()
    return normalised if normalised in ALLOWED_VERSION_SCOPES else None


def parse_tristate_boolean(value: str | None, default: bool | None) -> bool | None:
    """Parse a boolean query value, distinguishing absent from explicit false.

    Args:
        value: Raw query value. ``None`` or blank means "not given".
        default: Returned when the value is not given.

    Returns:
        ``True`` for true/1/yes/on, ``False`` for false/0/no/off (any case),
        ``default`` when absent, and ``None`` for anything else so the caller
        can reject it with a 400.
    """
    if value is None or not str(value).strip():
        return default
    normalised = str(value).strip().lower()
    if normalised in _TRUE_STRINGS:
        return True
    if normalised in _FALSE_STRINGS:
        return False
    return None


def validate_search_term(
    value: str | None,
    max_len: int = 200,
) -> str | None:
    """Validate and sanitize search term for SBOM inventory filter.

    Args:
        value: The search input
        max_len: Maximum allowed length

    Returns:
        Sanitized search string or None if invalid/empty
    """
    if not value:
        return None
    val = str(value).strip()
    if len(val) > max_len:
        return None
    if not val:
        return None
    if not SEARCH_TERM_PATTERN.match(val):
        return None
    return val


def validate_sbom_format(value: str | None) -> str | None:
    """Validate SBOM format filter (CycloneDX or SPDX).

    Args:
        value: The format filter value

    Returns:
        Lowercase format string or None if invalid
    """
    if not value:
        return None
    val = str(value).strip().lower()
    if val in ALLOWED_SBOM_FORMATS:
        return val
    return None


def validate_date_param(value: str | None) -> str | None:
    """Validate date parameter (YYYY-MM-DD format).

    Args:
        value: The date string

    Returns:
        Valid date string or None if invalid
    """
    if not value:
        return None
    val = str(value).strip()
    if DATE_PATTERN.match(val):
        return val
    return None


def validate_project_name(value: str) -> str | None:
    """Validate a project name for safe use in URLs.

    Prevents path traversal and injection attacks by ensuring the project name
    contains only safe characters (alphanumeric, hyphens, underscores, dots).

    Args:
        value: The project name to validate

    Returns:
        The validated project name, or None if invalid
    """
    if not value:
        return None

    # The model's rule, not str.strip(): FalkorDB's index trims only ASCII
    # whitespace, so NBSP and other spaces are kept by the model and must not
    # be silently removed here (decision F3, 2026-12-31).
    value = normalise_identity(str(value))
    if value is None:
        return None

    # Check for maximum length (reasonable limit)
    if len(value) > 256:
        return None

    # Validate pattern
    if not PROJECT_NAME_PATTERN.match(value):
        return None

    return value


def validate_version_name(value: str) -> str | None:
    """Validate a version name for safe use in URLs.

    Prevents path traversal and injection attacks by ensuring the version name
    contains only safe characters. Supports various version formats:
    - Semantic versions: 1.0.0, 2.1.0-SNAPSHOT
    - Prefix versions: v1, v2.1
    - Build versions: build-123, release-2024.01
    - Phase versions: alpha, beta, rc1, GA

    Args:
        value: The version name to validate

    Returns:
        The validated version name, or None if invalid
    """
    if not value:
        return None

    # The model's rule, not str.strip(): FalkorDB's index trims only ASCII
    # whitespace, so NBSP and other spaces are kept by the model and must not
    # be silently removed here (decision F3, 2026-12-31).
    value = normalise_identity(str(value))
    if value is None:
        return None

    # Check for maximum length (reasonable limit)
    if len(value) > 128:
        return None

    # Validate pattern
    if not VERSION_NAME_PATTERN.match(value):
        return None

    return value


def validate_defect_id(value: str) -> str | None:
    """Validate a defect/vulnerability ID for safe use in URLs.

    Args:
        value: The defect ID to validate (e.g., CVE-2021-44228)

    Returns:
        The validated defect ID, or None if invalid
    """
    if not value:
        return None

    value = str(value).strip()

    if len(value) > 128:
        return None

    if not DEFECT_ID_PATTERN.match(value):
        return None

    return value


def validate_defect_id_match_filter(value: str | None) -> str | None:
    """Validate optional defect-ID filter for the vulnerabilities report.

    Allows a prefix (e.g. ``CVE-2024``) or a simple ``*`` glob (e.g.
    ``GHSA-*-abc``). Prefix matches use Cypher ``STARTS WITH`` (parameterised).
    Glob matches use ``fnmatch`` in the API after the query, because some
    FalkorDB builds do not support the ``=~`` regex operator.

    Args:
        value: Raw query parameter, or None

    Returns:
        Sanitized filter string, or None if absent/invalid
    """
    if not value:
        return None

    raw = str(value).strip()
    if not raw or len(raw) > MAX_DEFECT_ID_MATCH_LENGTH:
        return None

    if raw == "*":
        return None

    if not DEFECT_ID_MATCH_FILTER_PATTERN.match(raw):
        return None

    return raw


def defect_id_match_uses_glob(match: str) -> bool:
    """True if the validated filter uses ``*`` wildcards (fnmatch semantics)."""
    return "*" in match.strip()


def defect_id_match_prefix_for_starts_with(match: str) -> str:
    """Lowercase prefix for Cypher ``STARTS WITH`` (non-glob patterns only)."""
    return match.strip().lower()


def validate_choice(value: str | None, allowed: frozenset[str], default: str | None) -> str | None:
    """Validate a query value against an allow-list (case-insensitive).

    Args:
        value: Raw query value. ``None`` or blank means "not given".
        allowed: The accepted lower-case values.
        default: Returned when the value is not given (may be ``None``).

    Returns:
        The normalised value, ``default`` when absent, or ``None`` when a
        value was given but is not allowed, so the caller can answer 400.
        Callers whose default is ``None`` tell "absent" from "invalid" by
        checking the raw value first.
    """
    if value is None or not str(value).strip():
        return default
    normalised = str(value).strip().lower()
    return normalised if normalised in allowed else None


def validate_library_glob(value: str | None) -> str | None:
    """Validate the ``library`` filter of the dependency-freshness report.

    A library name with optional ``*`` wildcards, matched case-insensitively
    in Cypher through bound parameters (FalkorDB has no ``=~``).

    Returns:
        The lower-cased glob, or ``None`` when absent or not allowed
        (callers check for an absent raw value first).
    """
    if value is None:
        return None
    normalised = str(value).strip().lower()
    if (
        not normalised
        or len(normalised) > MAX_LIBRARY_GLOB_LENGTH
        or normalised.count("*") > MAX_LIBRARY_GLOB_WILDCARDS
        or not LIBRARY_GLOB_PATTERN.fullmatch(normalised)
    ):
        return None
    return normalised


def validate_purl(value: str) -> str | None:
    """Validate a package URL (purl) for safe use.

    Accepts URL-decoded purl strings matching the purl-spec format.

    Args:
        value: The purl string to validate

    Returns:
        The validated purl, or None if invalid
    """
    if not value:
        return None

    # The model's rule, not str.strip(): FalkorDB's index trims only ASCII
    # whitespace, so NBSP and other spaces are kept by the model and must not
    # be silently removed here (decision F3, 2026-12-31).
    value = normalise_identity(str(value))
    if value is None:
        return None

    if len(value) > 1024:
        return None

    if not PURL_PATTERN.match(value):
        return None

    return value


def validate_project_group(value: str | None) -> str | None:
    """Validate an optional project group query parameter.

    Uses the same safe character set as project names.

    Args:
        value: The project group to validate

    Returns:
        The validated project group, or None if absent or invalid
    """
    if not value:
        return None

    # The model's rule, not str.strip(): FalkorDB's index trims only ASCII
    # whitespace, so NBSP and other spaces are kept by the model and must not
    # be silently removed here (decision F3, 2026-12-31).
    value = normalise_identity(str(value))
    if value is None:
        return None
    if len(value) > 256:
        return None

    if not PROJECT_NAME_PATTERN.match(value):
        return None

    return value


def validate_annotation_id(value: str) -> str | None:
    """Validate a policy annotation ID (UUID v4 format).

    Args:
        value: The annotation ID to validate

    Returns:
        The validated annotation ID, or None if invalid
    """
    if not value:
        return None

    value = str(value).strip()
    if len(value) > 64:
        return None

    if not UUID_PATTERN.match(value):
        return None

    return value


def validate_record_id(value: str) -> str | None:
    """Validate an SBOM record ID (UUID v4 format).

    Args:
        value: The record ID to validate

    Returns:
        The validated record ID, or None if invalid
    """
    if not value:
        return None

    value = str(value).strip()
    if len(value) > 64:
        return None

    if not UUID_PATTERN.match(value):
        return None

    return value


def validate_schema_name(value: str) -> str | None:
    """Validate a schema name for safe use in URLs and HTTP headers.

    Prevents header injection by restricting to lowercase alphanumeric
    characters and hyphens only.

    Args:
        value: The schema name to validate

    Returns:
        The validated schema name, or None if invalid
    """
    if not value:
        return None

    value = str(value).strip()
    if len(value) > 128:
        return None

    if not SCHEMA_NAME_PATTERN.match(value):
        return None

    return value


def validate_username(value: str) -> str | None:
    """Validate a username path parameter for safe use.

    Accepts alphanumeric characters, hyphens, underscores, dots, and @
    to accommodate both local and LDAP/email-style usernames.

    Args:
        value: The username to validate

    Returns:
        The validated username, or None if invalid
    """
    if not value:
        return None

    value = str(value).strip()
    if len(value) > MAX_USERNAME_LENGTH:
        return None

    if not USERNAME_PATTERN.match(value):
        return None

    return value


def validate_url(value: str | None) -> str | None:
    """Validate a URL query parameter (must be http or https).

    Args:
        value: The URL to validate

    Returns:
        The validated URL, or None if absent or invalid
    """
    if not value:
        return None

    # The model's rule, then no whitespace at all: a URL must percent-encode
    # it (RFC 3986), and urlparse ignores some of it, so a URL with an NBSP
    # or an inner space is refused rather than looked up or linked
    # (decision F3, 2026-12-31; SourceRepository.url is an identity key).
    value = normalise_identity(str(value))
    if value is None or any(ch.isspace() for ch in value):
        return None
    if len(value) > MAX_URL_LENGTH:
        return None

    if not URL_SCHEME_PATTERN.match(value):
        return None

    parsed = urlparse(value)
    if not parsed.netloc:
        return None

    return value


def validate_float_param(
    value: str | None,
    *,
    default: float,
    min_val: float = 0.0,
    max_val: float = 10.0,
) -> float:
    """Validate a float query parameter with bounds checking.

    Returns the default if the value is absent, non-numeric, NaN,
    infinite, or outside the specified range.

    Args:
        value: Raw query string value (may be None)
        default: Default when absent or invalid
        min_val: Minimum allowed value (inclusive)
        max_val: Maximum allowed value (inclusive)

    Returns:
        Validated float value or default
    """
    if value is None:
        return default

    try:
        result = float(value)
    except (ValueError, TypeError):
        return default

    if math.isnan(result) or math.isinf(result):
        return default

    if result < min_val or result > max_val:
        return default

    return result


def validate_int_param(
    value: str | int | None,
    *,
    default: int,
    min_val: int = 1,
    max_val: int = MAX_INT_PARAM,
) -> int:
    """Validate an integer query parameter with bounds checking.

    Returns the default if the value is absent, non-numeric, or outside
    the specified range.

    Args:
        value: Raw query string value (may be None)
        default: Default when absent or invalid
        min_val: Minimum allowed value (inclusive)
        max_val: Maximum allowed value (inclusive)

    Returns:
        Validated integer value or default
    """
    if value is None:
        return default

    try:
        result = int(value)
    except (ValueError, TypeError):
        return default

    if result < min_val or result > max_val:
        return default

    return result


ALLOWED_SORT_ORDERS = frozenset({"asc", "desc"})


def validate_sort_param(
    value: str | None,
    allowed: frozenset[str],
    default: str,
) -> str:
    """Validate a sort/sort_by query parameter against an allowlist.

    Args:
        value: Raw query string value
        allowed: Set of allowed sort field names
        default: Default sort field

    Returns:
        Validated sort field or default
    """
    if not value:
        return default
    val = str(value).strip().lower()
    return val if val in allowed else default


def validate_sort_order(value: str | None, default: str = "desc") -> str:
    """Validate sort order parameter (asc/desc).

    Args:
        value: Raw query string value
        default: Default sort order

    Returns:
        Validated sort order or default
    """
    if not value:
        return default
    val = str(value).strip().lower()
    return val if val in ALLOWED_SORT_ORDERS else default


def sanitize_content_disposition(filename: str) -> str:
    """Produce a safe Content-Disposition header value.

    Strips any characters that could enable header injection (newlines,
    carriage returns, null bytes) and escapes quotes in the filename.

    Args:
        filename: The filename to include in the header

    Returns:
        A safe ``inline; filename="..."`` header value
    """
    safe = filename.replace("\r", "").replace("\n", "").replace("\0", "")
    safe = safe.replace('"', "'")
    return f'inline; filename="{safe}"'


def is_safe_redirect_url(url: str | None) -> bool:
    """Check if a redirect URL is safe (internal, relative path only).

    Args:
        url: The URL to validate

    Returns:
        True if the URL is safe for redirection, False otherwise
    """
    if not url:
        return False

    url = str(url).strip()

    # Parse the URL to inspect components
    parsed = urlparse(url)

    # Disallow any explicit scheme or host to prevent external redirects
    if parsed.scheme or parsed.netloc:
        return False

    path = parsed.path or ""

    # Must start with exactly one forward slash (relative path from root)
    if not path.startswith("/") or path.startswith("//") or path.startswith("/\\"):
        return False

    # Normalize backslashes in the original URL and reject if present
    if "\\" in url:
        return False

    # Prevent directory traversal
    segments = path.split("/")
    if any(segment == ".." for segment in segments):
        return False

    # Reject URLs with embedded credentials or unusual characters
    dangerous_patterns = [
        "@",  # Embedded credentials
        "\r",  # CRLF injection
        "\n",  # Newline injection
        "\t",  # Tab character
        "%00",  # Null byte
        "%0a",  # URL-encoded newline
        "%0d",  # URL-encoded carriage return
    ]
    url_lower = url.lower()
    for pattern in dangerous_patterns:
        if pattern in url_lower:
            return False

    return True


def get_safe_redirect_url(default_endpoint: str = "index") -> str:
    """Get a safe redirect URL from the request, falling back to default.

    This function checks the 'next' query parameter and returns it only
    if it passes security validation. Otherwise returns the default endpoint.

    Args:
        default_endpoint: Flask endpoint name to use as fallback

    Returns:
        Safe URL for redirection.
    """
    from flask import request, url_for

    raw_next_url = request.args.get("next", "")

    # Only use the provided URL if it passes validation
    if is_safe_redirect_url(raw_next_url):
        parsed = urlparse(str(raw_next_url).strip())
        # Rebuild a normalized internal URL without scheme/netloc/fragment
        safe_path = parsed.path or "/"
        safe_query = parsed.query
        normalized = urlunparse(("", "", safe_path, "", safe_query, ""))
        return normalized

    return url_for(default_endpoint)


def build_url_params(  # pylint: disable=redefined-builtin
    format: str | None = None,
    limit: int | None = None,
    max_depth: int | None = None,
    internal_only: bool = False,
    longest_only: bool = True,
    latest_only: bool = False,
    vex_filter: str | None = None,
    defect_id_match: str | None = None,
    name: str | None = None,
    version_scope: str | None = None,
    internal_only_default: bool = False,
) -> str:
    """Build URL query parameters string, filtering out None/False values.

    Args:
        format: Output format (excel, json)
        limit: Limit parameter
        max_depth: Max depth parameter
        internal_only: Internal only filter
        longest_only: Show only longest paths (default True, only include param if False)
        latest_only: Show only latest version per application (default False)
        vex_filter: VEX filter for vulnerabilities (all, hide_not_affected,
            under_investigation; only include if not 'all')
        defect_id_match: Optional defect id prefix/glob for vulnerabilities report
        name: Optional case-insensitive project_name substring filter
        version_scope: Optional version scope (``all``/``latest``/
            ``latest_minor``); always written when given, because the default
            differs between endpoints.
        internal_only_default: The endpoint's default for ``internal_only``.
            When it is ``True``, an ``internal_only`` of ``False`` is written
            as ``internal_only=false`` (absent would mean true).

    Returns:
        URL-encoded query string (without leading '?')
    """
    params = {}
    if format:
        params["format"] = format
    if limit is not None:
        params["limit"] = str(limit)
    if max_depth is not None:
        params["max_depth"] = str(max_depth)
    if internal_only:
        params["internal_only"] = "true"
    elif internal_only_default:
        params["internal_only"] = "false"
    if not longest_only:
        params["longest_only"] = "false"
    if latest_only:
        params["latest_only"] = "true"
    if vex_filter and vex_filter != "all":
        params["vex_filter"] = vex_filter
    if defect_id_match:
        params["defect_id_match"] = defect_id_match
    if name:
        params["name"] = name
    if version_scope:
        params["version_scope"] = version_scope

    return urlencode(params) if params else ""


def build_url_with_params(  # pylint: disable=redefined-builtin
    base_url: str,
    format: str | None = None,
    limit: int | None = None,
    max_depth: int | None = None,
    internal_only: bool = False,
    longest_only: bool = True,
    latest_only: bool = False,
    vex_filter: str | None = None,
    defect_id_match: str | None = None,
    name: str | None = None,
    version_scope: str | None = None,
    internal_only_default: bool = False,
) -> str:
    """Build a complete URL with query parameters.

    Args:
        base_url: The base URL path
        format: Output format (excel, json)
        limit: Limit parameter
        max_depth: Max depth parameter
        internal_only: Internal only filter
        longest_only: Show only longest paths (default True)
        latest_only: Show only latest version per application (default False)
        vex_filter: VEX filter for vulnerabilities report
        defect_id_match: Optional defect id prefix/glob for vulnerabilities report
        name: Optional project_name substring filter
        version_scope: Optional version scope (see :func:`build_url_params`)
        internal_only_default: The endpoint's ``internal_only`` default

    Returns:
        Complete URL with query string
    """
    query_string = build_url_params(
        format=format,
        limit=limit,
        max_depth=max_depth,
        internal_only=internal_only,
        longest_only=longest_only,
        latest_only=latest_only,
        vex_filter=vex_filter,
        defect_id_match=defect_id_match,
        name=name,
        version_scope=version_scope,
        internal_only_default=internal_only_default,
    )
    if query_string:
        return f"{base_url}?{query_string}"
    return base_url


#: JSON body fields that name a package or a contact, normalised before the
#: schema check (:func:`normalise_identity_fields`).
IDENTITY_BODY_FIELDS: frozenset[str] = frozenset(
    {
        "purl",
        "project_name",
        "project_group",
        "version_name",
        "current_version",
        "target_version",
        "email",
    }
)


def normalise_identity_fields(
    body: dict[str, Any], fields: frozenset[str] = IDENTITY_BODY_FIELDS
) -> dict[str, Any]:
    """Return a copy of ``body`` with its identity text normalised.

    FalkorDB v4.24.1's range index trims ASCII whitespace when it indexes a
    string but not when it looks one up, so a padded identity finds nothing
    and ``'a'`` also matches ``' a'``. The model stores identity text with
    :func:`sbom_graph_model.identity_text.normalise_identity`; this applies
    the same rule to a request body (decision F3, 2026-12-31). A value that
    is blank after normalising becomes ``""``, so the schema check still
    reports it, and values that are not strings are left for the schema.

    Args:
        body: The parsed JSON object; not modified.
        fields: The top-level keys to normalise.

    Returns:
        A shallow copy with the named string fields normalised.
    """
    out = dict(body)
    for key in fields & out.keys():
        value = out[key]
        if isinstance(value, str):
            out[key] = normalise_identity(value) or ""
    return out


def validate_json_body(body: dict[str, Any], schema: dict[str, Any]) -> list[str] | None:
    """Validate a JSON request body against a JSON Schema (Draft-07).

    Returns ``None`` when validation succeeds, or a list of concise,
    caller-safe error messages describing each violation. Error messages
    avoid leaking internal schema paths.

    Args:
        body: Parsed JSON request body (must already be a ``dict``).
        schema: JSON Schema definition to validate against.

    Returns:
        ``None`` if valid, or a ``list[str]`` of human-readable error strings.
    """
    validator = Draft7Validator(schema, format_checker=FormatChecker())
    errors: list[ValidationError] = sorted(
        validator.iter_errors(body), key=lambda e: list(e.absolute_path)
    )

    if not errors:
        return None

    messages: list[str] = []
    for err in errors:
        path = ".".join(str(p) for p in err.absolute_path)
        field = f"'{path}'" if path else "root"
        messages.append(f"{field}: {err.message}")

    return messages


def path_segment(value: object) -> str:
    """Percent-encode ``value`` as one URL path segment (``/`` included).

    Jinja's ``urlencode`` keeps ``/``, so ``@scope/pkg`` or ``../x`` would
    become several segments of a same-origin link. Registered as the
    ``path_segment`` template filter (review finding LOW 5).
    """
    return quote(str(value), safe="")
