"""API token scopes and the request-to-scope map (threat model IA1, T7).

An API token carries a subset of :data:`ALL_SCOPES`.  Every request made with
an API token needs exactly one scope, decided here from the Flask endpoint
name and the HTTP method.  The token store is authoritative for a token's
scopes; the JWT's ``scopes`` claim is informational only.

This module is pure (no Flask request access) so the map can be tested
against ``app.url_map`` without a running request.
"""

from collections.abc import Iterable

READ = "read"
INGEST = "ingest"
ANNOTATE = "annotate"
VEX = "vex"
ADMIN = "admin"

#: Every scope, in display order.
ALL_SCOPES: tuple[str, ...] = (READ, INGEST, ANNOTATE, VEX, ADMIN)

#: Scopes every authenticated user holds.  ``vex`` needs the VEX-author role
#: (or admin), ``admin`` needs admin; both are resolved at request time.
BASE_SCOPES: frozenset[str] = frozenset({READ, INGEST, ANNOTATE})

#: Given to a new token when none is chosen.
DEFAULT_SCOPES: frozenset[str] = frozenset({READ})

#: Effective scopes of tokens created before scopes existed (``scopes`` NULL
#: in the store).  Deliberately narrower than the full rights those tokens
#: used to carry: annotate, vex and admin need a new token.
LEGACY_SCOPES: frozenset[str] = frozenset({READ, INGEST})

SAFE_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})

#: Required scope for non-safe methods, keyed on Flask endpoint name.  A
#: non-safe request to an endpoint that is not here (and not under a
#: blueprint rule below) is refused for API tokens: fail closed.  The test
#: ``tests/test_token_scopes.py::test_every_non_safe_route_is_mapped`` fails
#: when a new route is added without an entry.
NON_SAFE_ENDPOINT_SCOPES: dict[str, str] = {
    "ingest.upload_cyclonedx": INGEST,
    "ingest.upload_spdx": INGEST,
    "ingest.upload_sbom": INGEST,
    "ingest.upload_vex": VEX,
    "api_v1.vex_auto_stub": VEX,
    "api_v1.create_policy_annotation": ANNOTATE,
    "api_v1.delete_policy_annotation": ANNOTATE,
    "api_v1.create_contact": ANNOTATE,
    # Computes an upgrade's vulnerability impact; writes nothing.
    "api_v1.evaluate_patch_plan": READ,
    "api_v1.internal_prefix_overlay_put": ADMIN,
    "api_v1.internal_prefix_overlay_extend": ADMIN,
    "api_v1.apply_internal_graph_label": ADMIN,
}

#: Endpoints that write VEX statements.  They need the VEX-author role (or
#: admin) for every principal, not only for API tokens (T7).
VEX_WRITE_ENDPOINTS: frozenset[str] = frozenset(
    endpoint for endpoint, scope in NON_SAFE_ENDPOINT_SCOPES.items() if scope == VEX
)

#: Blueprint of the policy admin UI: browser sessions only, refused for tokens.
_ADMIN_BLUEPRINT_PREFIX = "admin."

#: Under ``auth.``, the only endpoints an API token may call.  Everything else
#: there (token creation, ``GET /auth/tokens/<id>`` which returns a token's
#: value, password and user management) needs a browser session, so a narrow
#: token cannot mint or read a wider one.
_AUTH_ENDPOINTS_OPEN_TO_TOKENS: frozenset[str] = frozenset({"auth.list_tokens", "auth.auth_status"})


def required_scope(endpoint: str | None, method: str) -> str | None:
    """Return the scope an API token needs for this request.

    Args:
        endpoint: The matched Flask endpoint name (``request.endpoint``).
        method: The HTTP method.

    Returns:
        The required scope, or None when API tokens may not make this request
        at all.
    """
    name = endpoint or ""
    if name.startswith("auth.") and name not in _AUTH_ENDPOINTS_OPEN_TO_TOKENS:
        return None
    if name.startswith(_ADMIN_BLUEPRINT_PREFIX):
        # The policy admin UI accepts only a browser session (admin_required),
        # so a token is refused here rather than mapped to a scope it could
        # never use (T7/IA1 review N2).
        return None
    if method.upper() in SAFE_METHODS:
        return READ
    return NON_SAFE_ENDPOINT_SCOPES.get(name)


def is_endpoint_mapped(endpoint: str, method: str) -> bool:
    """Whether the map makes an explicit decision for a non-safe method.

    Used by the completeness test: a non-safe route is "mapped" when it has an
    entry, falls under the admin blueprint, or is explicitly refused under
    ``auth.``.
    """
    if endpoint.startswith("auth.") or endpoint.startswith(_ADMIN_BLUEPRINT_PREFIX):
        return True
    if method.upper() in SAFE_METHODS:
        return True
    return endpoint in NON_SAFE_ENDPOINT_SCOPES


def parse_scopes(raw: str | None) -> frozenset[str] | None:
    """Parse the store's space-separated ``scopes`` column.

    Args:
        raw: The stored value; None for a legacy token.

    Returns:
        The known scopes in ``raw``, or None when ``raw`` is None (legacy).
        Unknown values are dropped, so a corrupted row can only narrow a
        token.
    """
    if raw is None:
        return None
    return frozenset(s for s in raw.split() if s in ALL_SCOPES)


def serialise_scopes(scopes: Iterable[str]) -> str:
    """Return the store's representation: known scopes, sorted, space-separated."""
    return " ".join(sorted(s for s in set(scopes) if s in ALL_SCOPES))


def effective_scopes(stored: frozenset[str] | None) -> frozenset[str]:
    """Scopes a stored token grants before the owner's current rights are applied."""
    return LEGACY_SCOPES if stored is None else stored
