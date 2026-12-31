"""Re-export of :mod:`sbom_graph_model.internal_guard`.

The guard moved to the model on 2026-12-30 so the API's trust-check can use
the same rule; the workers' imports keep working through these names.
"""

from sbom_graph_model.internal_guard import (
    BATCH,
    GUARD_TTL_SECONDS,
    INTERNAL_PURLS_QUERY,
    PAGE,
    PURL_NODES_QUERY,
    PURLS_NODES_QUERY,
    InternalGuard,
    IsInternal,
    RunQuery,
    internal_upstream_keys,
)

__all__ = [
    "BATCH",
    "GUARD_TTL_SECONDS",
    "INTERNAL_PURLS_QUERY",
    "PAGE",
    "PURLS_NODES_QUERY",
    "PURL_NODES_QUERY",
    "InternalGuard",
    "IsInternal",
    "RunQuery",
    "internal_upstream_keys",
]
