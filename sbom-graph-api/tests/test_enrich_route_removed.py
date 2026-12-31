"""``POST /api/v1/enrich/vulnerabilities`` is removed (threat model L11).

Maintainer decision (Brett Crawley, 2026-12-30): remove the route. It returned
503 in every Helm deployment (the API image does not contain the enrichment
package, and the API's FalkorDB user cannot write to the ``enrichment``
queue), and making it work would have let a compromised API pod enqueue any
enrichment task. Scheduled enrichment (beat) covers the need.
"""

from __future__ import annotations

from sbom_graph_api.schemas.inbound import INBOUND_SCHEMA_INDEX
from sbom_graph_api.utils import token_scopes


def test_route_is_gone(client) -> None:
    response = client.post("/api/v1/enrich/vulnerabilities", json={})
    assert response.status_code == 404


def test_no_scope_entry_or_inbound_schema_remains() -> None:
    assert "api_v1.trigger_enrichment" not in str(vars(token_scopes))
    assert "enrichment-request" not in INBOUND_SCHEMA_INDEX
