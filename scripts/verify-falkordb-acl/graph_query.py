"""Run a graph query through the API's own FalkorDBService (config from env)."""

import sys

from sbom_graph_api.config import FalkorDBConfig
from sbom_graph_api.services.falkordb_service import FalkorDBService

svc = FalkorDBService(FalkorDBConfig.from_env())
q = sys.argv[1]
r = svc.graph.ro_query(q) if len(sys.argv) < 3 else svc.graph.query(q)
print(r.result_set)
