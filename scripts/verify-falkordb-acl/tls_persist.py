"""Graph query over mTLS as a named ACL user via sbom_graph_model.Persistence (IPv4 literal -> mTLS path)."""

import os
import sys

from sbom_graph_model import Persistence

p = Persistence(
    host="127.0.0.1",
    port=int(sys.argv[1]),
    graph_name="acl-graph",
    password=os.environ["FALKORDB_PASSWORD"],
    username=os.environ["FALKORDB_USERNAME"],
    ssl=True,
    ssl_ca_certs="out-cm/tls/ca.crt",
    ssl_certfile="out-cm/tls/client.crt",
    ssl_keyfile="out-cm/tls/client.key",
)
print(
    os.environ["FALKORDB_USERNAME"],
    "->",
    p.graph.query("CREATE (:AclProbe {ok: 1}) RETURN 1").result_set,
)
