#!/bin/bash
# (d) TLS + cert-manager rendering: probes, tls-reloader and every wait-for-falkordb init script.
OUT=out-cm; C=${C:-acltest-cm}; PY=$REPO/sbom-graph-api/.venv-ci/bin/python
sec() { $PY -c "import json;print(json.load(open('$OUT/secret.json'))['$1'])"; }
echo "== readiness/liveness probe (rendered command, run in the falkordb container's env)"
docker exec $C /bin/sh -ec "$(cat $OUT/probe.sh)" && echo "probe: PASS (PONG)" || echo "probe: FAIL"
echo "== probe with wrong password must fail"
docker exec -e FALKORDB_PROBE_PASSWORD=wrong-$RANDOM $C /bin/sh -ec "$(cat $OUT/probe.sh)" && echo "UNEXPECTED PASS" || echo "probe with wrong password: fails as expected"
echo "== tls-reloader: rendered CONFIG SET over the unix socket as tls-reloader"
docker exec -e REDISCLI_AUTH="$(sec reloader-password)" $C redis-cli -s /run/falkordb/falkordb.sock --user tls-reloader \
  CONFIG SET tls-cert-file /tls/tls.crt tls-key-file /tls/tls.key tls-ca-cert-file /tls/ca.crt
docker exec -e REDISCLI_AUTH="$(sec reloader-password)" $C redis-cli -s /run/falkordb/falkordb.sock --user tls-reloader GRAPH.LIST
grep -c "CONFIG SET tls-cert-file" $OUT/reloader.sh | sed 's/^/reloader.sh contains the same CONFIG SET: /'
for comp in api worker ingest beat init; do
  echo "== wait-for-falkordb ($comp): rendered init-container script with its own ACL user"
  user=$($PY -c "import json;print(json.load(open('$OUT/wait-$comp.json'))['FALKORDB_USERNAME'])")
  key=$($PY -c "import json;print(json.load(open('$OUT/wait-$comp.json'))['REDISCLI_AUTH'])")
  docker exec -e FALKORDB_USERNAME=$user -e REDISCLI_AUTH="$(sec $key)" $C sh -c "$(sed 's/sleep 3/true/' $OUT/wait-$comp.sh)" 2>&1 | tail -1 | sed "s/^/  [$user] /"
done
