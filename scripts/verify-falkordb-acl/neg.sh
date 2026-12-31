#!/bin/bash
# Allowed and denied commands per ACL user, via redis-cli inside the FalkorDB container.
# Usage: neg.sh <outdir> <container>
OUT=$1; C=$2; PY=$REPO/sbom-graph-api/.venv-ci/bin/python
pw() { $PY -c "import json;print(json.load(open('$OUT/secret.json'))['$1-password'])"; }
run() { # user comp cmd...
  local u=$1 comp=$2; shift 2
  printf '%-15s %-58s -> ' "$u" "$*"
  docker exec -e REDISCLI_AUTH="$(pw $comp)" $C redis-cli --no-auth-warning --user $u "$@" 2>&1 | head -1 | cut -c1-110
}
G=acl-graph
echo "### sbom-listener: allowed"
run sbom-listener listener PING
run sbom-listener listener -n 1 LLEN ingest
echo "### sbom-listener: must be refused"
run sbom-listener listener GRAPH.QUERY $G "MATCH (d) DETACH DELETE d"
run sbom-listener listener GRAPH.RO_QUERY $G "MATCH (n) RETURN count(n)"
run sbom-listener listener GRAPH.DELETE $G
run sbom-listener listener GRAPH.LIST
run sbom-listener listener FLUSHALL
run sbom-listener listener FLUSHDB
run sbom-listener listener CONFIG GET requirepass
run sbom-listener listener CONFIG SET tls-auth-clients no
run sbom-listener listener KEYS '*'
run sbom-listener listener SCAN 0
run sbom-listener listener GET $G
run sbom-listener listener TYPE $G
run sbom-listener listener DUMP $G
run sbom-listener listener DEL $G
run sbom-listener listener -n 1 GET celery-task-meta-x
run sbom-listener listener -n 1 LPUSH enrichment x
run sbom-listener listener -n 1 SADD _kombu.binding.enrichment x
run sbom-listener listener -n 1 HGETALL unacked
run sbom-listener listener PUBLISH celery-task-meta-x forged
run sbom-listener listener EVAL "return redis.call('GRAPH.QUERY','$G','RETURN 1')" 0
run sbom-listener listener ACL LIST
run sbom-listener listener SORT $G BY nosort GET '*'
run sbom-listener listener -n 1 SORT ingest BY nosort GET $G
run sbom-listener listener -n 1 SORT ingest BY 'x_*' GET '#'
run sbom-listener listener GEORADIUS $G 0 0 1 km
run sbom-listener listener GEORADIUSBYMEMBER $G m 1 km STORE ingest
run sbom-listener listener XREAD STREAMS $G 0
run sbom-listener listener -n 1 XREAD STREAMS not-celery 0
run sbom-listener listener XREADGROUP GROUP g c STREAMS $G '>'
run sbom-listener listener MODULE LIST
echo "### sbom-beat: refused graph"
run sbom-beat beat GRAPH.RO_QUERY $G "RETURN 1"
run sbom-beat beat -n 1 LPUSH ingest x
run sbom-beat beat FLUSHALL
echo "### sbom-api: allowed graph, refused admin"
run sbom-api api GRAPH.RO_QUERY $G "MATCH (v:Version) RETURN count(v)"
run sbom-api api GRAPH.DELETE $G
run sbom-api api FLUSHALL
run sbom-api api CONFIG GET '*'
run sbom-api api KEYS '*'
run sbom-api api -n 1 SORT ingest BY nosort GET '*'
run sbom-api api XREAD STREAMS 'telemetry{acl-graph}' 0
run sbom-enrichment worker -n 1 SORT unacked_index BY nosort GET $G
run sbom-enrichment worker GEORADIUS $G 0 0 1 km
run sbom-enrichment worker XREAD STREAMS not-celery 0
run sbom-api api -n 2 SET celery-task-meta-x forged
run sbom-api api -n 1 LPUSH enrichment x
echo "### sbom-ingest / sbom-enrichment: allowed graph, refused admin"
run sbom-ingest ingest GRAPH.QUERY $G "MATCH (v:Version) RETURN count(v)"
run sbom-enrichment worker GRAPH.RO_QUERY $G "MATCH (v:Version) RETURN count(v)"
run sbom-ingest ingest GRAPH.DELETE $G
run sbom-enrichment worker FLUSHALL
run sbom-enrichment worker CONFIG SET requirepass x
run sbom-enrichment worker KEYS '*'
echo "### selectors: graph commands only on the graph key, broker commands only on broker keys"
run sbom-enrichment worker DEL $G
run sbom-ingest ingest SET $G x
run sbom-api api DEL $G
run sbom-enrichment worker EXPIRE $G 1
run sbom-enrichment worker EVAL "return redis.call('DEL','$G')" 0
run sbom-api api GRAPH.QUERY ingest-g "CREATE ()"
run sbom-api api -n 1 GRAPH.QUERY ingest "CREATE ()"
run sbom-enrichment worker GRAPH.QUERY unacked_x "CREATE ()"
run sbom-ingest ingest GRAPH.QUERY celery-task-meta-x "CREATE ()"
echo "### sbom-enrichment: upstream refresh lock (docs/design/dependency-freshness-upstream.md §4.3)"
LOCK=enrichment:upstream_latest:lock
REL="if redis.call('get',KEYS[1])==ARGV[1] then return redis.call('del',KEYS[1]) end return 0"
run sbom-enrichment worker -n 1 SET $LOCK acl-run NX EX 300      # OK
run sbom-enrichment worker -n 1 SET $LOCK other-run NX EX 300    # (nil): held
run sbom-enrichment worker -n 1 GET $LOCK                         # acl-run
run sbom-enrichment worker -n 1 EVAL "$REL" 1 $LOCK other-run     # 0: not ours, kept
run sbom-enrichment worker -n 1 EVAL "$REL" 1 $LOCK acl-run       # 1: released
run sbom-enrichment worker -n 1 GET $LOCK                         # (nil)
echo "### sbom-enrichment: freshness-rows lock (docs/design/dependency-freshness-upstream.md §15)"
LOCK=enrichment:freshness_rows:lock
run sbom-enrichment worker -n 1 SET $LOCK acl-run NX EX 900      # OK
run sbom-enrichment worker -n 1 SET $LOCK other-run NX EX 900    # (nil): held
run sbom-enrichment worker -n 1 EVAL "$REL" 1 $LOCK other-run     # 0: not ours, kept
run sbom-enrichment worker -n 1 EVAL "$REL" 1 $LOCK acl-run       # 1: released
run sbom-enrichment worker -n 1 GET $LOCK                         # (nil)
echo "### exact queue keys: <queue> and its priority lists only"
run sbom-listener listener -n 1 LPUSH ingest-other x
run sbom-api api -n 1 LPUSH ingestion x
run sbom-beat beat -n 1 LPUSH enrichment-other x
echo "### sbom-init: graph only"
run sbom-init init GRAPH.RO_QUERY $G "MATCH (v:Version) RETURN count(v)"
run sbom-init init -n 1 LPUSH ingest x
echo "### probe: PING only"
run probe probe PING
run probe probe INFO
run probe probe GRAPH.RO_QUERY $G "RETURN 1"
echo "### default user / no credentials"
printf '%-15s %-58s -> ' "(no auth)" "GRAPH.RO_QUERY $G RETURN 1"; docker exec $C redis-cli GRAPH.RO_QUERY $G "RETURN 1" 2>&1 | head -1
printf '%-15s %-58s -> ' "(no auth)" "PING"; docker exec $C redis-cli PING 2>&1 | head -1
printf '%-15s %-58s -> ' "default" "AUTH default <listener pw>"; docker exec $C redis-cli AUTH default "$(pw listener)" 2>&1 | head -1
printf '%-15s %-58s -> ' "sbom-listener" "AUTH with api password"; docker exec $C redis-cli AUTH sbom-listener "$(pw api)" 2>&1 | head -1
echo "### admin (operators, kubectl exec)"
run admin admin GRAPH.RO_QUERY $G "MATCH (v:Version) RETURN count(v)"
run admin admin LASTSAVE
