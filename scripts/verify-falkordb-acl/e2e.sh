#!/bin/bash
# End-to-end: every component's real client code against the chart-rendered ACLs.
set -u
OUT=$1; PORT=$2; C=$3
R=$REPO
PY_API=$R/sbom-graph-api/.venv-ci/bin/python
PY_L=$R/sonatype-lifecycle-release-listener/.venv-ci/bin/python
CEL=$R/sbom-graph-enrichment/.venv-ci/bin/celery
export FALKORDB_HOST=127.0.0.1 FALKORDB_PORT=$PORT FALKORDB_GRAPH_NAME=acl-graph
# Block any outbound enrichment HTTP calls; this test is about Redis ACLs only.
export HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 ENRICHMENT_SOURCES='[]'
c() { $PY_API -I creds.py $OUT $1; }
echo "== (a) listener enqueues as sbom-listener"
L_JOB=$( (eval "$(c listener)"; $PY_L -I send_listener.py sbom.json) 2>&1 | grep enqueued | awk '{print $2}'); echo "listener job: $L_JOB"
echo "== API enqueues as sbom-api"
A_JOB=$( (eval "$(c api)"; $PY_API -I api_flow.py send sbom.json) 2>/dev/null | tail -1); echo "api job: $A_JOB"
echo "== ingest worker consumes as sbom-ingest"
(eval "$(c ingest)"; $CEL -A sbom_graph_enrichment.ingest_app worker --loglevel=info --concurrency=1 -Q ingest --prefetch-multiplier=1 > ingest-worker.log 2>&1 & echo $! > ingest.pid)
sleep 15; kill -TERM $(cat ingest.pid); sleep 4
grep -E "succeeded|ERROR|NOPERM|Error" ingest-worker.log | cut -c1-260
echo "== API reads job status as sbom-api"
(eval "$(c api)"; $PY_API -I api_flow.py status $L_JOB; $PY_API -I api_flow.py status $A_JOB) 2>/dev/null
echo "== (c) API graph read as sbom-api"
(eval "$(c api)"; $PY_API -I graph_query.py "MATCH (v:Version) RETURN count(v)") 2>&1 | tail -1
echo "== beat publishes as sbom-beat"
mkdir -p beat-run; (eval "$(c beat)"; cd beat-run; ENRICHMENT_INTERVAL=2 TRUST_SCORE_INTERVAL=2 CENTRALITY_REFRESH_INTERVAL=2 $CEL -A sbom_graph_enrichment.celery_app beat --loglevel=info --schedule=$PWD/sched-$PORT > ../beat-run.log 2>&1 & echo $! > ../beat.pid)
sleep 8; kill $(cat beat.pid); sleep 1
grep -cE "Sending due task" beat-run.log | sed 's/^/beat sent tasks: /'; grep -iE "error|noperm" beat-run.log | head -3
echo "== enrichment worker consumes as sbom-enrichment"
(eval "$(c worker)"; $CEL -A sbom_graph_enrichment.celery_app worker --loglevel=info --concurrency=1 -Q enrichment > enrich-worker.log 2>&1 & echo $! > enrich.pid)
sleep 15; kill -TERM $(cat enrich.pid); sleep 4
grep -E "succeeded" enrich-worker.log | sed -E 's/\[[0-9a-f-]{36}\]//' | cut -c1-200 | sort | uniq -c | head; grep -E "NOPERM|ERROR" enrich-worker.log | cut -c1-260 | head -5
echo "== init-data script as sbom-init"
(eval "$(c init)"; $PY_API -I $R/sbom-graph-api/scripts/populate_acme_corp.py) 2>&1 | grep -E "created successfully|FATAL|NOPERM" | head -3
echo "== forged ingest-queue messages from sbom-listener (must all be refused, graph unchanged)"
# Every node's labels and properties, and every edge, hashed: any trust-score
# rewrite or new node changes it.
snap() { (eval "$(c api)"; $PY_API -I graph_query.py "MATCH (n) WITH n ORDER BY id(n) RETURN count(n), collect([labels(n), properties(n)])"; $PY_API -I graph_query.py "MATCH ()-[r]->() WITH r ORDER BY id(r) RETURN count(r), collect([type(r), properties(r)])") 2>&1 | shasum -a 256 | cut -c1-16; }
# Queue depths as admin, inside the FalkorDB container (REDISCLI_AUTH there is admin's).
qlen() { docker exec $C redis-cli --no-auth-warning --user admin -n 1 eval "return {redis.call('llen','ingest'), redis.call('llen','enrichment'), redis.call('hlen','unacked')}" 0 | tr '\n' ' '; }
BEFORE=$(snap); echo "graph before: $BEFORE"; echo "ingest, enrichment, unacked before: $(qlen)"
(eval "$(c listener)"; $PY_L -I forge.py sbom.json "$L_JOB") > forged.out 2>&1; grep -E "^(forged|genuine):" forged.out
(eval "$(c ingest)"; $CEL -A sbom_graph_enrichment.ingest_app worker --loglevel=info --concurrency=1 -Q ingest --prefetch-multiplier=1 > forged-worker.log 2>&1 & echo $! > forged.pid)
sleep 20
kill -0 $(cat forged.pid) 2>/dev/null && echo "ingest worker still running after the forgeries: YES" || echo "ingest worker still running after the forgeries: NO"
echo "ingest, enrichment, unacked after:  $(qlen)  (0 0 0 = refused messages were removed and nothing was dispatched)"
AFTER=$(snap); echo "graph after:  $AFTER"; [ "$BEFORE" = "$AFTER" ] && echo "graph unchanged: YES" || echo "graph unchanged: NO"
# Results live in DB 2.  No forged id may have a result; the existing job's
# result must still be its own SUCCESS; no group or chord state may exist.
R2() { docker exec $C redis-cli --no-auth-warning --user admin -n 2 "$@"; }
status() { R2 GET "celery-task-meta-$1" | "$PY_API" -c 'import json,sys;d=sys.stdin.read().strip();print(json.loads(d)["status"] if d else "(none)")'; }
for id in $(grep "^forged:" forged.out | awk '{print $NF}'); do
  [ "$id" = "$L_JOB" ] && continue
  printf 'result stored for forged id %-40s -> %s\n' "$id" "$(R2 EXISTS "celery-task-meta-$id")"
done
echo "existing job $L_JOB state -> $(status "$L_JOB") (was SUCCESS)"
echo "group/chord keys for g-evil -> $(R2 --scan --pattern 'celery-taskset-meta-g-evil*' | wc -l | tr -d ' ')"
G_ID=$( (eval "$(c listener)"; $PY_L -I send_listener.py sbom.json) 2>&1 | grep enqueued | awk '{print $2}')
sleep 8
echo "genuine ingest sent after the forgeries $G_ID -> $(status "$G_ID")"
kill -TERM $(cat forged.pid); sleep 4
grep -E "Refused ingest-queue message|succeeded|NOPERM|CRITICAL|Unrecoverable" forged-worker.log | sed -E 's/^\[[^]]*\] //' | cut -c1-170
