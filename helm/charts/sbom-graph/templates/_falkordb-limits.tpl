{{/*
FalkorDB per-query limits (docs/design/falkordb-query-limits.md, threat model D4).

The chart replaces the image's entrypoint, so the image's FALKORDB_ARGS
(RESULTSET_SIZE 10000, TIMEOUT 1000, MAX_QUEUED_QUERIES 25) never apply in a
Helm deployment.  These helpers pass the limits explicitly and give the same
row cap to every graph client as FALKORDB_RESULTSET_CAP, so the code's
backstop (ResultCapReached) and the server agree.
*/}}

{{/*
One validated integer module value.  Input: (list "<values path>" <value>).
safeWord first (the value goes through a shell), then digits only.
*/}}
{{- define "sbom-graph.falkordb.limitInt" -}}
{{- $v := include "sbom-graph.falkordb.safeWord" . -}}
{{- if not (regexMatch "^[0-9]+$" $v) -}}
{{- fail (printf "%s %q must be a non-negative integer" (index . 0) $v) -}}
{{- end -}}
{{- $v -}}
{{- end }}

{{/*
The row cap, validated.  The code pages reads at 5,000 rows and raises when a
result reaches the cap, so the cap must be above the page size.
*/}}
{{- define "sbom-graph.falkordb.resultsetCap" -}}
{{- $mod := (.Values.falkordb.server | default dict).module | default dict -}}
{{- $v := include "sbom-graph.falkordb.limitInt" (list "falkordb.server.module.resultsetSize" (required "falkordb.server.module.resultsetSize is required" $mod.resultsetSize)) -}}
{{- if le (atoi $v) 5000 -}}
{{- fail (printf "falkordb.server.module.resultsetSize %s must be above 5000 (the code pages at 5,000 rows)" $v) -}}
{{- end -}}
{{- $v -}}
{{- end }}

{{/*
The module arguments that follow "--loadmodule .../falkordb.so", with a
leading space.  Checks the combinations FalkorDB v4.24.1 refuses or that break
the clients (measured; see the design doc):
  - timeoutMax >= 60000: Persistence.run_query passes timeout=60000, and a
    per-query timeout above TIMEOUT_MAX is rejected;
  - timeoutDefault <= timeoutMax: otherwise the module fails to load;
  - 0 < timeoutDefault < 60000: below the clients' 60 s socket timeout, so the
    server ends a runaway query before the client abandons it.
queryMemCapacity is passed only when non-zero: v4.24.1 does not enforce a
load-time value.
*/}}
{{- define "sbom-graph.falkordb.queryLimitArgs" -}}
{{- $mod := (.Values.falkordb.server | default dict).module | default dict -}}
{{- $cap := include "sbom-graph.falkordb.resultsetCap" . -}}
{{- $tDef := include "sbom-graph.falkordb.limitInt" (list "falkordb.server.module.timeoutDefault" (required "falkordb.server.module.timeoutDefault is required" $mod.timeoutDefault)) -}}
{{- $tMax := include "sbom-graph.falkordb.limitInt" (list "falkordb.server.module.timeoutMax" (required "falkordb.server.module.timeoutMax is required" $mod.timeoutMax)) -}}
{{- $queue := include "sbom-graph.falkordb.limitInt" (list "falkordb.server.module.maxQueuedQueries" (required "falkordb.server.module.maxQueuedQueries is required" $mod.maxQueuedQueries)) -}}
{{- $mem := include "sbom-graph.falkordb.limitInt" (list "falkordb.server.module.queryMemCapacity" ($mod.queryMemCapacity | default "0")) -}}
{{- if lt (atoi $tMax) 60000 -}}
{{- fail (printf "falkordb.server.module.timeoutMax %s must be at least 60000 (Persistence.run_query passes timeout=60000)" $tMax) -}}
{{- end -}}
{{- if or (eq (atoi $tDef) 0) (ge (atoi $tDef) 60000) -}}
{{- fail (printf "falkordb.server.module.timeoutDefault %s must be between 1 and 59999 ms (below the clients' 60 s socket timeout)" $tDef) -}}
{{- end -}}
{{- if gt (atoi $tDef) (atoi $tMax) -}}
{{- fail (printf "falkordb.server.module.timeoutDefault %s must not exceed timeoutMax %s (FalkorDB refuses to load)" $tDef $tMax) -}}
{{- end -}}
{{- if eq (atoi $queue) 0 -}}
{{- fail "falkordb.server.module.maxQueuedQueries must be at least 1" -}}
{{- end -}}
{{- printf " RESULTSET_SIZE %s TIMEOUT_DEFAULT %s TIMEOUT_MAX %s MAX_QUEUED_QUERIES %s" $cap $tDef $tMax $queue -}}
{{- if ne (atoi $mem) 0 }} QUERY_MEM_CAPACITY {{ $mem }}{{ end -}}
{{- end }}

{{/*
Env for every graph client: the same row cap the server applies.
*/}}
{{- define "sbom-graph.falkordb.resultsetCapEnv" -}}
- name: FALKORDB_RESULTSET_CAP
  value: {{ include "sbom-graph.falkordb.resultsetCap" . | quote }}
{{- end }}
