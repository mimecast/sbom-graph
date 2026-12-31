{{/*
Per-component FalkorDB (Redis) ACL users.

Design: docs/design/e4-s2-falkordb-acl-users.md (threat model S2, E4, T11,
I4, kill chain KC3).

With the bundled FalkorDB (falkordb.enabled) and falkordb.acl.enabled, every
component authenticates as its own Redis ACL user, the "default" user is
turned off, and each user may run only the commands, keys and Pub/Sub
channels it was observed to need (Celery 5.7 / kombu 5.7 / falkordb-py
1.8, captured with MONITOR and then proved with ACL LOG empty).  Redis ACLs
cannot restrict by database number and cannot negate a key pattern, so
every rule is an allow-list.

redis-server is given only the SHA-256 of each password ("#<hash>"), never
the plaintext (finding I4).  Each client pod is given only its own user's
password.

With an external FalkorDB (falkordb.enabled=false) or acl.enabled=false,
every component falls back to the shared "password" key and the default
user, as before.
*/}}

{{/*
"true" when per-component ACL users are in use.
*/}}
{{- define "sbom-graph.falkordb.aclEnabled" -}}
{{- $acl := .Values.falkordb.acl | default dict -}}
{{- if and .Values.falkordb.enabled (ne (toString $acl.enabled) "false") }}true{{- end }}
{{- end }}

{{/*
Component key -> Redis ACL username.  The key is also the Secret key prefix:
<key>-password and <key>-password-sha256.
  admin   operators only (kubectl exec for backups); mounted in no client pod
  probe   FalkorDB liveness/readiness probes: PING only
*/}}
{{- define "sbom-graph.falkordb.aclUsernames" -}}
api: sbom-api
worker: sbom-enrichment
ingest: sbom-ingest
beat: sbom-beat
listener: sbom-listener
init: sbom-init
probe: probe
admin: admin
{{- end }}

{{/*
Username for one component.  Usage:
  include "sbom-graph.falkordb.aclUsername" (dict "ctx" . "component" "api")
*/}}
{{- define "sbom-graph.falkordb.aclUsername" -}}
{{- $names := include "sbom-graph.falkordb.aclUsernames" .ctx | fromYaml -}}
{{- $name := index $names .component -}}
{{- if not $name }}{{ fail (printf "unknown FalkorDB ACL component %q" .component) }}{{ end -}}
{{- $name -}}
{{- end }}

{{/*
Values that reach the FalkorDB start script ("sh -c", single-quoted ACL
words) are checked here, so a value can neither widen an ACL pattern
(glob characters) nor break out of the quoting (shell injection).
*/}}
{{- /* The ingest queue name.  The API, the release listener and ingest_app
       all hard-code "ingest", so any other value would leave the ingest
       worker listening on a queue nobody writes; it is refused rather than
       half-supported.  A fixed literal also cannot widen an ACL pattern. */ -}}
{{- define "sbom-graph.falkordb.ingestQueue" -}}
{{- $q := .Values.enrichment.ingest.queueName | default "ingest" | toString -}}
{{- if ne $q "ingest" -}}
{{- fail (printf "enrichment.ingest.queueName %q is not supported: the API, the release listener and the ingest worker all use the queue \"ingest\"" $q) -}}
{{- end -}}
{{- $q -}}
{{- end }}

{{- define "sbom-graph.falkordb.brokerDb" -}}
{{- $db := .Values.enrichment.celeryBrokerDb | default "1" | toString -}}
{{- if not (regexMatch "^(0|[1-9][0-9]?)$" $db) -}}
{{- fail (printf "enrichment.celeryBrokerDb %q must be a database number, 0 to 99" $db) -}}
{{- end -}}
{{- $db -}}
{{- end }}

{{/*
The graph key pattern.  The graph lives in a Redis key named after the
graph, so the graph name is checked here: no glob characters (they would
widen the pattern), and no overlap with the Celery/kombu key patterns below
(which would hand broker-only users the graph key).
*/}}
{{- define "sbom-graph.falkordb.graphKey" -}}
{{- $g := .Values.graphName | toString -}}
{{- if not (regexMatch "^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$" $g) -}}
{{- fail (printf "graphName %q must match ^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$ (it becomes a Redis ACL key pattern)" $g) -}}
{{- end -}}
{{- $q := include "sbom-graph.falkordb.ingestQueue" . -}}
{{- range $prefix := list $q "enrichment" "unacked" "celery" "_kombu" -}}
{{- if hasPrefix $prefix $g -}}
{{- fail (printf "graphName %q must not start with %q: that prefix is a Celery broker key pattern in the FalkorDB ACLs" $g $prefix) -}}
{{- end -}}
{{- end -}}
{{- $g -}}
{{- end }}

{{/*
A queue's list keys: the queue itself and kombu's priority lists, which are
<queue>\x06\x16<n>.  The bracket class keeps "<queue>-other" out.  The
"-" must come first in it: Redis globs read ".-]" as a range.
*/}}
{{- define "sbom-graph.falkordb.queueKeys" -}}
{{- printf "~%s ~%s[^-A-Za-z0-9_.]*" . . -}}
{{- end }}

{{/*
ACL rules for one component, as a list of shell-safe single-quoted words
(the falkordb container passes them to redis-server via "sh -c").
Every rule starts from nothing: resetkeys resetchannels -@all.

Users with both graph and broker rights use a Redis 7 selector: the root
permissions allow only the graph commands on the graph key, and the
"( ... )" selector allows only the broker commands on the broker keys.  A
command runs only if one of them allows the command with all its keys, so
DEL or SET on the graph key, and GRAPH.QUERY on a broker key, are refused.

Key and channel names the rules allow (Celery 5.7 / kombu 5.7, verified):
  <q>, <q>\x06\x16<n>                 queue lists (priority variants)
  _kombu.binding.<x>, _kombu.binding_permanent.<x>, _kombu.binding_deadlines
  unacked, unacked_index, unacked_mutex   ack emulation (shared by both pools)
  celeryev.<uuid>, <host>.celery.pidbox, <uuid>.reply.celery.pidbox
  celery-task-meta-<id>                 result keys and result channels
  /<db>.celeryev/<event>, /<db>.celery.pidbox   fanout channels
PSUBSCRIBE is checked literally, not as a glob: the worker's
PSUBSCRIBE /<db>.celeryev/worker.* needs that exact pattern in its rules.
CLIENT SETINFO is redis-py's connect-time library tag; denying it only
fills the ACL log.
*/}}
{{- define "sbom-graph.falkordb.aclRules" -}}
{{- $ctx := .ctx -}}
{{- $g := include "sbom-graph.falkordb.graphKey" $ctx -}}
{{- $q := include "sbom-graph.falkordb.ingestQueue" $ctx -}}
{{- /* kombu prefixes fanout channels with the broker DB number. */ -}}
{{- $db := include "sbom-graph.falkordb.brokerDb" $ctx -}}
{{- $ingestKeys := splitList " " (include "sbom-graph.falkordb.queueKeys" $q) -}}
{{- $enrichmentKeys := splitList " " (include "sbom-graph.falkordb.queueKeys" "enrichment") -}}
{{- $base := list "resetkeys" "resetchannels" "-@all" -}}
{{- /* Keyless commands every client sends on connect. */ -}}
{{- $connect := list "+ping" "+client|setinfo" -}}
{{- /* falkordb-py's constructor runs INFO server (sentinel/cluster check). */ -}}
{{- $graph := list "+info" "+graph.query" "+graph.ro_query" (printf "~%s" $g) -}}
{{- /* Producer: enqueue on one queue and wait on its result channel. */ -}}
{{- $producerCmds := list "+select" "+multi" "+exec" "+discard" "+llen" "+lpush" "+sadd" "+subscribe" "+unsubscribe" "&celery-task-meta-*" -}}
{{- $produceIngest := concat $ingestKeys (list (printf "~_kombu.binding.%s" $q) (printf "~_kombu.binding_permanent.%s" $q)) -}}
{{- $produceEnrichment := concat $enrichmentKeys (list "~_kombu.binding.enrichment" "~_kombu.binding_permanent.enrichment") -}}
{{- /* Consumer: both pools share kombu's unacked hash, and restoring an
       unacked message pushes it back onto its own queue, so each worker
       needs both queues. */ -}}
{{- $workerCmds := list "+select" "+time" "+multi" "+exec" "+discard" "+watch" "+unwatch" "+brpop" "+lpush" "+rpush" "+llen" "+sadd" "+srem" "+smembers" "+exists" "+zadd" "+zrem" "+zrange" "+zrangebyscore" "+hset" "+hget" "+hdel" "+get" "+set" "+setex" "+del" "+publish" "+subscribe" "+unsubscribe" "+psubscribe" "+punsubscribe" "+evalsha" "+eval" "+script|load" "+script|exists" -}}
{{- $workerKeys := concat $ingestKeys $enrichmentKeys (list "~_kombu.*" "~unacked*" "~celeryev.*" "~*.celery.pidbox*" "~celery-task-meta-*" (printf "&/%s.celeryev/*" $db) (printf "&/%s.celeryev/worker.*" $db) (printf "&/%s.celery.pidbox" $db) "&celery-task-meta-*") -}}
{{- $rules := list -}}
{{- if eq .component "api" -}}
{{- /* Graph read/write; enqueue ingest jobs and read job status (GET only). */ -}}
{{- $broker := concat $producerCmds $produceIngest (list "+get" "%R~celery-task-meta-*") -}}
{{- $rules = concat $base $connect $graph (list (printf "(%s)" (join " " $broker))) -}}
{{- else if or (eq .component "worker") (eq .component "ingest") -}}
{{- $broker := concat $workerCmds $workerKeys -}}
{{- $rules = concat $base $connect $graph (list (printf "(%s)" (join " " $broker))) -}}
{{- else if eq .component "beat" -}}
{{- /* Broker only: beat publishes scheduled tasks to the enrichment queue
       and never touches the graph. */ -}}
{{- $rules = concat $base $connect $producerCmds $produceEnrichment -}}
{{- else if eq .component "listener" -}}
{{- /* Broker only, ingest queue only (E4, KC3): no graph key, no GET of
       results, no PUBLISH, no KEYS, SCAN, FLUSHALL, FLUSHDB, CONFIG or
       GRAPH commands. */ -}}
{{- $rules = concat $base $connect $producerCmds $produceIngest -}}
{{- else if eq .component "init" -}}
{{- $rules = concat $base $connect $graph -}}
{{- else if eq .component "probe" -}}
{{- $rules = concat $base (list "+ping") -}}
{{- else if eq .component "admin" -}}
{{- $rules = list "~*" "&*" "+@all" -}}
{{- else -}}
{{- fail (printf "unknown FalkorDB ACL component %q" .component) -}}
{{- end -}}
{{- range $i, $r := $rules }}{{ if $i }} {{ end }}'{{ $r }}'{{ end -}}
{{- end }}

{{/*
Components that get an ACL user, in the order the server declares them.
*/}}
{{- define "sbom-graph.falkordb.aclComponents" -}}
api worker ingest beat listener init probe admin
{{- end }}

{{/*
Environment variable holding a component's password hash in the falkordb
container, e.g. FALKORDB_ACL_API_SHA256.
*/}}
{{- define "sbom-graph.falkordb.aclHashEnv" -}}
{{- printf "FALKORDB_ACL_%s_SHA256" (upper .) -}}
{{- end }}

{{/*
Secret key holding a component's password: "<component>-password" with ACL
users, the shared "password" without.  Usage as for aclUsername.
*/}}
{{- define "sbom-graph.falkordb.passwordKey" -}}
{{- if include "sbom-graph.falkordb.aclEnabled" .ctx -}}
{{- $_ := include "sbom-graph.falkordb.aclUsername" . -}}
{{- printf "%s-password" .component -}}
{{- else -}}
password
{{- end -}}
{{- end }}

{{/*
FALKORDB_USERNAME / FALKORDB_PASSWORD for a client container.  Usage:
  include "sbom-graph.falkordb.credentialsEnv" (dict "ctx" . "component" "api")
With ACLs off this is the shared default-user password, as before.
*/}}
{{- define "sbom-graph.falkordb.credentialsEnv" -}}
{{- $ctx := .ctx -}}
{{- if include "sbom-graph.falkordb.aclEnabled" $ctx }}
- name: FALKORDB_USERNAME
  value: {{ include "sbom-graph.falkordb.aclUsername" . | quote }}
{{- end }}
- name: FALKORDB_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "sbom-graph.falkordb.secretName" $ctx }}
      key: {{ include "sbom-graph.falkordb.passwordKey" . }}
{{- end }}

{{/*
The FalkorDB credentials for this render, as JSON {secret key: plaintext}.

Computed once per render and memoised in .Values, so the Secret and the
checksum/falkordb-credentials pod annotation see the same values even when
passwords are generated (randAlphaNum differs on every call).  Each value is
re-used from the cluster's Secret by lookup when it exists; otherwise it is
generated.  With falkordb.existingSecret this is that Secret's current data
(lookup), or {} when it cannot be read (helm template, GitOps).
*/}}
{{- define "sbom-graph.falkordb.credentials" -}}
{{- if not (hasKey .Values "__falkordbCredentials") -}}
{{- $creds := dict -}}
{{- if .Values.falkordb.existingSecret -}}
  {{- $s := lookup "v1" "Secret" .Release.Namespace .Values.falkordb.existingSecret -}}
  {{- if and $s $s.data -}}
    {{- range $k, $v := $s.data }}{{ $_ := set $creds $k ($v | b64dec) }}{{ end -}}
  {{- end -}}
{{- else -}}
  {{- $existing := lookup "v1" "Secret" .Release.Namespace (include "sbom-graph.falkordb.secretName" .) -}}
  {{- $data := dict -}}
  {{- if and $existing $existing.data }}{{ $data = $existing.data }}{{ end -}}
  {{- $keys := list -}}
  {{- if include "sbom-graph.falkordb.aclEnabled" . -}}
    {{- range $c := splitList " " (include "sbom-graph.falkordb.aclComponents" .) }}{{ $keys = append $keys (printf "%s-password" $c) }}{{ end -}}
  {{- else -}}
    {{- $keys = list "password" -}}
  {{- end -}}
  {{- if and .Values.falkordb.enabled (include "sbom-graph.tls.certManager" .) -}}
    {{- $keys = append $keys "reloader-password" -}}
  {{- end -}}
  {{- range $k := $keys -}}
    {{- if and (eq $k "password") $.Values.falkordb.password -}}
      {{- $_ := set $creds $k (toString $.Values.falkordb.password) -}}
    {{- else if index $data $k -}}
      {{- $_ := set $creds $k (index $data $k | b64dec) -}}
    {{- else -}}
      {{- $_ := set $creds $k (randAlphaNum 32) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $_ := set .Values "__falkordbCredentials" $creds -}}
{{- end -}}
{{- toJson (get .Values "__falkordbCredentials") -}}
{{- end }}

{{/*
Pod annotation value that changes whenever the FalkorDB credentials change,
so FalkorDB and every client roll together instead of some pods keeping a
stale password (and a later restart locking them out).  A SHA-256 over the
credentials; it reveals nothing usable about them.
*/}}
{{- define "sbom-graph.falkordb.credentialsChecksum" -}}
{{- include "sbom-graph.falkordb.credentials" . | sha256sum -}}
{{- end }}

{{/*
falkordb.server values interpolated into the FalkorDB start script
("sh -c", then redis-server's argv).  The check must stop both shell
injection and *argument* injection: a space or a leading "-" in an unquoted
value adds redis-server options (for example
"3gb --user evil on nopass allcommands" would create a passwordless
superuser).  So:
  safeWord   one unquoted word: ^[A-Za-z0-9._]+$, so no space, no "-" at all
  safeWords  a value the template puts inside double quotes (save, client
             output buffer limits): ^[0-9a-z ]*$, so no quote, "$", "`" or "\"
Usage:
  include "sbom-graph.falkordb.safeWord" (list "falkordb.server.maxmemory" $value)
*/}}
{{- define "sbom-graph.falkordb.safeWord" -}}
{{- $v := index . 1 | toString -}}
{{- if not (regexMatch "^[A-Za-z0-9._]+$" $v) -}}
{{- fail (printf "%s %q must be one word of letters, digits, . and _ (it is passed to redis-server through a shell)" (index . 0) $v) -}}
{{- end -}}
{{- $v -}}
{{- end }}

{{- define "sbom-graph.falkordb.safeWords" -}}
{{- $v := index . 1 | toString -}}
{{- if not (regexMatch "^[0-9a-z ]*$" $v) -}}
{{- fail (printf "%s %q may contain only digits, lower-case letters and spaces (it is passed to redis-server through a shell)" (index . 0) $v) -}}
{{- end -}}
{{- $v -}}
{{- end }}
