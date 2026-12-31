{{/*
Expand the name of the chart.
*/}}
{{- define "sbom-graph.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Fully qualified app name, truncated to 63 characters (DNS label limit).
If the release name already contains the chart name, avoid duplication.
*/}}
{{- define "sbom-graph.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Chart name and version for the chart label.
*/}}
{{- define "sbom-graph.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels applied to every resource.
*/}}
{{- define "sbom-graph.labels" -}}
helm.sh/chart: {{ include "sbom-graph.chart" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
{{- end }}

{{/* ---- FalkorDB helpers ---- */}}

{{- define "sbom-graph.falkordb.fullname" -}}
{{- printf "%s-falkordb" (include "sbom-graph.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Fully-qualified in-cluster DNS name for the FalkorDB Service (avoids resolver/search
issues where the short service name fails inside init containers or some CNIs).
Must match a SAN on the generated TLS cert when using chart-managed certs.
*/}}
{{- define "sbom-graph.falkordb.clusterHostname" -}}
{{- printf "%s.%s.svc.cluster.local" (include "sbom-graph.falkordb.fullname" .) .Release.Namespace }}
{{- end }}

{{/*
Host used for FalkorDB TCP/TLS client connections (init wait, API, enrichment, etc.).
- Explicit .Values.falkordb.connectHost wins when non-empty.
- If preferClusterIP is true and connectHost is empty, uses kubectl lookup of the
  FalkorDB Service ClusterIP (falls back to clusterHostname if lookup is empty).
  Enables Minikube / clusters where pods cannot resolve *.svc.cluster.local.
  TLS still uses --sni clusterHostname in wait-for-falkordb.
*/}}
{{- define "sbom-graph.falkordb.connectHost" -}}
{{- $h := .Values.falkordb.connectHost | default "" | trim -}}
{{- if $h -}}
{{- $h -}}
{{- else if (.Values.falkordb.preferClusterIP | default false) -}}
{{- $svcName := include "sbom-graph.falkordb.fullname" . -}}
{{- $svc := lookup "v1" "Service" .Release.Namespace $svcName -}}
{{- if and $svc $svc.spec.clusterIP (ne $svc.spec.clusterIP "None") -}}
{{- $svc.spec.clusterIP -}}
{{- else -}}
{{- include "sbom-graph.falkordb.clusterHostname" . -}}
{{- end -}}
{{- else -}}
{{- include "sbom-graph.falkordb.clusterHostname" . -}}
{{- end -}}
{{- end }}

{{- define "sbom-graph.falkordb.labels" -}}
{{ include "sbom-graph.labels" . }}
app.kubernetes.io/component: falkordb
{{- end }}

{{- define "sbom-graph.falkordb.selectorLabels" -}}
app.kubernetes.io/name: {{ include "sbom-graph.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: falkordb
{{- end }}

{{/* ---- SBOM Graph API helpers ---- */}}

{{- define "sbom-graph.sbomGraphApi.fullname" -}}
{{- printf "%s-sbom-graph-api" (include "sbom-graph.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Traefik ServersTransport reference for HTTPS backend (namespace-name@kubernetescrd).
*/}}
{{- define "sbom-graph.ingress.serversTransportRef" -}}
{{- printf "%s-%s@kubernetescrd" .Release.Namespace (include "sbom-graph.sbomGraphApi.fullname" .) -}}
{{- end }}

{{- define "sbom-graph.sbomGraphApi.labels" -}}
{{ include "sbom-graph.labels" . }}
app.kubernetes.io/component: sbom-graph-api
{{- end }}

{{- define "sbom-graph.sbomGraphApi.selectorLabels" -}}
app.kubernetes.io/name: {{ include "sbom-graph.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: sbom-graph-api
{{- end }}

{{/* ---- Release Listener helpers ---- */}}

{{- define "sbom-graph.releaseListener.fullname" -}}
{{- printf "%s-sonatype-lifecycle-release-listener" (include "sbom-graph.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "sbom-graph.releaseListener.labels" -}}
{{ include "sbom-graph.labels" . }}
app.kubernetes.io/component: sonatype-lifecycle-release-listener
{{- end }}

{{- define "sbom-graph.releaseListener.selectorLabels" -}}
app.kubernetes.io/name: {{ include "sbom-graph.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: sonatype-lifecycle-release-listener
{{- end }}

{{/*
Comma-separated INTERNAL_PREFIXES (field:prefix,...) injected into sbom-graph-api,
sonatype-lifecycle-release-listener, and enrichment workloads. Configure once via
global.internalPrefixes only.
*/}}
{{- define "sbom-graph.internalPrefixesValue" -}}
{{- .Values.global.internalPrefixes | default "" | trim -}}
{{- end }}

{{/*
Name of the Secret holding the FalkorDB passwords: falkordb.existingSecret
when set (the chart then renders none), otherwise the chart's own.
*/}}
{{- define "sbom-graph.falkordb.secretName" -}}
{{- if .Values.falkordb.existingSecret }}
{{- .Values.falkordb.existingSecret }}
{{- else }}
{{- printf "%s-falkordb" (include "sbom-graph.fullname" .) }}
{{- end }}
{{- end }}

{{/*
Name of the Secret holding the TLS key/cert pair.
*/}}
{{- define "sbom-graph.tls.secretName" -}}
{{- printf "%s-tls" (include "sbom-graph.fullname" .) }}
{{- end }}

{{/*
Name of the Secret holding SBOM Graph API application secrets
(FLASK_SECRET_KEY, JWT_SECRET_KEY, TOKEN_DB_ENCRYPTION_KEY).
*/}}
{{- define "sbom-graph.sbomGraphApi.secretName" -}}
{{- printf "%s-sbom-graph-api" (include "sbom-graph.fullname" .) }}
{{- end }}

{{- define "sbom-graph.sbomGraphApi.serviceAccountName" -}}
{{- if .Values.sbomGraphApi.serviceAccount.name }}
{{- .Values.sbomGraphApi.serviceAccount.name }}
{{- else }}
{{- printf "%s-sbom-graph-api" (include "sbom-graph.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{- define "sbom-graph.sbomGraphApi.applicationSecretName" -}}
{{- if .Values.sbomGraphApi.secrets.kubernetesVolume.secretName }}
{{- .Values.sbomGraphApi.secrets.kubernetesVolume.secretName }}
{{- else }}
{{- include "sbom-graph.sbomGraphApi.secretName" . }}
{{- end }}
{{- end }}

{{- define "sbom-graph.sbomGraphApi.awsSecretProviderClassName" -}}
{{- default (printf "%s-sbom-graph-api-aws-secrets" (include "sbom-graph.fullname" .)) .Values.sbomGraphApi.secrets.awsSecretsManagerCsi.secretProviderClassName }}
{{- end }}

{{/*
Name of the Secret holding the webhook HMAC shared secret.
*/}}
{{- define "sbom-graph.webhookSecret.secretName" -}}
{{- printf "%s-webhook" (include "sbom-graph.fullname" .) }}
{{- end }}

{{/*
Name of the Secret holding Sonatype Lifecycle API credentials.
*/}}
{{- define "sbom-graph.sonatype.secretName" -}}
{{- default (printf "%s-sonatype" (include "sbom-graph.fullname" .)) .Values.releaseListener.sonatype.existingSecret }}
{{- end }}

{{/*
In-cluster DNS name for the release listener Service (cross-namespace webhooks).
*/}}
{{- define "sbom-graph.releaseListener.clusterHostname" -}}
{{- printf "%s.%s.svc.cluster.local" (include "sbom-graph.releaseListener.fullname" .) .Release.Namespace }}
{{- end }}

{{/*
Determine whether TLS certificates are user-provided (not self-signed).
Returns "true" when both key and cert values are non-empty.
*/}}
{{- define "sbom-graph.tls.isProvided" -}}
{{- if and .Values.falkordb.tls.key .Values.falkordb.tls.cert }}true{{- end }}
{{- end }}

{{/*
Determine whether self-signed certs are being used.
Returns "true" when TLS is enabled but no key/cert values are provided.
*/}}
{{- define "sbom-graph.tls.selfSigned" -}}
{{- if and .Values.falkordb.tls.enabled (not (include "sbom-graph.tls.isProvided" .)) (not (include "sbom-graph.tls.certManager" .)) }}true{{- end }}
{{- end }}

{{/*
"true" when cert-manager issues the FalkorDB certificates
(falkordb.tls.certManager.enabled).  Fails the render on a contradictory
configuration rather than silently preferring one source.
*/}}
{{- define "sbom-graph.tls.certManager" -}}
{{- $cm := .Values.falkordb.tls.certManager | default dict }}
{{- if and .Values.falkordb.tls.enabled $cm.enabled }}
{{- if include "sbom-graph.tls.isProvided" . }}
{{- fail "falkordb.tls.certManager.enabled cannot be combined with falkordb.tls.key/cert: choose one certificate source" }}
{{- end }}
{{- if not (.Capabilities.APIVersions.Has "cert-manager.io/v1") }}
{{- fail "falkordb.tls.certManager.enabled requires cert-manager (API cert-manager.io/v1) in the cluster; with `helm template`, pass --api-versions cert-manager.io/v1" }}
{{- end }}
{{- true }}
{{- end }}
{{- end }}

{{/*
Secret holding the client certificate when cert-manager issues it.
cert-manager writes one key pair per Secret, so the client pair lives in its
own Secret and is projected into pods as client.crt / client.key.
*/}}
{{- define "sbom-graph.tls.clientSecretName" -}}
{{- printf "%s-tls-client" (include "sbom-graph.fullname" .) }}
{{- end }}

{{/*
Secret holding the SBOM Graph API's HTTPS certificate when cert-manager
issues it (tls.crt, tls.key, ca.crt).  Projected into the API pod as
api.crt / api.key.
*/}}
{{- define "sbom-graph.tls.apiSecretName" -}}
{{- printf "%s-tls-api" (include "sbom-graph.fullname" .) }}
{{- end }}

{{/*
Secret Traefik reads the CA from to verify the API (key ca.crt).  The chart
CA-only Secret in the self-signed and user-provided modes, so Traefik is
never pointed at private keys; the API Certificate's Secret under
cert-manager, whose ca.crt the issuer keeps current.
*/}}
{{- define "sbom-graph.tls.caSecretName" -}}
{{- if include "sbom-graph.tls.certManager" . }}
{{- include "sbom-graph.tls.apiSecretName" . }}
{{- else }}
{{- printf "%s-tls-ca" (include "sbom-graph.fullname" .) }}
{{- end }}
{{- end }}

{{/*
DNS names the API's HTTPS certificate carries.  Traefik verifies against
the first in-namespace FQDN (sbom-graph.sbomGraphApi.serverName).
*/}}
{{- define "sbom-graph.sbomGraphApi.serverName" -}}
{{- printf "%s.%s.svc" (include "sbom-graph.sbomGraphApi.fullname" .) .Release.Namespace }}
{{- end }}
{{- define "sbom-graph.sbomGraphApi.dnsNames" -}}
{{- $short := include "sbom-graph.sbomGraphApi.fullname" . }}
{{- $svc := include "sbom-graph.sbomGraphApi.serverName" . }}
{{- list $short $svc (printf "%s.cluster.local" $svc) | toJson }}
{{- end }}

{{/*
"true" when the user-provided mode has a dedicated API certificate.
*/}}
{{- define "sbom-graph.tls.apiProvided" -}}
{{- if and .Values.falkordb.tls.apiKey .Values.falkordb.tls.apiCert }}true{{- end }}
{{- end }}

{{/*
Pod volume carrying FalkorDB TLS material at the same file names in every
mode, so containers need no mode-specific paths.
Parameters:
  ctx:  the Helm rendering context (.)
  name: volume name
  keys: file names to expose, from ca.crt, tls.crt, tls.key, client.crt,
        client.key, api.crt, api.key
Chart-generated or user-provided: one Secret holds every key.
cert-manager: ca.crt / tls.crt / tls.key come from the server Certificate's
Secret, client.* and api.* from the tls.crt / tls.key of the client and API
Certificates' Secrets.  A projected volume (not subPath) so renewals reach
running pods.
Only FalkorDB mounts tls.key: the API serves HTTPS with its own api.* pair,
so a compromised API cannot present FalkorDB's identity.
*/}}
{{- define "sbom-graph.tls.volume" -}}
{{- $ctx := .ctx }}
{{- $server := list }}
{{- $client := list }}
{{- $api := list }}
{{- range .keys }}
{{- if hasPrefix "client." . }}{{ $client = append $client . }}{{ else if hasPrefix "api." . }}{{ $api = append $api . }}{{ else }}{{ $server = append $server . }}{{ end }}
{{- end }}
- name: {{ .name }}
{{- if include "sbom-graph.tls.certManager" $ctx }}
  projected:
    sources:
      {{- if $server }}
      - secret:
          name: {{ include "sbom-graph.tls.secretName" $ctx }}
          items:
            {{- range $server }}
            - key: {{ . }}
              path: {{ . }}
            {{- end }}
      {{- end }}
      {{- if $client }}
      - secret:
          name: {{ include "sbom-graph.tls.clientSecretName" $ctx }}
          items:
            {{- range $client }}
            - key: {{ trimPrefix "client." . | printf "tls.%s" }}
              path: {{ . }}
            {{- end }}
      {{- end }}
      {{- if $api }}
      - secret:
          name: {{ include "sbom-graph.tls.apiSecretName" $ctx }}
          items:
            {{- range $api }}
            - key: {{ trimPrefix "api." . | printf "tls.%s" }}
              path: {{ . }}
            {{- end }}
      {{- end }}
{{- else }}
  secret:
    secretName: {{ include "sbom-graph.tls.secretName" $ctx }}
    items:
      {{- range .keys }}
      - key: {{ . }}
        path: {{ . }}
      {{- end }}
{{- end }}
{{- end }}

{{/*
---- Self-signed TLS lifecycle ----

The chart-generated CA, server and client certificates expire after
falkordb.tls.selfSigned.validityDays.  Helm cannot parse an X.509
certificate, so the Secret records the expiry it was generated with in the
annotation sbom-graph.io/tls-not-after (Unix seconds).  On every install or
upgrade the existing certificates are reused only while more than
renewBeforeDays remain; otherwise (or when the annotation is missing, e.g. a
Secret created by an older chart) the whole set is regenerated.  The CA key
is never stored, so the CA is regenerated together with the leaf certs.

Every Deployment that mounts the Secret carries the pod annotation
checksum/falkordb-tls = sbom-graph.tls.generation, so a rotation rolls all
of them and no process keeps serving or trusting the old chain.

The helpers below are evaluated several times per render and must agree.
generation uses .Release.Revision, which is fixed for the render; the
reuse test compares against "now", and the calls run milliseconds apart,
so they can only disagree if a render straddles the exact renewal second.
*/}}

{{/*
"true" when the existing chart-generated Secret can be kept as is.
*/}}
{{- define "sbom-graph.tls.reuseExisting" -}}
{{- if include "sbom-graph.tls.selfSigned" . }}
{{- $existing := lookup "v1" "Secret" .Release.Namespace (include "sbom-graph.tls.secretName" .) }}
{{- /* api.key arrived in chart 0.1.16: an older Secret regenerates once. */}}
{{- if and $existing (index ($existing.data | default dict) "tls.key") (index ($existing.data | default dict) "client.key") (index ($existing.data | default dict) "api.key") }}
{{- $notAfter := index ($existing.metadata.annotations | default dict) "sbom-graph.io/tls-not-after" | default "" }}
{{- if $notAfter }}
{{- $renewBefore := mul (int .Values.falkordb.tls.selfSigned.renewBeforeDays) 86400 }}
{{- $remaining := sub (atoi $notAfter) (now | unixEpoch | atoi) }}
{{- if gt $remaining $renewBefore }}true{{- end }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Expiry (Unix seconds) of the self-signed certificates this render will
serve: the recorded value when reused, now + validityDays when generated.
*/}}
{{- define "sbom-graph.tls.notAfter" -}}
{{- if include "sbom-graph.tls.reuseExisting" . }}
{{- $existing := lookup "v1" "Secret" .Release.Namespace (include "sbom-graph.tls.secretName" .) }}
{{- index $existing.metadata.annotations "sbom-graph.io/tls-not-after" }}
{{- else }}
{{- add (now | unixEpoch | atoi) (mul (int .Values.falkordb.tls.selfSigned.validityDays) 86400) }}
{{- end }}
{{- end }}

{{/*
Identifier of the certificate set in use; changes exactly when the
certificates change, and is put on every pod that mounts them.
*/}}
{{- define "sbom-graph.tls.generation" -}}
{{- if include "sbom-graph.tls.certManager" . }}
{{- /* cert-manager renews in place; FalkorDB reloads via its tls-reloader
       sidecar and clients read the files on each new connection, so pods
       must not roll on renewal. */}}
{{- print "cert-manager" }}
{{- else if include "sbom-graph.tls.isProvided" . }}
{{- $v := .Values.falkordb.tls }}
{{- printf "%s%s%s%s" $v.cert ($v.caCert | default "") ($v.clientCert | default "") ($v.apiCert | default "") | sha256sum | trunc 16 }}
{{- else if include "sbom-graph.tls.reuseExisting" . }}
{{- $existing := lookup "v1" "Secret" .Release.Namespace (include "sbom-graph.tls.secretName" .) }}
{{- index $existing.metadata.annotations "sbom-graph.io/tls-generation" | default (index $existing.data "tls.crt" | sha256sum | trunc 16) }}
{{- else }}
{{- printf "rev-%d" (int .Release.Revision) }}
{{- end }}
{{- end }}

{{/*
Pod-template annotations that restart a workload when the FalkorDB
credentials change (always) or the TLS Secret's certificates change (when
TLS is enabled).
Usage, under spec.template.metadata:
  {{- include "sbom-graph.tls.podAnnotations" . | nindent 6 }}
*/}}
{{- define "sbom-graph.tls.podAnnotations" -}}
annotations:
  {{- /* Rolls FalkorDB and every client together when the FalkorDB
         credentials change (_falkordb-acl.tpl). */}}
  checksum/falkordb-credentials: {{ include "sbom-graph.falkordb.credentialsChecksum" . | quote }}
{{- if .Values.falkordb.tls.enabled }}
  checksum/falkordb-tls: {{ include "sbom-graph.tls.generation" . | quote }}
{{- end }}
{{- end }}

{{/* ---- Enrichment Worker helpers ---- */}}

{{- define "sbom-graph.enrichment.fullname" -}}
{{- printf "%s-enrichment" (include "sbom-graph.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "sbom-graph.enrichment.labels" -}}
{{ include "sbom-graph.labels" . }}
app.kubernetes.io/component: enrichment
{{- end }}

{{- define "sbom-graph.enrichment.selectorLabels" -}}
app.kubernetes.io/name: {{ include "sbom-graph.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: enrichment
{{- end }}

{{/*
Shared environment variables used by both the enrichment worker and beat
Deployments.  Include via: {{- include "sbom-graph.enrichment.env" . | nindent N }}
*/}}
{{/*
Precomputed freshness rows (design §15.9): a rebuild interval at or above the
API's FRESHNESS_PRECOMPUTED_MAX_AGE would make every report fall back to the
slow live query between runs. Refuse that combination; "0" turns the
precomputed rows off in the API, which needs no check.
*/}}
{{/*
FRESHNESS_PRECOMPUTED_MAX_AGE as a string. `default` would turn a numeric 0
(`--set ...=0`, the documented way to turn the precomputed rows off) into the
default, so only a missing or empty value gets it.
*/}}
{{- define "sbom-graph.freshnessPrecomputedMaxAge" -}}
{{- $v := .Values.sbomGraphApi.freshnessPrecomputedMaxAge -}}
{{- if or (kindIs "invalid" $v) (eq (toString $v) "") -}}21600{{- else -}}{{ $v | toString }}{{- end -}}
{{- end -}}

{{- define "sbom-graph.freshnessRows.check" -}}
{{- $rows := .Values.enrichment.freshnessRows | default dict -}}
{{- $maxAgeRaw := include "sbom-graph.freshnessPrecomputedMaxAge" . -}}
{{- /* The services read these as integers and quietly fall back or clamp on
       anything else ("abc" gives the default, "-5" turns the rows off), so
       refuse it here where the operator sees it. */ -}}
{{- if not (regexMatch "^[0-9]+$" $maxAgeRaw) -}}
{{- fail (printf "sbomGraphApi.freshnessPrecomputedMaxAge %q must be a whole number of seconds, 0 or more (0 turns the precomputed rows off)" $maxAgeRaw) -}}
{{- end -}}
{{- range $key, $default := dict "interval" "600" "runSeconds" "600" "batch" "100" -}}
{{- $raw := get $rows $key -}}
{{- $v := ternary $default (toString $raw) (or (kindIs "invalid" $raw) (eq (toString $raw) "")) -}}
{{- if or (not (regexMatch "^[0-9]+$" $v)) (eq (atoi $v) 0) -}}
{{- fail (printf "enrichment.freshnessRows.%s %q must be a whole number, 1 or more" $key $v) -}}
{{- end -}}
{{- end -}}
{{- $maxAge := $maxAgeRaw | atoi -}}
{{- $interval := $rows.interval | default "600" | toString | atoi -}}
{{- if and (ne ($rows.enabled | toString) "false") (gt $maxAge 0) (ge $interval $maxAge) -}}
{{- fail (printf "enrichment.freshnessRows.interval (%d s) must be below sbomGraphApi.freshnessPrecomputedMaxAge (%d s), or the report runs live between rebuilds" $interval $maxAge) -}}
{{- end -}}
{{- end -}}

{{- define "sbom-graph.enrichment.env" -}}
- name: FALKORDB_HOST
  value: {{ include "sbom-graph.falkordb.connectHost" . | quote }}
- name: FALKORDB_PORT
  value: "6379"
- name: FALKORDB_GRAPH_NAME
  value: {{ .Values.graphName | quote }}
{{- /*
FALKORDB_USERNAME / FALKORDB_PASSWORD are not here: each Deployment that
includes this helper adds its own ACL user's credentials with
sbom-graph.falkordb.credentialsEnv (worker, ingest or beat).
*/}}
{{- /*
Socket/connect timeouts mirror the API deployment so a wedged or restarting
FalkorDB cannot pin a Celery worker thread indefinitely on a half-open TLS
connection (observed during FalkorDB OOMKill / restart windows).
*/}}
- name: FALKORDB_SOCKET_TIMEOUT
  value: "60.0"
- name: FALKORDB_CONNECT_TIMEOUT
  value: "30.0"
{{ include "sbom-graph.falkordb.resultsetCapEnv" . }}
- name: CELERY_BROKER_DB
  value: {{ .Values.enrichment.celeryBrokerDb | quote }}
- name: CELERY_RESULT_DB
  value: {{ .Values.enrichment.celeryResultDb | quote }}
- name: ENRICHMENT_INTERVAL
  value: {{ .Values.enrichment.interval | quote }}
- name: ENRICHMENT_SOURCES
  value: {{ .Values.enrichment.sources | quote }}
- name: FALKORDB_INTERNAL_LABEL
  value: {{ .Values.sbomGraphApi.falkordbInternalLabel | default "INTERNAL" | quote }}
- name: CENTRALITY_REFRESH_ENABLED
  value: {{ .Values.enrichment.centralityRefresh.enabled | quote }}
- name: CENTRALITY_REFRESH_INTERVAL
  value: {{ .Values.enrichment.centralityRefresh.interval | quote }}
{{- with .Values.enrichment.upstreamLatest }}
- name: UPSTREAM_LATEST_ENABLED
  value: {{ .enabled | toString | quote }}
- name: UPSTREAM_LATEST_INTERVAL
  value: {{ .interval | quote }}
- name: UPSTREAM_LATEST_TTL
  value: {{ .ttl | quote }}
- name: UPSTREAM_LATEST_BATCH
  value: {{ .batch | quote }}
- name: UPSTREAM_LATEST_RUN_SECONDS
  value: {{ .runSeconds | quote }}
- name: UPSTREAM_LATEST_RATE
  value: {{ .rate | quote }}
- name: UPSTREAM_LATEST_INTERNAL_BATCH
  value: {{ .internalBatch | quote }}
{{- end }}
{{- include "sbom-graph.freshnessRows.check" . }}
{{- with .Values.enrichment.freshnessRows }}
- name: FRESHNESS_ROWS_ENABLED
  value: {{ .enabled | toString | quote }}
- name: FRESHNESS_ROWS_INTERVAL
  value: {{ .interval | quote }}
- name: FRESHNESS_ROWS_RUN_SECONDS
  value: {{ .runSeconds | quote }}
- name: FRESHNESS_ROWS_BATCH
  value: {{ .batch | quote }}
{{- end }}
{{- $internalPrefixes := include "sbom-graph.internalPrefixesValue" . | trim }}
{{- if ne $internalPrefixes "" }}
- name: INTERNAL_PREFIXES
  value: {{ $internalPrefixes | quote }}
{{- end }}
{{- if .Values.falkordb.tls.enabled }}
- name: FALKORDB_SSL
  value: "true"
- name: FALKORDB_CACERTS
  value: /tls/ca.crt
- name: FALKORDB_CLIENT_CERT
  value: /tls/client.crt
- name: FALKORDB_CLIENT_KEY
  value: /tls/client.key
- name: CELERY_REDIS_SSL
  value: "true"
{{- end }}
{{- if .Values.enrichment.trustScore }}
- name: TRUST_SCORE_ENABLED
  value: {{ .Values.enrichment.trustScore.enabled | quote }}
- name: TRUST_SCORE_INTERVAL
  value: {{ .Values.enrichment.trustScore.interval | quote }}
- name: TRUST_SCORE_ALPHA
  value: {{ .Values.enrichment.trustScore.alpha | quote }}
- name: TRUST_SCORE_DECAY
  value: {{ .Values.enrichment.trustScore.decay | quote }}
- name: TRUST_SCORE_MAX_DEPTH
  value: {{ .Values.enrichment.trustScore.maxDepth | quote }}
- name: TRUST_SCORE_ALERT_THRESHOLD
  value: {{ .Values.enrichment.trustScore.alertThreshold | default "4.0" | quote }}
- name: TRUST_SCORE_WEIGHT_SECURITY_PRACTICES
  value: {{ .Values.enrichment.trustScore.weights.securityPractices | quote }}
- name: TRUST_SCORE_WEIGHT_VULNERABILITY_PROFILE
  value: {{ .Values.enrichment.trustScore.weights.vulnerabilityProfile | quote }}
- name: TRUST_SCORE_WEIGHT_MAINTENANCE_HEALTH
  value: {{ .Values.enrichment.trustScore.weights.maintenanceHealth | quote }}
- name: TRUST_SCORE_WEIGHT_SUPPLY_CHAIN_HYGIENE
  value: {{ .Values.enrichment.trustScore.weights.supplyChainHygiene | quote }}
{{- if and .Values.enrichment.trustScore.enabled .Values.enrichment.trustScore.ossindex.user }}
- name: OSSINDEX_USER
  valueFrom:
    secretKeyRef:
      name: {{ include "sbom-graph.fullname" . }}-ossindex
      key: OSSINDEX_USER
- name: OSSINDEX_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ include "sbom-graph.fullname" . }}-ossindex
      key: OSSINDEX_TOKEN
{{- end }}
{{- end }}
{{- end }}

{{/*
Shared init container that waits until FalkorDB accepts TLS (and mTLS when enabled)
connections — same redis-cli pattern as falkordb-deployment probes.

Uses the FalkorDB **server** image so redis-cli matches the running Redis/FalkorDB
version and does not depend on the API image Python stack.

Parameters:
  ctx:       The Helm rendering context (.)
  tlsVolume: Name of the pod volume that contains TLS material (default: "tls-ca")
  component: The FalkorDB ACL component whose credentials the PING uses
             (api, worker, ingest, beat, listener, init), so the wait also
             proves the pod's own credentials work.

The password reaches redis-cli through REDISCLI_AUTH, never its argv, so it
does not appear in process listings (finding I4).

Guard with (.Values.falkordb.waitForReady | default true) at the Pod spec:
omit initContainers entirely when wait is disabled.
*/}}
{{- define "sbom-graph.falkordb.waitContainer" -}}
{{- $ctx := .ctx -}}
{{- $tlsVolume := .tlsVolume | default "tls-ca" -}}
{{- $fdbSvc := include "sbom-graph.falkordb.fullname" $ctx -}}
{{- $serviceLinkHostVar := printf "%s_SERVICE_HOST" (upper (replace "-" "_" $fdbSvc)) -}}
- name: wait-for-falkordb
  image: "{{ $ctx.Values.falkordb.image.repository }}:{{ $ctx.Values.falkordb.image.tag }}"
  imagePullPolicy: {{ $ctx.Values.falkordb.image.pullPolicy | default "IfNotPresent" }}
  command: ["/bin/sh", "-c"]
  args:
    - |
      set -eu
      if ! command -v redis-cli >/dev/null 2>&1; then
        echo "FATAL: redis-cli is missing from this container image."
        echo "wait-for-falkordb must use falkordb.image (see chart template sbom-graph.falkordb.waitContainer)."
        echo "Your API Deployment still points the init container at sbomGraphApi.image — run helm upgrade from this chart revision, then: kubectl rollout restart deployment -n {{ $ctx.Release.Namespace }} -l app.kubernetes.io/component=sbom-graph-api"
        exit 1
      fi
      TLS_NAME="{{ include "sbom-graph.falkordb.clusterHostname" $ctx }}"
      LINK_KEY='{{ $serviceLinkHostVar }}'
      LINK_IP=$(printenv "$LINK_KEY" || true)
      HELM_HOST="{{ include "sbom-graph.falkordb.connectHost" $ctx }}"
      if [ -n "${LINK_IP:-}" ]; then
        HOST="${LINK_IP}"
        echo "Using service-link ${LINK_KEY}=${HOST} for TCP (TLS SNI ${TLS_NAME})"
      else
        HOST="${HELM_HOST}"
      fi
      PORT="6379"
      echo "Waiting for FalkorDB (redis-cli) at ${HOST}:${PORT}..."
      sleep 3
{{- if $ctx.Values.falkordb.tls.enabled }}
      until redis-cli --tls --cacert /tls/ca.crt \
{{- if $ctx.Values.falkordb.tls.requireClientAuth }}
        --cert /tls/client.crt --key /tls/client.key \
{{- end }}
        --sni "${TLS_NAME}" \
        -h "${HOST}" -p "${PORT}" ${FALKORDB_USERNAME:+--user "$FALKORDB_USERNAME"} ping | grep -q PONG
      do
        echo "  Not ready (last ping below), retrying in 2s..."
        redis-cli --tls --cacert /tls/ca.crt \
{{- if $ctx.Values.falkordb.tls.requireClientAuth }}
          --cert /tls/client.crt --key /tls/client.key \
{{- end }}
          --sni "${TLS_NAME}" \
          -h "${HOST}" -p "${PORT}" ${FALKORDB_USERNAME:+--user "$FALKORDB_USERNAME"} ping || true
        sleep 2
      done
{{- else }}
      until redis-cli -h "${HOST}" -p "${PORT}" ${FALKORDB_USERNAME:+--user "$FALKORDB_USERNAME"} ping | grep -q PONG
      do
        echo "  Not ready (last ping below), retrying in 2s..."
        redis-cli -h "${HOST}" -p "${PORT}" ${FALKORDB_USERNAME:+--user "$FALKORDB_USERNAME"} ping || true
        sleep 2
      done
{{- end }}
      echo "FalkorDB ready."
  env:
    {{- $who := dict "ctx" $ctx "component" (required "sbom-graph.falkordb.waitContainer needs a component" .component) }}
    {{- if include "sbom-graph.falkordb.aclEnabled" $ctx }}
    - name: FALKORDB_USERNAME
      value: {{ include "sbom-graph.falkordb.aclUsername" $who | quote }}
    {{- end }}
    - name: REDISCLI_AUTH
      valueFrom:
        secretKeyRef:
          name: {{ include "sbom-graph.falkordb.secretName" $ctx }}
          key: {{ include "sbom-graph.falkordb.passwordKey" $who }}
  resources:
    limits:
      cpu: 100m
      memory: 128Mi
    requests:
      cpu: 50m
      memory: 64Mi
  {{- /* Only redis-cli ping runs here, so no root: the image's redis user
         (999) with a read-only root filesystem. The TLS files come from a
         projected volume (mode 0644), so 999 can read them. Verified with
         falkordb-server v4.18.11 and v4.24.1. */}}
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    runAsNonRoot: true
    runAsUser: 999
    runAsGroup: 999
    capabilities:
      drop:
        - ALL
  volumeMounts:
  {{- if $ctx.Values.falkordb.tls.enabled }}
    - name: {{ $tlsVolume }}
      mountPath: /tls
      readOnly: true
  {{- end }}
{{- end }}

{{/* ---- Enrichment Beat helpers ---- */}}

{{- define "sbom-graph.enrichmentBeat.fullname" -}}
{{- printf "%s-enrichment-beat" (include "sbom-graph.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "sbom-graph.enrichmentBeat.labels" -}}
{{ include "sbom-graph.labels" . }}
app.kubernetes.io/component: enrichment-beat
{{- end }}

{{- define "sbom-graph.enrichmentBeat.selectorLabels" -}}
app.kubernetes.io/name: {{ include "sbom-graph.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: enrichment-beat
{{- end }}

{{/* ---- Enrichment Ingest Worker helpers ---- */}}
{{/*
Dedicated worker pool that listens only on the ``ingest`` Celery queue.
Separating this from the main enrichment pool gives true priority to
SBOM upload jobs (see docs/sbom-graph-api-troubleshooting.md §10.6 and
docs/ingest-pipeline.md).
*/}}

{{- define "sbom-graph.enrichmentIngest.fullname" -}}
{{- printf "%s-enrichment-ingest" (include "sbom-graph.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "sbom-graph.enrichmentIngest.labels" -}}
{{ include "sbom-graph.labels" . }}
app.kubernetes.io/component: enrichment-ingest
{{- end }}

{{- define "sbom-graph.enrichmentIngest.selectorLabels" -}}
app.kubernetes.io/name: {{ include "sbom-graph.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: enrichment-ingest
{{- end }}
