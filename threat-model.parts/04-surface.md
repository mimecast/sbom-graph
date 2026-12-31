## 3. Attack Surface Summary

### 3.1 High-level architecture (trust zones)

```mermaid
flowchart LR
    subgraph EXT ["Untrusted zone - internet and corporate network"]
        USER[Browser or CI client]
        IQ[Sonatype IQ Server]
        APIS[OSV, ClearlyDefined, Scorecard, OSS Index, deps.dev, endoflife.date]
    end
    subgraph EDGE ["Edge - Traefik ingress"]
        ING[Ingress TLS termination]
    end
    subgraph APP ["Application zone - Kubernetes namespace"]
        API[sbom-graph-api Flask]
        SLC[release listener Flask]
        IW[ingest worker pool]
        EW[enrichment worker]
        BEAT[enrichment beat]
        INIT[init-data job]
    end
    subgraph DATA ["Data zone"]
        FDB[(FalkorDB graph and Celery broker)]
        TOK[(token and user SQLite on PVC)]
    end
    LDAP[LDAP directory]
    USER -->|HTTPS| ING
    IQ -->|HTTPS webhook| ING
    ING -->|HTTPS, cert not verified| API
    ING -->|HTTP /webhook| SLC
    SLC -->|HTTPS SBOM fetch| IQ
    SLC -->|enqueue ingest task| FDB
    API -->|Cypher and enqueue| FDB
    API --> TOK
    API -->|bind, plaintext by default| LDAP
    IW -->|consume queue, write graph| FDB
    EW -->|read and write graph| FDB
    BEAT -->|schedule tasks| FDB
    INIT -->|demo data| FDB
    EW -->|HTTPS| APIS
    classDef store fill:#eef,stroke:#336
    class FDB,TOK store
```

### 3.2 CI/CD trust hierarchy and blast radius

CI (`.github/workflows/ci.yml`, added 2026-12-30 and not yet required for merge) runs the test, SAST, SCA, secret and workflow gates, but does not build or publish anything (O3). Images are built by `build-images.sh` on a developer or build host, tagged `localhost/<image>:1.0.1`, and deployed with `pullPolicy: Never` by default, or pushed to an operator registry. Who can change what, and what each compromise reaches:

| Stage | Who can change it | A compromise reaches |
|---|---|---|
| Source repository `main` | maintainers with merge rights | every image and the chart |
| Build host running `build-images.sh` | whoever controls that host | every image, with no provenance to detect it (C2) |
| Operator registry | registry push credentials (operator-provided) | any workload, because tags are mutable and unsigned (C1, C3) |
| Helm values for a release | operators with `helm upgrade` rights on the namespace | every secret value and every security default (I2, E5, C7) |
| sbom-graph trust gate output | any authenticated API user via annotations and VEX (E1, T7); annotation delete now owner-or-admin (E2, mitigated) | every downstream CI pipeline that calls `trust-check` |

The last row is the unusual one: sbom-graph is itself part of other teams' CI trust hierarchy, so its write paths are their supply chain.

### 3.3 Highest-risk flow (sequence)

```mermaid
sequenceDiagram
    participant U as Departed engineer with API token
    participant API as sbom-graph-api
    participant FDB as FalkorDB
    participant CI as Downstream CI pipeline
    U->>API: GET /api/v1/package/purl/policy
    API->>API: verify JWT signature and expiry only, no store lookup
    API-->>U: status fail, annotation_id of the security team ban
    U->>API: DELETE /api/v1/policy/annotate/annotation_id
    API->>FDB: DETACH DELETE PolicyAnnotation, no owner check
    FDB-->>API: ok
    CI->>API: GET /api/v1/package/purl/policy
    API->>FDB: read annotations
    FDB-->>API: none
    API-->>CI: status pass
    CI->>CI: ships build containing the vulnerable package
```

### 3.4 Network / access view

All Services are `ClusterIP`. External reach is through the optional Traefik ingress: `/webhook` (exact match) to the listener over HTTP, everything else to the API over HTTPS, with Traefik verifying the API's own certificate against the chart CA and the API Service name (T1, mitigated). Inside the namespace the pod network is flat: no NetworkPolicy restricts ingress to FalkorDB on 6379, and the enrichment egress policy is opt-in and off by default (C7). FalkorDB requires TLS with a client certificate and a password, so reaching 6379 alone is not enough; holding the shared password and client cert is (S2).

### 3.5 Data classification & residency

| Store | Data | Classification | Region | Protection at rest | Retention / deletion path |
|---|---|---|---|---|---|
| FalkorDB graph (`falkordb-pvc.yaml`, `/data/dump.rdb`) | packages, dependencies, vulnerabilities, VEX, annotations, trust scores, internal project names | Confidential — internal | operator cluster | none from the chart; StorageClass encryption expected (I5) | no TTL; nodes deleted only by explicit Cypher |
| FalkorDB graph — `PointOfContact` nodes | staff emails (usually name-based), team names, Slack channels | Personal data (GDPR) | operator cluster | as above | no deletion path or retention (P1) |
| FalkorDB as Celery broker and result backend | queued SBOM payloads, task results | Confidential — internal | operator cluster | as above | results expire after 86400 s |
| FalkorDB rolling backups (`/data/backups`) | full graph snapshots | Confidential — internal, personal data | same PVC as live data | as above | manual pruning (RR1) |
| Token and user DB (`/data/tokens.db` on `sbom-graph-api-pvc.yaml`) | usernames, emails, display names, PBKDF2 password hashes, Fernet-encrypted API tokens, token `jti`, `is_revoked` flags, login and last-use times | Secret | operator cluster | Fernet for tokens, PBKDF2-SHA256 600k for passwords; usernames, emails and display names in plaintext | user-initiated delete; no retention (P2) |
| Kubernetes Secrets | FalkorDB password, TLS keys, Flask, JWT and Fernet keys, Sonatype and OSS Index credentials | Secret | etcd | etcd encryption is operator-provided (I2) | Helm-managed |
| Pod stdout logs | usernames, client IPs, purls, record IDs | Internal, personal data | wherever the operator ships logs | operator-provided | none defined (R2, P2) |

#### Personal data schema

This is the field-level view behind the table above. It is taken from the ORM models (`services/user_storage.py`, `services/token_storage.py`), the graph model (`sbom-graph-model/model.py`, `persistence.py`), the routes that write each field, and the logging calls. It was read from code on 2026-12-30. The graph has no schema enforcement, so it lists what the code writes, not what a direct Cypher writer could add (S2).

```mermaid
erDiagram
  LOCAL_USER ||--o{ API_TOKEN : "username"
  LOCAL_USER ||--o{ LOGIN_SESSION : "username"
  LOGIN_SESSION ||--o{ API_TOKEN : "created_by_sid_hash"
  LOCAL_USER ||..o{ POLICY_ANNOTATION : "created_by (value only)"
  LOCAL_USER ||..o{ DELETED_POLICY_ANNOTATION : "created_by, deleted_by (value only)"
  VERSION ||--o{ POLICY_ANNOTATION : "HAS_POLICY"
  VERSION ||--o{ DELETED_POLICY_ANNOTATION : "HAD_POLICY"
  POINT_OF_CONTACT }o--o{ VERSION : "CONTACT_FOR"
  VERSION ||--o{ VEX_STATEMENT : "HAS_VEX"
  VERSION }o--o| SOURCE_REPOSITORY : "HAS_SOURCE"
  LOCAL_USER {
    string username "identifier, unique"
    string email "contact"
    string display_name "name"
    string password_hash "credential, PBKDF2"
    bool is_admin "role"
    bool is_active "account state"
    datetime last_login_at "activity"
    string created_by "another user's username"
  }
  API_TOKEN {
    string username "identifier"
    string token_name "free text"
    string description "free text"
    string encrypted_token "credential, Fernet"
    string jti "token identifier"
    datetime last_used_at "activity"
    string created_by_sid_hash "link to the minting session"
    string directory_id "identifier, LDAP entry id"
    string directory_dn "identifier, LDAP DN"
  }
  LOGIN_SESSION {
    string sid_hash "credential identifier, SHA-256"
    string username "identifier"
    string auth_method "local or ldap"
    datetime created_at "activity"
    datetime expires_at "activity"
    datetime revoked_at "activity"
    string revoked_reason "account event"
    string directory_id "identifier, LDAP entry id"
    string directory_dn "identifier, LDAP DN"
  }
  POINT_OF_CONTACT {
    string email "contact, often a named person"
    string team "organisation"
    string slack_channel "contact"
  }
  POLICY_ANNOTATION {
    string created_by "username"
    string justification "free text"
    string created_at "timestamp"
  }
  DELETED_POLICY_ANNOTATION {
    string created_by "username"
    string deleted_by "username"
    string deleted_at "timestamp"
    string justification "free text"
  }
  VEX_STATEMENT {
    string source_document "file name or URI"
    string impact_statement "free text"
    string action_statement "free text"
  }
  SOURCE_REPOSITORY {
    string url "may name a personal account"
    string namespace "may be a personal account"
  }
  VERSION {
    string package_url "not personal"
  }
```

| Store | Entity · field | Personal data | Data subject | Written by | Readable by | At rest | Retention / deletion | Finding |
|---|---|---|---|---|---|---|---|---|
| Token/user DB | `local_users.username`, `email`, `display_name` | identifier, contact, name | staff with local accounts | admin create-user; first-user bootstrap | admins (`/auth/admin/users`); the API | plaintext in SQLite on the API PVC | admin delete-user removes the row; no retention | P2, I5 |
| Token/user DB | `local_users.password_hash` | credential | same | login, password change | the API only | PBKDF2-SHA256, 600k iterations, per-user salt | with the row | — |
| Token/user DB | `local_users.last_login_at`, `created_at`, `updated_at`, `created_by` | activity; another user's identifier | same, and the creating admin | login, admin actions | admins | plaintext | with the row | P2 |
| Token/user DB | `tokens.username`, `token_name`, `description`, `last_used_at` | identifier, free text that may name people or systems, activity | token owners | `/auth/tokens/create` | the owner; admins via `/auth/tokens/debug` (I6) | plaintext | owner delete; revoked rows kept until `cleanup_expired()`, which nothing schedules | P2, I6 |
| Token/user DB | `tokens.encrypted_token`, `jti` | credential, token identifier | token owners | `/auth/tokens/create` | the owner (`/auth/tokens/<id>`) | Fernet; `jti` plaintext | as above | S1 |
| Token/user DB | `login_sessions.sid_hash`, `username`, `auth_method`, `created_at`, `expires_at`, `revoked_at`, `revoked_reason` | credential identifier (SHA-256 of the random `sid`), identifier, activity, account event | every signed-in user | `/auth/login`; revoked by logout, disable, delete, password change and reset (S7) | the API only | `sid` hashed; the rest plaintext | deleted 30 days after the session ends (`LOGIN_SESSION_RETENTION`, swept at login) | S7 |
| Token/user DB | `login_sessions.directory_id`, `directory_dn`; `tokens.directory_id`, `directory_dn` | identifier: LDAP `entryUUID`, `objectGUID` or DN (`dn:<DN>`, or `bind:<name>` for a UPN template without a service bind); the DN usually contains the person's name | LDAP users | LDAP login; copied onto tokens minted from that session | the API only; never logged | plaintext | sessions: as above; tokens: with the token row, kept until `cleanup_expired()`, which nothing schedules | S7, P2 |
| FalkorDB graph | `PointOfContact.email`, `team`, `slack_channel` | contact, often a named person | staff named as patch contacts, who may not be users | `POST /api/v1/contacts`, by any user, for anyone | every authenticated user via `/patch-plan` and incident pages | no encryption from the chart (I5) | none; hand-written Cypher only | P1 |
| FalkorDB graph | `PolicyAnnotation.created_by`, `justification` | identifier; free text | annotation authors | `POST /api/v1/policy/annotate`, `/admin/policies` | every authenticated user via `/package/<purl>/policy` and `/admin/policies` | as above | becomes a tombstone on delete | P2 |
| FalkorDB graph | `DeletedPolicyAnnotation.created_by`, `deleted_by`, `deleted_at`, `justification` | identifiers, activity, free text | authors and deleters | the delete routes (R1) | no API route; any holder of the FalkorDB credential (S2) | as above | kept indefinitely as audit evidence; no retention set | P2, R1 |
| FalkorDB graph | `VexStatement.source_document`, `justification`, `impact_statement`, `action_statement` | file name or URI, free text that may name people | VEX authors | `POST /ingest/vex` | every authenticated user | as above | none | P2 |
| FalkorDB graph | `SourceRepository.url`, `namespace` | personal account name where a repository lives under one | open-source maintainers, staff | SBOM ingest | every authenticated user | as above | none | none raised: public identifiers |
| FalkorDB broker / results | queued SBOM and VEX documents | CycloneDX `metadata.authors` and component authors may hold names and emails; the parsers do not read them | SBOM authors | ingest routes, listener | ingest workers; any holder of the FalkorDB credential (S2) | as above | consumed on processing; results expire after 86400 s | S2 |
| FalkorDB backups | `/data/backups/dump-*.rdb` | everything in the graph above | all of the above | backup runbook | anyone with the PVC | as above | manual pruning | RR1, P1 |
| Browser | Flask session cookie | `username`, `display_name`, `email`, `is_admin`, `auth_method`, `login_time` | the signed-in user | `/auth/login` | that user's browser; signed, not encrypted, `HttpOnly`, `Secure` with TLS | client-side | 8-hour lifetime | none raised: the user's own data |
| Process memory | login and report rate limiters; LDAP admin cache | client IP, username, admin flag | callers | each request | the worker | memory only | 15 minutes (login), 60 s (admin cache); lost on restart | S4 |
| Logs (stdout) | gunicorn access log; app and audit loggers | client IP, request path (can include usernames on `/auth/admin/users/<username>/…`, search terms), username on login, audit actor and creator | all callers | every request; security events | whoever runs the log pipeline | operator-provided | none defined | P2, R2 |

LDAP attributes (`mail`, `displayName`, `memberOf`) are read at login and by the admin lookup. They are kept only in the session cookie and as a 60-second admin flag in memory, never in a store.

#### FalkorDB graph schema

This is the field-level view of the graph and of the Redis keyspace that shares its instance. It is taken from every Cypher write and read in `sbom-graph-model`, `sbom-graph-enrichment` and `sbom-graph-api`, the Helm ACL template (`_falkordb-acl.tpl`) and the Celery configuration, read from code on 2026-12-30. FalkorDB enforces no schema and the code creates no uniqueness constraint, so this lists what the code writes. A holder of a graph-write credential can add anything (S2, E4). Personal data in these nodes is in the personal data schema above. The **Source** column says where a value comes from, which is what decides whether it can be trusted:

- **SBOM**: content of an uploaded SBOM, attacker-influenced.
- **VEX**: content of an uploaded VEX document.
- **user**: an API caller (every authenticated user holds `read`, `ingest` and `annotate`; `vex` needs the VEX-author role).
- **enrichment**: a third-party API (OSV, OSS Index, ClearlyDefined, deps.dev, Scorecard, endoflife.date).
- **derived**: computed by our code from other graph data.

```mermaid
erDiagram
  VERSION ||--o{ VERSION : "DEPENDENCY_VERSION"
  VERSION }o--o{ DEFECT : "VERSION_DEFECT"
  VERSION }o--o{ LICENSE : "HAS_LICENSE"
  VERSION }o--o{ SOURCE_REPOSITORY : "HAS_SOURCE"
  VERSION }o--o{ SOURCE_REPOSITORY : "FROM_REPO"
  VERSION }o--o| TRUST_SCORE : "HAS_TRUST_SCORE"
  VERSION }o--o| SCORECARD : "HAS_SCORECARD"
  VERSION }o--o{ SBOM_RECORD : "PRODUCED_BY_SBOM"
  VERSION }o--o{ VEX_STATEMENT : "HAS_VEX"
  VEX_STATEMENT }o--o| DEFECT : "REFERS_TO"
  VERSION }o--o{ POLICY_ANNOTATION : "HAS_POLICY"
  VERSION }o--o{ DELETED_POLICY_ANNOTATION : "HAD_POLICY"
  POINT_OF_CONTACT }o--o{ VERSION : "CONTACT_FOR"
  VERSION {
    string name "merge key, SBOM"
    string project_name "merge key, SBOM"
    string project_group "merge key, SBOM"
    string package_url "merge key, SBOM, not indexed"
    string app_id "user or webhook"
    bool is_latest "derived, scopes the default views"
    int latest_internal_direct_count "derived"
  }
  DEFECT {
    string id "merge key, SBOM or OSV"
    string severity "SBOM or enrichment, last writer wins"
    string description "SBOM or OSV, free text"
  }
  LICENSE {
    string spdx_id "merge key, SBOM or ClearlyDefined"
    string risk_category "derived"
  }
  SOURCE_REPOSITORY {
    string url "merge key, SBOM or deps.dev"
  }
  TRUST_SCORE {
    string purl "merge key"
    float effective_score "derived, CI gate"
  }
  SCORECARD {
    string purl "merge key"
    float overall_score "deps.dev"
  }
  SBOM_RECORD {
    string record_id "merge key, chosen by the sender"
    string source "allow-listed, chosen by the sender"
  }
  VEX_STATEMENT {
    string status "VEX, suppresses findings"
    string timestamp "VEX, orders statements"
  }
  POLICY_ANNOTATION {
    string type "user, CI gate"
    string expires_at "user"
  }
  DELETED_POLICY_ANNOTATION {
    string deleted_by "identity"
  }
  POINT_OF_CONTACT {
    string email "merge key, user"
  }
```

**Graph key and databases.** One graph, named by `FALKORDB_GRAPH_NAME` (Helm `graphName`, default `acme-corp`), in Redis DB 0. The Celery broker is DB 1 and results are DB 2 (`result_expires` 86,400 s). When the variable is unset every component now defaults to `acme-corp`; before 2026-12-30 the API defaulted to `acme_corp`, so a deployment outside Helm that set neither read and wrote two different graphs (D19).

**Node labels.**

| Label | Identity (MERGE key) | Security-relevant properties and their source | Written by | Read by |
|---|---|---|---|---|
| `Version` (+ `Application` or `Library`, + the configured internal label) | `name`, `project_name`, `project_group`, `package_url` (labels no longer part of the key since 2026-12-30, T26; exactly one type label is then set) | coordinates and `package_url` (SBOM, not validated as a purl, rendered in HTML); `upstream_key` (derived from the purl, never on internal nodes) and the freshness fields `upstream_*` (deps.dev via the freshness task, display only, T8, I14); `app_id`, `public_id` (user or webhook); `repo` (user `project_url` or SBOM, no scheme check); version, consumer and direct flags such as `is_latest` and `latest_internal_direct_count` (derived; they scope every default view); enrichment properties `last_enriched_at`, `eol_*`, `depsdev_*` (enrichment); `inDegree`, `outDegree` (derived) | ingest worker, API synchronous ingest, enrichment worker, admin label back-fill | API, enrichment |
| `Defect` | `id` | `id` (SBOM, any non-empty string, or OSV/OSS Index); `severity`, `cvss`, `cwes`, `description` (SBOM or enrichment, **one shared node per ID, last writer wins**) | ingest, enrichment | API, CI gate |
| `License` | `spdx_id` | `spdx_id`, `name` (SBOM or ClearlyDefined, CR/LF stripped, 255 characters); `url` (SBOM, not validated); `risk_category` (derived, allow-listed) | ingest, enrichment | API |
| `SourceRepository` | `url` | `url` (SBOM claim via `HAS_SOURCE`, or deps.dev via `FROM_REPO`); `namespace`, `name` (derived from the URL) | ingest, enrichment | API (`HAS_SOURCE` only), enrichment (`FROM_REPO` only) |
| `TrustScore` | `purl` | `direct_score`, `confidence` and sub-scores (derived from enrichment); `effective_score`, `min_path_score` (derived by propagation over every `DEPENDENCY_VERSION` edge; read by the CI trust gate); `scorecard_raw`, `depsdev_raw` (raw third-party JSON, never read) | enrichment | API, CI gate |
| `Scorecard` | `purl` | `overall_score`, `checks` (deps.dev) | enrichment | nothing |
| `SBOMRecord` | `record_id` | `record_id`, `source` (chosen by the producer of the queue message; the API uses uuid4, the listener uuid5); `format` (allow-listed); tool name (SBOM) | ingest | ingest, flags |
| `VexStatement` | `statement_id` (uuid4) | `status` (VEX, enum, suppresses findings); `justification`, `impact_statement`, `action_statement` (VEX free text, no length limit); `timestamp` (VEX); `ingested_at` (worker clock, decides which statement is latest, T21); no uploader is stored | ingest; API auto-stub | API, CI gate |
| `PolicyAnnotation` | `annotation_id` (uuid4) | `type` (user, enum `bad`, `good`, `hold`; read by the CI policy gate); `justification` (user); `created_by` (identity); `expires_at` (user) | API (`annotate` scope, any user; admin UI) | API, CI gate |
| `DeletedPolicyAnnotation` | the same node, relabelled | adds `deleted_by`, `deleted_at` (R1 tombstone) | API delete routes | nothing (audit evidence) |
| `PointOfContact` | `email` | `email`, `team`, `slack_channel` (user, overwritten by any caller with `annotate`) | API | API |
| `GraphMeta` | `key = 'version_flags'`; `key = 'freshness_rows'` (precompute, D16) | `backfilled_at`, `consumers_stale` (derived); the current freshness generation | ingest, enrichment | API |
| `SbomGraphConfig` | `graph_config_id` (singleton) | `internal_prefixes_overlay` (admin, 16,384 characters) | API (admin) | API synchronous ingest; since 2026-12-30 also the ingest tasks and the freshness task (T25) |

**Relationships.** All carry no properties.

| Relationship | From → to | Written by | Notes |
|---|---|---|---|
| `DEPENDENCY_VERSION` | Version → Version | ingest (SBOM `dependencies` or relationships, plus components the SBOM leaves unlinked, attached to its root) | The only dependency edge: degree, trust propagation, version flags, centrality and freshness use it. Some older report queries match any edge type |
| `VERSION_DEFECT` | Version → Defect | ingest, enrichment | — |
| `HAS_LICENSE` | Version → License | ingest, enrichment | — |
| `HAS_SOURCE` | Version → SourceRepository | ingest (the SBOM's claim) | the only source edge the API reads |
| `FROM_REPO` | Version → SourceRepository | enrichment (deps.dev) | read only by enrichment, to choose the Scorecard repository |
| `HAS_TRUST_SCORE` | Version → TrustScore | enrichment | — |
| `HAS_SCORECARD` | Version → Scorecard | enrichment | written, never read |
| `PRODUCED_BY_SBOM` | Version → SBOMRecord | ingest | links every component to every record it appears in |
| `HAS_VEX`, `REFERS_TO` | Version → VexStatement → Defect | ingest, API auto-stub | the defect ID must be a CVE or GHSA |
| `HAS_POLICY` | Version → PolicyAnnotation | API | read by the CI policy gate |
| `HAD_POLICY` | Version → DeletedPolicyAnnotation | API delete routes | written, never read |
| `CONTACT_FOR` | PointOfContact → Version | API | — |

Code also reads `HAS_DEFECT`/`IS` through a `VersionDefect` node and mentions a `Project` label with `HAS_VERSION`; nothing writes either, and the one reader is never called. They are dead code, not data.

**Indexes and constraints.** `Persistence.create_indexes()` defines 19 indexes, among them `Version(project_name, project_group, name, is_latest, is_latest_minor)`, `Version.package_url`, `Version.upstream_key`, `Defect(id)`, `TrustScore(purl, effective_score)` and `SBOMRecord(record_id)`. Since 2026-12-30 the API and every worker process call it at start-up (non-fatal); before that no production code did, and `Version.package_url` had no index (D15). There are no uniqueness constraints, so concurrent MERGEs of one identity can create duplicates.

**Redis keyspace and ACL users** (`_falkordb-acl.tpl`). ACLs cannot restrict by database, so a user's key patterns apply in DB 0, 1 and 2 alike. With an external FalkorDB or `acl.enabled=false`, every component uses the single `default` user and none of this applies.

| User | Graph | Broker and results | Notes |
|---|---|---|---|
| `sbom-api` | read and write | LPUSH `ingest`; GET `celery-task-meta-*` (read only) | no key for the `enrichment` queue |
| `sbom-enrichment`, `sbom-ingest` | read and write | both queues, `unacked*`, `_kombu.*`, pidbox and events; SET, DEL and EVAL on `celery-task-meta-*` and the `enrichment*` pattern | identical rules: an ingest worker taken over through an SBOM can push enrichment tasks and rewrite any task result |
| `sbom-beat` | none | LPUSH `enrichment` | |
| `sbom-listener` | none | LPUSH `ingest` | no GET of results |
| `sbom-init` | read and write | none | the demo-data job |
| `probe` | none | none | PING only |
| `admin` | all | all | password mounted in no client pod |
| `tls-reloader` | none | none | `CONFIG SET` only, over the Unix socket |

One application key is kept in Redis: `enrichment:upstream_latest:lock` (`SET NX EX 300`, compare-and-delete), under the enrichment user's `enrichment*` pattern, which serialises freshness runs. The only other direct call is `LLEN enrichment` for back-pressure, which fails under broker TLS (D18). Beat keeps its schedule in a pod-local file. API tokens and sessions are in the API's SQLite store, not here.

### 3.6 Trust boundaries

| ID | Boundary | Crossing | Control at the crossing | Confidence | Evidence / open issue |
|---|---|---|---|---|---|
| TB1 | Internet or corporate network to ingress | browser, CI client, Sonatype webhook | TLS at Traefik if `ingress.tls` set; no WAF or rate limit in chart | Medium | `ingress.yaml`; `ingress.tls: []` default |
| TB1a | Ingress to sbom-graph-api | proxied HTTPS | TLS, backend certificate verified against the chart CA and API Service name | Low | `serverstransport.yaml` `rootCAs` + `serverName` (T1, mitigated; `ingress.backendTLS.verify=false` reverts it) |
| TB1b | Ingress to release listener `/webhook` | proxied HTTP | HMAC-SHA1 signature, fails closed | High | `sonatype_lifecycle_release_listener/app.py:237` (S3) |
| TB2 | API caller to API handlers | JWT bearer or session cookie | `@auth_required`, `@admin_required`, `@api_admin_required`; JSON Schema | Medium | revocation enforced per request (S1, mitigated); API-token scopes (IA1, mitigated) and a VEX-author role (T7, partial); no role on annotate (E1) |
| TB3 | Application pods to FalkorDB | Redis protocol | TLS, client cert, password — all shared | Medium | `tls-secret.yaml`, `falkordb-secret.yaml` (S2) |
| TB4 | Listener to Sonatype IQ | HTTPS SBOM and VEX fetch | CA-verified TLS, basic auth | High | `session.verify = cacerts` |
| TB5 | Enrichment worker to public APIs | HTTPS | hardcoded hosts, field extraction, rate limits | Medium | certifiers (T8, I7) |
| TB6 | API to LDAP | LDAP bind | plaintext by default | Low | `values.yaml` `ldap.port: "389"`, `useSsl: "false"` (T2) |
| TB7 | sbom-graph trust gate to downstream CI | `trust-check` response | none beyond API auth | Low | E2, E1, T7, SF6, SF7 |
| TB8 | Container to node | runtime | non-root, read-only rootfs, `drop: ALL`; no seccomp | Medium | chart templates (C4, C5) |

---

