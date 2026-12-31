# SBOM Graph Platform Specification

## 1. Overview

SBOM Graph is a supply-chain security platform that ingests CycloneDX and SPDX Software Bill of Materials (SBOM) files, stores the dependency graph in FalkorDB, enriches packages with vulnerability, license, and trust score data via a Celery-based pipeline, and provides reports, programmatic APIs, and interactive visualizations for vulnerability impact analysis, dependency hygiene auditing, incident response, and policy enforcement.

The platform detects bad practices such as SNAPSHOT dependencies in production releases, circular dependencies, non-SemVer versioning, and diamond dependency conflicts. During zero-day scenarios it enables rapid identification of all affected projects and their transitive dependants through frontier-level patch planning and blast radius analysis. VEX (Vulnerability Exploitability eXchange) statements provide triage context for vulnerability management.

### Key Capabilities

- **SBOM Ingestion** -- Accepts CycloneDX 1.6 and SPDX 2.3 SBOMs via direct upload or SonaType Lifecycle webhook integration, with automatic format detection.
- **Vulnerability Enrichment** -- Continuously enriches packages with vulnerability data from OSV, Sonatype OSS Index, and deps.dev via Celery workers.
- **License Tracking** -- Extracts licenses from SBOMs and enriches via ClearlyDefined; detects license conflicts across transitive dependency trees.
- **Supply-Chain Trust Score** -- Computes and propagates 0-10 trust scores from OpenSSF Scorecard, OSV, OSS Index, and deps.dev, with bottom-up graph propagation.
- **VEX Support** -- Ingests OpenVEX documents to annotate vulnerabilities with triage status (not_affected, affected, fixed, under_investigation).
- **Policy Annotations** -- CertifyBad/CertifyGood/Hold annotations on packages for organisational governance and CI/CD gates.
- **Patch Planning & Blast Radius** -- Frontier-level incident response: given a CVE, compute the fix ordering and contact chain; given a package, compute the blast radius.
- **Dependency Hygiene** -- Detects SNAPSHOT usage, self-dependencies, non-SemVer versions, and circular dependency chains.
- **Library Centrality** -- Measures inDegree (popularity) and outDegree (complexity) for internal projects, for each project's latest release (default) or for the library across all its versions.
- **Source Repository Tracking** -- Links packages to their source repositories for provenance analysis.
- **Interactive Visualizations** -- K-partite, bipartite, and multi-layout dependency/dependant graphs with cycle highlighting and severity colour-coding.
- **Multi-Format Exports** -- HTML tables, Excel spreadsheets, and JSON with documented schemas for every report.
- **CI/CD Gates** -- Programmatic API endpoints for trust score checks and policy enforcement in build pipelines.

## 2. Architecture

### 2.1 System Architecture Diagram

```mermaid
graph LR
    subgraph External
        ST[SonaType Lifecycle]
        U[User / Browser]
        CI[CI/CD Pipeline]
    end

    subgraph "External APIs"
        OSV[api.osv.dev]
        CD[api.clearlydefined.io]
        SC[api.scorecard.dev]
        OI[ossindex.sonatype.org]
        DD[api.deps.dev]
    end

    subgraph "sbom-graph Platform"
        RL[sonatype-lifecycle-<br/>release-listener<br/>Flask Microservice]
        FDB[(FalkorDB<br/>Graph + Redis)]
        ADV[sbom-graph-api<br/>Flask Web App]
        ASM[sbom-graph-model<br/>Python Library]
        CW[sbom-graph-enrichment<br/>Celery Workers]
        CB[sbom-graph-enrichment<br/>Celery Beat]
        CLI[sbom-graph-cli<br/>Click CLI]
    end

    ST -- "Webhook POST<br/>/webhook" --> RL
    RL -- "CycloneDX/VEX fetch" --> ST
    RL -- "enqueue only<br/>ingest queue, Redis DB 1" --> FDB
    ADV -- "Cypher<br/>port 6379" --> FDB
    ADV -- "uses" --> ASM
    ADV -- "enqueue (async ingest)<br/>ingest queue, Redis DB 1" --> FDB
    ASM -- "Cypher<br/>port 6379" --> FDB
    U -- "HTTP<br/>Reports & Visualizations" --> ADV
    CI -- "REST API<br/>Ingest & Gates" --> ADV
    CLI -- "REST API<br/>Ingest, Query, Export" --> ADV
    CW -- "Cypher<br/>port 6379" --> FDB
    CW -- "consumes ingest + enrichment queues<br/>Redis DB 1" --> FDB
    CB -- "beat schedule<br/>Redis DB 1" --> FDB
    CW -- "HTTPS" --> OSV
    CW -- "HTTPS" --> CD
    CW -- "HTTPS" --> SC
    CW -- "HTTPS" --> OI
    CW -- "HTTPS" --> DD
```

Note: `sonatype-lifecycle-release-listener` (`RL`) no longer depends on `sbom-graph-model` (`ASM`) and holds no direct FalkorDB graph-write capability -- it only enqueues onto the `ingest` Celery queue (Redis DB 1, the same instance FalkorDB runs on). The actual graph write happens in the `sbom-graph-enrichment` workers (`CW`): two pools from the same image, the ingest worker (`celery -A sbom_graph_enrichment.ingest_app`, `ingest` queue only, ingest tasks only, refusing callbacks, chords and other tasks before execution) and the enrichment worker (`enrichment` queue).

### 2.2 Data Flow Diagram

```mermaid
sequenceDiagram
    participant ST as SonaType
    participant RL as Release Listener
    participant ASM as sbom-graph-model
    participant FDB as FalkorDB
    participant CB as Celery Beat
    participant CW as Celery Workers
    participant ExtAPI as External APIs
    participant ADV as sbom-graph-api
    participant User

    rect rgb(230, 245, 255)
    Note over ST,FDB: SBOM Ingestion (webhook, async)
    ST->>RL: POST /webhook (applicationEvaluation)
    RL->>RL: Verify HMAC signature; validate stage == "release"
    RL->>ST: GET /api/v2/cycloneDx/{version}/{appId}/stages/release/
    ST-->>RL: CycloneDX JSON
    RL->>CW: send_task ingest_cyclonedx (queue="ingest")
    RL-->>ST: 202 Accepted (job enqueued)
    CW->>ASM: CycloneDXProcessor.process_cyclone_dx_json()
    ASM->>FDB: MERGE Version, Defect, License, SourceRepository nodes
    ASM->>FDB: MERGE DEPENDENCY_VERSION, VERSION_DEFECT, HAS_LICENSE edges
    Note over RL,CW: RL also fetches and enqueues a VEX document (ingest_vex), best-effort/non-fatal
    end

    rect rgb(255, 245, 230)
    Note over User,FDB: SBOM Ingestion (direct upload, async by default)
    User->>ADV: POST /ingest/cyclonedx or /ingest/spdx
    ADV->>CW: send_task ingest_cyclonedx/ingest_spdx (queue="ingest")
    ADV-->>User: 202 Accepted (job_id + status_url)
    CW->>ASM: CycloneDXProcessor or SPDXProcessor
    ASM->>FDB: MERGE all nodes and edges
    User->>ADV: GET /ingest/jobs/{job_id} (poll)
    ADV-->>User: state + result summary once terminal
    Note over User,ADV: ?sync=true still available for the legacy inline 201-response path
    end

    rect rgb(230, 255, 230)
    Note over CB,ExtAPI: Enrichment Pipeline
    CB->>CW: enrich_all_packages (scheduled)
    CW->>FDB: Get all package URLs
    loop For each package
        CW->>ExtAPI: Query OSV, ClearlyDefined, Scorecard, OSS Index, deps.dev
        ExtAPI-->>CW: Vulnerability, license, scorecard data
        CW->>FDB: Update Defect, License, TrustScore nodes
    end
    CB->>CW: propagate_effective_scores (scheduled)
    CW->>FDB: Bottom-up trust score propagation
    end

    rect rgb(245, 230, 255)
    Note over User,FDB: Reporting & Analysis
    User->>ADV: GET /reports/* or /api/v1/*
    ADV->>FDB: Cypher queries
    FDB-->>ADV: Result set
    ADV-->>User: HTML / Excel / JSON
    end
```

## 3. Components

### 3.1 sbom-graph-model

A standalone Python library providing domain objects, CycloneDX and SPDX parsing, OpenVEX processing, and FalkorDB persistence.

**Package:** `sbom_graph_model`
**Version:** 0.1.0
**Build system:** hatchling (distributed as a wheel)

#### 3.1.1 Domain Model (`model.py`)

**Node classes:**

| Class | Type | Description |
|-------|------|-------------|
| `Project` | Node | Software project with name, group, type, purl, repo URL, team, licenses |
| `Version` | Node | Specific version of a project with sbom_format tracking |
| `Defect` | Node | Security vulnerability with id, severity, CVSS, CWEs, source, enrichment metadata |
| `License` | Node | Software license with spdx_id, name, url, risk_category |
| `TrustScore` | Node | Composite trust score with category breakdowns, propagated scores, and confidence |
| `PolicyAnnotation` | Node | Governance annotation (bad/good/hold) with justification and expiry |
| `PointOfContact` | Node | Incident response contact with email, team, slack_channel |
| `VexStatement` | Node | VEX triage statement with status, justification, impact/action statements |
| `SourceRepository` | Node | Source code repository with URL, VCS type, namespace, name, tag, commit |
| `SBOMRecord` | Node | SBOM provenance metadata (record_id, format, tool info, ingested_at, source) |

**Edge classes:**

| Class | Relationship | From | To | Description |
|-------|-------------|------|-----|-------------|
| `DependencyVersion` | `DEPENDENCY_VERSION` | Version | Version | Parent depends on child |
| `VersionDefect` | `VERSION_DEFECT` | Version | Defect | Version affected by vulnerability |
| `VersionLicense` | `HAS_LICENSE` | Version | License | Version uses license |
| `HasTrustScore` | `HAS_TRUST_SCORE` | Version | TrustScore | Version has trust score |
| `VersionPolicy` | `HAS_POLICY` | Version | PolicyAnnotation | Version has policy annotation |
| `ContactFor` | `CONTACT_FOR` | PointOfContact | Version | Contact responsible for version |
| `VersionVex` | `HAS_VEX` | Version | VexStatement | Version has VEX statement |
| `VexRefersTo` | `REFERS_TO` | VexStatement | Defect | VEX statement refers to vulnerability |
| `VersionSource` | `HAS_SOURCE` | Version | SourceRepository | Version linked to source repo |
| `ProducedBySBOM` | `PRODUCED_BY_SBOM` | Version | SBOMRecord | Version produced by SBOM ingestion |
| `HasVersion` | `HAS_VERSION` | Project | Version | Project has version |

**Enums:**

| Enum | Values |
|------|--------|
| `ProjectType` | `Application (0)`, `Library (1)` |
| `DefectType` | `SAST (0)`, `SCA (1)` |
| `RiskStatus` | `ACCEPTED (2)`, `MITIGATED (1)`, `UNKNOWN (0)` |
| `PolicyType` | `BAD`, `GOOD`, `HOLD` (with `from_str()` factory) |
| `VexStatus` | `not_affected`, `affected`, `fixed`, `under_investigation` |
| `LicenseRiskCategory` | `permissive`, `weak_copyleft`, `strong_copyleft`, `proprietary`, `unknown` |

#### 3.1.2 Persistence Layer (`persistence.py`)

The `Persistence` class manages all write operations to FalkorDB using parameterized Cypher queries.

**Constructor parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `host` | `str` | FalkorDB hostname |
| `port` | `int` | FalkorDB port (default 6379) |
| `graph_name` | `str` | Graph name in FalkorDB |
| `password` | `str` | FalkorDB password |
| `ssl` | `bool` | Enable TLS (default True) |
| `ssl_ca_certs` | `str` | Path to CA certificate bundle |
| `internal_prefixes` | `list[tuple[str, str]]` | Prefix rules for INTERNAL labeling |

**Internal prefix configuration:**

The `INTERNAL_PREFIXES` environment variable uses the format `field:prefix,field:prefix,...` where `field` is one of `group`, `name`, or `purl`. The static method `Persistence.parse_internal_prefixes()` parses this string into validated tuples. The `is_internal()` method checks whether a project matches any configured prefix.

**Write operations:**

| Method | Description |
|--------|-------------|
| `create_project_version(version)` | MERGE a Version node on its identity properties, then set its one type label (`Application` wins) and, when internal, the configured internal label |
| `create_defect(defect)` | MERGE a Defect node |
| `create_dependency(parent, child)` | MERGE a DEPENDENCY_VERSION edge between two Version nodes |
| `create_version_defect(version_defect)` | MERGE a VERSION_DEFECT edge between a Version and Defect |
| `create_license(license)` | MERGE a License node (keyed on spdx_id); `risk_category` is set on create, and on match only by a real classification, never `unknown` |
| `create_version_license(version, license)` | MERGE a HAS_LICENSE edge (by purl) |
| `create_version_license_by_name(...)` | MERGE a HAS_LICENSE edge (by project_name/version_name) |
| `create_trust_score(trust_score)` | MERGE a TrustScore node (keyed on purl) |
| `link_version_to_trust_score(purl)` | MERGE a HAS_TRUST_SCORE edge |
| `update_trust_score_propagation(...)` | Update effective, inherited, min_path scores |
| `create_policy_annotation(annotation)` | MERGE a PolicyAnnotation node |
| `link_policy_to_version(annotation, version)` | MERGE a HAS_POLICY edge |
| `delete_policy_annotation(annotation_id)` | DETACH DELETE a PolicyAnnotation |
| `create_point_of_contact(poc)` | MERGE a PointOfContact node |
| `link_contact_to_version(poc, version)` | MERGE a CONTACT_FOR edge |
| `create_vex_statement(vex)` | MERGE a VexStatement node |
| `link_vex_to_version(vex, version)` | MERGE a HAS_VEX edge |
| `link_vex_to_defect(vex, defect)` | MERGE a REFERS_TO edge |
| `create_source_repository(repo)` | MERGE a SourceRepository node |
| `link_version_to_source(purl, repo_url)` | MERGE a HAS_SOURCE edge (by purl) |
| `link_version_to_source_by_name(...)` | MERGE a HAS_SOURCE edge (by name) |
| `create_sbom_record(...)` | MERGE an SBOMRecord node (record_id, format, etc.; `dependency_graph=` the processor's `SbomDependencyGraph`) |
| `link_version_to_sbom_record(purl, record_id)` | MERGE a PRODUCED_BY_SBOM edge |
| `update_defect_enrichment(...)` | Update enrichment metadata on Defect |
| `get_versions_by_purl(purl)` | Retrieve versions matching a package URL |
| `get_packages_needing_enrichment(...)` | Return purls where enrichment is stale or missing |
| `get_all_trust_scores()` | Retrieve all TrustScore nodes |
| `get_dependency_graph_for_propagation()` | Return adjacency list for trust score propagation |
| `create_indexes()` | Create all indexes (see Section 4.4); idempotent, returns `{created, existing, failed}` |
| `merge_duplicate_versions(dry_run=False)` | One-off: normalise Version identity text, then merge Version nodes with equal identity (made before 2026-12-30), never across groups; returns `groups`, `removed`, `normalised`; also `python -m sbom_graph_model.merge_duplicate_versions` |
| `merge_duplicate_keyed_nodes(dry_run=False)` | One-off (decision F2, 2026-12-31): normalise the keys in `KEYED_NODE_KEYS` (Defect, License, PointOfContact, SourceRepository, TrustScore, SBOMRecord, PolicyAnnotation, VexStatement) and merge the nodes that are then equal; blank-key nodes are counted, not deleted; returns `{"Label.prop": {groups, removed, normalised, blank}}`; also `--keyed-entities` on the script above |
| `add_inward_centrality_scores()` | Store inDegree on INTERNAL nodes: distinct other projects depending on the version (`DEPENDENCY_VERSION` only) |
| `add_outward_centrality_scores()` | Store outDegree on INTERNAL nodes: distinct other projects the version depends on (`DEPENDENCY_VERSION` only) |
| `refresh_version_flags(project_keys)` | Recompute `is_latest` / `is_latest_minor` / `latest_version` / `latest_approximate` for the given `(project_group, project_name)` keys (batches of 500; called after every ingest) |
| `refresh_all_version_flags()` | Backfill the flags for every project and write the `(:GraphMeta {key: 'version_flags'})` marker (Celery beat `refresh-version-flags`) |

**Cypher injection prevention:**

- Node labels are validated against `ALLOWED_PROJECT_TYPES` (a frozen set of CycloneDX 1.6 component types: Application, Library, Framework, Container, Platform, Device, Firmware, File, Machine-Learning-Model, Data) and checked with a safe-identifier regex before string interpolation.
- All property values use Cypher parameterized queries (`$param`).
- The internal label is the configured `FALKORDB_INTERNAL_LABEL` (default `INTERNAL`), checked with `_validate_secondary_label_fragment` and backtick-quoted before interpolation; labels read back from the graph (by `merge_duplicate_versions`) are checked with the safe-identifier regex.

#### 3.1.3 CycloneDX Processor (`cyclonedx/processor.py`)

`CycloneDXProcessor` parses CycloneDX JSON and persists the extracted graph.

**Entry point:** `process_cyclone_dx_json(app_id, public_app_id, gitlab_project_url, json_data)`

**Processing steps:**

1. Validate CycloneDX structure (metadata, components, dependencies, vulnerabilities).
2. Parse the root application from `metadata.component`.
3. Parse all components into `(Project, Version)` tuples keyed by `bom-ref`.
4. Parse dependency relationships from the `dependencies` array.
5. Extract `component.licenses[]` and create License nodes and HAS_LICENSE edges.
6. Extract source repository information from `component.externalReferences`.
7. Detect unlinked libraries and attach them to the root application.
8. Persist all Version nodes, DEPENDENCY_VERSION edges, Defect nodes, VERSION_DEFECT edges, License nodes, HAS_LICENSE edges, and SourceRepository nodes.

#### 3.1.4 SPDX Processor (`spdx/processor.py`)

`SPDXProcessor` parses SPDX 2.3 JSON documents and persists the extracted graph.

**Processing steps:**

1. Parse SPDX `packages[]` into Version nodes.
2. Parse `relationships[]` into DEPENDENCY_VERSION edges (mapping SPDX relationship types to dependency semantics).
3. Extract `licenseConcluded` and `licenseDeclared` fields into License nodes and HAS_LICENSE edges.
4. Extract `externalRefs` for source repository linking.
5. Parse `vulnerabilities[]` (if present) into Defect nodes.

#### 3.1.5 VEX Processor (`vex.py`)

`VexProcessor` parses OpenVEX JSON documents and links VEX statements to existing graph data.

**Processing steps:**

1. Parse OpenVEX document structure.
2. Map VEX statements to `VexStatement` nodes.
3. Link to existing `Defect` nodes via vulnerability ID matching.
4. Link to existing `Version` nodes via purl matching.

### 3.2 sonatype-lifecycle-release-listener

A Flask microservice that receives SonaType webhook events and triggers SBOM ingestion.

**Port:** 5000 (development) / 8000 (production via gunicorn)
**WSGI server:** gunicorn with distroless container image

#### 3.2.1 Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/health` | Health check (returns `{"status": "healthy"}`) |
| `POST` | `/webhook` | Receives SonaType webhook payloads |

#### 3.2.2 Webhook Processing Flow

The listener never writes to FalkorDB directly -- it verifies, fetches, and
enqueues; the actual graph write happens in the `ingest` Celery worker pool
(shared with `sbom-graph-api`'s async ingest path, see §3.3.x below).

1. Verify the `X-Nexus-Webhook-Signature` HMAC-SHA1 header against `WEBHOOK_SECRET`; reject unauthenticated requests (fail-closed).
2. Parse JSON payload; reject if missing or malformed.
3. Extract `applicationEvaluation`; ignore messages without it.
4. Verify `stage == "release"` (case-insensitive); ignore non-release stages.
5. Extract and validate `application.id` and `application.publicId` against their expected formats.
6. Fetch the CycloneDX SBOM from the SonaType API via `SonaTypeClient`.
7. Compute a deterministic `record_id` (`uuid5` over `public_app_id` + a SHA-256 content hash) and enqueue `sbom_graph_enrichment.ingest_tasks.ingest_cyclonedx` on the `ingest` queue via `celery_client.get_celery_client().send_task(...)`.
8. Best-effort, non-fatal: fetch a VEX document for the same application and enqueue `sbom_graph_enrichment.ingest_tasks.ingest_vex` on the `ingest` queue if one is available.
9. Return `202 Accepted` once enqueued (not `200`/`processed` -- the response only confirms the job was queued, not that it has landed in the graph).

#### 3.2.3 Configuration

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `SONATYPE_HOST` | Yes | -- | SonaType API hostname |
| `SONATYPE_USERNAME` | Yes | -- | SonaType API username |
| `SONATYPE_PASSWORD` | Yes | -- | SonaType API password |
| `SONATYPE_CACERTS` | No | `certs/ca_bundle.pem` | CA certificate path |
| `WEBHOOK_SECRET` | Yes | -- | HMAC-SHA1 shared secret for `/webhook`; unset rejects all requests (fail-closed) |
| `FALKORDB_HOST` | No | (empty) | Redis host backing the `ingest` Celery broker/result backend (same instance FalkorDB runs on) |
| `FALKORDB_PORT` | No | `6379` | Broker/result backend port |
| `FALKORDB_PASSWORD` | No | (empty) | Broker/result backend auth |
| `FALKORDB_USERNAME` | No | (empty) | Redis ACL user (`sbom-listener`, broker-only) |
| `FALKORDB_SSL` | No | `false` | Enable TLS to the broker/result backend |
| `FALKORDB_CACERTS` / `FALKORDB_CLIENT_CERT` / `FALKORDB_CLIENT_KEY` | No | (empty) | mTLS material when `FALKORDB_SSL=true` |
| `CELERY_BROKER_DB` / `CELERY_RESULT_DB` | No | `1` / `2` | Redis DB indexes for the broker/result backend, shared with `sbom-graph-enrichment` |

### 3.3 sbom-graph-api

A Flask web application providing reports, graph visualizations, programmatic APIs, SBOM ingestion endpoints, and JSON/Excel exports over the FalkorDB dependency graph.

**Port:** 8080 (development) / 8000 (production via gunicorn)
**WSGI server:** gunicorn with distroless container image
**Depends on:** `sbom-graph-model` (for SBOM ingestion and VEX processing)

#### 3.3.1 Service Layer

`FalkorDBService` (`services/falkordb_service.py`) encapsulates all read queries against FalkorDB. It uses iterative breadth-first traversal for transitive queries to handle cycles and FalkorDB's entity-match limits.

**Key design decisions:**

- Transitive queries use BFS one-depth-at-a-time, keyset-paged below FalkorDB's per-result row cap (`RESULTSET_SIZE`, 10,000, which cuts without an error). The chart sets the cap and the query timeouts explicitly (`falkordb.server.module`; `docs/design/falkordb-query-limits.md`), so Helm, `docker run` and the tests agree.
- Cycles are removed using DFS-based back-edge removal (O(V+E)), not `nx.simple_cycles()` which has exponential worst-case complexity.
- Visualizations skip scan_id filtering (`skip_scan_filter=True`) to show raw graph structure; reports use scan_id intersection for accuracy.
- Patch plan computation uses frontier-level BFS starting from a Defect node through VERSION_DEFECT and reverse DEPENDENCY_VERSION edges.
- Trust score queries retrieve pre-computed scores stored by the enrichment pipeline.

#### 3.3.2 Authentication

Authentication is optional, controlled by `AUTH_ENABLED` environment variable.

| Method | Description |
|--------|-------------|
| **LDAP** | Bind authentication with group-based authorization (admin/user groups) |
| **Local users** | SQLite-backed user storage with PBKDF2-SHA256 password hashing (600,000 iterations) |
| **JWT tokens** | API token management with encrypted SQLite storage (Fernet); every API token expires (default 90, max 365 days) and is checked against the store by `jti` on each request, so revoke and delete take effect at once; admin rights are resolved per request from the user store or LDAP groups, never from a token claim |

When enabled, all endpoints except `/health` and `/ready` require authentication via session cookie or `Authorization: Bearer <token>` header.

**Login sessions (threat model S7; design `docs/design/s7-session-revocation.md`).** Every interactive login (LDAP, first user, local, forced password change, self-service password change) goes through `routes.auth._start_login`, which records a row in the token database's `login_sessions` table (`sid_hash` = SHA-256 of a 32-byte random `sid`, `username`, `auth_method`, `created_at`, `expires_at` = `SESSION_MAX_HOURS`, default 12, or 8 for LDAP without a service bind, `revoked_at`, `revoked_reason`, and for LDAP with a service bind `directory_id` and `directory_dn`; no IP address or user agent; rows deleted 30 days after they end by a sweep at login). The `sid` goes in the Flask session and the access JWT; browser login issues no refresh JWT. Each request is checked once (`validate_login_session`, the second `before_request` hook, after the request ID): the row must exist, belong to the user, be unrevoked and unexpired; a local user must exist, be enabled and have `sessions_valid_after` (set in the same write as a password change or reset and a disable, after that write has taken the SQLite write lock) no later than the session's start, which is the start of the sign-in request; recording a local session re-checks, in the same transaction, that the verified password hash is still stored, the user is enabled and `sessions_valid_after` has not passed it; an LDAP user with `LDAP_BIND_DN` must have an `ACTIVE` directory status (a BASE read of the entry DN recorded at login, filtered by `LDAP_ACTIVE_FILTER` when set; `ACTIVE` needs the sign-in group rules and no disable marker: AD `userAccountControl` bit 0x2, `nsAccountLock: TRUE`, `pwdAccountLockedTime`) whose immutable identifier (`entryUUID`, else `objectGUID`, else the DN) equals the one recorded on the session or API token at login (a session or API token without one is refused; API tokens are refused without one in no-bind mode too, where login records `dn:<bound DN>`, so every LDAP API token from before the upgrade must be re-created: maintainer decision, 2026-12-30); cached 60 s per worker; on a directory error the last `ACTIVE` answer is used for at most `LDAP_STATUS_STALE_SECONDS`, default 300, cap 900; no revocation is ever written from a directory answer). The JWT blocklist loader is exhaustive: `api_token` → token store (plus the LDAP status), `access`/`refresh` → the same session check, anything else rejected; verdicts and the user row are cached per request. A request whose valid JWT names a different login than its session cookie ignores the cookie. Logout, disable, delete, password change and reset revoke rows (audited, never logging the `sid`), and API tokens minted from a revoked session (`tokens.created_by_sid_hash`) are revoked with it; for disable, delete, password change and reset this happens inside the user store's own transaction, because the user store and the token store must share one SQLite file (`TOKEN_DB_PATH`; the app refuses to start otherwise). An API token is also refused if it was created (stamped with the start of its request) before the owner's `local_users.tokens_valid_after`, which is set at creation, admin reset, disable and a self-service password change unless "Keep my API tokens" is ticked; with the token rows marked revoked in the same write, so disable, delete and reset end every API token of the account however it was created, and re-enabling revives none. Logout accepts an `Origin` equal to the request's origin or to `PUBLIC_ORIGIN`, compared exactly. With LDAP and no service bind, an API token minted from a session expires no later than that session. The token database is per-pod SQLite, so the API runs one replica until it moves to a shared store (RR2); the chart refuses more.

#### 3.3.3 Configuration

The `AppConfig` dataclass loads all configuration from environment variables:

| Subsystem | Key Variables |
|-----------|---------------|
| **App** | `FLASK_DEBUG`, `FLASK_HOST`, `FLASK_PORT`, `FLASK_SECRET_KEY`, `AUTH_ENABLED`, `SESSION_MAX_HOURS`, `PUBLIC_ORIGIN` |
| **FalkorDB** | `FALKORDB_HOST`, `FALKORDB_PORT`, `FALKORDB_USERNAME`, `FALKORDB_PASSWORD`, `FALKORDB_GRAPH_NAME`, `FALKORDB_INTERNAL_LABEL` |
| **TLS** | `TLS_ENABLED`, `TLS_CERT_FILE`, `TLS_KEY_FILE`, `TLS_CA_FILE` |
| **JWT** | `JWT_SECRET_KEY`, `JWT_ACCESS_TOKEN_EXPIRES_HOURS`, `JWT_REFRESH_TOKEN_EXPIRES_DAYS`, `JWT_ALGORITHM` |
| **LDAP** | `LDAP_ENABLED`, `LDAP_SERVER`, `LDAP_PORT`, `LDAP_BASE_DN`, `LDAP_ADMIN_GROUPS`, `LDAP_USER_GROUPS`, `LDAP_BIND_DN`, `LDAP_CONNECT_TIMEOUT`, `LDAP_RECEIVE_TIMEOUT`, `LDAP_STATUS_STALE_SECONDS`, `LDAP_ACTIVE_FILTER` |
| **Token DB** | `TOKEN_DB_PATH`, `TOKEN_DB_ENCRYPTION_KEY` |

### 3.4 sbom-graph-enrichment

A Celery-based enrichment pipeline that continuously enriches packages with vulnerability, license, and trust score data from external APIs.

**Package:** `sbom_graph_enrichment`
**Version:** 0.1.0
**Build system:** hatchling
**Dependencies:** `sbom-graph-model`, `celery>=5.4.0`, `redis>=5.0.0`, `httpx>=0.28.0`

#### 3.4.1 Celery Configuration (`celery_app.py`)

| Setting | Value | Description |
|---------|-------|-------------|
| Broker | `redis://<FALKORDB_HOST>:<PORT>/<CELERY_BROKER_DB>` | Reuses FalkorDB's Redis (DB 1 by default) |
| Result backend | `redis://<FALKORDB_HOST>:<PORT>/<CELERY_RESULT_DB>` | Redis DB 2 by default |
| `result_expires` | `86400` | 24-hour TTL on result keys |
| `task_serializer` | `json` | JSON serialization |
| `task_acks_late` | `true` | Acknowledge after completion |
| `worker_prefetch_multiplier` | `1` | One task at a time per worker |
| `task_default_queue` | `enrichment` | Dedicated queue name |

**Beat schedule:**

| Task | Default Interval | Condition |
|------|-----------------|-----------|
| `enrich_all_packages` | 3600s (`ENRICHMENT_INTERVAL`) | Always |
| `propagate_effective_scores` | 7200s (`TRUST_SCORE_INTERVAL`) | When `TRUST_SCORE_ENABLED=true` |

**Log redaction:** A `_RedactSecretsFilter` on `celery` and `kombu` loggers replaces Redis passwords in broker URLs with `*****`.

**Worker process init:** A `@worker_process_init` signal handler caches a `Persistence` instance and `httpx.Client` per worker process to avoid creating new connections per task.

#### 3.4.2 Certifiers

All certifiers implement the abstract `Certifier` interface with `name` property and `enrich(purl, *, client)` method, returning a list of `Finding` objects.

| Certifier | Module | External API | Rate Limit | Purpose |
|-----------|--------|--------------|------------|---------|
| OSV | `certifiers/osv.py` | `POST https://api.osv.dev/v1/query` | 100 req/min | Vulnerability data by PURL |
| ClearlyDefined | `certifiers/license.py` | `GET https://api.clearlydefined.io/definitions/{coord}` | None | License and risk category data |
| OpenSSF Scorecard | `certifiers/scorecard.py` | `GET https://api.scorecard.dev/projects/github.com/{owner}/{repo}` | 30 req/min | Security practices scoring. Runs after `source_repo`; the GitHub URL comes only from deps.dev (this run's `SOURCE_REPO` finding or a stored `FROM_REPO` edge), never from the SBOM's VCS claim |
| Sonatype OSS Index | `certifiers/ossindex.py` | `POST https://ossindex.sonatype.org/api/v3/component-report` | 60/120 req/min | Vulnerability data (optional auth) |
| deps.dev | `certifiers/depsdev.py` | `GET https://api.deps.dev/v3/systems/{system}/packages/{pkg}/versions/{ver}` | 150 req/min | Package metadata, advisories, Scorecard |
| EOL | `certifiers/eol.py` | `GET https://endoflife.date/api/{product}/{cycle}.json` | Unspecified | End-of-life status (FindingKind.EOL) |
| Source Repository | `certifiers/source_repo.py` | `GET https://api.deps.dev/v3/systems/{system}/packages/{pkg}/versions/{ver}` | 150 req/min | Source repo linking with SSRF host allowlist (FindingKind.SOURCE_REPO) |

**Finding kinds:** `FindingKind` enum: `VULNERABILITY`, `LICENSE`, `SCORECARD`, `OSSINDEX`, `DEPSDEV`, `EOL`, `SOURCE_REPO`

**Rate limiting:** Each certifier implements token-bucket rate limiting to respect external API limits.

**Internal packages:** no certifier is run for an internal package, in any spelling of its purl (prefix rules with the admin overlay in canonical form, internal-labelled nodes, internal `upstream_key`s; `upstream.internal_guard.InternalGuard`, fail closed). `enrich_all_packages` does not dispatch one, `enrich_package` refuses one before any certifier and stores nothing for it, and every certifier (and the OSS Index batch) checks again (`certifiers/outbound.py`).

**Response bounds:** every certifier uses the worker's shared client (`bounded_http.bounded_client`): `Accept-Encoding: gzip` only, other content codings refused, gzip inflated in bounded steps, body cut at 32 MiB raw or decoded (`ResponseBodyRefused`, an `httpx.DecodingError`). A refused body is not retried: that certifier is recorded in `Version.enrichment_refused`, the other certifiers' results are kept and `last_enriched_at` is stamped.

**PURL-to-coordinate mapping:** The ClearlyDefined and deps.dev certifiers map PURLs to provider-specific coordinate formats (maven, npm, pypi, nuget, gem, golang, cargo).

#### 3.4.3 Trust Score Calculator (`certifiers/trust_score.py`)

The `TrustScoreCalculator` aggregates findings from all certifiers into a composite 0-10 trust score across four weighted categories:

| Category | Weight Variable | Default | Sources |
|----------|----------------|---------|---------|
| Security practices | `TRUST_SCORE_WEIGHT_SECURITY` | 0.3 | Scorecard, deps.dev |
| Vulnerability profile | `TRUST_SCORE_WEIGHT_VULNERABILITY` | 0.3 | OSV, OSS Index |
| Maintenance health | `TRUST_SCORE_WEIGHT_MAINTENANCE` | 0.2 | deps.dev activity |
| Supply chain hygiene | `TRUST_SCORE_WEIGHT_SUPPLY_CHAIN` | 0.2 | Provenance, signatures |

**Confidence** is computed as the ratio of available data sources to total expected sources.

#### 3.4.4 Celery Tasks (`tasks.py`)

| Task | Description |
|------|-------------|
| `enrich_package` | Enrich a single PURL with selected certifiers; persist vulnerabilities, licenses; optionally trigger `compute_trust_score`. Retries up to 3 times with 60s delay. |
| `enrich_all_packages` | Load all PURLs from the graph; dispatch `enrich_package` in batches of 500. |
| `compute_trust_score` | Compute direct trust score from findings; persist TrustScore node and HAS_TRUST_SCORE edge. |
| `propagate_effective_scores` | Depth-bounded bottom-up propagation of inherited risk (one round per depth level, up to `TRUST_SCORE_MAX_DEPTH`). Computes `effective_score`, `inherited_score`, `min_path_score`, and `dep_count`. |

#### 3.4.5 Score Propagation

Trust scores propagate bottom-up through the dependency graph:

- **Alerting** -- When `effective_score` or `min_path_score` falls below `TRUST_SCORE_ALERT_THRESHOLD` (default 4.0), the propagation task emits WARNING-level logs. The weakest path is checked because the effective score averages dependencies and so dilutes one very weak dependency among healthy ones. The task result reports `alerts` and `alerts_weakest_path` (alerts raised only by the weakest path).
- **Alpha blending** -- Direct and inherited scores combined via `TRUST_SCORE_ALPHA` (default 0.4)
- **Decay** -- Transitive influence decays by `TRUST_SCORE_DECAY` (default 0.8) per depth level: each dependency passes up `direct + δ × (effective − direct)`, so a dependency at depth k carries relative weight δ^(k−1). Must be in `[0, 1]`
- **Max depth** -- Influence reaches a package from at most `TRUST_SCORE_MAX_DEPTH` (default 20, must be ≥ 1) levels below it; this bounds `effective_score`, `inherited_score`, `min_path_score` and `dep_count`. Values are computed in rounds, each using only the previous round's results, so the output is independent of iteration order and a dependency cycle is unrolled to the depth limit rather than cut at an arbitrary node
- **min_path_score** -- Tracks the lowest trust score along any dependency path (identifies weakest links)

#### 3.4.6 Connection Management (`persistence_helpers.py`)

| Function | Description |
|----------|-------------|
| `create_persistence()` | Build a new `Persistence` from environment variables |
| `get_persistence()` | Return per-process cached `Persistence` (falls back to `create_persistence()`) |
| `get_http_client()` | Return per-process cached `httpx.Client` |
| `_on_worker_process_init()` | Celery signal handler: create and cache Persistence + httpx.Client at worker startup |
| `_reset_persistence()` | Clear caches (for testing) |

### 3.5 Umbrella Helm Chart

Located at `helm/charts/sbom-graph/`, this chart deploys the full platform into Kubernetes.

**Chart name:** `sbom-graph`
**Chart version:** `0.1.0`

#### 3.5.1 Deployed Resources

| Template | Resource | Description |
|----------|----------|-------------|
| `falkordb-deployment.yaml` | Deployment | FalkorDB server with optional TLS init container |
| `falkordb-service.yaml` | Service | ClusterIP service on port 6379 |
| `falkordb-pvc.yaml` | PersistentVolumeClaim | Persistent storage (default 5Gi) |
| `falkordb-secret.yaml` | Secret | FalkorDB password (auto-generated if empty); in cert-manager mode also the `tls-reloader` ACL user's password and its SHA-256 (generated, reused on upgrade) |
| `tls-secret.yaml` | Secret | Chart-generated or user-provided TLS material: CA, FalkorDB server, shared client and API HTTPS certificates, plus a CA-only Secret for Traefik |
| `falkordb-certificates.yaml` | Certificate, Issuer | cert-manager mode (`falkordb.tls.certManager.enabled`, the production profile): server, client and API certificates, and an optional chart-created CA |
| `serverstransport.yaml` | ServersTransport | Traefik ingress-to-API TLS: verifies the API certificate against the chart CA and the API Service name |
| `sbom-graph-api-deployment.yaml` | Deployment | sbom-graph-api application |
| `sbom-graph-api-service.yaml` | Service | ClusterIP service for sbom-graph-api |
| `sbom-graph-api-secret.yaml` | Secret | Flask, JWT, and token DB encryption keys |
| `sbom-graph-api-pvc.yaml` | PersistentVolumeClaim | Token database storage (1Gi) |
| `sonatype-lifecycle-release-listener-deployment.yaml` | Deployment | Release listener microservice |
| `webhook-secret.yaml` | Secret | HMAC secret for webhook verification |
| `enrichment-worker-deployment.yaml` | Deployment | Celery worker pods (configurable replicas) |
| `enrichment-beat-deployment.yaml` | Deployment | Celery beat scheduler (single replica, Recreate strategy) |
| `enrichment-networkpolicy.yaml` | NetworkPolicy | Egress rules for workers (DNS, FalkorDB, HTTPS) and beat (DNS, FalkorDB only) |
| `ossindex-secret.yaml` | Secret | OSS Index API credentials (when trust score enabled) |
| `init-data-job.yaml` | Job | Preloads demo data from `scripts/populate_acme_corp.py` |

#### 3.5.2 Key Helm Values

```yaml
global:
  internalPrefixes: "group:com.acme,name:acme-"

falkordb:
  image: { repository: falkordb/falkordb-server, tag: v4.24.1 }
  password: ""                # Auto-generated if empty
  persistence: { enabled: true, size: 5Gi }
  tls: { enabled: true, key: "", cert: "" }

sbomGraphApi:
  image: { repository: sbom-graph-api, tag: latest }
  replicas: 1
  secrets:
    flaskSecretKey: ""        # Auto-generated if empty
    jwtSecretKey: ""          # Auto-generated if empty
    tokenDbEncryptionKey: ""  # Auto-generated if empty
  tokenDb:
    persistence: { enabled: true, size: 1Gi }

releaseListener:
  image: { repository: sonatype-lifecycle-release-listener, tag: latest }
  replicas: 1
  webhookSecret: ""           # Auto-generated if empty

enrichment:
  enabled: true
  image: { repository: sbom-graph-enrichment, tag: latest }
  replicas: 1
  interval: "3600"
  sources: ["osv", "clearlydefined", "scorecard", "ossindex", "depsdev", "eol", "source_repo"]
  celeryBrokerDb: "1"
  celeryResultDb: "2"
  concurrency: 2
  trustScore:
    enabled: true
    interval: "7200"
    alpha: "0.4"
    decay: "0.8"
    maxDepth: "20"
    alertThreshold: "4.0"
    weights: { security: "0.3", vulnerability: "0.3", maintenance: "0.2", supplyChain: "0.2" }
    ossindex: { user: "", token: "" }
  networkPolicy:
    enabled: false

initData:
  enabled: true

graphName: "acme-corp"
```

When `falkordb.tls.enabled` is true and `key`/`cert` are empty, an init container generates self-signed certificates.

### 3.6 sbom-graph-cli

A standalone CLI for ingestion, querying, policy annotation, and report export.
Communicates with sbom-graph-api via HTTP; no direct FalkorDB dependency.

**Package:** `sbom_graph_cli`
**Version:** 0.1.0
**Build system:** hatchling
**Dependencies:** `click`, `httpx`, `rich`

#### 3.6.1 Commands

| Command | Description |
|--------|-------------|
| `ingest <file>` | Upload CycloneDX or SPDX SBOM (auto-detects format) |
| `query vulns <purl>` | List vulnerabilities for a package |
| `query deps <purl>` | List dependencies (direct and transitive) |
| `query dependants <purl>` | List dependants (reverse dependencies) |
| `query patch-plan <defect_id>` | Show patch plan for a vulnerability |
| `policy annotate <purl> --type bad\|good\|hold` | Create policy annotation (bad/good/hold) |
| `export <report_name>` | Export report (json/excel) |

#### 3.6.2 Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `SBOM_GRAPH_API_URL` | `http://localhost:5000` | Base URL of the sbom-graph API |
| `SBOM_GRAPH_TOKEN` | (none) | API token for authentication |

#### 3.6.3 CI/CD Integration

- Exit codes: 0 = success, 1 = policy violations, 2 = error.
- `--output json` for machine-parseable output in pipelines.

## 4. Graph Database Schema

### 4.1 Schema Diagram

```mermaid
graph TD
    subgraph "Node Types"
        V["Version<br/>─────────────<br/>name, project_name,<br/>project_group, type,<br/>package_url, sbom_format,<br/>scan_id, scan_ids, app_id,<br/>public_id, repo, team,<br/>inDegree, outDegree"]
        D["Defect<br/>─────────────<br/>id, severity, cvss,<br/>cvss_string, cwes,<br/>source, aliases,<br/>last_enriched_at,<br/>enrichment_source"]
        L["License<br/>─────────────<br/>spdx_id, name,<br/>url, risk_category"]
        T["TrustScore<br/>─────────────<br/>purl, direct_score,<br/>effective_score,<br/>inherited_score,<br/>min_path_score,<br/>confidence, dep_count,<br/>category scores,<br/>sources_used, scored_at"]
        P["PolicyAnnotation<br/>─────────────<br/>annotation_id, type,<br/>justification,<br/>created_by, created_at,<br/>expires_at"]
        VX["VexStatement<br/>─────────────<br/>statement_id, status,<br/>justification,<br/>impact_statement,<br/>action_statement,<br/>source_document,<br/>timestamp"]
        POC["PointOfContact<br/>─────────────<br/>email, team,<br/>slack_channel"]
        SR["SourceRepository<br/>─────────────<br/>url, vcs_type,<br/>namespace, name,<br/>tag, commit"]
        SB["SBOMRecord<br/>─────────────<br/>record_id, format,<br/>tool_name, tool_version,<br/>ingested_at, source,<br/>document_hash,<br/>root_purl, root_version,<br/>unlinked_count,<br/>has_dependency_graph"]
    end

    subgraph "Additional Labels on Version"
        AL1[Application]
        AL2[Library]
        AL3[Framework]
        AL4[Container]
        AL5[INTERNAL]
    end

    V -->|"DEPENDENCY_VERSION"| V
    V -->|"VERSION_DEFECT"| D
    V -->|"HAS_LICENSE"| L
    V -->|"HAS_TRUST_SCORE"| T
    V -->|"HAS_POLICY"| P
    V -->|"HAS_VEX"| VX
    V -->|"HAS_SOURCE"| SR
    V -->|"PRODUCED_BY_SBOM"| SB
    VX -->|"REFERS_TO"| D
    POC -->|"CONTACT_FOR"| V

    style V fill:#4a90d9,color:#fff
    style D fill:#d94a4a,color:#fff
    style L fill:#d9a84a,color:#fff
    style T fill:#4ad94a,color:#fff
    style P fill:#9b59b6,color:#fff
    style VX fill:#1abc9c,color:#fff
    style POC fill:#e67e22,color:#fff
    style SR fill:#34495e,color:#fff
    style SB fill:#8e44ad,color:#fff
```

### 4.2 Node Details

#### Version Node

Primary label: `Version`. Additional labels are applied based on CycloneDX component type and internal prefix matching.

| Label | Applied When |
|-------|-------------|
| `Application` | `type == "application"` |
| `Library` | `type == "library"` |
| `Framework` | `type == "framework"` |
| `Container` | `type == "container"` |
| `Platform` | `type == "platform"` |
| `Device` | `type == "device"` |
| `Firmware` | `type == "firmware"` |
| `File` | `type == "file"` |
| `Machine-Learning-Model` | `type == "machine-learning-model"` |
| `Data` | `type == "data"` |
| `INTERNAL` (or `FALKORDB_INTERNAL_LABEL`) | Project matches any configured internal prefix, in its raw or any canonical spelling (`sbom_graph_model.upstream_key.matches_internal_rules`) |

**Identity key:** `(name, project_name, project_group, package_url)` -- the properties alone identify a Version node; no label is part of the identity pattern. **A missing value is equal only to a missing value** (decision F1, 2026-12-31): a field missing from the input must be missing on the node (`WHERE v.f IS NULL`), and a present one must be equal, for the write and for every lookup by identity (`create_dependency`, `create_version_defect`, the `scan_ids` append, the `*_by_name` links, which take `package_url=` and match a missing version too, and the ingest link to the `SBOMRecord`, review M1). Identity values are text: a number is stored as its text, and another JSON type is refused (review M2, `identity_text.coerce_identity`). Because FalkorDB's MERGE cannot carry that guard, `create_project_version` is one query: a guarded `OPTIONAL MATCH` (the guard on the clause itself, since FalkorDB v4.24.1 drops a `WITH ... WHERE` after a leading `OPTIONAL MATCH`), a `CREATE` when nothing was found, and a guarded `MATCH` for the rest; FalkorDB runs a writing query under the graph's write lock, so concurrent ingests of one identity make one node. Before 2026-12-31 the null fields were left out of a MERGE pattern, so a no-group, no-purl occurrence merged into a grouped node with a purl; those past mis-merges cannot be split back, and re-ingesting the affected SBOMs creates the correct nodes. The read-only `python -m sbom_graph_model.report_mismerges` lists what the graph still shows of them: pairs of a node and an under-specified node of the same project (equal on every field the second has, which lacks at least one), with their evidence (a parent linked to both, a record linked to both, or both existing), and the SBOM records ingested before 2.0.0 (no `has_dependency_graph`) with no 2.0.0 record of the same `document_hash`. After the lookup, in the same query, the node gets exactly one type label (`Application` wins over every other type, so a component occurrence never demotes an application, and `type` follows the label) and, when the prefix rules say so, the internal label (added, never removed by ingest; adding it removes any `upstream_key`). Before 2026-12-30 the type and internal labels were in the MERGE pattern, so the root of one SBOM and the same package as a component of another, or the worker's and the API's view of its internal status, gave two nodes; `merge_duplicate_versions` merges those (Section 3.1.2). **Identity text** (review D3, 2026-12-30): the four values are stored without leading or trailing ASCII whitespace, and a value that is then empty is omitted, so `""`, whitespace and null are one identity (`sbom_graph_model.identity_text.normalise_identity`, applied by both processors and by every `Persistence` method that finds a Version by identity or purl). FalkorDB v4.24.1's string index trims that whitespace when it indexes a value but not when it looks one up, so a blank or padded value could not be found and every ingest of it made a new node. A blank `project_name` is refused; a blank version counts as missing. `merge_duplicate_versions` normalises older nodes before it merges.

**Version-scope properties** (`sbom_graph_model.version_flags`, design in `docs/design/version-scope-filtering.md`):

| Property | Type | Meaning |
|----------|------|---------|
| `is_latest` | `boolean` | This version string is the project's latest release: highest SemVer, pre-releases excluded unless the project has only pre-releases; ordered by first SBOM ingest time when any version of the project is not SemVer |
| `is_latest_minor` | `boolean` | Latest release of its `major.minor` line (same as `is_latest` for non-SemVer projects) |
| `latest_version` | `string` | The project's latest release |
| `latest_approximate` | `boolean` | `true` when the ordering used ingest time |

The flags are recomputed for the projects in each ingested SBOM (worker and `?sync=true` paths) and for every project by the daily `refresh-version-flags` beat task, which also writes `(:GraphMeta {key: 'version_flags', backfilled_at})`. Indexed: `Version.is_latest`, `Version.is_latest_minor`, `GraphMeta.key`. A version with no flag counts as in scope everywhere.

**Upstream package identity** (`sbom_graph_model.upstream_key`, design in `docs/design/dependency-freshness-upstream.md` §4.1): ingest sets `upstream_key = "<SYSTEM>:<canonical name>"` (e.g. `MAVEN:org.apache.logging.log4j:log4j-core`, `NPM:@babel/core`, `PYPI:zope-interface`) on external `Version` nodes whose purl type deps.dev covers (`golang`, `gem`, `npm`, `cargo`, `maven`, `pypi`, `nuget`). Nodes that are internal (by a prefix rule, in the raw or any canonical spelling), or already carry `INTERNAL` or `FALKORDB_INTERNAL_LABEL`, get none, and the enrichment refresh never sends a key that the purl of any internal-labelled node maps to (review finding H1); so do purls with a `repository_url` qualifier and malformed purls. It is written in the Version MERGE query. Indexed: `Version.upstream_key` (by `create_indexes()`; the ingest write does not depend on the index).

**Precomputed freshness rows** (`sbom_graph_model.freshness_rows`, design `docs/design/dependency-freshness-upstream.md` §15): the enrichment task `refresh_freshness_rows` (beat, every `FRESHNESS_ROWS_INTERVAL`, lock `enrichment:freshness_rows:lock` in the broker DB) writes one `FreshnessRow` node per row of the latest-scope dependency-freshness report (consumer and library display fields, copies of the library's `upstream_*` fields, the build-time status, and its position in each variant's order) and one `FreshnessSummary` node per (variant, library), into slot `A` or `B` (labels `FreshnessSlot<slot>`, `FreshnessRow<slot><variant>`, `FreshnessSummary<slot><variant>`, variants `L`, `LA`, `M`, `MA`). `GraphMeta {key: 'freshness_rows'}` names the current slot and generation, `computed_at`, the internal label and each variant's totals; a run allocates its generation, clears older generations of the other slot, fills it, and flips the marker in one write that also checks the slot still holds every row and summary written; it never deletes from the current slot. An export whose generation loses rows mid-stream fails (`FreshnessRowsChanged`) instead of ending early. No upstream version is stored for a version that is not listed upstream or whose lookup failed. The API reads them (`PrecomputedFreshnessReader`) and recomputes staleness per request. No outbound calls; no index.

**Consumer properties** (`sbom_graph_model.consumer_flags`): how many applications consume this version, directly or transitively (an application consumes itself). They drive the vulnerability lists, which scope by consuming applications.

| Property | Type | Counts applications that are |
|----------|------|------------------------------|
| `latest_internal_app_count`, `latest_internal_app_sample` | `int`, `string[]` (≤5 `name@version`) | internal and `is_latest` |
| `latest_minor_internal_app_count`, `latest_minor_internal_app_sample` | `int`, `string[]` | internal and `is_latest_minor` |
| `latest_app_count`, `latest_app_sample` | `int`, `string[]` | `is_latest` (any label) |
| `latest_minor_app_count`, `latest_minor_app_sample` | `int`, `string[]` | `is_latest_minor` (any label) |
| `internal_app_count` | `int` | internal (any version) |
| `consumers_approximate` | `boolean` | written by an ingest-time refresh (raises counts, never lowers them) |
| `consumers_read_at` | `string` | ISO time the writing computation read the graph; the backfill does not overwrite newer values |

The daily backfill computes them exactly, after the version flags, in Python over the dependency edges. An application counts as latest when its own `is_latest` / `is_latest_minor` says so: latest is a property of a project (group and name) over all of its versions, application or not (a missing flag counts as latest). Each ingest refreshes them in the safe direction, walking from the ingested versions (or, without version keys, every version of the ingested projects) and stamping `consumers_read_at` before it reads. The merge runs in the write query against the stored value and never stores a zero; ingested nodes nothing depends on are written exactly. A count that may have become non-zero is cleared to `null`, which the API treats as consumed. A failed or over-large refresh, or a prefix-rule labelling run that labels any node, sets `GraphMeta.consumers_stale = true` and `consumers_stale_at` (reported as `version_flags_complete: false`). The backfill's marker clears it only if it was set before the backfill started.

Direct-dependant properties (`sbom_graph_model.direct_flags`, design §9): `latest_internal_direct_count`, `latest_minor_internal_direct_count`, `latest_direct_count`, `latest_minor_direct_count`, `internal_direct_count`, and `<variant>_direct_sample` (up to 5 `name@version`) for the four latest variants. They count the `Version` nodes with a `DEPENDENCY_VERSION` edge to the node, by those nodes' own flags and INTERNAL label (an unflagged dependant counts as latest). One Cypher statement per 500 ids recomputes them exactly from current flags: in the backfill for every node, and after each ingest for the ingested nodes and their direct dependencies. A failure marks the flags stale.

#### Defect Node

**MERGE key:** `(id)` -- the vulnerability identifier (e.g., CVE-2021-44228). Like every keyed node's key, stored and looked up in its normalised form, and a blank one is not written (decision F2, 2026-12-31; see `merge_duplicate_keyed_nodes`).

| Property | Type | Description |
|----------|------|-------------|
| `id` | string | Vulnerability identifier (CVE, GHSA, OSV) |
| `severity` | string | Severity level |
| `cvss` | float | CVSS score |
| `cvss_string` | string | CVSS vector string |
| `cwes` | list of int | CWE identifiers |
| `source` | list of string | Data sources |
| `aliases` | list of string | Alternative identifiers for the same vulnerability |
| `last_enriched_at` | string | ISO timestamp of last enrichment |
| `enrichment_source` | string | Source of enrichment data (sbom, osv, nvd) |

#### License Node

**MERGE key:** `(spdx_id)` -- the SPDX license identifier.

| Property | Type | Description |
|----------|------|-------------|
| `spdx_id` | string | SPDX license ID (e.g., "MIT", "Apache-2.0") |
| `name` | string | Human-readable license name |
| `url` | string | License text URL |
| `risk_category` | string | One of: permissive, weak_copyleft, strong_copyleft, proprietary, unknown |

#### TrustScore Node

**MERGE key:** `(purl)` -- the package URL uniquely identifies a trust score record.

| Property | Type | Description |
|----------|------|-------------|
| `purl` | string | Package URL (MERGE key) |
| `direct_score` | float | Direct score 0-10 |
| `effective_score` | float | Effective score 0-10 (after propagation) |
| `inherited_score` | float | Inherited score from dependencies 0-10 |
| `min_path_score` | float | Lowest score along any dependency path 0-10 |
| `confidence` | float | Confidence 0-1 (data completeness) |
| `dep_count` | int | Number of distinct scored packages reachable within `TRUST_SCORE_MAX_DEPTH` levels (direct + transitive, the package itself excluded) |
| `security_practices_score` | float | Security practices category 0-10 |
| `vulnerability_profile_score` | float | Vulnerability profile category 0-10 |
| `maintenance_health_score` | float | Maintenance health category 0-10 |
| `supply_chain_hygiene_score` | float | Supply chain hygiene category 0-10 |
| `sources_used` | list of string | Data sources that contributed |
| `scored_at` | string | ISO timestamp |

#### PolicyAnnotation Node

**MERGE key:** `(annotation_id)` -- auto-generated UUID.

| Property | Type | Description |
|----------|------|-------------|
| `annotation_id` | string | Unique identifier |
| `type` | string | One of: bad, good, hold |
| `justification` | string | Reason for the annotation |
| `created_by` | string | User who created the annotation |
| `created_at` | string | ISO timestamp |
| `expires_at` | string | Optional expiry: a future ISO 8601 date-time with a time zone, stored as UTC `+00:00`. After it, the annotation no longer affects the policy gate, violations or report badges; the gate still lists it with `expired: true`. A stored value that is not a date keeps applying |

**Deletion is a soft delete.** The API relabels the node
`DeletedPolicyAnnotation`, replaces `HAS_POLICY` with `HAD_POLICY`, and adds
`deleted_by`, `deleted_at` and `package_url`. Only the creator or an admin
may delete. The policy gate and every report match only `HAS_POLICY` to
`:PolicyAnnotation`, so tombstones never affect a verdict.
`Persistence.delete_policy_annotation()` in `sbom-graph-model` still hard
deletes; the API does not use it.

#### VexStatement Node

**MERGE key:** `(statement_id)` -- auto-generated identifier.

| Property | Type | Description |
|----------|------|-------------|
| `statement_id` | string | Unique identifier |
| `status` | string | One of: not_affected, affected, fixed, under_investigation |
| `justification` | string | VEX justification |
| `impact_statement` | string | Impact description |
| `action_statement` | string | Recommended action |
| `source_document` | string | Source VEX document reference |
| `timestamp` | string | ISO timestamp |

#### PointOfContact Node

**MERGE key:** `(email)` -- email address of the contact.

| Property | Type | Description |
|----------|------|-------------|
| `email` | string | Contact email |
| `team` | string | Team name |
| `slack_channel` | string | Slack channel for notifications |

#### SourceRepository Node

**MERGE key:** `(url)` -- repository URL.

| Property | Type | Description |
|----------|------|-------------|
| `url` | string | Repository URL |
| `vcs_type` | string | VCS type (git, svn, etc.) |
| `namespace` | string | Repository namespace/owner |
| `name` | string | Repository name |
| `tag` | string | Release tag |
| `commit` | string | Commit hash |

#### SBOMRecord Node

**MERGE key:** `(record_id)` -- unique identifier (UUID).

| Property | Type | Description |
|----------|------|-------------|
| `record_id` | string | Unique identifier (UUID) |
| `format` | string | SBOM format ("cyclonedx" or "spdx") |
| `tool_name` | string | Optional tool that generated the SBOM |
| `tool_version` | string | Optional tool version |
| `serial_number` | string | Optional CycloneDX serialNumber |
| `ingested_at` | string | ISO timestamp of ingestion |
| `source` | string | Ingestion source ("webhook", "api_upload", "cli") |
| `document_hash` | string | Optional SHA-256 hash of the SBOM document |
| `root_purl` | string | The root component's purl (absent when it has none) |
| `root_project_group`, `root_project_name`, `root_version` | string | The root's version key, matching its `Version` node's `project_group` (`""` when none), `project_name` and `name` |
| `unlinked_count` | int | CycloneDX components the `dependencies` section does not mention, which ingest attaches to the root (always 0 for SPDX) |
| `has_dependency_graph` | boolean | The document carries a dependency graph for its root. CycloneDX: `unlinked_count` is 0 and the root has its own `dependencies` entry. SPDX: the root has a `DEPENDS_ON` to a package in the document (`DESCRIBES` and `CONTAINS` do not count) |

The last six are written by both ingest paths (worker and `?sync=true`) since 2026-12-30 (`docs/design/dependency-freshness-upstream.md` §4.5). A record without `has_dependency_graph` was ingested before then; readers treat it as approximate, and no value is backfilled.

### 4.3 Relationships

| Relationship | From | To | Properties | Description |
|-------------|------|-----|------------|-------------|
| `DEPENDENCY_VERSION` | Version | Version | `chosen_license`, `vex_information` | Parent depends on child |
| `VERSION_DEFECT` | Version | Defect | -- | Version affected by vulnerability |
| `HAS_LICENSE` | Version | License | -- | Version uses license |
| `HAS_TRUST_SCORE` | Version | TrustScore | -- | Version has trust score |
| `HAS_POLICY` | Version | PolicyAnnotation | -- | Version has policy annotation |
| `HAS_VEX` | Version | VexStatement | -- | Version has VEX statement |
| `REFERS_TO` | VexStatement | Defect | -- | VEX statement refers to vulnerability |
| `CONTACT_FOR` | PointOfContact | Version | -- | Contact responsible for version |
| `HAS_SOURCE` | Version | SourceRepository | -- | Version linked to source repository |
| `PRODUCED_BY_SBOM` | Version | SBOMRecord | -- | Version produced by SBOM ingestion |

### 4.4 Indexes

| Label | Property | Purpose |
|-------|----------|---------|
| `Version` | `project_name` | Fast project lookup |
| `Version` | `project_group` | Fast group-based disambiguation |
| `Version` | `name` | Fast version lookup |
| `Version` | `package_url` | Purl lookups (enrichment, trust scores, licences, API); 1,000 lookups over 42,000 nodes 2.3 s -> 0.3 s |
| `Defect` | `id` | Fast vulnerability lookup |
| `License` | `spdx_id` | Fast license lookup |
| `TrustScore` | `purl` | Fast trust score lookup by package |
| `TrustScore` | `effective_score` | Score-based filtering |
| `TrustScore` | `min_path_score` | Risk path queries |
| `PolicyAnnotation` | `annotation_id` | Fast annotation lookup |
| `PolicyAnnotation` | `type` | Filter by policy type |
| `PointOfContact` | `email` | Fast contact lookup |
| `VexStatement` | `statement_id` | Fast VEX lookup |
| `SourceRepository` | `url` | Fast repository lookup |
| `SBOMRecord` | `record_id` | Fast SBOM provenance lookup |
| `Version` | `upstream_key` | Upstream (deps.dev) freshness lookups by package |
| `Version` | `is_latest`, `is_latest_minor` | Version-scope filtering |
| `GraphMeta` | `key` | Version-flag backfill marker |

`create_indexes()` runs at start-up of the API (`create_app`, after the configuration checks; a failure is logged and does not stop the API) and of every enrichment and ingest worker process (`worker_process_init`). FalkorDB v4.24.1 answers a repeated `CREATE INDEX` with "already indexed", which counts as existing.

## 5. API Reference

### 5.1 SBOM Ingestion (`/ingest`)

All ingest endpoints require JWT authentication and are CSRF-exempt. Both CycloneDX and SPDX formats are supported. **SBOM provenance is tracked**: each successful ingestion creates an SBOM record (document hash, tool info, ingested_at) linked to all ingested versions; the response includes `record_id` for audit trails and provenance lookups.

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/ingest/cyclonedx` | Upload CycloneDX SBOM JSON |
| `POST` | `/ingest/spdx` | Upload SPDX 2.3 JSON |
| `POST` | `/ingest/sbom` | Auto-detect format (CycloneDX or SPDX) and process accordingly |
| `POST` | `/ingest/vex` | Upload OpenVEX document |

**Request body (CycloneDX/SPDX):** JSON SBOM document wrapped in an envelope validated against the `sbom-upload` JSON Schema (Draft-07). The schema enforces required fields (`sbom`), type constraints, string length limits, and `additionalProperties: false` to prevent mass assignment. The inner SBOM object is validated by the respective format processor. Content-Length limited to prevent DoS.

**Response (CycloneDX/SPDX):**
```json
{
  "status": "ok",
  "record_id": "550e8400-e29b-41d4-a716-446655440000",
  "app_id": "a1b2c3...",
  "public_app_id": "my-application",
  "projects_count": 42,
  "dependencies_count": 87,
  "defects_count": 3
}
```

For SPDX and auto-detect (`/ingest/sbom`), the response also includes `"format": "spdx"` or `"format": "cyclonedx"`.

**Response (VEX):**
```json
{
  "status": "ok",
  "statements_count": 5,
  "linked_vulnerabilities": 3
}
```

### 5.2 Reports (`/reports`)

All report endpoints support the `format` query parameter (`html`, `excel`, `json`) and require authentication when `AUTH_ENABLED=true`.

#### Global Query Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `format` | `string` | `html` | Output format: `html`, `excel`, or `json` |
| `internal_only` | `boolean` | `false` (`true` on version-scoped endpoints) | Filter to INTERNAL-labeled nodes only |
| `version_scope` | `string` | `latest` | Version-scoped endpoints only: `latest`, `latest_minor` or `all` (400 otherwise) |
| `project_group` | `string` | -- | Optional group for project disambiguation |

Version-scoped endpoints (default `version_scope=latest`, `internal_only=true`): `/reports/applications`, `/reports/vulnerabilities`, `/reports/vulnerability-dependants/{id}`, `/reports/incident-response/{id}` (and `/graph`), `/reports/dependants/...`, `/reports/source-impact` (and `/graph`), `/reports/cve-impact/{id}`, and `/api/v1` `vulnerability/{defect_id}/impact`, `package/{purl}/dependants`, `blast-radius/{purl}`, `patch-plan/{defect_id}`, `source/vulnerabilities`, `analysis/remediation-priorities`. Rows carry `latest_status` (`vulnerable_in_latest`, `patched_in_latest`, `unknown`); responses carry `version_scope`, `internal_only` and `version_flags_complete`. Scalar lists filter in Cypher with a bound `$version_scope` parameter. Breadth-first traversals walk every version, crossing external packages, and filter only the listed nodes. The vulnerability lists (`/reports/vulnerabilities`, `/api/v1/source/vulnerabilities`) apply `version_scope` and `internal_only` to the applications that consume an affected version, using the consumer properties above. A CVE is listed when an affected version is consumed by an application in scope or has a direct dependant in scope. Their rows add `consumer_status`, `consuming_apps`, `consuming_apps_min_count`, `consumers_approximate`, `direct_status`, `direct_dependants`, `direct_dependants_min_count` and `direct_counts_missing`. The CVE impact report (`/reports/cve-impact/{id}`, `/api/v1/vulnerability/{id}/impact`) lists a CVE's direct dependants (one hop) and affected applications (bounded reverse breadth-first walk: `max_depth`, default 25, and 20,000 nodes; one shortest example path each), filtering only the reported endpoint by scope; a cut-off sets `stats.truncated` and gives `unknown`. Project and application views (`/reports/projects`, `/reports/application-risk-dashboard`, `/reports/snapshots`, `/reports/unreleased-in-prod`, and the dependants of `/reports/multi-version-deps/{project}` and `/reports/bipartite/{project}`) default to `version_scope=latest` with their existing `internal_only=false` default.

#### Dependency & Hygiene Reports

| Method | Path | Extra Parameters | Description |
|--------|------|------------------|-------------|
| `GET` | `/reports/projects` | `limit` | All projects with versions |
| `GET` | `/reports/applications` | `limit`, `version_scope`, `latest_only` (alias) | All application nodes with metadata |
| `GET` | `/reports/snapshots` | -- | Applications with SNAPSHOT dependencies |
| `GET` | `/reports/self-dependencies` | -- | Nodes that depend on themselves (cycles) |
| `GET` | `/reports/multi-version-deps/{project_name}` | -- | All versions of a library and their dependants |
| `GET` | `/reports/multi-version-sources/{project_name}/{version_name}` | `max_depth` | Diamond dependency conflict analysis |
| `GET` | `/reports/version-dependencies/{project_name}/{version_name}` | `max_depth` | Transitive dependencies (supports `latest`) |
| `GET` | `/reports/dependants/{project_name}/{version_name}` | `max_depth`, `longest_only` | Transitive dependants with partitions and paths |
| `GET` | `/reports/dependency-freshness` | `scope` (`latest`, `latest_minor`, `all`), `consumer_type` (`any`, `application`), `library`, `status`, `gap`, `summary_page`, `internal_only` (`scope=all`) | Latest scopes: each internal project's latest release against the stored `upstream_*` fields of each direct dependency (one `DEPENDENCY_VERSION` hop), with status, gap, releases and days behind, `multiple_versions`, `direct_approximate` (from `SBOMRecord.root_purl` / `has_dependency_graph`), a per-library summary and totals computed in Cypher; schema `dependency-freshness-v2`; exports stream keyset pages of 5,000. `scope=all`: fleet view per library (group and name) over dependency edges, schema `dependency-freshness`. Reads `UPSTREAM_LATEST_TTL` (stale after 3 × TTL). The latest scopes read the precomputed `FreshnessRow` / `FreshnessSummary` nodes and `GraphMeta {key: 'freshness_rows'}` (below) when a usable generation exists, else run the live query; JSON `precomputed` says which. Design: `docs/design/dependency-freshness-upstream.md` §4.5, §15 |
| `GET` | `/reports/centrality` | `mode` (`latest`, `library`), `sort_by`, `sort_order`, `limit` | Dependency centrality: distinct dependant projects (inDegree) and dependency libraries (outDegree), over `DEPENDENCY_VERSION` edges, for each internal project's latest release or the whole library |
| `GET` | `/reports/non-semver-versions` | -- | Versions not following SemVer convention |

#### Vulnerability Reports

| Method | Path | Extra Parameters | Description |
|--------|------|------------------|-------------|
| `GET` | `/reports/vulnerabilities` | -- | All vulnerabilities ordered by severity (with VEX status column) |
| `GET` | `/reports/vulnerability-dependants/{defect_id}` | `max_depth` | Projects affected by a specific vulnerability |
| `GET` | `/reports/vulnerability-freshness` | -- | Packages with stale/missing enrichment data |
| `GET` | `/reports/vex-coverage` | -- | VEX coverage percentage and breakdown |
| `GET` | `/reports/enrichment-coverage` | -- | Enrichment coverage: recent vs stale vs never-scanned |
| `GET` | `/reports/incident-response/{defect_id}` | `max_depth` | Blast radius and patch plan |
| `GET` | `/reports/incident-response/{defect_id}/graph` | `max_depth` | Blast radius graph |

#### License Reports

| Method | Path | Extra Parameters | Description |
|--------|------|------------------|-------------|
| `GET` | `/reports/licenses` | -- | All licenses grouped by risk category |
| `GET` | `/reports/license-summary` | `project_name`, `version_name` | License BOM for a project version |
| `GET` | `/reports/license-conflicts` | -- | Incompatible license combinations in transitive deps |
| `GET` | `/reports/license-dashboard` | -- | License compliance dashboard by risk category |

#### Trust Score Reports

| Method | Path | Extra Parameters | Description |
|--------|------|------------------|-------------|
| `GET` | `/reports/trust-scores` | `limit` | Trust score report (colour-coded) |
| `GET` | `/reports/trust-score-gaps` | `limit` | Low-confidence trust score packages |

#### Policy & Source Reports

| Method | Path | Extra Parameters | Description |
|--------|------|------------------|-------------|
| `GET` | `/reports/policy-violations` | -- | All "bad" packages still in use with dependant counts |
| `GET` | `/reports/source-repos` | -- | All tracked source repositories with package counts |
| `GET` | `/reports/source-impact` | `repo_url` | Source repo impact (affected packages) |
| `GET` | `/reports/source-impact/graph` | `repo_url` | Source impact graph |

#### SBOM Provenance Reports

| Method | Path | Extra Parameters | Description |
|--------|------|------------------|-------------|
| `GET` | `/reports/sbom-inventory` | `search` | SBOM inventory (all records with metadata) |
| `GET` | `/reports/coverage` | -- | SBOM coverage (fresh/stale/never by project) |

#### PURL Variant Routes

Package URL (purl) can be used as an alternative to `project_name` path parameters. These routes resolve the purl to coordinates and redirect (307) to the canonical endpoint.

| PURL Route | Canonical Redirect |
|------------|-------------------|
| `/reports/multi-version-deps/purl/{purl}` | `/reports/multi-version-deps/{project_name}` |
| `/reports/multi-version-sources/purl/{purl}` | `/reports/multi-version-sources/{project_name}/{version}` |
| `/reports/version-dependencies/purl/{purl}` | `/reports/version-dependencies/{project_name}/{version}` |
| `/reports/dependants/purl/{purl}` | `/reports/dependants/{project_name}/{version}` |

### 5.3 Visualizations (`/visualizations`)

All visualization endpoints return self-contained HTML pages with inline JavaScript (PyVis).

#### Visualization Query Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `max_depth` | `int` | `50` | Maximum traversal depth (1-100) |
| `internal_only` | `boolean` | `false` | Filter to INTERNAL-labeled nodes |
| `project_group` | `string` | -- | Optional group for disambiguation |
| `layout` | `string` | varies | Layout algorithm (multi-layout endpoints only) |
| `height` | `string` | `100vh` | CSS dimension for canvas height |
| `width` | `string` | `100vw` | CSS dimension for canvas width |

#### Layout Algorithms (dependencies / dependants-multi)

| Layout | Description |
|--------|-------------|
| `spring` | Force-directed (ForceAtlas2) -- best for cyclic graphs (default for dependencies) |
| `radial` | Radial tree with concentric circles (default for dependants-multi) |
| `shell` | Nodes grouped in shells by depth level |
| `bfs` | BFS tree -- traditional hierarchical layout |
| `circular` | Nodes arranged in a circle |

#### Trust Score Visualizations (`/reports`)

Interactive HTML visualizations for trust score and risk analysis:

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/reports/trust-score-heatmap` | Trust score heatmap by package |
| `GET` | `/reports/risk-propagation-graph` | Risk propagation through the dependency graph |
| `GET` | `/visualizations/assets/vis-network.min.js` | vis-network bundled with pyvis, served from this origin (no CDN) |
| `GET` | `/reports/application-risk-dashboard` | Application-level risk dashboard |
| `GET` | `/reports/risk-path-explorer` | Explore weakest-link paths in the graph |
| `GET` | `/reports/risk-outliers` | Packages with anomalous risk profiles |
| `GET` | `/reports/whatif-simulator` | What-if simulation for trust score changes |

#### Visualization Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/visualizations/kpartite/{project_name}/{version}` | K-partite hierarchical dependency graph |
| `GET` | `/visualizations/bipartite/{project_name}` | Two-column version/dependant graph |
| `GET` | `/visualizations/dependants/{project_name}/{version}` | Full reverse dependency tree (hierarchical) |
| `GET` | `/visualizations/dependencies/{project_name}/{version}` | Forward dependency graph with layout switcher |
| `GET` | `/visualizations/dependants-multi/{project_name}/{version}` | Reverse dependency graph with layout switcher |

All visualization endpoints also have `/purl/<path:purl>` variants.

### 5.4 Programmatic API (`/api/v1`)

All endpoints return JSON with a standard envelope `{data, pagination?, meta}`. Authentication required when `AUTH_ENABLED=true` (JWT via `Authorization: Bearer <token>` or session cookie).

#### Package Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/v1/package/{purl}` | Package metadata for a specific PURL |
| `GET` | `/api/v1/package/{purl}/dependencies` | Direct and transitive dependencies |
| `GET` | `/api/v1/package/{purl}/dependants` | Direct and transitive dependants |

#### Analysis Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/v1/analysis/critical-dependencies` | Packages with low trust scores or high risk |
| `GET` | `/api/v1/analysis/risk-summary` | Aggregate risk metrics across the graph |

#### OpenAPI

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/v1/openapi.json` | OpenAPI 3.0 specification for the v1 API |

#### License Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/v1/package/{purl}/licenses` | Licenses for a specific package |

#### Vulnerability Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/v1/package/{purl}/vulns` | Vulnerabilities (optional `include_dependencies=true` for transitive) |

#### Policy Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/v1/policy/annotate` | Create policy annotation (bad/good/hold) |
| `DELETE` | `/api/v1/policy/annotate/{annotation_id}` | Delete policy annotation (creator or admin only; soft delete to `DeletedPolicyAnnotation`) |
| `GET` | `/api/v1/package/{purl}/policy` | CI/CD policy gate (returns pass/fail/hold) |

#### Incident Response Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/v1/patch-plan/{defect_id}` | Frontier-level patch plan with contacts |
| `GET` | `/api/v1/blast-radius/{purl}` | Blast radius from a compromised package |
| `POST` | `/api/v1/contacts` | Create PointOfContact linked to a package |

#### VEX Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/v1/package/{purl}/vex` | VEX statements for a package's vulnerabilities |

#### Source Repository Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/v1/source/packages` | Package versions by source repository URL; `version_scope` `all` (default), `latest`, `latest_minor`; rows carry `is_latest` / `is_latest_minor` |
| `GET` | `/api/v1/source/vulnerabilities` | Vulnerabilities by source repository URL |

#### Trust Score Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/v1/package/{purl}/trust-score` | Full trust score breakdown |
| `GET` | `/api/v1/package/{purl}/trust-score/risk-path` | Dependency risk path (weakest links) |
| `GET` | `/api/v1/application/{purl}/supply-chain-risk` | Application aggregate supply-chain risk |
| `GET` | `/api/v1/analysis/trust-score-distribution` | Score histogram across all packages |
| `GET` | `/api/v1/analysis/remediation-priorities` | High-impact remediation targets |
| `GET` | `/api/v1/package/{purl}/trust-check` | CI/CD trust score gate: `min_score` (5.0), `min_confidence` (0.25) and `min_path_score` (4.0, the weakest dependency path; 0 turns it off) and `allow_internal` (false). Internal packages, decided by the same `InternalGuard` the workers use (`sbom_graph_model.internal_guard`), get `"internal": true` and fail unless allowed; an unreadable rule set fails the package (`"internal": null`) |

### 5.5 Exports (`/exports`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/exports/dependencies/{project_name}/excel` | Excel export of dependencies |
| `GET` | `/exports/dependencies/{project_name}/json` | JSON export of dependencies |
| `GET` | `/exports/dependencies/{project_name}` | Default export (HTML redirect) |

### 5.6 Authentication (`/auth`)

Available when `AUTH_ENABLED=true`.

| Method | Path | Description |
|--------|------|-------------|
| `GET/POST` | `/auth/login` | Login page and credential submission |
| `POST` | `/auth/logout` | End every login session named by the presented credentials; same-origin check, no CSRF token, no authentication needed (`GET` is `405`) |
| `POST` | `/auth/refresh` | Refresh JWT access token (keeps the refresh token's `sid`) |
| `GET/POST` | `/auth/change-password` | Change password (local auth) |
| `GET/POST` | `/auth/change-password-required` | Forced password change |
| `GET` | `/auth/tokens` | List user's API tokens |
| `GET/POST` | `/auth/tokens/create` | Create new API token |
| `GET` | `/auth/tokens/{id}` | View token details |
| `POST` | `/auth/tokens/{id}/revoke` | Revoke a token (takes effect on the next request) |
| `POST` | `/auth/tokens/{id}/delete` | Delete a token |
| `GET` | `/auth/status` | Check authentication status |

#### Admin Endpoints (local auth only)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/auth/admin/users` | User management page |
| `GET/POST` | `/auth/admin/users/create` | Create new user |
| `POST` | `/auth/admin/users/{username}/toggle-admin` | Toggle admin role |
| `POST` | `/auth/admin/users/{username}/toggle-active` | Enable/disable user |
| `POST` | `/auth/admin/users/{username}/reset-password` | Reset password |
| `POST` | `/auth/admin/users/{username}/delete` | Delete user |

### 5.7 Schemas (`/schemas`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/schemas/` | List all available JSON schemas |
| `GET` | `/schemas/{schema_name}` | Get a specific schema (Draft-07) |

### 5.8 Health Endpoints

| Method | Path | Service | Description |
|--------|------|---------|-------------|
| `GET` | `/health` | both | Liveness probe |
| `GET` | `/ready` | sbom-graph-api | Readiness probe (verifies FalkorDB connection) |

### 5.9 Admin (`/admin`)

Policy annotation management. Requires authentication; POST and DELETE require admin.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/admin/policies` | Policy admin page (search, filter, list) |
| `POST` | `/admin/policies` | Add policy annotation (form: purl, type, justification) |
| `DELETE` | `/admin/policies/<purl>` | Remove policy annotation (AJAX, JSON) |

**Query params (GET):** `search` (PURL/project), `type` (banned/approved/deprecated).

## 6. Configuration

### 6.1 Environment Variables Summary

#### Shared (FalkorDB Connection)

| Variable | Default | Components |
|----------|---------|------------|
| `FALKORDB_HOST` | `localhost` | all |
| `FALKORDB_PORT` | `6379` | all |
| `FALKORDB_PASSWORD` | (empty) | all |
| `FALKORDB_USERNAME` | (empty) = `default` user | all (the chart gives each component its own ACL user) |
| `FALKORDB_GRAPH_NAME` | `acme-corp` | all |
| `INTERNAL_PREFIXES` | (empty) | release-listener, sbom-graph-model |
| `FALKORDB_INTERNAL_LABEL` | `INTERNAL` | sbom-graph-api |

#### sonatype-lifecycle-release-listener

| Variable | Default | Description |
|----------|---------|-------------|
| `SONATYPE_HOST` | (required) | SonaType API hostname |
| `SONATYPE_USERNAME` | (required) | API username |
| `SONATYPE_PASSWORD` | (required) | API password |
| `SONATYPE_CACERTS` | `certs/ca_bundle.pem` | CA bundle path |

#### sbom-graph-api

| Variable | Default | Description |
|----------|---------|-------------|
| `AUTH_ENABLED` | `false` | Enable authentication |
| `FLASK_SECRET_KEY` | dev default | Flask session secret |
| `JWT_SECRET_KEY` | dev default | JWT signing secret |
| `JWT_ALGORITHM` | `HS256` | JWT algorithm |
| `LDAP_ENABLED` | `false` | Enable LDAP auth backend |
| `LDAP_SERVER` | `localhost` | LDAP server hostname |
| `LDAP_ADMIN_GROUPS` | (empty) | Comma-separated admin group CNs |
| `LDAP_USER_GROUPS` | (empty) | Comma-separated user group CNs |
| `TLS_ENABLED` | `false` | Enable HTTPS |
| `TLS_CERT_FILE` / `TLS_KEY_FILE` | (empty) | API HTTPS key pair; the chart mounts the API's own certificate at `/tls/api.crt` / `/tls/api.key`, read by Gunicorn on each new connection |
| `TOKEN_DB_PATH` | `/data/tokens.db` | SQLite token database path |
| `TOKEN_DB_ENCRYPTION_KEY` | dev default | Fernet encryption key for tokens |

#### sbom-graph-enrichment

| Variable | Default | Description |
|----------|---------|-------------|
| `CELERY_BROKER_DB` | `1` | Redis DB number for Celery broker |
| `CELERY_RESULT_DB` | `2` | Redis DB number for Celery results |
| `CELERY_REDIS_SSL` | `false` | Enable TLS for Redis connections |
| `ENRICHMENT_INTERVAL` | `3600` | Seconds between full enrichment runs |
| `ENRICHMENT_SOURCES` | (varies) | JSON string list of certifier names to enable (e.g. osv, clearlydefined, scorecard, ossindex, depsdev, eol, source_repo) |
| `ENRICHMENT_HTTP_TIMEOUT` | `30` | HTTP timeout for external API calls (seconds) |

#### Trust Score

| Variable | Default | Description |
|----------|---------|-------------|
| `TRUST_SCORE_ENABLED` | `true` | Enable trust score computation |
| `TRUST_SCORE_INTERVAL` | `7200` | Propagation interval (seconds) |
| `TRUST_SCORE_ALPHA` | `0.4` | Alpha blending factor (0=all inherited, 1=all direct) |
| `TRUST_SCORE_DECAY` | `0.8` | Decay factor per depth level, in `[0, 1]` |
| `TRUST_SCORE_MAX_DEPTH` | `20` | Maximum propagation traversal depth |
| `TRUST_SCORE_WEIGHT_SECURITY` | `0.3` | Weight for security practices category |
| `TRUST_SCORE_WEIGHT_VULNERABILITY` | `0.3` | Weight for vulnerability profile category |
| `TRUST_SCORE_WEIGHT_MAINTENANCE` | `0.2` | Weight for maintenance health category |
| `TRUST_SCORE_WEIGHT_SUPPLY_CHAIN` | `0.2` | Weight for supply chain hygiene category |
| `TRUST_SCORE_ALERT_THRESHOLD` | `4.0` | Effective or weakest-path score below which WARNING-level logs are emitted |
| `OSSINDEX_USER` | (empty) | Sonatype OSS Index username |
| `OSSINDEX_TOKEN` | (empty) | Sonatype OSS Index API token |

## 7. Deployment

### 7.1 Deployment Diagram

```mermaid
graph TB
    subgraph "Kubernetes Cluster"
        subgraph "sbom-graph Namespace"
            subgraph "FalkorDB"
                FD[falkordb Deployment<br/>1 replica]
                FS[falkordb Service<br/>:6379]
                FP[falkordb PVC<br/>5Gi]
                FSEC[falkordb-secret<br/>password]
                TLSSEC[tls-secret<br/>cert + key]
                FD --- FP
                FD --- FSEC
                FD --- TLSSEC
                FS --> FD
            end

            subgraph "API"
                DVD[sbom-graph-api Deployment<br/>1 replica]
                DVS[sbom-graph-api Service<br/>:80 → :8000]
                DVSEC[sbom-graph-api-secret<br/>Flask + JWT + TokenDB keys]
                DVPVC[sbom-graph-api PVC<br/>1Gi tokens.db]
                DVS --> DVD
                DVD --- DVSEC
                DVD --- DVPVC
            end

            subgraph "Release Listener"
                RLD[release-listener Deployment<br/>1 replica]
                RLS[release-listener Service<br/>:80 → :8000]
                WHSEC[webhook-secret<br/>HMAC key]
                RLS --> RLD
                RLD --- WHSEC
            end

            subgraph "Enrichment Pipeline"
                EWD[enrichment-worker Deployment<br/>1+ replicas]
                EBD[enrichment-beat Deployment<br/>1 replica, Recreate]
                OISEC[ossindex-secret<br/>OSS Index creds]
                ENP[enrichment NetworkPolicy<br/>DNS + FalkorDB + HTTPS]
                EWD --- OISEC
                EBD --- ENP
            end

            IJ[init-data Job<br/>populate_acme_corp.py]

            DVD -- ":6379" --> FS
            RLD -- ":6379" --> FS
            EWD -- ":6379 graph" --> FS
            EWD -- ":6379/1 broker" --> FS
            EBD -- ":6379/1 beat" --> FS
            IJ -- ":6379" --> FS
        end
    end

    subgraph "External APIs"
        OSV[api.osv.dev]
        CD[api.clearlydefined.io]
        SC[api.scorecard.dev]
        OI[ossindex.sonatype.org]
        DD[api.deps.dev]
    end

    EWD -- "HTTPS" --> OSV
    EWD -- "HTTPS" --> CD
    EWD -- "HTTPS" --> SC
    EWD -- "HTTPS" --> OI
    EWD -- "HTTPS" --> DD
```

### 7.2 Docker Builds

Each image is built with that **subproject directory** as the Docker build
context (CI `working-directory`, local `build-images.sh`, and manual
`docker build` from `sbom-graph-api/`, `sonatype-lifecycle-release-listener/`,
or `sbom-graph-enrichment/`).

```bash
./build-images.sh                  # Build all (model wheel + all images)
./build-images.sh model            # Build sbom-graph-model wheel only
./build-images.sh sbom-graph-api   # Build API image
./build-images.sh sonatype-lifecycle-release-listener  # Build release listener image
./build-images.sh sbom-graph-enrichment  # Build enrichment worker image
```

Default image tags are `<component>:<safe-pyproject-version>` and
`<component>:latest` (safe = PEP 440 version with `+` mapped to `-` for OCI).
`PYTHON_PACKAGE_VERSION` passed into Docker remains the raw `pyproject.toml`
version.

**Image details:**

| Image | Base | User | Notes |
|-------|------|------|-------|
| `sbom-graph-api` | `gcr.io/distroless/python3-debian12:nonroot` | UID 65532 | Read-only root FS, no shell |
| `sonatype-lifecycle-release-listener` | `gcr.io/distroless/python3-debian12:nonroot` | UID 65532 | Read-only root FS, no shell |
| `sbom-graph-enrichment` | `gcr.io/distroless/python3-debian13:nonroot` | UID 65532 | Runs Celery worker or beat |

### 7.3 Helm Deployment

```bash
# Deploy full platform
helm install sbom-graph ./helm/charts/sbom-graph

# With custom internal prefixes
helm install sbom-graph ./helm/charts/sbom-graph \
  --set global.internalPrefixes="group:com.myorg,name:myorg-"

# With trust score and OSS Index credentials
helm install sbom-graph ./helm/charts/sbom-graph \
  --set enrichment.trustScore.enabled=true \
  --set enrichment.trustScore.ossindex.user="my-user" \
  --set enrichment.trustScore.ossindex.token="my-token"

# Disable demo data preloading
helm install sbom-graph ./helm/charts/sbom-graph \
  --set initData.enabled=false

# Enable network policies for enrichment
helm install sbom-graph ./helm/charts/sbom-graph \
  --set enrichment.networkPolicy.enabled=true
```

### 7.4 Build Dependencies

```
sbom-graph-model (wheel)
    ├── sonatype-lifecycle-release-listener (COPY wheel into Docker image)
    ├── sbom-graph-api (uses for SBOM ingestion and VEX processing)
    └── sbom-graph-enrichment (uses for persistence and domain objects)
```

### 7.5 Enrichment Deployment Architecture

The enrichment pipeline uses two separate Kubernetes Deployments:

- **Worker Deployment** (`enrichment-worker-deployment.yaml`): Runs `celery worker` with configurable `replicas` and `concurrency`. Can be safely scaled horizontally since tasks are distributed via the Redis broker queue.
- **Beat Deployment** (`enrichment-beat-deployment.yaml`): Runs `celery beat` with exactly 1 replica and `Recreate` update strategy. This must remain a singleton to prevent duplicate scheduled task dispatch.

Both share the same Docker image but use different entry commands.

## 8. Security

### 8.1 Cypher Injection Prevention

- All Cypher queries use parameterized values (`$param`) for user-supplied data.
- Node labels interpolated into queries are validated against `ALLOWED_PROJECT_TYPES` (a hardcoded frozenset of CycloneDX 1.6 component types) and checked with `_SAFE_IDENTIFIER_RE` regex.
- The INTERNAL label is a boolean-selected literal, never derived from external input.

### 8.2 Input Validation

All path parameters, query parameters, and response headers that accept user input are validated before use. Raw `int()`/`float()` casts have been replaced with bounded validators to prevent crashes, NaN/Inf acceptance, and DoS from malformed parameters.

`sbom-graph-api` validates all user inputs through `utils/validation.py`:

| Function | Purpose |
|----------|---------|
| `validate_project_name()` | Sanitize project name path parameters |
| `validate_version_name()` | Sanitize version string path parameters |
| `validate_defect_id()` | Sanitize vulnerability ID parameters |
| `validate_annotation_id()` | UUID v4 pattern for policy annotation IDs |
| `validate_schema_name()` | Lowercase alphanumeric + hyphens for schema path params |
| `validate_username()` | Alphanumeric, hyphens, underscores, dots, @ for admin path params |
| `validate_url()` | http/https scheme with valid host (e.g. repo_url) |
| `validate_float_param()` | Safe float parsing with NaN/Inf rejection and bounds |
| `validate_int_param()` | Safe integer parsing with bounds (max_depth, limit, etc.) |
| `validate_format()` | Restrict to `html`, `excel`, `json` |
| `validate_boolean()` | Strict boolean parsing |
| `validate_max_depth()` | Enforce 1-100 range |
| `validate_limit()` | Enforce maximum result count |
| `validate_css_dimension()` | Allowlist CSS dimension patterns |
| `validate_layout()` | Restrict to known layout algorithms |
| `validate_sort_param()` | Centralized validation for sort field parameters |
| `validate_sort_order()` | Centralized validation for sort order (asc/desc) |
| `validate_project_group()` | Sanitize group parameter |
| `validate_json_body()` | Validate JSON request body against a JSON Schema (Draft-07) |
| `sanitize_content_disposition()` | Prevent header injection in Content-Disposition headers |

**Inbound JSON Schema validation:**

All POST endpoints validate request bodies against JSON Schema (Draft-07) via `validate_json_body()` before any processing occurs. Schemas are defined in `schemas/inbound.py` and registered in the global `SCHEMA_INDEX`.

| Schema | Validated Endpoints | Key Constraints |
|--------|-------------------|-----------------|
| `sbom-upload` | `/ingest/cyclonedx`, `/ingest/spdx`, `/ingest/sbom` | Requires `sbom` (object); optional `app_id`, `public_app_id`, `project_url` (strings with length limits); `additionalProperties: false` |
| `vex-upload` | `/ingest/vex` | Requires `document` (object); optional `app_id`; `additionalProperties: false` |
| `policy-annotation` | `/api/v1/policy/annotate` | Requires `purl` (matching `^pkg:`), `type` (enum: bad/good/hold), `justification`; optional `expires_at` (a future ISO 8601 date-time with a time zone, else a fixed 400; `created_by` is set by the server to the caller); length limits; `additionalProperties: false` |
| `contact-create` | `/api/v1/contacts` | Requires `email` (format: email), `purl` (matching `^pkg:`); optional `team`, `slack_channel`; length limits; `additionalProperties: false` |

Validation errors return HTTP 400 with a JSON body containing `{"error": "Validation failed", "details": [...]}` where details is a list of human-readable error messages. Error messages avoid leaking internal schema paths.

**SBOM ingestion validation:**
- Content-Length limits prevent oversized payload DoS.
- JSON Schema envelope validation runs first (structure, types, additional properties).
- CycloneDX and SPDX documents are then structurally validated by the respective processor.
- OpenVEX documents are parsed and validated before persistence.
- Policy annotations validate `type` against both the schema enum and the `PolicyType` domain enum.

### 8.3 Authentication Security

- **Login rate limiting:** In-memory per-IP rate limiting on `/auth/login` (10 attempts per 15 minutes per worker) to mitigate brute-force attacks.
- Passwords hashed with PBKDF2-SHA256 using 600,000 iterations and random salt.
- JWT tokens signed with HS256 (configurable) using explicit algorithm specification.
- Token values are SHA-256 hashed for lookup and Fernet-encrypted at rest in SQLite.
- LDAP authentication uses bind operations (not filter-based authentication).
- Session cookies are HTTP-only and secure (HTTPS-only) when TLS is enabled.
- Browser sessions are server-side login sessions (S7): sign-out, account disable or delete, password change or reset, and `SESSION_MAX_HOURS` end every copy of the session cookie and session JWTs on the next request; credentials without a `sid` are rejected.
- Ingest endpoints require JWT authentication and are CSRF-exempt.

### 8.4 Container Security

- Distroless base images with no shell access.
- Non-root user (UID 65532).
- Read-only root filesystem with explicit writable mounts (`/tmp`, `/app/data`).
- Drop all Linux capabilities in enrichment worker/beat containers.
- Resource limits enforced via Kubernetes.

### 8.5 Sensitive Configuration

- FalkorDB password stored in Kubernetes Secret (auto-generated if empty).
- **Per-component FalkorDB identities** (bundled FalkorDB, `falkordb.acl.enabled`, default on): each component authenticates to FalkorDB's Redis as its own ACL user (`FALKORDB_USERNAME`), and the `default` user is off. `sbom-api`, `sbom-enrichment` and `sbom-ingest` may run `GRAPH.QUERY`/`GRAPH.RO_QUERY` on the graph key plus their own Celery keys; `sbom-beat` and `sbom-listener` are broker-only and may only enqueue on one queue (`enrichment`, `ingest`); `sbom-init` is graph-only; `probe` may only `PING`; `admin` (full rights) is for operators inside the FalkorDB pod and is mounted in no client pod. Every rule is an explicit command allow-list starting from `-@all` (no `SORT`, `GEORADIUS*`, `XREAD*`, `KEYS`, `SCAN`, `FLUSH*`, `CONFIG`, `GRAPH.DELETE`). redis-server receives only SHA-256 hashes of the passwords. Design and test evidence: [`docs/design/e4-s2-falkordb-acl-users.md`](docs/design/e4-s2-falkordb-acl-users.md).
- TLS certificates stored in Kubernetes Secret.
- SonaType credentials via Kubernetes Secret or `existingSecret` reference.
- JWT, Flask, and token DB encryption keys stored in Kubernetes Secrets (auto-generated if empty).
- OSS Index API credentials stored in Kubernetes Secret.
- Webhook HMAC secret stored in Kubernetes Secret.
- Default development values exist for local testing but must be overridden in production.

### 8.6 Enrichment Pipeline Security

- **Log redaction:** Redis passwords in broker URLs are redacted from Celery and Kombu logs via `_RedactSecretsFilter`.
- **Network egress policy:** Optional `NetworkPolicy` restricts enrichment worker egress to DNS (port 53), FalkorDB (port 6379), and HTTPS (port 443) to public addresses only: private (RFC 1918), link-local (including cloud instance metadata at 169.254.169.254), carrier-grade NAT, loopback, multicast and reserved ranges are excluded, and `scripts/ci/check-egress-policy.py` fails CI if a range is dropped (threat model C9). Beat and the ingest workers are restricted to DNS and FalkorDB only.
- **SSRF mitigation:** The ClearlyDefined license certifier constructs URLs with a hardcoded host (`api.clearlydefined.io`); path components from graph data cannot influence the target host. The Source Repository certifier uses an SSRF host allowlist when resolving repository URLs via deps.dev. The `httpx` client enforces a 30-second timeout.
- **Rate limiting:** Token-bucket rate limiters on all external API certifiers prevent rate exhaustion and associated IP bans.

### 8.7 License Compliance

A dependency audit confirmed no unexpected copyleft dependencies. Accepted exceptions: `ldap3` (LGPL-3.0) for LDAP authentication and FalkorDB server (SSPLv1) as the graph database.

### 8.8 External API Dependencies

| API | Authentication | TLS | Rate Limit |
|-----|---------------|-----|------------|
| api.osv.dev | None | HTTPS | 100 req/min |
| api.clearlydefined.io | None | HTTPS | Unspecified |
| api.scorecard.dev | None | HTTPS | 30 req/min |
| ossindex.sonatype.org | Optional Basic Auth | HTTPS | 60/120 req/min |
| api.deps.dev | None | HTTPS | 150 req/min |
| endoflife.date | None | HTTPS | Unspecified |

### 8.9 Logging, Redaction and Error Responses

- **Redaction for every logger.** `sbom_graph_model.log_redaction.install_redaction()` wraps the log record factory. Each record is formatted and has secrets masked (private keys, JWTs, Fernet tokens, URL credentials, `Bearer`/`Basic` values, cookies, and `password=`/`token=`-style pairs, including inside tracebacks) before any filter or handler sees it. The API, the enrichment workers and the release listener (which carries a byte-identical copy, checked by a test) install it at start-up. It adds about 3.5 µs per log call.
- **Handlers.** Under gunicorn nothing configured the root logger, so INFO records, including the audit trail, were dropped. `sbom_graph_api.logging_setup.configure_logging()` now installs one stderr handler at `LOG_LEVEL` (default INFO), unless logging is already configured.
- **Request IDs.** The API accepts a well-formed `X-Request-ID` or generates one. It is echoed in the response header and written to every application log line and to the gunicorn access log.
- **Error responses.** Unexpected errors are logged with their traceback. The client receives only a fixed message and the request ID.
- **Library echo.** SQLAlchemy engines use `hide_parameters=True`, so bound values (token ciphertext, hashes, emails) do not appear in exception text.
- **Development servers.** The API and listener development servers bind to `127.0.0.1` by default, and refuse to start the Werkzeug debugger on a non-loopback address.

## License

MIT

**Note:** FalkorDB is licensed under SSPLv1. This is compatible with internal use but requires a commercial license for offering the platform as a managed service. See the [FalkorDB licensing FAQ](https://www.falkordb.com/pricing/) for details.
