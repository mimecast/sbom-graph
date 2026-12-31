# SBOM Graph API

A Flask application for visualizing graph data structures from FalkorDB, providing insights into dependency relationships, SNAPSHOT dependencies, and self-dependency detection.

## Features

- **K-Partite Dependency Visualization**: Hierarchical visualization of transitive dependencies with color-coded partition levels
- **Bi-Partite Graph**: Shows project versions and their direct dependants in a two-column layout
- **Dependants Graph**: Full reverse dependency tree from a library back to leaf applications
- **Excel Exports**: Download dependency data as Excel spreadsheets
- **JSON Exports**: Download dependency data as JSON with documented schemas
- **Reports**: HTML tables, Excel exports, and JSON exports for:
  - All projects with versions
  - SNAPSHOT dependencies
  - Self-dependency detection
  - Multi-version dependency source tracking
  - Non-SemVer version detection
  - Transitive dependencies (what a version depends on)
  - Dependants with partition levels and paths
- **Interactive UI Features**:
  - Internal Only Toggle: Filter views between all projects and INTERNAL-labeled only
  - Dynamic download links that respect current filter state
  - Interactive API documentation with forms to test all endpoints
  - Frozen table headers: Headers stay visible while scrolling through data

## Quick Start

### Prerequisites

- Python 3.14+
- [uv](https://github.com/astral-sh/uv) package manager
- FalkorDB instance (default: localhost:6379)

### Local Development

1. Install dependencies:

```bash
uv sync
```

2. Set environment variables (optional, defaults shown):

```bash
export FALKORDB_HOST=localhost
export FALKORDB_PORT=6379
export FALKORDB_GRAPH_NAME=acme-corp
export FLASK_DEBUG=true
```

3. Run the development server:

```bash
# Single-threaded Flask dev server (requires ~512MB, development only)
uv run python -m sbom_graph_api.app
```

Or with gunicorn (production-like, see Memory Configuration section):

```bash
# Light development (2 workers, requires ~1GB available memory)
uv run gunicorn \
  --bind 0.0.0.0:8080 \
  --workers 2 \
  --threads 2 \
  --worker-class gthread \
  --timeout 300 \
  --max-requests 1000 \
  --max-requests-jitter 50 \
  sbom_graph_api.wsgi:app

# Production-like (4 workers, requires ~2GB available memory for 1GB FalkorDB)
uv run gunicorn \
  --bind 0.0.0.0:8080 \
  --workers 4 \
  --threads 2 \
  --worker-class gthread \
  --timeout 300 \
  --graceful-timeout 30 \
  --keep-alive 5 \
  --max-requests 1000 \
  --max-requests-jitter 50 \
  sbom_graph_api.wsgi:app
```

> **Note**: Local development uses system-available memory. Memory limits are only
> enforced in containerized environments (Docker `--memory`, Kubernetes `resources.limits`).
> Ensure your development machine has sufficient RAM for the worker configuration.

4. Access the API at http://localhost:8080

The root endpoint (`/`) provides interactive API documentation with:
- Clickable links for endpoints without required parameters
- Forms to test endpoints with path parameters and query options
- Complete parameter reference table

## Memory Configuration

### Gunicorn Memory Requirements

For graph visualizations with FalkorDB, memory requirements depend on:
- **Base worker memory**: ~100MB per worker (Python + Flask)
- **Visualization processing**: ~100-200MB per heavy request (up to 50K nodes)
- **Peak per worker**: ~300MB under heavy load

### Memory Sizing Formula

```
Recommended Memory = (workers × 300MB) + 200MB overhead
```

| Workers | Minimum Memory | Recommended Memory | Use Case |
|---------|----------------|-------------------|----------|
| 1 | 400MB | 512Mi | Development only |
| 2 | 700MB | 1Gi | Light production |
| 4 | 1.4GB | 2Gi | Normal production (1GB FalkorDB) |
| 6 | 2GB | 3Gi | Heavy use / larger FalkorDB |

### Scaling for FalkorDB Size

For FalkorDB databases larger than 1GB, increase memory proportionally:
- **1GB FalkorDB**: 2Gi with 4 workers (default)
- **2GB FalkorDB**: 3Gi with 4-6 workers
- **5GB+ FalkorDB**: 4Gi+ with 6+ workers

### Gunicorn Command-Line Options

```bash
gunicorn \
  --bind 0.0.0.0:8080 \        # Bind address
  --workers 4 \                 # Number of worker processes
  --threads 2 \                 # Threads per worker
  --worker-class gthread \      # Threaded worker (better for graph ops)
  --timeout 300 \               # Request timeout (5 min for deep graphs)
  --graceful-timeout 30 \       # Shutdown grace period
  --keep-alive 5 \              # Keep connections alive
  --max-requests 1000 \         # Recycle workers (prevents memory leaks)
  --max-requests-jitter 50 \    # Randomize recycling
  sbom_graph_api.wsgi:app
```

## API Endpoints

### Visualization Endpoints

| Endpoint | Description |
|----------|-------------|
| `GET /visualizations/assets/vis-network.min.js` | The vis-network library bundled with pyvis, served from this origin for the hand-written vis pages (the CSP allows scripts from `'self'` only) |
| `GET /visualizations/kpartite/{project_name}/{version}` | K-partite visualization of transitive dependencies |
| `GET /visualizations/kpartite/purl/<path:purl>` | Same as above, using Package URL (purl) instead of project/version |
| `GET /visualizations/bipartite/{project_name}` | Bi-partite graph of project versions and dependants |
| `GET /visualizations/bipartite/purl/<path:purl>` | Same as above, using purl |
| `GET /visualizations/dependants/{project_name}/{version}` | Full dependants graph to leaf nodes (hierarchical layout) |
| `GET /visualizations/dependants/purl/<path:purl>` | Same as above, using purl |
| `GET /visualizations/dependencies/{project_name}/{version}` | Dependencies graph with cycle detection and multiple layouts |
| `GET /visualizations/dependencies/purl/<path:purl>` | Same as above, using purl |
| `GET /visualizations/dependants-multi/{project_name}/{version}` | Dependants graph with cycle detection and multiple layouts |
| `GET /visualizations/dependants-multi/purl/<path:purl>` | Same as above, using purl |
| `GET /api/v1/blast-radius/<path:purl>` | Blast radius visualization for compromised package |
| `GET /reports/source-impact/graph` | Source impact visualization (affected apps by repo) |

#### Query Parameters for Visualizations

| Parameter | Description | Default |
|-----------|-------------|---------|
| `layout` | Layout algorithm: `spring`, `radial`, `shell`, `bfs`, `circular` | `spring` (dependencies) or `radial` (dependants-multi) |
| `max_depth` | Maximum depth to traverse (1-100) | unlimited |
| `internal_only` | Set to `true` to show only INTERNAL-labeled nodes | `false` |
| `project_group` | For project_name disambiguation when multiple versions share the same name (e.g., `com.acme`) | (none) |
| `height` | Visualization height (validated CSS dimension) | `100vh` |
| `width` | Visualization width (validated CSS dimension) | `100vw` |

#### Available Layout Types

| Layout | Description | Best For |
|--------|-------------|----------|
| `spring` | Force-directed (ForceAtlas2) | Cyclic graphs, exploratory analysis |
| `radial` | Radial tree with concentric circles | Dependants visualization, hierarchies |
| `shell` | Nodes grouped in shells by depth | Clear depth visualization |
| `bfs` | BFS tree (hierarchical) | Traditional dependency trees |
| `circular` | Nodes arranged in a circle | Overview of connectivity |

All multi-layout visualizations include an interactive layout switcher in the top-right corner, allowing users to switch layouts without reloading the page. Cycle edges are highlighted in red with dashed lines, and nodes involved in cycles have red borders.

#### Visualization vs Report Filtering

**Visualizations** skip scan_id filtering to show the complete structural graph. This means:
- All nodes that have a dependency relationship are shown
- Useful for understanding the full dependency structure

**Reports** use scan_id filtering to ensure dependants are actually using the specific version through a common application scan path. This provides more accurate results for analysis but may show fewer relationships than the visualization.

### Export Endpoints (Deprecated)

The export endpoints are deprecated and redirect to the new report endpoints:

| Endpoint | Redirects To |
|----------|--------------|
| `GET /exports/dependencies/{project_name}` | `/reports/version-dependencies/{project_name}` |

### Report Endpoints

All report endpoints support multiple output formats via the `format` query parameter:
- `html` (default): Interactive HTML table with download links
- `excel`: Download as Excel spreadsheet
- `json`: Download as JSON with schema-compliant structure

| Endpoint | Description |
|----------|-------------|
| `GET /reports/projects` | Table view of all projects with versions |
| `GET /reports/applications` | Table view of all applications with versions |
| `GET /reports/vulnerabilities` | All vulnerabilities ordered by severity |
| `GET /reports/vulnerability-dependants/{defect_id}` | Dependants affected by a vulnerability |
| `GET /reports/centrality` | Dependency centrality for internal projects: `mode=latest` (default) for each project's latest release, `mode=library` for the library across all its versions. Counts distinct dependant projects and dependency libraries over dependency edges only |
| `GET /reports/dependency-freshness` | Is the latest release of each internal project (applications and internal libraries) on the upstream latest of each direct dependency? Default `scope=latest` (or `latest_minor`): one row per consumer release and direct dependency version with the latest version deps.dev reports (the latest ingested release for internal libraries), status (`unknown`, `deprecated`, `on_latest` only on equality, `ahead`, `behind`), gap, releases and days behind, flags (`multiple_versions`, `direct_approximate`), plus a paged per-library summary (`summary_page`) and totals. Filters: `consumer_type` (`any`, `application`), `library` (glob), `status`, `gap`. Data older than 3 × `UPSTREAM_LATEST_TTL` (default 86400 s) is `unknown`; no upstream version is shown for a version not listed upstream. JSON `dependency-freshness-v2`; exports stream every row in node-id order. `scope=all` is the earlier fleet view per library (group and name), over dependency edges, with `internal_only` (both ends internal, default false). Limitations: "direct" is approximate for SBOMs without a dependency graph, internal libraries count only ingested releases. The latest scopes read rows the enrichment worker precomputes every `FRESHNESS_ROWS_INTERVAL` (600 s), so graph changes appear after its next run; staleness and days behind are still computed per request, and the page and JSON (`precomputed.computed_at`) say when the rows were computed. With no precomputed rows, rows older than `FRESHNESS_PRECOMPUTED_MAX_AGE` (default 21600 s; `0` turns them off) or built for another internal label, the report runs the live query and says why (`precomputed.live_reason`). An export that is still streaming when its rows are replaced twice (about 10 minutes at the defaults) fails rather than ending early; retry it. Design: `docs/design/dependency-freshness-upstream.md` (§15 for the precomputed rows) |
| `GET /reports/snapshots` | Applications with SNAPSHOT dependencies |
| `GET /reports/self-dependencies` | Nodes that depend on themselves |
| `GET /reports/multi-version-deps/{project_name}` | All versions of a library and who uses each (version adoption) |
| `GET /reports/multi-version-sources/{project_name}/{version}` | Version conflicts within a project's dependency tree (diamond deps) |
| `GET /reports/non-semver-versions` | Versions not following SemVer naming convention |
| `GET /reports/version-dependencies/{project_name}/{version}` | Transitive dependencies for a version (what it depends on at all depths) |
| `GET /reports/version-dependencies/purl/<path:purl>` | Same as above, using purl |
| `GET /reports/dependants/{project_name}/{version}` | Dependants with partition levels and dependency paths |
| `GET /reports/dependants/purl/<path:purl>` | Same as above, using purl |
| `GET /reports/multi-version-deps/purl/<path:purl>` | Library version adoption, using purl |
| `GET /reports/multi-version-sources/purl/<path:purl>` | Diamond dependency conflicts, using purl |
| `GET /reports/trust-score-heatmap` | Color-coded trust score grid |
| `GET /reports/risk-propagation-graph` | vis.js network graph showing risk propagation (vis-network served locally; node text is never rendered as HTML) |
| `GET /reports/application-risk-dashboard` | Per-application risk summaries |
| `GET /reports/risk-path-explorer/<path:purl>` | Drill-down into dependency chains contributing to risk |
| `GET /reports/risk-outliers` | Packages with low effective scores and many dependants |
| `GET /reports/whatif-simulator` | Interactive form to simulate risk propagation changes |

#### Special Version Values

For `/reports/version-dependencies/{project_name}/{version}`:
- Use `latest` to get the highest SemVer version automatically
- **Note**: `latest` only works if ALL versions of the project follow SemVer naming convention
- If any version fails SemVer validation, a 400 error is returned with the non-compliant versions

#### Query Parameters for Reports

| Parameter | Description | Default |
|-----------|-------------|---------|
| `format` | Output format - `html`, `excel`, or `json` | `html` |
| `limit` | Maximum number of results (for `/reports/centrality`); 1 to 5,000, which keeps it below FalkorDB's result-set cap | `1000` |
| `internal_only` | Internal-labeled nodes only. `true` by default on the version-scoped endpoints below; pass `internal_only=false` there to include external projects | `false` (`true` on version-scoped endpoints) |
| `version_scope` | Version-scoped endpoints only: `latest` (each project's latest release), `latest_minor` (latest of each `major.minor` line) or `all`; anything else is a 400 | `latest` |
| `project_group` | For project_name disambiguation when multiple versions share the same name (e.g., `com.acme`) | (none) |
| `latest_only` | For `/reports/applications`: alias kept for old links (`true` = `version_scope=latest`, `false` = `all`); an explicit `version_scope` wins | (alias) |
| `max_depth` | Maximum traversal depth (for multi-version and dependants reports) | `50` |
| `longest_only` | For dependants report: show only longest paths (for vulnerability prioritization) | `true` |

#### Version scope: latest release, latest minor, all versions

The version-scoped endpoints answer "is the release we ship now affected?" by
default: `version_scope=latest` and `internal_only=true`, which is also the
cheapest query. They are `/reports/applications`, `/reports/vulnerabilities`,
`/reports/vulnerability-dependants`, `/reports/incident-response` (and
`/graph`), `/reports/dependants`, `/reports/source-impact` (and `/graph`),
`/reports/cve-impact/{defect_id}`, and in `/api/v1`:
`vulnerability/{defect_id}/impact`, `package/{purl}/dependants`, `blast-radius/{purl}`,
`patch-plan/{defect_id}`, `source/vulnerabilities` and
`analysis/remediation-priorities`. `package/{purl}/vulns` and
`POST patch-plan/evaluate` only add annotations (`latest_version`,
`latest_status`, `target_is_latest`); their defaults are unchanged.

- **Latest release** is the highest SemVer version of a project
  (`project_group` + `project_name`) over all of its ingested versions,
  application or not, ignoring pre-releases unless the project has only
  pre-releases. A higher version ingested under a project's name becomes its
  latest. Projects with any non-SemVer version are ordered by
  SBOM ingest time instead and flagged `latest_approximate`.
- **Latest minor** is the latest release of each `major.minor` line.
- The flags (`is_latest`, `is_latest_minor`, `latest_version`,
  `latest_approximate`) are stored on Version nodes, recomputed for the
  affected projects on every ingest, and reconciled by the
  `refresh-version-flags` Celery beat task (daily by default,
  `VERSION_FLAGS_REFRESH_INTERVAL` seconds; `VERSION_FLAGS_REFRESH_ENABLED=false`
  turns it off). Until the first full run, unflagged versions count as in
  scope and the page shows a warning (`version_flags_complete: false`).
- Traversals still walk every version, because a latest application can
  depend on an old library version; the scope chooses which reached versions
  are listed.
- **Vulnerability lists** (`/reports/vulnerabilities`,
  `/api/v1/source/vulnerabilities`) apply the scope to the **applications
  that consume** an affected version, directly or transitively. By default a
  CVE is listed when the latest release of an internal application still
  ships an affected version, even an old or external one, or when the
  latest release of an internal project depends directly (one edge) on an
  affected version (`direct_dependants`, `direct_dependants_min_count`,
  `direct_status`; counts `latest_internal_direct_count` and so on, exact
  after every ingest and backfill). Rows name up to
  five consuming applications (`consuming_apps`,
  `consuming_apps_min_count`, which is a lower bound) and carry
  `consumer_status`. The counts behind this (`latest_internal_app_count`
  and so on) are precomputed on Version nodes: exactly by the daily backfill,
  and after each ingest by a refresh that can raise counts but never lowers
  them (`consumers_approximate: true` until the backfill). With
  `version_scope=all`, `internal_only=true` means "consumed by any internal
  application"; `internal_only=false&version_scope=all` lists every CVE.
  Run the backfill on FalkorDB v4.24.1 or later (8.9 s against 0.8 s on
  v4.18.11 for 12,000 versions).
- Walks also cross external packages: `internal_only` filters only the
  listed dependants.
- **CVE impact** (`/reports/cve-impact/{defect_id}`, HTML / Excel / JSON, and
  `/api/v1/vulnerability/{defect_id}/impact`): for one CVE, the direct
  dependants and the affected applications, filtered to the latest (or
  latest-minor) release of each, with one example path per application.
  Paths may pass through older versions; only the reported endpoint is
  filtered. The walk is bounded (`max_depth`, default 25, and 20,000 nodes);
  a cut-off sets `stats.truncated` and makes statuses unknown. CLI:
  `sbom-graph query cve-impact <defect_id>`.
- **Project and application views** (`/reports/projects`,
  `/reports/application-risk-dashboard`, `/reports/snapshots`,
  `/reports/unreleased-in-prod`, and the dependants in
  `/reports/multi-version-deps/{project}` and `/reports/bipartite/{project}`)
  also list the latest version by default; their `internal_only` default
  (`false`) is unchanged.
- Rows carry `latest_status`: **Vulnerable in latest release**,
  **Patched in latest release** (only older releases are affected) or
  unknown. "Patched in latest release" says nothing about what is deployed.
- Every response records the scope: titles and the selector in HTML,
  `version_scope` / `internal_only` / `version_flags_complete` in JSON, and
  the Summary sheet in Excel.

Design: [`docs/design/version-scope-filtering.md`](../docs/design/version-scope-filtering.md).

### JSON Schema Endpoints

All JSON outputs conform to documented JSON Schema specifications. Schemas are available at:

| Endpoint | Description |
|----------|-------------|
| `GET /schemas/` | List all available JSON schemas |
| `GET /schemas/{schema_name}` | Get a specific JSON schema |

#### Available Schemas

**Output Report Schemas:**

| Schema Name | Description | Report Endpoint |
|-------------|-------------|-----------------|
| `projects` | All projects with versions | `/reports/projects` |
| `applications` | All applications with versions | `/reports/applications` |
| `vulnerabilities` | All vulnerabilities with affected versions | `/reports/vulnerabilities` |
| `vulnerability-dependants` | Dependants affected by a vulnerability | `/reports/vulnerability-dependants/{defect_id}` |
| `snapshots` | SNAPSHOT dependencies | `/reports/snapshots` |
| `self-dependencies` | Self-referencing nodes | `/reports/self-dependencies` |
| `multi-version-deps` | Library version adoption | `/reports/multi-version-deps/{project}` |
| `multi-version-sources` | Diamond dependency analysis | `/reports/multi-version-sources/{project}/{version}` |
| `non-semver-versions` | Non-SemVer version detection | `/reports/non-semver-versions` |
| `version-dependencies` | Version dependency export | `/exports/dependencies/{project}` |
| `dependants` | Dependants with partitions and paths | `/reports/dependants/{project}/{version}` |

**Inbound Request Schemas:**

| Schema Name | Description | Validated Endpoint |
|-------------|-------------|-------------------|
| `sbom-upload` | SBOM upload envelope (CycloneDX/SPDX) | `POST /ingest/cyclonedx`, `/ingest/spdx`, `/ingest/sbom` |
| `vex-upload` | OpenVEX document upload | `POST /ingest/vex` |
| `policy-annotation` | Policy annotation creation | `POST /api/v1/policy/annotate` |
| `contact-create` | Point of contact creation | `POST /api/v1/contacts` |

#### Example: Fetching JSON with Schema Validation

```bash
# Get the JSON schema
curl http://localhost:8080/schemas/projects > projects.schema.json

# Get the report data in JSON format
curl "http://localhost:8080/reports/projects?format=json" > projects.json

# Validate using a JSON Schema validator (e.g., ajv-cli)
npx ajv validate -s projects.schema.json -d projects.json
```

### SBOM Ingestion Endpoints

All ingestion endpoints validate request bodies against JSON Schema (Draft-07) before processing. Validation errors return `400` with a list of human-readable error messages. Schemas enforce `additionalProperties: false` to prevent mass assignment. **SBOM provenance is tracked**: each successful ingestion creates an SBOM record linked to the ingested versions; the response includes a `record_id` for provenance tracking and audit trails.

| Endpoint | Description |
|----------|-------------|
| `POST /ingest/cyclonedx` | Upload and process a CycloneDX SBOM |
| `POST /ingest/spdx` | Upload and process an SPDX 2.3 SBOM |
| `POST /ingest/sbom` | Upload SBOM with automatic format detection (CycloneDX or SPDX) |
| `POST /ingest/vex` | Upload an OpenVEX document |

#### POST /ingest/cyclonedx

Accepts a CycloneDX SBOM as a JSON body. **Defaults to asynchronous processing**:
the handler validates the request, enqueues the parse-and-persist work onto the
dedicated Celery `ingest` queue, and returns immediately -- it does not persist
projects/dependencies/defects on the request thread. Requires JWT
authentication. The request body is validated against the `sbom-upload` JSON
Schema. See [`docs/ingest-pipeline.md`](../docs/ingest-pipeline.md) for the
full async contract, job polling, and the `?sync=true` escape hatch.

**Request** (`Content-Type: application/json`):

```json
{
  "sbom": { "bomFormat": "CycloneDX", "specVersion": "1.4", "metadata": { "..." }, "..." },
  "app_id": "optional-custom-app-id",
  "public_app_id": "optional-public-identifier",
  "project_url": "https://github.com/org/repo"
}
```

| Field | Required | Description |
|-------|----------|-------------|
| `sbom` | Yes | A complete CycloneDX JSON document |
| `app_id` | No | Custom application ID. Defaults to SHA-1 of `metadata.component.name` |
| `public_app_id` | No | Public application identifier. Defaults to `metadata.component.name` |
| `project_url` | No | URL of the source repository |

**Response** (`202 Accepted`, default async path):

```json
{
  "status": "accepted",
  "record_id": "550e8400-e29b-41d4-a716-446655440000",
  "job_id": "9f8e7d6c-...",
  "status_url": "/ingest/jobs/9f8e7d6c-...",
  "format": "cyclonedx"
}
```

Poll `GET /ingest/jobs/<job_id>` until `terminal: true`; on `SUCCESS` the
`result` field is the same summary shape shown below for the synchronous path.

**Response** (`201 Created`, only with `?sync=true`):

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

The `record_id` uniquely identifies this ingestion for provenance tracking and can be used to trace which SBOM document produced the ingested graph data.

#### POST /ingest/spdx

Accepts an SPDX 2.3 JSON SBOM. Same async-by-default / `?sync=true` contract as `/ingest/cyclonedx` above. Requires JWT authentication. The request body uses the same `sbom-upload` envelope schema as CycloneDX.

**Request** (`Content-Type: application/json`): Same envelope as CycloneDX; the `sbom` field must contain a valid SPDX 2.3 JSON document (e.g., with `spdxVersion`, `packages`, `relationships`).

**Response** (`201 Created`): Same structure as CycloneDX, plus a `format` field set to `"spdx"`. Includes `record_id` for provenance tracking.

#### POST /ingest/sbom

Auto-detects the SBOM format from the document structure and delegates to the appropriate processor. Accepts either CycloneDX (detected via `bomFormat` or `metadata.component`) or SPDX (detected via `spdxVersion`). Use this endpoint when the format is unknown or when integrating with tools that may produce either format. Response includes `record_id` and `format` (the detected format).

**Request** (`Content-Type: application/json`): Same envelope as CycloneDX; the `sbom` field may contain either a CycloneDX or SPDX JSON document.

**Response** (`201 Created`): Same structure as the format-specific endpoints, with `record_id` and `format` (`"cyclonedx"` or `"spdx"`).

**Error Responses**:

| Status | Condition |
|--------|-----------|
| `400` | JSON Schema validation failed (e.g., missing `sbom`, unexpected fields, type mismatch) |
| `415` | Content-Type is not `application/json` |
| `422` | CycloneDX structural validation failed |
| `500` | Unexpected processing error |

**Example**:

```bash
curl -X POST http://localhost:8080/ingest/cyclonedx \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <jwt-token>" \
  -d '{"sbom": <cyclonedx-json>}'
```

#### Programmatic API v1 Endpoints

All programmatic API v1 endpoints require JWT authentication and return a consistent JSON envelope: `{data, pagination?, meta}`. Paginated endpoints include `pagination` with `offset`, `limit`, and `total`.

| Endpoint | Description |
|----------|-------------|
| **Package metadata** | |
| `GET /api/v1/package/<path:purl>` | Comprehensive package metadata (vulnerabilities, licenses, trust score, policy, VEX) |
| `GET /api/v1/package/<path:purl>/vulns` | Vulnerabilities for a package (optional `include_dependencies`) |
| `GET /api/v1/package/<path:purl>/licenses` | Licenses for a package |
| `GET /api/v1/package/<path:purl>/vex` | VEX statements for a package |
| `GET /api/v1/package/<path:purl>/dependencies` | Paginated dependency tree (`max_depth`, `offset`, `limit`) |
| `GET /api/v1/package/<path:purl>/dependants` | Paginated reverse dependency tree (`max_depth`, `offset`, `limit`) |
| `GET /api/v1/package/<path:purl>/policy` | Policy check result for CI/CD gate; expired annotations are listed with `expired: true` and do not count |
| **Trust score** | |
| `GET /api/v1/package/<path:purl>/trust-score` | Trust score breakdown for a package |
| `GET /api/v1/package/<path:purl>/trust-score/risk-path` | Risk propagation path for a package |
| `GET /api/v1/package/<path:purl>/trust-check` | CI/CD gate: pass/fail against minimum effective score, confidence and weakest-path (`min_path_score`, default 4.0; 0 turns it off) thresholds. The effective score averages dependencies, so the weakest-path check is what catches one very weak dependency among healthy ones. Internal packages are not scored by external services: they get `"internal": true` and fail unless `allow_internal=true`; if the internal rules cannot be read the package fails regardless |
| `GET /api/v1/application/<path:purl>/supply-chain-risk` | Supply-chain risk summary for an application |
| **Analysis** | |
| `GET /api/v1/analysis/critical-dependencies` | Critical dependencies sorted by `fan_in` or `trust_score` |
| `GET /api/v1/analysis/risk-summary` | Aggregate risk metrics (vuln counts by severity, license risk, policy violations) |
| `GET /api/v1/analysis/trust-score-distribution` | Trust score histogram across all packages |
| `GET /api/v1/analysis/remediation-priorities` | Packages ranked by remediation leverage (applications improved per upgrade) |
| `GET /api/v1/analysis/risk-propagation-impact` | What-if simulation: impact of a score change on downstream apps |
| **Source repository** | |
| `GET /api/v1/source/packages` | Package versions built from a source repository URL; `version_scope=all` (default), `latest` or `latest_minor` |
| `GET /api/v1/source/vulnerabilities` | Vulnerabilities from a source repository URL |
| **Incident response** | |
| `GET /api/v1/blast-radius/<path:purl>` | Blast radius visualization for a compromised package |
| `GET /api/v1/patch-plan/<path:defect_id>` | Patch plan for a vulnerability |
| `GET /api/v1/sbom/<record_id>` | SBOM record metadata by ingestion ID |
| **Specification** | |
| `GET /api/v1/openapi.json` | OpenAPI 3.1 specification |

#### Programmatic API Endpoints with JSON Schema Validation

The following `POST` endpoints also validate request bodies against JSON Schema:

| Endpoint | Schema | Description |
|----------|--------|-------------|
| `POST /api/v1/policy/annotate` | `policy-annotation` | Create a policy annotation (bad/good/hold); `created_by` is the signed-in user; optional `expires_at` must be a future ISO 8601 date-time with a time zone |

`DELETE /api/v1/policy/annotate/<id>` deletes an annotation only for its
creator or an admin; anyone else gets `403`. Annotations created through
the API before this rule existed record `created_by: "api"`, so only an
admin can delete them. Deletion is a soft delete: the node is relabelled
`DeletedPolicyAnnotation` (edge `HAD_POLICY`) with `deleted_by` and
`deleted_at`, so the policy gate and every report ignore it, but the record
of what it said and who removed it is kept. Creates, deletes and refused
deletes are written to the `sbom_graph_api.audit` logger.
| `POST /api/v1/contacts` | `contact-create` | Create a point of contact for a package |

### Health Endpoints

| Endpoint | Description |
|----------|-------------|
| `GET /health` | Liveness probe |
| `GET /ready` | Readiness probe (checks FalkorDB connectivity) |

## Configuration

The application is configured via environment variables:

### Flask Configuration

| Variable | Description | Default |
|----------|-------------|---------|
| `FLASK_HOST` | Host the development server binds to (production uses gunicorn). With `FLASK_DEBUG=true` it must be a loopback address. | `127.0.0.1` |
| `FLASK_PORT` | Port to listen on | `8080` |
| `FLASK_DEBUG` | Enable debug mode | `false` |
| `FLASK_SECRET_KEY` | Secret key for sessions | `dev-secret-key-change-in-production` |

### Logging and request IDs

| Variable | Description | Default |
|----------|-------------|---------|
| `LOG_LEVEL` | Level of the stderr handler the app installs when nothing else has configured logging (as under gunicorn). One of `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`; an invalid value logs a warning and falls back to `INFO`. | `INFO` |

Every log record, from every library, passes through secret redaction
(`sbom_graph_model.log_redaction`). Passwords, tokens, JWTs, API keys, private
keys, cookies, `Authorization` headers and credentials in URLs are replaced
with `[REDACTED]` before any handler sees them.

Each request gets an ID. A client may send `X-Request-ID` (8–64 characters
from `A-Z a-z 0-9 . _ -`); anything else is replaced with a generated ID. The
ID is returned in the `X-Request-ID` response header and appears as
`request_id=` in the application log and the gunicorn access log. An
unexpected error returns a fixed message with the ID, never exception detail:

```json
{"error": "Internal server error", "request_id": "3f2b9c..."}
```

Quote the ID when reporting a problem: it finds the matching log lines,
including the traceback.

### FalkorDB Configuration

| Variable | Description | Default |
|----------|-------------|---------|
| `FALKORDB_HOST` | FalkorDB hostname | `localhost` |
| `FALKORDB_PORT` | FalkorDB port | `6379` |
| `FALKORDB_PASSWORD` | FalkorDB password | (none) |
| `FALKORDB_USERNAME` | Redis ACL user (the chart sets `sbom-api`; empty = `default` user, for local development) | (empty) |
| `FALKORDB_GRAPH_NAME` | Graph name to query (same default in every component) | `acme-corp` |
| `FALKORDB_SOCKET_TIMEOUT` | Socket read/write timeout (seconds) | `30.0` |
| `FALKORDB_RESULTSET_CAP` | The server's `RESULTSET_SIZE`. A query result with this many rows is treated as cut: the request fails with the generic 500 rather than show an incomplete answer (see `docs/design/falkordb-query-limits.md`). The Helm chart sets it from `falkordb.server.module.resultsetSize` | `10000` |
| `FALKORDB_CONNECT_TIMEOUT` | Connection establishment timeout (seconds) | `10.0` |
| `FALKORDB_INTERNAL_LABEL` | Node label for internal projects (used by internal_only filter) | `INTERNAL` |

### TLS Configuration

| Variable | Description | Default |
|----------|-------------|---------|
| `TLS_ENABLED` | Enable TLS/SSL | `false` |
| `TLS_CERT_FILE` | Path to TLS certificate file | (none) |
| `TLS_KEY_FILE` | Path to TLS private key file | (none) |
| `TLS_CA_FILE` | Path to CA certificate file (optional) | (none) |

See [TLS Setup](#tls-setup) for detailed configuration instructions.

### Authentication Configuration

| Variable | Description | Default |
|----------|-------------|---------|
| `AUTH_ENABLED` | Enable authentication requirement | `false` |
| `JWT_SECRET_KEY` | Secret key for JWT token signing | `jwt-secret-key-change-in-production` |
| `JWT_ACCESS_TOKEN_EXPIRES_HOURS` | Access token validity (hours) | `1` |
| `JWT_REFRESH_TOKEN_EXPIRES_DAYS` | Refresh token validity (days). Browser login no longer issues refresh tokens; a refresh token never outlives its login session | `30` |
| `SESSION_MAX_HOURS` | Absolute lifetime of a browser sign-in (1 to 168). LDAP without `LDAP_BIND_DN` uses at most 8. Chart: `sbomGraphApi.auth.sessionMaxHours` | `12` |
| `PUBLIC_ORIGIN` | The origin browsers use, such as `https://sbom.example.com`. Sign-out accepts an `Origin` header equal to it (exactly, scheme included) besides the request's own. Needed only for browsers that do not send `Sec-Fetch-Site`, behind a TLS-terminating proxy with `TRUSTED_PROXY_HOPS=0` (the API then sees `http://`). Not set in the chart, which trusts one proxy hop | unset |
| `JWT_ALGORITHM` | JWT signing algorithm | `HS256` |
| `JWT_TOKEN_LOCATION` | Where to look for tokens (comma-separated) | `headers,cookies` |

### LDAP Configuration

Sign-in **always** uses `LDAP_USER_DN_TEMPLATE` and the **password the user enters at login** (direct bind). The optional `LDAP_BIND_*` variables are a service account that never signs users in. The API uses it for connectivity tests and to look up each user's admin groups when an admin check runs (cached for 60 seconds). Without it, admin rights under LDAP come only from an interactive login (for at most the 8-hour session), and API tokens are never admin. Do not put an end-user password in Kubernetes.

| Variable | Description | Default |
|----------|-------------|---------|
| `LDAP_ENABLED` | Enable LDAP authentication | `false` |
| `LDAP_SERVER` | LDAP server hostname | `localhost` |
| `LDAP_PORT` | LDAP server port | `389` |
| `LDAP_USE_SSL` | Use SSL for LDAP connection | `false` |
| `LDAP_BASE_DN` | Base DN for LDAP searches | `dc=example,dc=com` |
| `LDAP_USER_DN_TEMPLATE` | Template for user DN (use `{username}`) | `uid={username},ou=users,dc=example,dc=com` |
| `LDAP_BIND_DN` | Optional: service account DN for connectivity tests and live admin-group lookups (never user login). Chart: `sbomGraphApi.auth.ldap.bindDn` | (none) |
| `LDAP_BIND_PASSWORD` | Optional: password for that service account. Chart: `sbomGraphApi.auth.ldap.bindPasswordSecret.name`/`key` (an existing Secret) | (none) |
| `LDAP_SEARCH_FILTER` | LDAP search filter (use `{username}`) | `(uid={username})` |
| `LDAP_GROUP_SEARCH_BASE` | Base DN for group searches (required for group auth) | (none) |
| `LDAP_ADMIN_GROUPS` | Comma-separated list of groups that grant admin access | (none) |
| `LDAP_USER_GROUPS` | Comma-separated list of groups that grant regular user access | (none) |
| `LDAP_VEX_AUTHOR_GROUPS` | Comma-separated list of groups whose members may upload VEX (admins always may). Looked up per request through `LDAP_BIND_DN`, cached 60 s; without a service account only browser sessions count. Grants no sign-in by itself. Chart: `sbomGraphApi.auth.ldap.vexAuthorGroups` | (none: only admins may upload VEX) |
| `LDAP_ALLOWED_GROUPS` | Legacy: combined allowed groups (use admin/user groups instead) | (none) |
| `LDAP_REQUIRED_GROUP` | Legacy: single required group (deprecated) | (none) |
| `LDAP_REQUIRE_GROUP_MEMBERSHIP` | Set to `true` to enforce group membership checks | `false` |
| `LDAP_CONNECT_TIMEOUT` | Seconds to connect to the directory, for every LDAP connection. Chart: `sbomGraphApi.auth.ldap.connectTimeoutSeconds` | `3` |
| `LDAP_RECEIVE_TIMEOUT` | Seconds to wait for a directory answer. Chart: `sbomGraphApi.auth.ldap.receiveTimeoutSeconds` | `3` |
| `LDAP_STATUS_STALE_SECONDS` | During a directory outage, how long a user last seen active keeps access (capped at 900). Chart: `sbomGraphApi.auth.ldap.statusStaleSeconds` | `300` |
| `LDAP_ACTIVE_FILTER` | Optional LDAP filter the user's entry must match to count as active, for example `(employeeStatus=active)`. Checked at sign-in and on every request (needs `LDAP_BIND_DN`). An invalid filter stops the API at start-up | (none) |

**Leaver detection needs `LDAP_BIND_DN`.** With a service account, every
request also checks that the user's entry still exists, is not disabled,
is still the same entry, and passes the sign-in group rules; the answer is
cached for 60 seconds per worker. A user removed from the directory or from
the allowed groups, or whose account is disabled, is signed out within that
minute.

- *Disabled accounts* are recognised with no configuration: Active
  Directory `userAccountControl` with the ACCOUNTDISABLE bit (0x2),
  389-DS / Red Hat DS `nsAccountLock: TRUE`, and OpenLDAP ppolicy
  `pwdAccountLockedTime` (any value). An attribute the entry does not have
  means "not disabled". For any other convention set `LDAP_ACTIVE_FILTER`:
  the entry must match it.
- *Same entry*: sign-in records the entry's `entryUUID` (or AD
  `objectGUID`, or else its DN) and DN on the session and on API tokens
  created from it. A credential is refused when the username now names a
  different entry, so re-creating or reusing a username for someone else
  revives nothing. Each request reads the DN recorded at sign-in, so a
  `LDAP_USER_DN_TEMPLATE` that is a UPN (`{username}@example.com`) or
  `DOMAIN\{username}` works when `LDAP_SEARCH_FILTER` finds the entry; the
  API refuses to start with such a template and an empty search filter.
- *Upgrading* (**breaking**): browser sessions from before this check are
  signed out once (the user signs in again), and **every LDAP API token must
  be re-created**: a token without a recorded directory identity is refused
  (`401`) with or without a service account, and the log says so without
  naming the entry (maintainer decision, 2026-12-30). Tokens created after the
  upgrade keep working.

If the directory cannot answer,
the last "active" answer is used for up to `LDAP_STATUS_STALE_SECONDS`, then
LDAP users are signed out until it recovers. Admin and VEX-author status
come from the groups of that same read (one directory read per user per
minute per worker); while the directory cannot answer, nobody holds those
roles. After the directory is unreachable, each worker stops asking it for
10 seconds at a time and then tries once, so an outage costs one connection
timeout per worker per 10 seconds, not one per user. Without a service account the
API cannot see a removal or a disable: the user keeps access until their
session ends (at most 8 hours), API tokens created from a session expire
when that session does (the create-token form says so), and the start-up
log says so.

#### LDAP Group-Based Authorization

To restrict access and grant admin privileges based on LDAP group membership:

1. Set `LDAP_GROUP_SEARCH_BASE` to the DN where groups are located
2. Set `LDAP_REQUIRE_GROUP_MEMBERSHIP=true` to enable group checks
3. Configure admin and user groups:
   - `LDAP_ADMIN_GROUPS`: Users in these groups get admin privileges
   - `LDAP_USER_GROUPS`: Users in these groups get regular access
   - Users must be in at least one of the configured groups to log in

Example configuration:
```bash
export LDAP_ENABLED=true
export LDAP_SERVER=ldap.example.com
export LDAP_BASE_DN="dc=example,dc=com"
export LDAP_USER_DN_TEMPLATE="uid={username},ou=users,dc=example,dc=com"
export LDAP_GROUP_SEARCH_BASE="ou=groups,dc=example,dc=com"
export LDAP_REQUIRE_GROUP_MEMBERSHIP=true
export LDAP_ADMIN_GROUPS="appsec-admins,security-leads"
export LDAP_USER_GROUPS="appsec-users,developers,security-team"
```

**Group matching:**
- Groups can be specified as CN names (e.g., `appsec-admins`)
- Full DNs in `memberOf` attributes are automatically parsed to extract the CN
- Users in admin groups automatically get admin privileges in the application
- Users must be in at least one admin or user group to log in

### Token Storage Configuration

| Variable | Description | Default |
|----------|-------------|---------|
| `TOKEN_DB_PATH` | Path to SQLite token database | `/data/tokens.db` |
| `TOKEN_DB_ENCRYPTION_KEY` | Encryption key for token storage | `db-encryption-key-change-in-production` |
| `TOKEN_DB_ENCRYPTION_KEY_FILE` | Path to a file containing the key (if set, used instead of `TOKEN_DB_ENCRYPTION_KEY`) | (none) |

### Secret material (`*_FILE` and Helm `secrets.delivery`)

For Flask session, JWT signing, and token DB encryption, the app reads either a plain environment value or, when set, a path from `FLASK_SECRET_KEY_FILE`, `JWT_SECRET_KEY_FILE`, or `TOKEN_DB_ENCRYPTION_KEY_FILE`. Optional `FALKORDB_PASSWORD_FILE` applies the same pattern to the FalkorDB password.

The Helm chart defaults to `secrets.delivery: env` (`secretKeyRef`). Alternatives:

- **`kubernetesVolume`**: mount an existing Kubernetes `Secret` as files under `secrets.mountPath`; the chart sets the `*_FILE` variables.
- **`awsSecretsManagerCsi`**: mount the AWS Secrets Store CSI driver volume (requires the driver on the cluster, a populated `secrets.awsSecretsManagerCsi.secretProviderSpec`, and typically **`serviceAccount.irsaRoleArn`** on EKS so the pod can assume an IAM role—no long-lived AWS keys in the manifest).

## Authentication

When `AUTH_ENABLED=true`, all endpoints (except `/health` and `/ready`) require authentication.

### Login Rate Limiting

The `/auth/login` endpoint is protected by in-memory per-IP rate limiting: 10 attempts per 15 minutes per Gunicorn worker. When exceeded, the server returns `429 Too Many Requests` with a `Retry-After` header. Note: limits are per-worker (not shared across workers).

### Authentication Methods

1. **LDAP Authentication** (when `LDAP_ENABLED=true`): Users log in via `/auth/login` with LDAP credentials
2. **Local Authentication** (when `LDAP_ENABLED=false`): Users are stored in the local SQLite database
3. **JWT Token (API)**: API clients use JWT tokens in the `Authorization: Bearer <token>` header

### Local Authentication

When LDAP is disabled, the application uses local user storage:

- **First User Bootstrap**: The first user to log in automatically becomes an admin
- **Temporary Passwords**: New users receive a temporary password and must change it on first login
- **Password Hashing**: Passwords are hashed using PBKDF2-SHA256 with 600,000 iterations

### Authentication Endpoints

| Endpoint | Description |
|----------|-------------|
| `GET /auth/login` | Login page |
| `POST /auth/login` | Authenticate with username/password |
| `POST /auth/logout` | Sign out: ends every login session named by the presented cookies or bearer token. POST only, from this site (`Sec-Fetch-Site: same-origin` or a matching `Origin`); no CSRF token needed |
| `POST /auth/refresh` | Refresh access token; keeps the refresh token's login session |
| `GET /auth/change-password` | Password change page (local auth only) |
| `GET /auth/tokens` | List user's API tokens |
| `GET /auth/tokens/create` | Create new API token page |
| `POST /auth/tokens/create` | Create new API token |
| `GET /auth/tokens/{id}` | Get token details |
| `POST /auth/tokens/{id}/revoke` | Revoke a token |
| `POST /auth/tokens/{id}/delete` | Delete a token |
| `GET /auth/status` | Check authentication status |

#### Sessions End on Sign-Out, Disable and Password Change (threat model S7)

Every browser sign-in creates a login session on the server. The session
cookie and the session access token both name it, and each request checks
it, so ending it ends every copy of those credentials at once:

| Event | Sessions that end |
|---|---|
| Sign-out (`POST /auth/logout`) | the ones named by the presented credentials |
| Admin disables a user | all of that user's, and all their API tokens (re-enabling revives neither) |
| Admin deletes a user | all, and all their API tokens (a new user of the same name inherits none) |
| Admin resets a password | all, and all the user's API tokens |
| User changes their own password | all, including the current one; this browser is signed in again with a new session. API tokens are revoked too unless "Keep my API tokens" is ticked |
| `SESSION_MAX_HOURS` after sign-in (default 12) | that one |
| LDAP with `LDAP_BIND_DN`: user leaves the directory or the allowed groups | refused within 60 s |

An API token created from a browser session is revoked when that session is
signed out or revoked (not when it simply expires). A disable, delete,
reset or password change ends API tokens however they were created, in the
same database write as the change itself (session rows and the tokens those
sessions minted included, even when API tokens are kept), so it cannot half
succeed. A sign-in or API-token request that overlaps the change does not
survive it either: the change takes the database's write lock before it
stamps its time, a new sign-in re-checks, in the transaction that records
it, that the password it verified is still the stored one, and sessions and
tokens are stamped with the start of the request that created them.
**Change on upgrade:** re-enabling a disabled account no longer revives its
API tokens. Revocations are audited (`login_sessions_revoked`, `logout`) without the
session ID. Session rows keep only the username, sign-in method and times,
and are deleted 30 days after they end.

**Breaking changes on upgrade:** everyone signs in again (sessions from
before the upgrade are not recognised); with LDAP, every API token must be
re-created (tokens from before the upgrade are refused); browser sign-in no longer sets a
refresh-token cookie; `GET /auth/logout` returns `405`, use a `POST` from the
page; a session ends after `SESSION_MAX_HOURS` even when in use. The API must
run as a single replica while the token store is SQLite: the chart refuses
`sbomGraphApi.replicas` above 1.

#### Admin Rights Are Checked at Request Time

A token's `is_admin` claim is never trusted, and new API tokens no longer
carry one. Each admin check asks the source of truth:

- **Local users:** the user store, on every check. Removing admin or
  disabling the account takes effect on the next request, for sessions and
  API tokens alike.
- **LDAP with `LDAP_BIND_DN`:** the user's current groups, looked up with the
  service account and cached for 60 seconds per worker.
- **LDAP without a service account:** a browser session keeps the admin
  status from its login (at most 8 hours), and API tokens are never admin.

#### VEX Upload Needs the VEX-Author Role

`POST /ingest/vex` and `POST /api/v1/vex/auto-stub` write VEX statements,
which can mark a vulnerability `not_affected` and hide it from reports. Only
admins and VEX authors may call them; everyone else gets
`403 {"error": "VEX author role required"}`.

- **Local users:** an admin grants the role on `/auth/admin/users` ("Make VEX
  Author") or when creating the user.
- **LDAP:** membership of a group in `LDAP_VEX_AUTHOR_GROUPS`, resolved like
  admin status above. With no group configured, only admins may upload VEX.

Every accepted upload writes an audit record (`vex_uploaded`,
`vex_auto_stub_created`) naming the user; refusals are audited as
`vex_write_denied`.

#### API Token Scopes

Each API token carries scopes, chosen when it is created. New tokens get
`read` unless you tick more.

| Scope | Allows | Who can grant it |
|---|---|---|
| `read` | `GET`/`HEAD`/`OPTIONS` requests, and `POST /api/v1/patch-plan/evaluate` | everyone |
| `ingest` | `POST /ingest/cyclonedx`, `/ingest/spdx`, `/ingest/sbom` | everyone |
| `annotate` | `POST`/`DELETE /api/v1/policy/annotate`, `POST /api/v1/contacts` | everyone |
| `vex` | `POST /ingest/vex`, `POST /api/v1/vex/auto-stub` | VEX authors and admins |
| `admin` | admin endpoints, and admin rights such as deleting another user's annotation | admins |

- A token request outside its scopes gets
  `403 {"error": "API token lacks the required scope", "required_scope": "<scope>"}`.
- `vex` and `admin` work only while the owner still holds the role; removing
  it stops those tokens on the next request.
- Tokens cannot manage tokens or accounts: everything under `/auth/` except
  `GET /auth/tokens` and `GET /auth/status` needs a browser session
  (`403 {"error": "API tokens cannot be used for this endpoint"}`).
- Browser sessions are not scoped.

**Breaking change on upgrade:** tokens created before scopes existed get
`read` and `ingest` only. A CI job that annotates, uploads VEX or uses admin
endpoints with an older token must switch to a new token with the right
scopes. The token list shows such tokens as "legacy token".

#### API Token Lifetime and Revocation

- Every API token expires. The default is 90 days and the maximum is 365;
  there is no "never" option.
- Each request with an API token is checked against the token database. A
  token stops working at once when it is revoked or deleted, when it passes
  its stored expiry, when the browser session it was created from ends,
  (with local users) when its owner is disabled or deleted, and (with LDAP
  and `LDAP_BIND_DN`) when its owner leaves the directory or the allowed
  groups. Such requests get `401`.
- **Upgrading:** tokens created before this check get their ID recorded
  automatically on first start. Tokens that were created with no expiry
  now expire 90 days after the upgrade; the log names each one. Create
  replacements before then. A stored token that cannot be verified with
  the current `JWT_SECRET_KEY` stops working.

### Admin Endpoints (Local Auth Only)

| Endpoint | Description |
|----------|-------------|
| `GET /admin/policies` | Policy annotation admin page (search, filter, add/remove) |
| `POST /admin/policies` | Add policy annotation (admin only, CSRF protected) |
| `DELETE /admin/policies/<purl>` | Remove policy annotations (admin only, AJAX; soft delete, audited) |
| `GET /auth/admin/users` | User management page |
| `GET /auth/admin/users/create` | Create new user form |
| `POST /auth/admin/users/create` | Create new user |
| `POST /auth/admin/users/{username}/toggle-admin` | Grant/revoke admin status |
| `POST /auth/admin/users/{username}/toggle-vex-author` | Grant/revoke the VEX-author role |
| `POST /auth/admin/users/{username}/toggle-active` | Enable/disable account |
| `POST /auth/admin/users/{username}/reset-password` | Reset user password |
| `POST /auth/admin/users/{username}/delete` | Delete user account |

### Creating API Tokens

1. Log in at `/auth/login`
2. Navigate to `/auth/tokens/create`
3. Enter a token name, optional expiration, and the scopes it needs (default `read`)
4. Copy the generated token (it will only be shown once)
5. Use the token in API requests: `Authorization: Bearer <token>`

## Docker

### Build

The Docker **build context** must be the **`sbom-graph-api/`** directory
(`COPY` paths are relative to that folder). Use `build-images.sh` from the
monorepo root (it runs `docker build` inside that subproject):

```bash
# From the repository root (sbom-graph/)
./build-images.sh sbom-graph-api

# Or with a custom tag
./build-images.sh --adv-tag myrepo/sbom-graph-api:v1

# Or directly with docker build (run from sbom-graph-api/; PYTHON_PACKAGE_VERSION must match [project].version)
cd sbom-graph-api
docker build -t sbom-graph-api:latest -f Dockerfile \
  --build-arg "PYTHON_PACKAGE_VERSION=$(grep -m1 '^version = ' pyproject.toml | cut -d'"' -f2)" \
  .
```

### Run

```bash
# Basic run (uses default 4 workers, requires ~2GB memory)
docker run -p 8080:8080 \
  --memory=2g \
  --memory-swap=2g \
  -e FALKORDB_HOST=host.docker.internal \
  -e FALKORDB_PORT=6379 \
  sbom-graph-api:latest
```

### Run with Authentication Enabled

```bash
docker run -p 8080:8080 \
  --memory=2g \
  -v appsec-data-volume:/data \
  -e FALKORDB_HOST=host.docker.internal \
  -e AUTH_ENABLED=true \
  -e LDAP_ENABLED=true \
  -e LDAP_SERVER=ldap.example.com \
  -e LDAP_BASE_DN=dc=example,dc=com \
  -e JWT_SECRET_KEY=your-secure-jwt-secret \
  -e TOKEN_DB_ENCRYPTION_KEY=your-secure-db-encryption-key \
  sbom-graph-api:latest
```

### Run with TLS

```bash
docker run -p 8443:8443 \
  --memory=2g \
  -v /path/to/certs:/certs:ro \
  -v appsec-data-volume:/data \
  -e TLS_ENABLED=true \
  -e TLS_CERT_FILE=/certs/server.crt \
  -e TLS_KEY_FILE=/certs/server.key \
  -e FALKORDB_HOST=host.docker.internal \
  sbom-graph-api:latest

```

### Run with Custom Worker Configuration

```bash
# Light configuration (2 workers, 1GB memory)
docker run -p 8080:8080 \
  --memory=1g \
  --memory-swap=1g \
  -e FALKORDB_HOST=host.docker.internal \
  -e FALKORDB_PORT=6379 \
  sbom-graph-api:latest \
  --bind 0.0.0.0:8080 --workers 2 --threads 2 --worker-class gthread \
  --timeout 300 --max-requests 1000 --max-requests-jitter 50 sbom_graph_api.wsgi:app

# Heavy configuration (6 workers, 3GB memory)
docker run -p 8080:8080 \
  --memory=3g \
  --memory-swap=3g \
  -e FALKORDB_HOST=host.docker.internal \
  -e FALKORDB_PORT=6379 \
  sbom-graph-api:latest \
  --bind 0.0.0.0:8080 --workers 6 --threads 2 --worker-class gthread \
  --timeout 300 --max-requests 1000 --max-requests-jitter 50 sbom_graph_api.wsgi:app
```

### Docker Volumes

| Volume | Purpose |
|--------|---------|
| `/data` | Persistent token storage database |
| `/certs` | TLS certificates (optional) |

## TLS Setup

### Development (Self-Signed Certificates)

For local development, generate self-signed certificates using OpenSSL:

```bash
# Create certs directory
mkdir -p certs

# Generate self-signed certificate (valid for 365 days)
openssl req -x509 -newkey rsa:4096 \
  -keyout certs/server.key \
  -out certs/server.crt \
  -sha256 -days 365 -nodes \
  -subj "/C=GB/ST=London/L=London/O=Development/OU=AppSec/CN=localhost"

# Copy cert as CA cert (for self-signed)
cp certs/server.crt certs/ca.crt
```

This creates:
- `certs/server.key` - Private key (keep secure, never commit to git)
- `certs/server.crt` - Public certificate
- `certs/ca.crt` - CA certificate (same as server cert for self-signed)

### Running with TLS in Development (Gunicorn)

Set the environment variables and run:

```bash
# Set TLS environment variables
export TLS_ENABLED=true
export TLS_CERT_FILE="$(pwd)/certs/server.crt"
export TLS_KEY_FILE="$(pwd)/certs/server.key"
export TLS_CA_FILE="$(pwd)/certs/ca.crt"

# Run with Flask development server (reads env vars automatically)
uv run python -m sbom_graph_api.app

# Or run with gunicorn using the config file (reads TLS env vars)
uv run gunicorn -c gunicorn.conf.py sbom_graph_api.wsgi:app

# Or run with gunicorn using explicit command-line options
uv run gunicorn \
  --bind 0.0.0.0:8443 \
  --certfile=certs/server.crt \
  --keyfile=certs/server.key \
  --workers 2 \
  sbom_graph_api.wsgi:app
```

The gunicorn config file (`gunicorn.conf.py`) automatically:
- Reads TLS settings from environment variables
- Switches to port 8443 when TLS is enabled
- Configures worker processes and timeouts

Access the application at `https://localhost:8443`. Your browser will warn about the self-signed certificate - this is expected in development.

### Running with TLS in Docker

Mount your certificates directory and set environment variables:

```bash
docker run -p 8443:8443 \
  --memory=2g \
  -v "$(pwd)/certs:/certs:ro" \
  -v appsec-data-volume:/data \
  -e TLS_ENABLED=true \
  -e TLS_CERT_FILE=/certs/server.crt \
  -e TLS_KEY_FILE=/certs/server.key \
  -e TLS_CA_FILE=/certs/ca.crt \
  -e FALKORDB_HOST=host.docker.internal \
  sbom-graph-api:latest
```

### Production TLS (Real Certificates)

For production, use certificates from a trusted Certificate Authority:

1. **Obtain certificates** from your CA (Let's Encrypt, DigiCert, etc.)
2. **Store securely** in Kubernetes secrets or a secrets manager
3. **Mount in container** at `/certs` volume

Example with Kubernetes:

```yaml
# Create secret from certificate files
kubectl create secret tls appsec-tls \
  --cert=path/to/tls.crt \
  --key=path/to/tls.key

# Reference in Helm values
config:
  tls:
    enabled: true
    existingSecret: appsec-tls
```

### Certificate Requirements

| File | Format | Description |
|------|--------|-------------|
| Certificate | PEM | Server certificate (may include chain) |
| Private Key | PEM | Private key (unencrypted or PKCS#8) |
| CA Certificate | PEM | CA certificate chain (optional) |

**Security Notes:**
- Never commit private keys to version control
- Use file permissions `600` for private keys
- Rotate certificates before expiration
- In production, use certificates from trusted CAs

## Kubernetes Deployment

Deployment is via the monorepo **umbrella chart** at `helm/charts/sbom-graph` (the former
standalone `sbom-graph-api/helm/` chart was removed). To deploy the API on its own — e.g. against
an existing/external FalkorDB — disable the other components:

```bash
helm upgrade --install sbom-graph ../helm/charts/sbom-graph \
  --set sbomGraphApi.enabled=true \
  --set releaseListener.enabled=false \
  --set enrichment.enabled=false \
  --set falkordb.enabled=false \
  --set falkordb.connectHost=<external-falkordb-host> \
  --set falkordb.password=<external-falkordb-password>
```

See `helm/charts/sbom-graph/values.yaml` for the full, authoritative value schema (the keys below
describe the old standalone chart and are retained only as configuration reference).

### TLS and certificates (EKS and Kubernetes)

- **TLS served by this app** (`TLS_ENABLED=true`, `TLS_CERT_FILE` / `TLS_KEY_FILE`): PEM files mounted read-only (Kubernetes `Secret`, CSI, or synced External Secrets). Functionally the same **files-on-disk** pattern as `*_FILE` for symmetric keys—avoid putting PEM bodies in Helm values.
- **Ingress or AWS load balancer termination**: Very common on EKS—terminate TLS at **ACM-backed ALB/NLB** or **Ingress** (often **cert-manager** for issuance/renewal); pods behind the balancer often use HTTP inside the mesh.
- **In-cluster renewal**: **cert-manager** (Let’s Encrypt or private CA) is the usual pattern when the workload must terminate HTTPS itself.

### Configuration via values.yaml

Key configuration options:

```yaml
config:
  falkordb:
    host: "falkordb"
    port: "6379"
    graphName: "acme-corp"
    existingSecret: "falkordb-secret"  # Kubernetes secret for password
    secretKey: "password"              # Key within the secret
  
  # TLS configuration
  tls:
    enabled: false
    existingSecret: ""  # Secret containing tls.crt, tls.key, ca.crt
  
  # Authentication configuration
  auth:
    enabled: false
    jwt:
      accessTokenExpiresHours: "1"
      refreshTokenExpiresDays: "30"
      existingSecret: ""  # Secret containing jwt-secret key
    ldap:
      enabled: false
      server: ""
      port: "389"
      useSsl: "false"
      baseDn: ""
      userDnTemplate: "uid={username},ou=users,dc=example,dc=com"
      # User password at sign-in is used for the LDAP bind (not Helm).
  
  # Token storage configuration
  tokenStorage:
    existingSecret: ""  # Secret containing encryption-key

# Secrets to be created (alternative to existingSecret)
secrets:
  create: false
  flaskSecretKey: ""
  jwtSecretKey: ""
  tokenDbEncryptionKey: ""
  falkordbPassword: ""

# Persistent storage for token database
persistence:
  enabled: false
  existingClaim: ""
  storageClass: ""
  size: 1Gi
  mountPath: /data

# Memory sizing for 1GB FalkorDB (see Memory Configuration section)
resources:
  limits:
    cpu: "1"
    memory: 2Gi       # 4 workers × 300MB + overhead
  requests:
    cpu: 250m
    memory: 1Gi

# Gunicorn worker configuration
gunicorn:
  workers: 4          # Adjust based on memory: (memory - 200MB) / 300MB
  threads: 2          # Threads per worker
  workerClass: gthread  # Threaded worker (better for graph ops)
  timeout: 300        # Request timeout (5 min for deep graphs)
  gracefulTimeout: 30 # Shutdown grace period
  keepAlive: 5        # Keep connections alive
  maxRequests: 1000   # Recycle workers to prevent memory leaks
  maxRequestsJitter: 50

autoscaling:
  enabled: true
  minReplicas: 2
  maxReplicas: 10
```

## Project Structure

```
sbom-graph-api/
├── src/
│   └── sbom_graph_api/
│       ├── __init__.py
│       ├── app.py              # Flask application factory
│       ├── config.py           # Configuration management
│       ├── wsgi.py             # WSGI entry point
│       ├── routes/
│       │   ├── auth.py         # Authentication endpoints
│       │   ├── ingest.py       # SBOM ingestion (CycloneDX, SPDX, auto-detect; provenance tracking)
│       │   ├── visualizations.py
│       │   ├── exports.py
│       │   ├── reports.py
│       │   └── schemas.py      # JSON Schema endpoints
│       ├── schemas/
│       │   ├── __init__.py
│       │   ├── definitions.py  # Output report JSON Schema definitions
│       │   └── inbound.py      # Inbound request body JSON Schemas
│       ├── services/
│       │   ├── falkordb_service.py
│       │   ├── ldap_service.py # LDAP authentication
│       │   └── token_storage.py # Encrypted token storage
│       ├── templates/
│       │   ├── api_docs.html   # API documentation page
│       │   ├── login.html      # Login page
│       │   ├── tokens.html     # Token management page
│       │   ├── create_token.html # Token creation page
│       │   ├── table.html      # Generic table template
│       │   ├── dependants.html # Dependants report template
│       │   └── export.html     # Export page template
│       ├── visualizations/
│       │   ├── kpartite.py
│       │   ├── bipartite.py
│       │   └── dependants_graph.py
│       ├── exports/
│       │   └── excel.py
│       └── utils/
│           └── validation.py   # Input validation & sanitization
├── helm/
│   └── sbom-graph-api/      # Helm chart
├── tests/
├── Dockerfile
├── pyproject.toml
└── README.md
```

## Development

### Running Tests

```bash
uv sync --extra dev
uv run pytest
```

### Test Coverage

```bash
uv run pytest --cov=src/sbom_graph_api --cov-report=term-missing
```

### Code Formatting

```bash
uv run ruff check --fix .
uv run ruff format .
```

### Security Testing

CI (`.github/workflows/ci.yml`) runs every gate; the root
[`AGENTS.md`](../AGENTS.md#quality-gates) lists them with their local
commands. For this sub-project, from the repository root:

```bash
# ruff, ruff format, Bandit (SAST) and pytest with coverage, in a fresh venv;
# also writes the resolved dependency set to sbom-graph-api/.ci/requirements.lock.txt
scripts/ci/check-project.sh sbom-graph-api

# SCA over that dependency set (OSV-Scanner)
osv-scanner scan source --no-resolve \
  --lockfile requirements.txt:sbom-graph-api/.ci/requirements.lock.txt

# Pattern SAST over all sub-projects (Opengrep with the pinned opengrep-rules)
scripts/ci/sast-opengrep.sh /path/to/opengrep /path/to/opengrep-rules
```

### Demo Data (ACME Corp Graph)

A demonstration graph named `acme-corp` can be populated for testing and experimentation:

```bash
uv run python scripts/populate_acme_corp.py
```

Set `FALKORDB_GRAPH_NAME=acme-corp` and `FALKORDB_INTERNAL_LABEL=INTERNAL` to use this graph.

#### Understanding Multi-Version Reports

The application provides **two different reports** for analyzing multiple versions of libraries. These serve different but complementary purposes:

| Report | Endpoint | Input | Question Answered |
|--------|----------|-------|-------------------|
| **Multi-Version Dependencies** | `/reports/multi-version-deps/{library}` | Library name only | "Who uses what version of this library across the org?" |
| **Multi-Version Sources** | `/reports/multi-version-sources/{project}/{version}` | Project + Version | "Does this project have version conflicts in its dependency tree?" |

**When to use each:**

- **Multi-Version Dependencies (`multi-version-deps`)**: Use when a vulnerability is found in a specific library version and you need to identify all teams/applications that need to upgrade. Also useful for understanding library adoption patterns.

- **Multi-Version Sources (`multi-version-sources`)**: Use when analyzing a specific application to find diamond dependency problems that could cause runtime issues (e.g., NoSuchMethodError, ClassNotFoundException).

#### Multi-Version Dependencies Demo (Library Adoption)

The `acme-corp` graph includes multiple versions of common libraries used across different applications. This demonstrates the **Multi-Version Dependencies Report** - useful for understanding library adoption patterns and vulnerability remediation planning.

**Demo Libraries for `/reports/multi-version-deps`:**

| Library | Versions in Graph | Use Case |
|---------|------------------|----------|
| `jackson-databind` | 2.13.0, 2.14.0, 2.14.2, 2.15.2, 2.16.1 | Best demo - 5 different pinned versions |
| `slf4j-api` | 1.7.36, 2.0.9 | SLF4J 1.x vs 2.x compatibility |
| `guava` | 31.1-jre, 32.0.0-jre, 33.0.0-jre | Guava version evolution |

**Example Usage:**
```
/reports/multi-version-deps/jackson-databind?format=html
```

This shows which applications use which version of jackson-databind, helping identify:
- Which teams are on older (potentially vulnerable) versions
- Version fragmentation across the organization
- Migration progress tracking

#### Multi-Version Sources Demo (Diamond Dependencies)

The `acme-corp` graph includes diamond dependency scenarios where a library's transitive dependency tree contains multiple versions of the same package. This demonstrates the **Multi-Version Sources Report** - useful for identifying potential runtime issues (NoSuchMethodError, ClassNotFoundException).

**Demo Libraries for `/reports/multi-version-sources`:**

| Library Version | Query Parameters | Conflict On | Description |
|-----------------|------------------|-------------|-------------|
| `acme-kafka:2.0.0` | `project_name=acme-kafka&version_name=2.0.0` | `acme-events` | Best demo - serialization vs schema-registry pin different event versions |
| `acme-data-pipeline:2.0.0` | `project_name=acme-data-pipeline&version_name=2.0.0` | `acme-connection-pool` | Database vs cache libs pin different pool versions |
| `acme-web-common:2.0.0` | `project_name=acme-web-common&version_name=2.0.0` | `acme-logging` | Auth vs metrics pin different logging versions |

**Example Usage:**
```
/reports/multi-version-sources/acme-kafka/2.0.0?format=html
```

**Diamond Dependency Paths:**

1. **acme-kafka:2.0.0** (conflict on `acme-events`):
   - `acme-kafka -> acme-serialization 2.0.0 -> acme-events 1.1.0` (pinned for serialization stability)
   - `acme-kafka -> acme-schema-registry 2.0.0 -> acme-events 2.0.0` (uses latest for new schema features)

2. **acme-data-pipeline:2.0.0** (conflict on `acme-connection-pool`):
   - `acme-data-pipeline -> acme-db-common 2.1.0 -> acme-connection-pool 1.1.0` (pinned)
   - `acme-data-pipeline -> acme-cache 1.1.0 -> acme-connection-pool 2.0.0` (latest)

3. **acme-web-common:2.0.0** (conflict on `acme-logging`):
   - `acme-web-common -> acme-auth 3.0.0 -> acme-logging 2.0.0-SNAPSHOT` (latest)
   - `acme-web-common -> acme-metrics 1.1.0 -> acme-logging 1.2.0` (pinned)

#### Cyclic Dependencies Demo (Self-Referential Libraries)

The `acme-corp` graph includes self-referential libraries that create simple cycles. These are useful for demonstrating cycle detection and the **Self-Dependencies Report**.

**Self-Referential Libraries:**

| Library | Cycle | Description |
|---------|-------|-------------|
| `acme-plugin-loader:1.0.0` | Depends on itself | Plugin system that can load itself as a plugin |
| `acme-plugin-loader:1.1.0` | Depends on itself | Updated plugin loader with same self-reference |
| `acme-module-registry:1.0.0` | Depends on itself | Registry that references itself for nested modules |

**Demo Applications Using Cyclic Libraries:**

| Application:Version | Visualization Query | Cycles Included |
|---------------------|---------------------|-----------------|
| **`extensible-platform:1.0.0`** | `?project_name=extensible-platform&version_name=1.0.0` | Both (best demo) |
| `plugin-manager:1.0.0` | `?project_name=plugin-manager&version_name=1.0.0` | `acme-plugin-loader` |
| `module-loader:1.0.0` | `?project_name=module-loader&version_name=1.0.0` | `acme-module-registry` |

**Example Usage:**
```
# Visualize dependencies with spring layout (shows cycles in red)
/visualizations/dependencies?project_name=extensible-platform&version_name=1.0.0

# Report all self-referential dependencies in the graph
/reports/self-dependencies
```

**Best Demo: extensible-platform:1.0.0**

This application uses both cyclic libraries, making it ideal for demonstrating:
- Cycle detection in dependency graphs (cycles shown as red dashed edges)
- Force-directed (spring) layout that handles cyclic graphs
- Nodes involved in cycles have red borders

**Visualization Features:**
- Uses spring layout (forceAtlas2Based physics) for natural graph spreading
- Cycle edges are highlighted in red with dashed lines
- Nodes involved in cycles have thick red borders
- Interactive: pan, zoom, drag nodes, hover for details

## License

Open Source - MIT

## Contributing

Contact the Brett Crawley for contribution guidelines.
