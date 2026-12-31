# sbom-graph-api — agent reference

Reference material moved out of [`AGENTS.md`](../AGENTS.md) so that file stays
short. Content is unchanged from when it lived there; keep it current when the
endpoints, deployment or demo data change.

## Deployment

### Local Development

```bash
uv sync
uv run python -m sbom_graph_api.app
```

### Docker Build

Build context must be this subproject directory (or use `build-images.sh sbom-graph-api` from the monorepo root).

```bash
# From sbom-graph-api/
docker build -t sbom-graph-api:latest -f Dockerfile \
  --build-arg "PYTHON_PACKAGE_VERSION=$(grep -m1 '^version = ' pyproject.toml | cut -d'"' -f2)" \
  .
```

### Kubernetes

Deployed via the monorepo umbrella chart (the standalone `helm/sbom-graph-api/` chart was removed).
To deploy the API alone, disable the other components:

```bash
helm upgrade --install sbom-graph ../helm/charts/sbom-graph -f values-production.yaml \
  --set releaseListener.enabled=false --set enrichment.enabled=false --set falkordb.enabled=false
```

## Available Endpoints

### Visualizations

- `/visualizations/kpartite/{project}/{version}` - K-partite dependency graph (hierarchical)
- `/visualizations/kpartite/purl/<path:purl>` - Same, using Package URL
- `/visualizations/bipartite/{project}` - Bi-partite version/dependant graph
- `/visualizations/bipartite/purl/<path:purl>` - Same, using purl
- `/visualizations/dependants/{project}/{version}` - Full dependants graph (hierarchical)
- `/visualizations/dependants/purl/<path:purl>` - Same, using purl
- `/visualizations/dependencies/{project}/{version}` - Dependencies with multiple layouts and cycle detection
- `/visualizations/dependencies/purl/<path:purl>` - Same, using purl
- `/visualizations/dependants-multi/{project}/{version}` - Dependants with multiple layouts and cycle detection
- `/visualizations/dependants-multi/purl/<path:purl>` - Same, using purl

#### Multi-Layout Visualizations

The `/visualizations/dependencies` and `/visualizations/dependants-multi` endpoints support multiple layout types via the `layout` query parameter:

- `spring` - Force-directed (ForceAtlas2) - best for cyclic graphs (default for dependencies)
- `radial` - Radial tree with concentric circles (default for dependants-multi)
- `shell` - Nodes grouped in shells by depth
- `bfs` - BFS tree (hierarchical) - traditional dependency tree
- `circular` - Nodes arranged in a circle

These visualizations include an interactive layout switcher UI, allowing users to change layouts without reloading.

### Reports

- `/reports/projects` - All projects with versions
- `/reports/applications` - All applications with versions (supports `latest_only` parameter)
- `/reports/vulnerabilities` - All vulnerabilities ordered by severity with affected versions
- `/reports/vulnerability-dependants/{defect_id}` - Dependants affected by a specific vulnerability, ordered by partition
- `/reports/incident-response/{defect_id}` - Incident response page with blast radius graph and patch plan table
- `/reports/dependency-freshness` - For each internal project's latest release, how far each direct external dependency is behind its upstream latest (deps.dev) or internal library latest; `scope=all` keeps the v1 report (stale % per library across all versions)
- `/reports/centrality` - Centrality metrics (inDegree/outDegree) for internal libraries with drill-down links
- `/reports/snapshots` - SNAPSHOT dependencies
- `/reports/self-dependencies` - Self-referential dependencies
- `/reports/multi-version-deps/{project}` - Library version adoption (who uses what version)
- `/reports/multi-version-sources/{project}/{version}` - Diamond dependency conflicts
- `/reports/non-semver-versions` - Non-SemVer versions
- `/reports/version-dependencies/{project}/{version}` - Transitive dependencies (what a version depends on at all depths, supports 'latest')
- `/reports/version-dependencies/purl/<path:purl>` - Same, using purl
- `/reports/dependants/{project}/{version}` - Dependants with partitions and paths (longest_only=true by default for vulnerability prioritization)
- `/reports/dependants/purl/<path:purl>` - Same, using purl
- `/reports/multi-version-deps/purl/<path:purl>` - Library version adoption, using purl
- `/reports/multi-version-sources/purl/<path:purl>` - Diamond dependency conflicts, using purl
- `/reports/trust-scores` - Trust score report
- `/reports/trust-score-gaps` - Trust score gaps (low confidence)
- `/reports/trust-score-heatmap` - Trust score heatmap by category
- `/reports/risk-propagation-graph` - Risk propagation network (vis.js)
- `/reports/application-risk-dashboard` - Per-application supply-chain risk
- `/reports/risk-path-explorer/<path:purl>` - Dependency risk path explorer
- `/reports/risk-outliers` - Low-score, high-fan-in packages
- `/reports/whatif-simulator` - What-if risk propagation simulator

#### Centrality Report

The `/reports/centrality` endpoint shows dependency centrality for internal projects:

- **`mode=latest`** (default): one row per project, for its latest released version.
- **`mode=library`**: one row per library (group and name), counting across all its versions.
- **inDegree**: distinct projects that depend on it (popularity/importance)
- **outDegree**: distinct libraries it depends on (complexity/risk)
- **dependant_versions**: versions of other projects that depend on it
- Only `DEPENDENCY_VERSION` edges count; a release depending on another release of
  the same project is ignored. Stats cover every row, not just the page.
- Sortable by inDegree, outDegree, project_name, or version_name
- Each row has drill-down links:
  - inDegree links to dependants-multi visualization (radial layout)
  - outDegree has two links: internal-only dependencies and all dependencies

### Programmatic API v1 (JWT required)

All return JSON envelope `{data, pagination?, meta}`:

**Package metadata:**
- `GET /api/v1/package/<path:purl>` - Comprehensive package metadata (vulns, licenses, trust score, policy, VEX)
- `GET /api/v1/package/<path:purl>/vulns` - Vulnerabilities (optional `include_dependencies`)
- `GET /api/v1/package/<path:purl>/licenses` - Licenses
- `GET /api/v1/package/<path:purl>/vex` - VEX statements
- `GET /api/v1/package/<path:purl>/dependencies` - Paginated dependency tree (max_depth, offset, limit)
- `GET /api/v1/package/<path:purl>/dependants` - Paginated reverse dependency tree (max_depth, offset, limit)
- `GET /api/v1/package/<path:purl>/policy` - Policy check for CI/CD gate

**Trust score:**
- `GET /api/v1/package/<path:purl>/trust-score` - Trust score breakdown
- `GET /api/v1/package/<path:purl>/trust-score/risk-path` - Risk propagation path
- `GET /api/v1/package/<path:purl>/trust-check` - CI/CD gate: pass/fail against min effective score and confidence
- `GET /api/v1/application/<path:purl>/supply-chain-risk` - Application supply-chain risk summary

**Analysis:**
- `GET /api/v1/analysis/critical-dependencies` - Critical dependencies sorted by fan_in or trust_score
- `GET /api/v1/analysis/risk-summary` - Aggregate risk metrics (vuln counts by severity, license risk, policy violations)
- `GET /api/v1/analysis/trust-score-distribution` - Trust score histogram
- `GET /api/v1/analysis/remediation-priorities` - Packages ranked by remediation leverage
- `GET /api/v1/analysis/risk-propagation-impact` - What-if simulation for score change propagation

**Source repository:**
- `GET /api/v1/source/packages` - Package versions from a source repository URL (`version_scope=all` default, `latest`, `latest_minor`)
- `GET /api/v1/source/vulnerabilities` - Vulnerabilities from a source repository URL

**Incident response:**
- `GET /api/v1/blast-radius/<path:purl>` - Blast radius for compromised package
- `GET /api/v1/patch-plan/<path:defect_id>` - Patch plan for a vulnerability
- `GET /api/v1/sbom/<record_id>` - SBOM record metadata

**POST endpoints (JSON Schema validated):**
- `POST /api/v1/policy/annotate` - Create policy annotation (`policy-annotation` schema)
- `DELETE /api/v1/policy/annotate/<id>` - Delete policy annotation (creator or admin only, else 403)

**Policy annotation deletion (threat model E2, R1):** never `DETACH DELETE`
a `PolicyAnnotation`. `FalkorDBService.delete_policy_annotation()` and
`remove_policy_annotation()` tombstone it in one write: remove the
`HAS_POLICY` edge, relabel the node `DeletedPolicyAnnotation`, set
`deleted_by`, `deleted_at`, `package_url`, and link `(v)-[:HAD_POLICY]->(a)`.
All readers match `HAS_POLICY`/`:PolicyAnnotation`, so tombstones drop out
with no extra filter; new readers must keep that pattern. The owner check
(`WHERE $is_admin OR a.created_by = $actor`) is inside the same write.
`created_by` must be the real identity (`get_current_user()`), never a
constant. Record security-relevant actions with `utils.audit.audit()`
(logger `sbom_graph_api.audit`, values written with `repr()` against log
injection).
- `POST /api/v1/contacts` - Create point of contact (`contact-create` schema)
- `POST /api/v1/patch-plan/evaluate` - Evaluate patch plan (`patch-plan-evaluate` schema)
- `POST /api/v1/vex/auto-stub` - Auto-generate VEX stubs (`vex-auto-stub` schema)

**Specification:**
- `GET /api/v1/openapi.json` - OpenAPI 3.1 specification

### Exports (Deprecated)

- `/exports/dependencies/{project}` - Redirects to `/reports/version-dependencies/{project}`

### JSON Schemas

- `/schemas/` - List all available schemas
- `/schemas/{schema_name}` - Get specific schema

## Troubleshooting

### Gunicorn Worker Timeout Issues

- **WORKER TIMEOUT errors**: Usually caused by expensive graph operations
  - Use `gthread` worker class (not sync) for better concurrency
  - Increase `--timeout` to 300+ seconds for deep graph queries
  - Ensure cycle removal uses DFS-based algorithm (not `nx.simple_cycles()`)
- **"Error handling request (no URI read)"**: Worker died before reading request
  - Often caused by memory exhaustion or signal kills
  - Check container memory limits (need ~300MB per worker)
  - Use `--max-requests 1000` to recycle workers periodically
- **Timeouts with no active requests**: Usually health check related
  - Check Kubernetes probe `timeoutSeconds` settings
  - Use `--keep-alive 5` to handle load balancer connections

### FalkorDB Connection Issues

- Check `FALKORDB_HOST` and `FALKORDB_PORT` environment variables
- Verify network connectivity to FalkorDB
- Check `/ready` endpoint for connection status

### Visualization Not Rendering

- PyVis requires complete HTML output
- Check browser console for JavaScript errors
- Verify nodes and edges are being returned from queries

### Excel Generation Errors

- Ensure openpyxl is installed
- Check for None values in data
- Verify pandas DataFrame creation

### JSON Schema Validation Errors

- Schemas use Draft-07 standard
- **Output schemas**: Check `report_type` or `export_type` const values; verify required fields are present in response
- **Inbound schemas**: All POST endpoints validate request bodies against JSON Schema before processing; validation errors return 400 with a list of human-readable error messages; schemas are defined in `schemas/inbound.py`

### Dependants Report - Partition and Paths

- **Partition**: The LONGEST path (number of edges) from target to a dependant, calculated using proper DAG longest-path algorithm
- **Max Path Edges**: Number of edges in the longest path from that dependant back to the target (should match partition)
- **longest_only Parameter**: Default `true` - shows only longest paths (best for vulnerability prioritization). Set to `false` to see up to 50 alternative paths per dependant.
- **Path Ordering**: Paths are sorted by length descending (longest paths first)
- **Path Cutoff**: Uses `partition + 2` as cutoff since partition IS the longest path length
- **Default Max Depth**: 50 levels (configurable via `max_depth` query parameter)
- The graph is treated as a DAG; cycles are removed before computation
- **Partition Algorithm**: Uses BFS-ordered dynamic programming for correct longest path calculation

### Graph Cycles

- Cycles in the dependency graph can cause infinite loops during traversal
- **IMPORTANT**: Do NOT use `nx.simple_cycles()` - it has exponential complexity and causes Gunicorn worker timeouts on large graphs
- Instead, use DFS-based back-edge removal which is O(V+E)
- Both visualizations and reports use `remove_cycles_dfs()` helper function
- Cycle edges are removed before partition calculation and path finding
- Use `/reports/self-dependencies` to identify self-referential dependencies
- Use `find_cycles()` and `find_direct_cycles()` service methods for cycle analysis (use sparingly on large graphs)

## Demo Data (ACME Corp Graph)

A demonstration graph `acme_corp` is available via `scripts/populate_acme_corp.py` for testing and demos.

### Graph Configuration for ACME Corp

```bash
export FALKORDB_GRAPH_NAME=acme_corp
export FALKORDB_INTERNAL_LABEL=INTERNAL
```

### Understanding Multi-Version Reports

Two different reports for analyzing library versions:

| Report | Endpoint | Use Case |
| ------ | -------- | -------- |
| **Multi-Version Deps** | `/reports/multi-version-deps/{library}` | "Who uses what version across the org?" |
| **Multi-Version Sources** | `/reports/multi-version-sources/{project}/{version}` | "Does this project have diamond dependency conflicts?" |

### Multi-Version Dependencies Demo (Library Adoption)

Shows all versions of a library and which projects use each version.

**Demo Libraries:**

| Library | Demo URL |
| ------- | -------- |
| `jackson-databind` | `/reports/multi-version-deps/jackson-databind` |
| `slf4j-api` | `/reports/multi-version-deps/slf4j-api` |
| `guava` | `/reports/multi-version-deps/guava` |

### Multi-Version Sources Demo Libraries (Diamond Dependencies)

Shows version conflicts within a specific project's dependency tree:

| Library:Version | Conflict On | Demo URL |
| --------------- | ----------- | -------- |
| `acme-kafka:2.0.0` | `acme-events` | `/reports/multi-version-sources/acme-kafka/2.0.0` |
| `acme-data-pipeline:2.0.0` | `acme-connection-pool` | `/reports/multi-version-sources/acme-data-pipeline/2.0.0` |
| `acme-web-common:2.0.0` | `acme-logging` | `/reports/multi-version-sources/acme-web-common/2.0.0` |

**Diamond paths in acme-kafka:2.0.0:**

- `acme-kafka -> acme-serialization 2.0.0 -> acme-events 1.1.0` (pinned for stability)
- `acme-kafka -> acme-schema-registry 2.0.0 -> acme-events 2.0.0` (uses latest)

### Cyclic Dependencies Demo (Self-Referential Libraries)

The graph includes self-referential libraries that create simple cycles:

| Library | Cycle Type |
| ------- | ---------- |
| `acme-plugin-loader:1.0.0` | Depends on itself |
| `acme-plugin-loader:1.1.0` | Depends on itself |
| `acme-module-registry:1.0.0` | Depends on itself |

**Demo Applications:**

| Application | Cycles | Visualization URL |
| ----------- | ------ | ----------------- |
| `extensible-platform:1.0.0` | Both (best demo) | `/visualizations/dependencies/extensible-platform/1.0.0` |
| `plugin-manager:1.0.0` | `acme-plugin-loader` | `/visualizations/dependencies/plugin-manager/1.0.0` |
| `module-loader:1.0.0` | `acme-module-registry` | `/visualizations/dependencies/module-loader/1.0.0` |

**Visualization Features:**

- Multiple layouts available (spring, radial, shell, bfs, circular)
- Interactive layout switcher UI in top-right corner
- Cycle edges highlighted in red with dashed lines
- Nodes in cycles have thick red borders
- Interactive: pan, zoom, drag nodes

**Self-Dependencies Report:**

```Plaintext
/reports/self-dependencies
```

### Other Special Cases in ACME Corp Graph

- **SNAPSHOT versions**: Apps and libraries with `-SNAPSHOT` suffixes
- **Non-semver versions**: Calendar-based, prefix-based, build-based versions
- **Release using SNAPSHOTs**: `quick-prototype`, `demo-app` (bad practice demos)
