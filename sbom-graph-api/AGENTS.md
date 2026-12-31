# AGENTS.md — sbom-graph-api

Technical context for agents working on the API. The working agreements,
workflow and quality gates are in the [root `AGENTS.md`](../AGENTS.md), and
everything there applies here; this file only adds API-specific detail.

Reference material that agents need only occasionally (deployment, the full
endpoint list, troubleshooting, the ACME Corp demo graph) is in
[`docs/agent-reference.md`](docs/agent-reference.md).

## Threat model

There is one threat model for the whole repository:
[`../threat-model.md`](../threat-model.md), assembled from
`../threat-model.parts/`. This sub-project's `threat-model.md` is only a
pointer to it. Findings that concern this component: S1, S4, S5, S7, T2, T3, T4, T7, R2, R4, I1, I2, I6, I8, I13, P1, P2, E1–E3, E5, E6, D1, D4, D5, AP1–AP3, IA1, IA2, PQ2, SF6, SF7, O6. Open items found
when the component model was folded in: S7 (sessions and refresh tokens survive logout and account disable), R4, I13.

When a change affects a finding or a trust boundary, update the finding in
`../threat-model.parts/`, reassemble, and run the checks listed in the root
`AGENTS.md` ("Quality gates"). Cite findings by ID in code comments, for
example `# threat model S1`.

## Project Overview

SBOM Graph API is a Flask application that provides data visualizations of graph data structures stored in FalkorDB. It is part of the Application Security reporting infrastructure.

## Technology Stack

- **Language**: Python 3.14
- **Package Manager**: uv (not Poetry)
- **Web Framework**: Flask with gunicorn
- **Database**: FalkorDB (Redis-compatible graph database)
- **Token Storage**: SQLite with Fernet encryption
- **Authentication**: Flask-JWT-Extended, Flask-Login, ldap3
- **Encryption**: cryptography (Fernet)
- **Validation**: jsonschema (Draft-07 JSON Schema validation for inbound payloads)
- **Visualization**: PyVis, NetworkX
- **Excel Generation**: openpyxl, pandas
- **Container**: Distroless Python image
- **Orchestration**: Kubernetes with Helm

## Key Architecture Decisions

### Configuration Guidelines

- All configuration comes from environment variables (optional `*_FILE` paths for secrets mounted as files)
- Use `config.py` for configuration management
- FalkorDB credentials should come from Kubernetes secrets in production
- Default values support local development
- The `FALKORDB_INTERNAL_LABEL` environment variable specifies the node label used for internal projects (default: `INTERNAL`). This label is used by the `internal_only` filter in reports and visualizations

### Service Layer

- `falkordb_service.py` provides all database interactions
- `ldap_service.py` handles LDAP authentication
- `token_storage.py` provides encrypted JWT token storage
- Uses singleton pattern for service instances
- Supports dependency injection for testing

### Authentication & Security

- Authentication is optional and controlled by `AUTH_ENABLED` environment variable
- When enabled, all endpoints (except `/health`, `/ready`) require authentication
- Supports two authentication methods:
  - **Session-based**: Users log in via `/auth/login` with LDAP credentials
  - **JWT tokens**: API clients use tokens in `Authorization: Bearer <token>` header
- JWT tokens are stored in an encrypted SQLite database (Fernet encryption)
- LDAP integration supports user DN templates, group membership checks, and SSL
- TLS can be enabled for secure HTTPS connections

### SBOM Ingest Pipeline (Async by Default)

The four ingest endpoints (`POST /ingest/cyclonedx`, `/ingest/spdx`,
`/ingest/sbom`, `/ingest/vex`) **default to asynchronous** processing:

- The Flask handler validates the request body (size, JSON Schema,
  format autodetect for `/ingest/sbom`), allocates a deterministic
  `record_id`, and then calls
  `celery_app.send_task("sbom_graph_enrichment.ingest_tasks.<task>",
   queue="ingest")`.
- The handler returns `202 Accepted` with body
  `{"status": "accepted", "record_id", "job_id", "status_url", "format"}`
  and a `Location: /ingest/jobs/<job_id>` header.
- The task runs on the dedicated `enrichment-ingest-worker` pool (see
  `helm/charts/sbom-graph/templates/enrichment-ingest-worker-deployment.yaml`)
  which consumes **only** the `ingest` queue with
  `--prefetch-multiplier=1` to bound per-task memory.
- `GET /ingest/jobs/<job_id>` validates the UUID shape, looks up the
  Celery `AsyncResult`, and returns
  `{"job_id", "state", "terminal", "result"?}`. The `result` dict in
  the terminal SUCCESS case is byte-for-byte the legacy synchronous
  summary (`projects_count`, `dependencies_count`, `defects_count`, …).

**Synchronous escape hatch**: `POST /ingest/<endpoint>?sync=true` (or
`?sync=1`/`?sync=yes`) runs the same `process_*` helpers inline and
returns the legacy `201 Created` with the summary directly. Use only
for very small SBOMs in test scripts or when the dedicated ingest pool
is intentionally disabled (`enrichment.ingest.enabled: false`).

**Security**:
- The `/ingest/jobs/<id>` handler **must** validate `<id>` as a UUID
  before passing it to `AsyncResult` — without that, an attacker could
  probe arbitrary keys in the result-backend Redis namespace
  (CWE-22 / CWE-200).
- Worker tasks catch their own validation exceptions and return a
  sanitised `{"status": "error", "error": "<message>"}` dict from
  `state: SUCCESS`. An actual `state: FAILURE` returns the static
  string `"Ingest job failed; see server logs"` (CWE-209) — the raw
  exception is never sent to the client.
- The 50 MB `MAX_SBOM_SIZE` body cap is enforced **before** the Celery
  `send_task` call, so oversize bodies never enter the broker.

**Failure handling**:
- When the API container cannot import `sbom_graph_enrichment.celery_app`
  the async path returns `503 Ingest pipeline not available`. The
  synchronous `?sync=true` path continues to work because it only
  needs the `sbom_graph_model` package (already a hard dependency).
- The dedicated worker pool can be disabled by setting
  `enrichment.ingest.enabled: false` or `replicas: 0` in
  `values.yaml`. The main enrichment pool will **not** automatically
  pick up the `ingest` queue — that's the priority guarantee.

**Module layout**:
- `src/sbom_graph_api/routes/ingest.py` — Flask handlers, validation,
  enqueue, and `?sync=true` inline path.
- `sbom-graph-enrichment/src/sbom_graph_enrichment/ingest_tasks.py` —
  Celery tasks invoked by the worker.
- Both call the same `process_cyclonedx` / `process_spdx` helpers and
  `sbom_graph_model.Persistence` plumbing.

**Reference**: [`docs/ingest-pipeline.md`](../docs/ingest-pipeline.md)
is the authoritative operator and integrator guide (topology, sizing,
HTTP contract, threat model, troubleshooting). Required reading
before changing the queue topology, worker concurrency, the
`?sync=true` flag semantics, or the job-status response shape.

### Visualization Modules

- K-partite visualization uses longest-path partitioning algorithm
- PyVis generates self-contained HTML with inline JavaScript
- Hierarchical layouts are configured via PyVis options
- **Cycle Handling**: Both visualizations and reports remove cycles using `nx.simple_cycles()` before computing partitions to prevent infinite loops

### API Design

- RESTful endpoints with clear URL structure
- Visualizations return complete HTML pages
- Reports support HTML, Excel, and JSON output formats
- JSON Schema definitions available for all report/export types
- Health/ready endpoints for Kubernetes probes
- **JSON response standardization**: Programmatic API v1 endpoints use `utils/api_helpers.py` (`api_response()`, `paginate_params()`, `make_pagination()`) for consistent envelope `{data, pagination?, meta}`
- **SBOM provenance tracking**: Ingestion endpoints (`/ingest/cyclonedx`, `/ingest/spdx`, `/ingest/sbom`) create SBOM records (document hash, tool info, ingested_at) linked to all ingested versions; responses include `record_id` for audit trails and provenance lookups
- **Asynchronous SBOM ingest**: `POST /ingest/*` returns `202 Accepted` by default and enqueues the parse-and-persist work onto a dedicated Celery `ingest` queue consumed only by the `enrichment-ingest-worker` pool. Clients poll `GET /ingest/jobs/<job_id>` for the worker's terminal summary. A `?sync=true` query flag preserves the legacy `201 Created` inline path for callers that need to block. See [`docs/ingest-pipeline.md`](../docs/ingest-pipeline.md) for the full contract and operational reference.

### UI Features

- **Internal Only Toggle**: All report and export HTML pages include a toggle switch to filter between "All projects" and "Internal Only" views
- **Dynamic Download Links**: Excel and JSON download links automatically update when the internal_only toggle changes
- **Interactive API Documentation**: The root endpoint (`/`) provides interactive forms to test all endpoints with parameter inputs
- **Direct Links**: Endpoints without required parameters have clickable links in the API docs
- **Frozen Table Headers**: All report tables have sticky headers that remain visible while scrolling through data (max-height: 70vh)

### Input Validation & Security

- All user inputs are validated using `utils/validation.py`
- **Inbound JSON payloads** on all POST endpoints are validated against JSON Schema (Draft-07) using the `validate_json_body()` utility in `utils/validation.py`
- **Identity text** (purl, project name, group, version, contact email) is normalised with the model's `sbom_graph_model.identity_text.normalise_identity`, never `str.strip()`: FalkorDB's index trims ASCII whitespace when it stores a value but not when it looks one up, and the model keeps other spaces. Path arguments are normalised for every route by `app.normalise_identity_view_args` (keys in `IDENTITY_VIEW_ARGS`); call `normalise_identity_fields(body)` before `validate_json_body` on a body that carries identity fields, and use `normalise_identity` on form fields. A new path argument that names a package goes in `IDENTITY_VIEW_ARGS`. Tests: `tests/test_identity_text_boundary.py`.
- Inbound schemas are defined in `schemas/inbound.py` and registered in the global `SCHEMA_INDEX`
- Schemas enforce `additionalProperties: false` to prevent mass assignment
- CSS dimensions are validated with allowlist patterns
- Format parameters are limited to allowed values (html, excel, json)
- Boolean parameters use strict validation
- URL parameters are properly encoded

**Validation utilities** (`utils/validation.py`): `validate_project_name`, `validate_version_name`, `validate_defect_id`, `validate_annotation_id` (UUID v4), `validate_schema_name` (lowercase alphanumeric + hyphens), `validate_username` (alphanumeric, hyphens, underscores, dots, @), `validate_url` (http/https with valid host), `validate_float_param` (safe float parsing with NaN/Inf/bounds), `validate_int_param` (safe integer parsing with bounds), `validate_max_depth`, `validate_limit`, `validate_boolean`, `validate_format`, `validate_layout`, `validate_css_dimension`, `validate_project_group`, `validate_json_body`, `validate_sort_param`, `validate_sort_order` (centralized sort validation used across routes), `sanitize_content_disposition` (prevents header injection in Content-Disposition). All path parameters, query parameters, and headers that accept user input are validated before use; raw `int()`/`float()` casts have been replaced with bounded validators to prevent crashes and NaN/Inf acceptance.

### HTML Templates

- Templates are stored in `src/sbom_graph_api/templates/` as separate HTML files
- `table.html` - Generic table report template with download links and toggles
- `dependants.html` - Specialized template for dependants report with expandable paths
- `export.html` - Export landing page template with preview table
- `api_docs.html` - Interactive API documentation page
- `enrichment_coverage.html` - Enrichment coverage dashboard with progress bars
- `license_dashboard.html` - License compliance dashboard with risk distribution
- `vulnerabilities.html` - Vulnerability report with VEX status column and filter
- `trust_scores.html` - Trust score report with colour-coded scores
- `trust_score_gaps.html` - Trust score gaps report with recommendations
- `trust_score_heatmap.html` - Trust score heatmap grid by category
- `risk_propagation_graph.html` - Risk propagation network (vis.js)
- `application_risk_dashboard.html` - Per-application supply-chain risk
- `risk_path_explorer.html` - Dependency risk path drill-down
- `risk_outliers.html` - Low-score, high-fan-in packages
- `whatif_simulator.html` - What-if risk propagation simulator
- `sbom_inventory.html` - SBOM inventory table with search and filters
- `sbom_coverage.html` - SBOM coverage dashboard with status distribution
- `source_impact.html` - Source repository impact report with graph
- `policy_admin.html` - Policy annotation admin page
- `incident_response.html` - Incident response with blast radius and patch plan
- Templates use Jinja2 syntax and are loaded via Flask's `render_template()`

## Code Organization

```Plaintext
src/sbom_graph_api/
├── app.py                    # Application factory - entry point
├── config.py                 # Environment-based configuration
├── wsgi.py                   # WSGI entry for gunicorn
├── routes/                   # Flask blueprints
│   ├── admin.py              # Policy annotation admin endpoints
│   ├── api_v1.py             # Programmatic JSON API (v1)
│   ├── auth.py               # Authentication & user management
│   ├── ingest.py             # SBOM ingestion (CycloneDX, SPDX)
│   ├── visualizations.py     # Graph visualization endpoints
│   ├── exports.py            # Excel/JSON download endpoints
│   ├── schemas.py            # JSON Schema endpoints
│   └── reports/              # Report sub-package
│       ├── __init__.py       # Report blueprint registration
│       ├── _common.py        # Shared report helpers
│       ├── _freshness.py     # Dependency-freshness v2 parameters and cells (plain text, no links)
│       ├── dependencies.py   # Dependency reports; dependency-freshness dispatches on scope
│       ├── compliance.py     # License compliance & dashboard
│       ├── inventory.py      # Project/app/source repo reports
│       ├── sbom_provenance.py # SBOM inventory & coverage
│       ├── trust_scores.py   # Trust scores, gaps, heatmap, risk dashboards
│       └── vulnerabilities.py # Vulnerability & incident reports
├── services/                 # Business logic layer
│   ├── falkordb_service.py   # Database operations
│   ├── dependency_freshness.py # Freshness v2: live queries (FreshnessReader), precomputed-row reader (PrecomputedFreshnessReader, design §15), row mapping, paging
│   ├── ldap_service.py       # LDAP authentication
│   ├── token_storage.py      # Encrypted JWT token storage
│   └── user_storage.py       # Local user storage with password hashing
├── schemas/                  # JSON Schema definitions
│   ├── __init__.py
│   ├── definitions.py        # Output report schema definitions & SCHEMA_INDEX
│   └── inbound.py            # Inbound request body schemas
├── visualizations/           # Visualization generators
│   ├── kpartite.py           # K-partite dependency graphs
│   ├── bipartite.py          # Bi-partite version/dependant graphs
│   ├── dependencies_graph.py # Spring-layout dependency graphs
│   ├── dependants_graph.py   # Reverse dependency graphs
│   └── source_impact.py      # Source repo impact graphs
├── exports/                  # Export generators
│   ├── excel.py              # Excel file generation
│   └── json_format.py        # JSON export formatters
├── templates/                # Jinja2 HTML templates (20+ files)
├── static/css/               # Stylesheets
│   └── report.css            # Shared report styles
└── utils/                    # Utility modules
    ├── api_helpers.py        # api_response(), paginate_params(), make_pagination() for consistent JSON envelope
    └── validation.py         # Input validation & sanitisation

# Project root
gunicorn.conf.py              # Gunicorn config (TLS, workers, timeouts)
Dockerfile                    # Container build definition
pyproject.toml                # Python project configuration
```

## FalkorDB Graph Schema

The graph database uses the following node and relationship structure:

### Nodes

- **Version**: Represents a specific version of a project
  - `project_name`: String - the project identifier
  - `name`: String - the version string (e.g., "1.0.0", "2.1.0-SNAPSHOT")
  - `scan_id`: String - unique identifier for application scans
  - `scan_ids`: Array - list of scan IDs where this node appears
  - May have additional label `INTERNAL` for internal libraries

### Relationships

- **DEPENDS_ON** (or similar): Points from a Version to its dependencies

### Common Query Parameters

- **internal_only**: Filter to show only internal-labeled nodes (label configurable via `FALKORDB_INTERNAL_LABEL`). On version-scoped endpoints it defaults to `true`; parse it with `parse_tristate_boolean` (or `parse_scope_args`) so an explicit `false` is told apart from absent
- **version_scope**: `latest` (default) / `latest_minor` / `all` on version-scoped endpoints. Parse with `utils/version_scope.parse_scope_args`; filter in Cypher with the constant `scope_predicate(var)` and a bound `$version_scope` parameter (never format the scope into the query). Version nodes carry `is_latest`, `is_latest_minor`, `latest_version`, `latest_approximate`, maintained by `sbom_graph_model.version_flags` on ingest and by the beat backfill. A missing flag counts as in scope. BFS traversals walk all versions and filter the listed nodes in Python with `in_scope`. Vulnerability lists filter by what *uses* an affected version (`consumer_predicate`: consuming applications from `sbom_graph_model.consumer_flags` or direct dependants from `sbom_graph_model.direct_flags`); a missing count lists the row. The CVE impact report (`get_cve_impact`) filters only the reported endpoints. Design: `docs/design/version-scope-filtering.md` (§9 for R1–R4)
- **project_group**: For project_name disambiguation when multiple versions share the same name (e.g., `com.acme`)
- **max_depth**: Limit traversal depth for transitive queries
- **limit**: Maximum number of results to return
- **format**: Output format (html, excel, json)

### Special Version Values

- **latest**: For version-dependencies endpoint, resolves to the highest SemVer version
  - Only available if ALL versions of the project are SemVer compliant
  - Returns 400 error with non-compliant versions list if project fails SemVer check
  - Use `/reports/non-semver-versions` to identify non-compliant versions

### Scan ID Filtering

- Application nodes have a single `scan_id` property
- Library nodes have `scan_ids` list (from all app scans that include them)
- Transitive queries use scan_id intersection to ensure accurate results
- **Visualizations skip scan_id filtering** by default (`skip_scan_filter=True`) to show raw graph structure
- Reports use scan_id filtering to ensure dependants are actually using the specific version
- The `get_transitive_dependants()` method accepts a `skip_scan_filter` parameter:
  - `False` (default): Filters by scan_id to ensure accurate version usage
  - `True`: Shows all structural dependants regardless of scan_id (used by visualizations)

## Authentication System

### Configuration

Authentication is controlled by the `AUTH_ENABLED` environment variable. When enabled:

- All endpoints require authentication except `/health` and `/ready`
- Users can authenticate via LDAP (when `LDAP_ENABLED=true`) or local users (when LDAP disabled)
- Configuration classes in `config.py`: `TLSConfig`, `JWTConfig`, `LDAPConfig`, `DatabaseConfig`

### Login Rate Limiting

`POST /auth/login` is protected by in-memory per-IP rate limiting: 10 attempts per 15 minutes per Gunicorn worker. When exceeded, returns `429 Too Many Requests` with `Retry-After` header. Limits are per-worker (not shared across workers).

### Authentication Endpoints (`routes/auth.py`)

| Endpoint | Method | Description |
| -------- | ------ | ----------- |
| `/auth/login` | GET/POST | Login page and authentication |
| `/auth/logout` | POST | End the presented login sessions (same-origin check, no CSRF token; S7, AP3) |
| `/auth/refresh` | POST | Refresh JWT access token |
| `/auth/change-password` | GET/POST | Change password (local auth only) |
| `/auth/change-password-required` | GET/POST | Forced password change after temp password |
| `/auth/tokens` | GET | List user's API tokens |
| `/auth/tokens/create` | GET/POST | Create new API token |
| `/auth/tokens/{id}` | GET | Get token details |
| `/auth/tokens/{id}/revoke` | POST | Revoke a token |
| `/auth/status` | GET | Check authentication status |

### Admin Endpoints (Local Auth Only)

| Endpoint | Method | Description |
| -------- | ------ | ----------- |
| `/admin/policies` | GET | Policy annotation admin page (search, filter, add/remove) |
| `/admin/policies` | POST | Add policy annotation (admin only, CSRF protected) |
| `/admin/policies/<purl>` | DELETE | Remove policy annotations (admin only, AJAX; soft delete, audited) |
| `/auth/admin/users` | GET | User management page |
| `/auth/admin/users/create` | GET/POST | Create new user |
| `/auth/admin/users/{username}/toggle-admin` | POST | Toggle admin status |
| `/auth/admin/users/{username}/toggle-vex-author` | POST | Toggle the VEX-author role (T7) |
| `/auth/admin/users/{username}/toggle-active` | POST | Enable/disable user |
| `/auth/admin/users/{username}/reset-password` | POST | Reset user password |
| `/auth/admin/users/{username}/delete` | POST | Delete user |

### LDAP Service (`services/ldap_service.py`)

- Authenticates users against an LDAP directory
- Supports user DN templates, SSL, and group-based authorization
- Uses `ldap3` library for LDAP operations
- Returns `LDAPUser` dataclass with username, DN, email, display_name, groups, is_admin

#### LDAP Group-Based Authorization

Admin status from LDAP groups is re-checked at request time when `LDAP_BIND_DN`/`LDAP_BIND_PASSWORD` are set (see Token Storage Service below).

When `LDAP_REQUIRE_GROUP_MEMBERSHIP=true`:

- Users must be a member of at least one group in `LDAP_ADMIN_GROUPS` or `LDAP_USER_GROUPS`
- `LDAP_ADMIN_GROUPS`: Comma-separated list of groups that grant admin access
- `LDAP_USER_GROUPS`: Comma-separated list of groups that grant regular user access
- Groups from `memberOf` attribute are parsed to extract CN from full DNs
- `LDAPUser.is_admin` is set based on membership in admin groups
- Legacy: `LDAP_ALLOWED_GROUPS` and `LDAP_REQUIRED_GROUP` still supported for backward compatibility

### Local User Storage Service (`services/user_storage.py`)

- Used when LDAP is disabled (`LDAP_ENABLED=false`)
- Stores users in SQLite database (same database as tokens)
- Password hashing: PBKDF2-SHA256 with 600,000 iterations and random salt
- First user becomes admin automatically (bootstrap)
- Admin features: create users, reset passwords, grant/revoke admin, enable/disable accounts
- Users with `must_change_password=True` are forced to change password on login

### Token Storage Service (`services/token_storage.py`)

- Stores JWT tokens in SQLite database with Fernet encryption
- Token values are hashed (SHA-256) for lookup, encrypted for storage
- Supports token listing, retrieval, revocation, and cleanup
- Uses SQLAlchemy ORM with `StoredToken` model
- **The store decides whether an API token is valid (threat model S1).**
  `create_token` sets its own `jti` claim and stores it in `tokens.jti`
  (unique index). `app.py` registers `token_in_blocklist_loader`, which
  calls `routes.auth.jwt_payload_is_revoked()` on every verified JWT; for
  `type == "api_token"` it requires `is_api_token_active(jti, sub)` (row
  exists, same user, not revoked, not past `expires_at`) and, with LDAP off,
  an existing active local user. Errors fail closed. Session JWTs are
  checked against their login session (see "Login sessions" below). Cost:
  one indexed SQLite lookup, about 0.1 ms.
- **Admin rights are resolved per request (threat model E3).** Never read
  `is_admin` from a JWT; `caller_is_admin()` and `admin_required` call
  `current_admin_status(username, login_flag)`: user store when LDAP is off;
  `LDAPService.lookup_is_admin()` via the service bind (cached
  `ADMIN_STATUS_CACHE_SECONDS`, `reset_admin_status_cache()`) when LDAP is on
  and `LDAP_BIND_DN` is set; otherwise only the session's login-time flag,
  and never for API tokens. New API tokens carry no `is_admin` claim.
- **API tokens are scoped (threat model IA1).** Scopes `read`, `ingest`,
  `annotate`, `vex`, `admin` live in `tokens.scopes` (authoritative; the JWT
  `scopes` claim is informational). NULL = legacy token = `read`+`ingest`.
  `routes.auth.enforce_request_authorisation` (a `before_app_request` hook)
  maps every API-token request to one scope with
  `utils/token_scopes.required_scope()` (keyed on Flask endpoint name):
  safe methods need `read`, non-safe methods need their entry in
  `NON_SAFE_ENDPOINT_SCOPES`, and `admin.*` (the policy admin UI, browser
  sessions only) and `auth.*` except `list_tokens`/`auth_status` are refused. An unmapped non-safe route is
  refused for tokens. **When you add a POST/PUT/PATCH/DELETE route, add it
  to `NON_SAFE_ENDPOINT_SCOPES`**; `tests/test_token_scopes.py` fails until
  you do. `vex`/`admin` also need the owner to hold the role now, and
  `caller_is_admin()`/`caller_is_vex_author()` are False for a token without
  that scope. Sessions are not scoped.
- **VEX writes need the VEX-author role (threat model T7).** The same hook
  refuses every principal that is not an admin or VEX author on endpoints
  mapped to `vex` (`VEX_WRITE_ENDPOINTS`). Resolved like admin status:
  `local_users.is_vex_author` (admin UI toggle) with LDAP off;
  `LDAP_VEX_AUTHOR_GROUPS` via the service bind (same 60 s cache) with LDAP
  on; none configured means admins only. Accepted uploads are audited
  (`vex_uploaded`, `vex_auto_stub_created`). Design:
  `../docs/design/t7-ia1-vex-role-and-token-scopes.md`.
- Every API token expires: `DEFAULT_EXPIRES_DAYS` (90) when blank, at most
  `MAX_EXPIRES_DAYS` (365). Never mint with `expires_delta=False`.
- Older databases are migrated in `_get_engine()`: `ALTER TABLE` adds
  `jti` and `scopes` (and `UserStorageService` adds `local_users.is_vex_author`), then `_backfill_legacy_tokens()` verifies each stored token with
  the JWT key, records its `jti`, and gives no-expiry rows
  `LEGACY_NO_EXPIRY_GRACE_DAYS` (90) from the upgrade

### TLS Configuration

- TLS is enabled via `TLS_ENABLED=true`
- Certificates are mounted at `/certs` volume
- Gunicorn can use SSL context when TLS is enabled
- JWT cookies are secure (HTTPS-only) when TLS is enabled
- For development: Generate self-signed certificates using openssl:

  ```bash
  openssl req -x509 -newkey rsa:4096 -keyout certs/server.key -out certs/server.crt -sha256 -days 365 -nodes -subj "/CN=localhost"
  ```

### Adding Authentication to Endpoints

Use the `@auth_required` decorator from `routes/auth.py`:

```python
from sbom_graph_api.routes.auth import auth_required

@bp.route("/my-endpoint")
@auth_required
def my_endpoint():
    # Endpoint requires authentication when AUTH_ENABLED=true
    pass
```

### Adding Admin-Only Endpoints

Use the `@admin_required` decorator from `routes/auth.py`:

```python
from sbom_graph_api.routes.auth import admin_required

@bp.route("/admin-only")
@admin_required
def admin_only():
    # Endpoint requires admin privileges
    pass
```

## Development Guidelines

### Documentation Requirements (Mandatory)

The root [`AGENTS.md`](../AGENTS.md#documentation) lists what to update. For
the API specifically:

- **`AGENTS.md`** (this file): services, patterns, security practices or
  architecture change.
- **`docs/agent-reference.md`**: endpoints, deployment, troubleshooting or the
  demo graph change.
- **`README.md`**: user-facing features, configuration or dependencies change.
- **`src/sbom_graph_api/templates/api_docs.html`**: any endpoint is added or
  changed (add its interactive form or link).

### Code Style Requirements

- `ruff check` and `ruff format`, configured in `pyproject.toml`. The API's
  line length is 100 (set there; the other sub-projects use ruff's default 88).
- Type hints on every function signature; docstrings on public functions and
  classes.

### Adding New Endpoints

1. Create route in appropriate blueprint (`routes/`)
2. Use validation utilities from `utils/validation.py`
3. For POST endpoints that accept JSON bodies, define an inbound JSON Schema in `schemas/inbound.py` and use `validate_json_body()` for request validation
4. Add service methods if needed (`services/falkordb_service.py`)
5. Add visualization/export logic if needed
6. Add output JSON Schema in `schemas/definitions.py` (for report endpoints)
7. Update the index documentation in `app.py`
8. Update `README.md` and `AGENTS.md`

### Adding New Visualizations

1. Create module in `visualizations/`
2. Use PyVis Network for graph rendering
3. Return HTML string from function
4. Support `internal_only` parameter for filtering
5. Validate CSS dimensions using `validate_css_dimension()`
6. Add route in `routes/visualizations.py`
7. Update `README.md` and `AGENTS.md`

### Adding New Reports

1. Add query method to `falkordb_service.py` with `internal_only` support
2. Add JSON Schema in `schemas/definitions.py`
3. Add Excel export function to `exports/excel.py`
4. Add route to `routes/reports.py`
5. Follow existing pattern for HTML/Excel/JSON triple output
6. Use `build_url_with_params()` for consistent URL construction
7. Pass `internal_only=internal_only` to `render_template_string()` for toggle support
8. Add interactive form to API docs in `app.py`
9. Update `README.md` and `AGENTS.md`

### HTML Template Requirements

When creating new report or export endpoints with HTML views:

1. Pass `internal_only` parameter to template for toggle state
2. Use `TABLE_TEMPLATE` or `EXPORT_TEMPLATE` which include the toggle switch
3. Download links (Excel, JSON) must include current filter state
4. Stats should NOT include "Filter" text (toggle shows current state)
5. Test toggle functionality reloads page with correct parameter

### Security Considerations

- **Login sessions (threat model S7).** Every interactive login goes through
  `routes.auth._start_login`; never set `session["authenticated"]` or mint a
  session JWT anywhere else. It records a `login_sessions` row (only the
  SHA-256 of the `sid` is stored) and puts the `sid` in the session and the
  access JWT. `validate_login_session` (second `before_request` hook, after
  `assign_request_id`; keep that order) clears a session whose `sid` is not
  active before any view, decorator or template reads it, and ignores the
  cookie when a valid JWT names another login. The blocklist loader
  (`jwt_payload_is_revoked`) is exhaustive on `type`; add a branch there if
  you add a token type, never a pass-through. Revoke with
  `token_storage.revoke_login_sessions` / `revoke_user_sessions` (via
  `_end_user_sessions`, which audits) and, for local users, set
  `local_users.sessions_valid_after` in the same write as the change that
  ends sessions. Never log the `sid`, a session or a JWT whole;
  `log_redaction` masks `sid=` but cannot recognise a bare `sid`. LDAP
  status (`LDAPService.lookup_user_status`) is `ACTIVE`, `NOT_PERMITTED` or
  `UNKNOWN`; never write a revocation from a directory answer, and treat
  `UNKNOWN` only through `_ldap_user_permitted` (stale window). Tests use
  `tests/_auth_app.sign_in`, which records a real session row; a session
  written by hand without a `sid` is signed out. The token store is per-pod
  SQLite: the API must stay at one replica (the chart refuses more) until
  both tables move to a shared store (RR2).
- `/auth/logout` is POST-only and CSRF-exempt; its same-origin check
  (`_is_same_origin`) is the CSRF defence. Logout links are the
  `templates/_logout_form.html` form; do not add `href="/auth/logout"`.
- Parameterised Cypher only.
- Validate input with `utils/validation.py`; use `validate_project_name()` for
  project/version names in URLs and `url_for()` for internal redirects.
- Render URLs from SBOM data with `routes/reports/_common.external_link()`,
  which links only http/https URLs; never put a stored URL in `href` with
  `html.escape` alone (that is how a `javascript:` link got through).
- Data from deps.dev (`upstream_*` properties) is display-only: it never
  feeds trust scores, policy, gates or findings (threat model T8). The
  freshness report renders it as plain text, with no links, and writes
  spreadsheet cells as text so a value like `=HYPERLINK(...)` is inert.
- The freshness report reads through `dependency_freshness_report_reader()`
  (one per request: it reads the precomputed marker once, so a request never
  mixes generations). Anything that depends on the request clock (`stale`,
  days behind) is computed per request, even from precomputed rows. The
  marker's `slot` is graph data: only `A`/`B` may reach query text. Design
  §15 of `docs/design/dependency-freshness-upstream.md`.
- Report hooks in `routes/reports/_common.py` (`export_pages`,
  `export_headers`, `extra_tables`) and `stream_json_response(extra_arrays=)`
  are optional; a report that sets none behaves as before.
- Hand-written vis pages load vis-network from
  `/visualizations/assets/vis-network.min.js` (the pyvis copy, served from
  this origin); never from a CDN, which the CSP blocks. Build node text with
  `textContent`, never `innerHTML`: purls come from uploaded SBOMs.
- Policy annotations stop applying at `expires_at` (stored as UTC `+00:00`);
  every policy reader uses `FalkorDBService._ACTIVE_ANNOTATION`.
- Secrets from environment variables or mounted files; containers run as
  non-root.
- Suppress a scanner finding only on its line, with a reason (root
  `AGENTS.md` rule 13).

### Logging and errors

- `logging_setup.configure_logging()` runs first in `create_app()`. It
  installs `sbom_graph_model.log_redaction` (secrets masked in every record of
  every logger) and, when nothing else configured logging (gunicorn), adds one
  stderr handler at `LOG_LEVEL` (default `INFO`). Before it existed, every INFO
  record, including the `sbom_graph_api.audit` trail, was dropped under
  gunicorn.
- Every request has an ID (`g.request_id`): a well-formed inbound
  `X-Request-ID`, or a new one. It is returned in the `X-Request-ID` header, in
  every app log line (`request_id=`) and in the gunicorn access log, and the
  generic 500 handler returns it with a fixed message.
- Both SQLite engines use `hide_parameters=True`, so SQLAlchemy errors do not
  carry token ciphertext, hashes or emails into the logs.
- `tests/test_log_secrets.py` forces real failures with secret-bearing input
  and checks the captured logs. Extend it when adding a library that logs.

## Testing

### Running the gates

From the repository root, exactly as CI runs them (root `AGENTS.md`,
"Quality gates"):

```bash
scripts/ci/check-project.sh sbom-graph-api   # ruff, ruff format, Bandit, pytest + coverage
```

For a quicker loop inside `sbom-graph-api/`:

```bash
uv run pytest tests/ -q
uv run ruff check src tests
uv run bandit -q -r src -c pyproject.toml
```

Tests that need a real FalkorDB (`tests/test_policy_tombstone_integration.py`)
are skipped unless `SBOM_GRAPH_TEST_FALKORDB_HOST` (and optionally `_PORT`)
point at one, for example `docker run --rm -p 127.0.0.1:6390:6379
-e FALKORDB_ARGS="RESULTSET_SIZE 10000 TIMEOUT_DEFAULT 30000 TIMEOUT_MAX 120000 MAX_QUEUED_QUERIES 50"
falkordb/falkordb-server:v4.24.1` (the chart's version and query limits;
without `-e FALKORDB_ARGS` the image applies a 1 s read timeout and no write
timeout, see `docs/design/falkordb-query-limits.md`). Replace
`FALKORDB_ARGS` rather than adding to it: the image's `TIMEOUT 1000` cannot be
combined with `TIMEOUT_MAX`.

### Unit Tests

- Use pytest with fixtures
- Mock FalkorDBService for route tests
- Test configuration loading
- Test input validation utilities

### Integration Tests

- Require running FalkorDB instance
- Test actual graph queries

## Common Tasks

### Adding a New Report

1. Add query method to `falkordb_service.py` with `internal_only` support
2. Add JSON Schema to `schemas/definitions.py`
3. Add Excel export function to `exports/excel.py`
4. Add route to `routes/reports.py` with format handling
5. Use `build_url_with_params()` for download links
6. Follow existing pattern for HTML/Excel/JSON dual output

### Modifying Graph Visualizations

1. Visualization modules use PyVis options for layout
2. Colors are defined in `PARTITION_COLORS` constant
3. Tooltips are generated from node properties
4. Always validate CSS dimensions from user input

### Updating Configuration

1. Add new environment variable to `config.py`
2. Update Helm chart `values.yaml` and `deployment.yaml`
3. Document in `README.md`
