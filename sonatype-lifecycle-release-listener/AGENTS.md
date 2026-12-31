# AGENTS.md — sonatype-lifecycle-release-listener

Technical context for the release listener. The working agreements, workflow
and quality gates are in the [root `AGENTS.md`](../AGENTS.md); everything there
applies here.

## Threat model

There is one threat model for the whole repository:
[`../threat-model.md`](../threat-model.md), assembled from
`../threat-model.parts/`. This sub-project's `threat-model.md` is only a
pointer to it. Findings that concern this component: S2, S3, T3, T10, T11, T12, T13, T14, R2, R5, I2, I3, I8, E4, D6, D7, D8, O6, C4, C5. Open items found
when the component model was folded in: T13, T14, D7, D8 (T12, R5 and D6 were fixed on 2026-12-30).

When a change affects a finding or a trust boundary, update the finding in
`../threat-model.parts/`, reassemble, and run the checks listed in the root
`AGENTS.md` ("Quality gates"). Cite findings by ID in code comments, for
example `# threat model S1`.

## Project Overview

**Release Listener** is a Flask microservice that receives release-scan
webhooks from Sonatype Lifecycle, fetches the application's CycloneDX SBOM (and,
best-effort, its VEX document) from Sonatype, and enqueues them onto the
`ingest` Celery queue. `sbom-graph-enrichment`'s ingest workers parse and
persist them. The listener has no FalkorDB graph access and does not depend on
`sbom-graph-model`; it uses only the broker and result Redis databases.

### Core Workflow

1. Receive webhook POST at `/webhook` and verify its HMAC-SHA1 signature
   (`WEBHOOK_SECRET`; Sonatype signs with SHA-1, so the algorithm is fixed)
2. Validate it's a release scan
   (`applicationEvaluation.stage == "release"`)
3. Extract and validate `application.id` and `application.publicId`
4. `CycloneDXHelper` fetches the SBOM through `SonaTypeClient` and sends
   `sbom_graph_enrichment.ingest_tasks.ingest_cyclonedx`
5. `VexHelper` does the same for VEX (`ingest_vex`); a VEX failure is logged
   and never fails the webhook

## Project Structure

```text
sonatype-lifecycle-release-listener/
├── src/sonatype_lifecycle_release_listener/     # Main application code
│   ├── __init__.py
│   └── app.py               # Flask app with webhook handler
├── tests/
│   ├── conftest.py          # Pytest configuration
│   ├── test_app.py          # Test suite (22 tests)
│   └── resources/           # Test fixtures
│       ├── example-message.json      # Sample webhook payload
│       ├── acme_notification_service_sbom.json  # Sample SBOM for mocking
│       └── example_vex.json          # Sample VEX document for mocking
├── Dockerfile               # Distroless multi-stage build
├── .dockerignore
├── gunicorn.conf.py         # Production server config
├── logging.conf             # Logging configuration
└── pyproject.toml           # uv dependencies
```

## Key Dependencies

| Dependency | Purpose |
| ------------ | --------- |
| `flask` | Webhook endpoint |
| `gunicorn` | Production WSGI server |
| `requests` | Sonatype API client |
| `celery`, `redis` | Enqueue ingest tasks on the shared broker |

`log_redaction.py` is a byte-identical copy of
`sbom_graph_model/log_redaction.py` (the listener deliberately does not depend
on the model library). `tests/test_log_redaction_copy.py` fails if they drift:
change the original and copy it across.

## Development Commands

```bash
# Install dependencies
uv sync

# Install with dev dependencies
uv sync --group dev

# Run tests
uv run pytest -v

# Run tests with coverage
uv run pytest --cov=sonatype_lifecycle_release_listener --cov-report=term-missing

# Run development server
SONATYPE_USERNAME=user SONATYPE_PASSWORD=pass uv run python -m sonatype_lifecycle_release_listener.app

# Run production server
uv run gunicorn -c gunicorn.conf.py sonatype_lifecycle_release_listener.app:app

# Build Docker image (context = this directory; or use build-images.sh from monorepo root)
docker build -t sonatype-lifecycle-release-listener:latest -f Dockerfile \
  --build-arg "PYTHON_PACKAGE_VERSION=$(grep -m1 '^version = ' pyproject.toml | cut -d'"' -f2)" \
  .

# Run Docker container
docker run -p 8000:8000 \
  -e SONATYPE_USERNAME=user -e SONATYPE_PASSWORD=pass sonatype-lifecycle-release-listener:latest

# Helm install (via the monorepo umbrella chart; listener-only)
helm upgrade --install sbom-graph ../helm/charts/sbom-graph \
  --set releaseListener.enabled=true --set sbomGraphApi.enabled=false \
  --set enrichment.enabled=false --set falkordb.enabled=false

# Add a new dependency
uv add <package-name>

# Add a dev dependency
uv add --group dev <package-name>

# Update dependencies
uv lock --upgrade
```

## Docker & Kubernetes Deployment

### Docker Image

The application uses a **distroless** base image
(`gcr.io/distroless/python3-debian12:nonroot`) for security:

- Multi-stage build: dependencies in builder stage, then copied to minimal
  runtime
- Runs as non-root user (UID 65532)
- No shell access - minimizes attack surface
- Uses gunicorn as the WSGI server

### Helm Chart

The standalone listener chart was removed; the listener is deployed by the monorepo **umbrella
chart** at `helm/charts/sbom-graph`, which renders the listener Deployment/Service, the webhook HMAC
Secret, and the Sonatype-credentials Secret. Set `releaseListener.enabled=true` (and disable the
other components for a listener-only install — see the command above). All listener settings live
under `releaseListener.*` in `helm/charts/sbom-graph/values.yaml` (the authoritative value schema).

## Testing Guidelines

### Test Structure

Tests are organized in `tests/test_app.py` with these test classes:

- `TestHealthEndpoint` - Health check endpoint tests
- `TestWebhookEndpoint` - Webhook validation and routing tests
- `TestProcessReleaseScan` - Unit tests for the processing function (SBOM + VEX)
- `TestIntegrationWithMockedSonatype` - End-to-end flow with mocked services
- `TestSbomRecordIdempotency` - Replayed webhooks reuse one SBOM record
- `TestResourceCleanup` - HTTP sessions are released per request
- `TestSonaTypeClient` - SonaType API client (CycloneDX and VEX endpoints)
- `TestVexHelper` - VEX document fetch and enqueue
- `TestCycloneDXHelper` - CycloneDX SBOM fetch and enqueue
- `TestEdgeCases` - Edge case and error handling tests
- `TestVerifyHmac` - Webhook signature verification
- `TestProcessCycloneSbom` - SBOM enqueue path

`tests/test_dev_server.py` covers the development entry point (loopback by
default; the Werkzeug debugger refuses a non-loopback host), and
`tests/test_log_redaction_copy.py` the vendored redaction module.

### Mocking Patterns

When mocking `CycloneDXHelper` or `VexHelper`:

```python
@patch('sonatype_lifecycle_release_listener.app.CycloneDXHelper')
def test_example(self, mock_helper_class):
    mock_helper = MagicMock()
    mock_helper_class.return_value = mock_helper
    # ... test code
    mock_helper.process_cyclonedx_sbom.assert_called_once_with(
        app_id='expected_id',
        public_app_id='expected_public_id',
    )
```

## Configuration

### Environment Variables

| Variable | Required | Default | Description |
| ---------- | ---------- | --------- | ------------- |
| `SONATYPE_USERNAME` | Yes | - | SonaType API username |
| `SONATYPE_PASSWORD` | Yes | - | SonaType API password |
| `SONATYPE_HOST` | No | (empty) | SonaType API base URL |
| `SONATYPE_CACERTS` | No | `certs/ca_bundle.pem` | CA bundle used to verify Sonatype's certificate. An empty value is refused (`RuntimeError`): `requests` would otherwise skip verification. Sonatype calls time out after 10 s (connect) / 60 s (read), `SONATYPE_TIMEOUT` |
| `WEBHOOK_SECRET` | Yes | (empty) | HMAC key Sonatype signs webhooks with; the webhook returns 503 until it is set |
| `FALKORDB_HOST` | No | `localhost` | Redis host for the Celery broker and result backend (FalkorDB's Redis) |
| `FALKORDB_PORT` | No | `6379` | Redis port |
| `FALKORDB_PASSWORD` | No | (empty) | Redis password |
| `FALKORDB_USERNAME` | No | (empty) | Redis ACL user; the chart's `sbom-listener` may only enqueue on `ingest` (no graph commands, [design](../docs/design/e4-s2-falkordb-acl-users.md)) |
| `CELERY_BROKER_DB` / `CELERY_RESULT_DB` | No | `1` / `2` | Redis database numbers for the broker and results |
| `FALKORDB_SSL` (or `CELERY_REDIS_SSL`) | No | `false` | TLS to Redis |
| `FALKORDB_CA_FILE` (or `FALKORDB_CACERTS`), `FALKORDB_CLIENT_CERT`, `FALKORDB_CLIENT_KEY` | No | (unset) | CA bundle and client certificate for Redis TLS |
| `FLASK_DEBUG` | No | `false` | Development server only: enable the Werkzeug debugger (loopback hosts only) |
| `FLASK_RUN_HOST` | No | `127.0.0.1` | Development server only: bind address |

### Logging

`_configure_logging()` first installs secret redaction (`log_redaction.py`:
every record of every logger has passwords, tokens and URL credentials masked),
then loads `logging.conf`, falling back to basic INFO logging if the file is
not found. Both use `log_context.ContextFormatter`, which appends
`request_id` (the `reference` returned to callers), `webhook_id`, `public_id`
and `error` when a record carries them as `extra=`, with control characters
escaped and values truncated. Pass correlation data as `extra=` with one of
those names; add a name to `CONTEXT_FIELDS` if you need a new one.

## API Contracts

### POST /webhook

**Request:**

```json
{
    "applicationEvaluation": {
        "application": {
            "id": "sonatype-internal-id",
            "publicId": "human-readable-id"
        },
        "stage": "release"
    }
}
```

**Responses:**

- `200 OK` - `{"status": "processed"}` or
  `{"status": "ignored", "reason": "..."}`
- `400 Bad Request` - `{"error": "Invalid JSON payload"}` or
  `{"error": "Missing application id or publicId"}`
- `500 Internal Server Error` - `{"error": "...", "status": "error"}`

## Common Tasks

### Adding a New Endpoint

1. Add route in `src/sonatype_lifecycle_release_listener/app.py` inside `create_app()`
2. Add corresponding tests in `tests/test_app.py`
3. Update README.md API documentation

### Modifying Webhook Processing

The main processing logic is in `process_release_scan()`. This function:

1. Creates a `CycloneDXHelper`, fetches the CycloneDX SBOM and enqueues it
2. Optionally creates a `VexHelper` and enqueues VEX data (best-effort)
3. Returns success/failure status (VEX failures do not block success)

### Running the gates

From the repository root, exactly as CI runs them:

```bash
scripts/ci/check-project.sh sonatype-lifecycle-release-listener
```

## Gotchas and Notes

1. **Redis, not the graph**: `FALKORDB_HOST`/`FALKORDB_PORT`/`FALKORDB_PASSWORD`
   reach FalkorDB's Redis for the Celery broker (DB 1) and results (DB 2) only;
   the listener never runs a graph query. In the Helm chart this is enforced:
   it logs in as the broker-only ACL user `sbom-listener` (`FALKORDB_USERNAME`),
   which FalkorDB refuses every `GRAPH.*` command, the graph key, `KEYS`,
   `FLUSH*` and `CONFIG`. Any new Redis command the listener needs must be
   added to its rules in `helm/charts/sbom-graph/templates/_falkordb-acl.tpl`

2. **Idempotent replays**: a replayed webhook reuses one SBOM record ID, and
   the ingest worker's MERGE operations do not create duplicates

3. **Logging Config**: Tests may fail if `logging.conf` is missing. The app
   falls back to basic logging gracefully

4. **Stage Matching**: Stage comparison is case-insensitive
   (`"RELEASE"`, `"release"`, `"Release"` all match)

5. **VEX best-effort**: VEX processing is non-blocking; webhook succeeds even if
   VEX fetch or processing fails

6. **Distroless Container**: The Docker image has no shell - cannot `exec` in.
   Use `kubectl logs` or a debug sidecar if needed

7. **Read-Only Filesystem**: Deployment mounts `/tmp` and `/app/data` as
   emptyDir; container root filesystem is read-only

8. **VEX API**: Sonatype IQ VEX endpoint is
   `vulnerabilities/vex/{app_id}/stages/{stage_id}`; returns 404 when no VEX
   data is available

9. **Helm Secrets**: Never commit credentials in `values.yaml`. Use `--set`,
   external secrets, or `existingSecret` reference
