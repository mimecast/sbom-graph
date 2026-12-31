# sbom-graph-enrichment

Celery-based enrichment pipeline for the sbom-graph platform. Runs background
certifiers to enrich graph data with vulnerability, license, scorecard, and
trust score information.

## Architecture

The worker reuses FalkorDB's Redis instance as the Celery broker (database 1)
and result backend (database 2), avoiding additional infrastructure.

Besides the scheduled certifier/trust-score tasks in `tasks.py` (this
section), `ingest_tasks.py` provides `ingest_cyclonedx`/`ingest_spdx`/
`ingest_sbom`/`ingest_vex` -- asynchronous SBOM/VEX ingest tasks consumed
from a dedicated `ingest` queue by a separate worker pool
(`celery -A sbom_graph_enrichment.ingest_app worker -Q ingest`; that app runs
only the ingest tasks and refuses callbacks, chains and chords),
so a large SBOM upload or webhook never queues behind an in-flight
`enrich_all_packages` run. See `docs/ingest-pipeline.md` at the repo root
for the full design.

### Certifiers

| Certifier | Source | Finding Kind |
|-----------|--------|--------------|
| `osv` | [OSV.dev](https://osv.dev) | Vulnerability |
| `clearlydefined` | [ClearlyDefined](https://clearlydefined.io) | License |
| `scorecard` | [OpenSSF Scorecard](https://scorecard.dev) | Security practices, for GitHub repositories that deps.dev links to the package (it runs after `source_repo`) |
| `ossindex` | [Sonatype OSS Index](https://ossindex.sonatype.org) | Vulnerability |
| `depsdev` | [deps.dev](https://deps.dev) | Project health, scorecard, licenses, advisory count |
| `eol` | [endoflife.date](https://endoflife.date) | EOL |
| `source_repo` | [deps.dev](https://deps.dev) | Source repository |

### Trust score computation

The pipeline computes a composite trust score (0–10) for each package by
aggregating findings from OpenSSF Scorecard, OSV, Sonatype OSS Index, and
deps.dev. Scores are propagated through the dependency graph with configurable
alpha blending and depth attenuation. The `propagate_effective_scores` task runs
periodically to update inherited risk. When a package's effective score or
its weakest-path score (`min_path_score`) falls below
`TRUST_SCORE_ALERT_THRESHOLD` (default 4.0), the task logs WARNING-level alerts
with the top 20 at-risk packages. The weakest path is checked because the
effective score averages dependencies, so one very weak dependency among
healthy ones would otherwise not raise an alert.

### Persistence

Each certifier's findings are stored via dedicated persistence handlers in
`tasks.py`. The `depsdev` certifier stores advisory count, publication date,
default-version flag, and license data on `Version` nodes. If OpenSSF Scorecard
data is returned by deps.dev, a `Scorecard` node is created and linked via
`HAS_SCORECARD`. OSS-Fuzz status and deps.dev project keys are also persisted
on the `Version` node. The `source_repo` certifier creates `SourceRepository`
nodes linked via `FROM_REPO`.

**Internal packages are never sent to any external service.** Every
certifier calls a third party (OSV, ClearlyDefined, OSS Index, OpenSSF
Scorecard, deps.dev, endoflife.date), so none of them is run for an internal
package. "Internal" is the rule the upstream refresh uses: a prefix rule
(`INTERNAL_PREFIXES` and the admin overlay) in any canonical spelling of the
purl (npm `%40` scope or scope without `@`, any case of the type, PEP 503
names, an SPDX supplier group on the purl's nodes), the internal label on any
node with the purl, or the purl's `upstream_key` being that of an
internal-labelled node. The rules are reloaded every 5 minutes per worker
process; if they or the graph cannot be read, nothing is sent (fail closed).
The check is made three times: `enrich_all_packages` dispatches no internal
purl (the result's `skipped_internal` counts them), `enrich_package` runs no
certifier for one and records nothing for it (no `last_enriched_at`, no trust
score; its result is `{"skipped_internal": true}`, without the purl), and each
certifier, and the OSS Index batch call, refuses one itself. Internal purls
are never logged. Internal packages therefore have no OSV/OSS Index
vulnerabilities, ClearlyDefined licences, Scorecard, EOL or trust score from
this worker; vulnerabilities in them come from VEX and from their external
dependencies.

**Response size bounds.** The worker's shared HTTP client
(`bounded_http.bounded_client`, from `persistence_helpers.get_http_client`)
asks for `gzip` only, refuses any other content coding and any declared
`Content-Length` over 32 MiB, inflates gzip itself in 64 KiB steps, and stops
reading at 32 MiB raw or decoded (`bounded_http.MAX_BODY_BYTES`), so a
decompression bomb costs at most about the cap in memory. A refused body is
an `httpx.DecodingError` (`ResponseBodyRefused`). It is not retried: the
same answer would come back. `enrich_package` lists that certifier in the
result's `refused` and in `enrichment_refused` on the package's `Version`
nodes (null when none), keeps the other certifiers' results and stamps
`last_enriched_at`, so the package is asked again only after the normal
interval. The upstream refresh records it as `invalid`.

### Graph indexes

Every worker process (enrichment and ingest) calls
`Persistence.create_indexes()` once in `worker_process_init`. It is
idempotent; a failure is logged with its traceback and does not stop the
worker.

### Precomputed freshness rows (`refresh_freshness_rows`)

Beat runs `refresh_freshness_rows` every `FRESHNESS_ROWS_INTERVAL` seconds
(600). It rebuilds the rows of the latest-scope
`/reports/dependency-freshness` report from the graph alone (no outbound
calls) into the slot the report is not reading, then switches the report to
them in one write, so the report never sees a half-written table and its
pages stay fast on large graphs (25 ms instead of 0.5 s at 100,000 versions).
One run at a time under `SET enrichment:freshness_rows:lock <run-id> NX EX
900` (broker DB; the `sbom-enrichment` ACL pattern already covers it);
`soft_time_limit` 840 s, `time_limit` 870 s. The previous slot is cleared at
the start of the next run, at least 330 s after the switch. Graph changes
appear in the report after the next run; the report shows when its rows were
computed. A rebuild of 500,000 rows took 40–45 s, and rewrites every row, so
expect an RDB save about every run (design §15.7). Keep the interval below
the API's `FRESHNESS_PRECOMPUTED_MAX_AGE`. Design:
[`docs/design/dependency-freshness-upstream.md`](../docs/design/dependency-freshness-upstream.md) §15.

### Upstream latest release (`refresh_upstream_latest`)

For `/reports/dependency-freshness`, beat runs `refresh_upstream_latest` every
`UPSTREAM_LATEST_INTERVAL` seconds (default 600) on the enrichment worker; it
is not run by the ingest worker. Design:
[`docs/design/dependency-freshness-upstream.md`](../docs/design/dependency-freshness-upstream.md).
Code: `src/sbom_graph_enrichment/upstream/`.

- **What it sends.** deps.dev GetPackage
  (`https://api.deps.dev/v3/systems/{system}/packages/{name}`), one call per
  package, with the package *name* only. Only external packages that an
  internal project's latest (or latest-minor) release uses directly are sent.
  A package is never sent if any node of it, or of the same
  `(project_group, project_name)`, carries the internal label
  (`FALKORDB_INTERNAL_LABEL` or `INTERNAL`), if any of those nodes matches an
  internal prefix rule (`INTERNAL_PREFIXES` or the admin overlay), labelled or
  not (matched on the raw values and on every canonical spelling of the
  purl, so `pkg:npm/%40acme/x`, `pkg:npm/acme/x`, `pkg:NPM/@acme/x` and an
  SPDX supplier group are caught), if the purl of *any* internal-labelled node
  gives the same `upstream_key` (read once per run; the same library with a
  different spelling or group), or if its purl has a `repository_url`
  qualifier (a private registry). The backfill never sets such a key either.
  If the admin overlay cannot be read, the run sends nothing to deps.dev
  (review finding H1, 2026-12-30).
- **Response bounds.** Only `gzip` is requested and accepted besides
  `identity`; the worker inflates it itself, never more than the 10 MiB body
  cap at a time, and refuses other content codings. A version list whose
  strings total more than 2 MiB characters is refused (`invalid`).
- **When it runs.** Only when deps.dev is enabled: `depsdev` is in the
  effective certifier set (an empty `ENRICHMENT_SOURCES` means every
  certifier), or `UPSTREAM_LATEST_ENABLED=true`. `UPSTREAM_LATEST_ENABLED=false`
  turns it off either way. The task checks this itself on every run. The
  chart's default `sources` leaves it off. Internal libraries are computed
  from the graph (`upstream_source = "ingested"`) whether or not the lookup
  is on.
- **One run at a time.** `SET enrichment:upstream_latest:lock <run-id> NX EX
  300` in the broker database; released with a compare-and-delete `EVAL`, so a
  run never deletes another run's lock. A run stops at `UPSTREAM_LATEST_BATCH`
  packages, `UPSTREAM_LATEST_RUN_SECONDS` of wall time or five transient
  failures in a row; the task's time limits (270 s soft, 290 s hard) are
  below the lock's 300 s. The task takes no arguments (no `force`): to get
  fresh answers sooner, lower `UPSTREAM_LATEST_TTL`.
- **What it stores** on each `Version` node: `upstream_key` (backfilled when
  missing), `upstream_latest_version`, `upstream_latest_published_at`,
  `upstream_relation`, `upstream_releases_behind`, `upstream_gap`,
  `upstream_variant`, `upstream_outdated_since`, `upstream_deprecated`,
  `upstream_package_deprecated`, `upstream_source`, `upstream_status`,
  `upstream_order_approximate` and `upstream_checked_at`. When our version is
  not in the upstream list, no upstream version is stored (a squatted public
  name never shows as an upgrade target). The data is informational only: it
  creates no finding and never feeds the trust score or a policy gate.
- **Version order** is per ecosystem, implemented here with no extra
  dependency (Maven `ComparableVersion`, PEP 440, SemVer, Go pseudo-versions,
  NuGet, RubyGems); a version that does not parse is `unknown`.

## Marking packages as internal (`INTERNAL_PREFIXES`)

Use the environment variable **`INTERNAL_PREFIXES`** so packages that match
your organisation’s naming rules are treated as **internal** when this worker
talks to FalkorDB through `sbom-graph-model`’s `Persistence` layer (same rules as
the API ingest path and the SonaType release listener).

- **Format:** comma-separated `field:prefix` tokens (no spaces inside tokens).
- **Allowed `field` values:** `group`, `name`, `purl` (see
  `Persistence.parse_internal_prefixes()` in `sbom-graph-model`).
- **Semantics:** a package is internal if **any** configured field’s value
  **starts with** the given prefix (e.g. Maven `group` `com.acme` →
  `group:com.acme`), as spelled in the SBOM or in any canonical spelling of
  its purl: the type lower-cased, the path percent-decoded once, an npm scope
  with its `@`, the purl's namespace as the group, PEP 503 for PyPI names. A
  `purl:` rule is normalised the same way (`purl:pkg:npm/%40acme/` =
  `purl:pkg:npm/@acme/` = `purl:pkg:npm/acme/`).
- **Admin overlay:** the ingest worker and the deps.dev refresh also apply the
  prefixes an admin stores through `/api/v1/config/internal-prefixes/overlay`,
  read again on each job, exactly as the API's synchronous ingest does. An
  unreadable overlay falls back to `INTERNAL_PREFIXES` for ingest, and stops
  the deps.dev lookup for that run.

**Examples:**

```bash
export INTERNAL_PREFIXES='group:com.acme,name:acme-'
export INTERNAL_PREFIXES='purl:pkg:maven/com.acme/'
```

**Kubernetes (umbrella chart):** set `global.internalPrefixes` in
`helm/charts/sbom-graph/values.yaml`. The chart maps that value to `INTERNAL_PREFIXES`
on the enrichment worker and beat (and on other components that need the same
rules).

**Related (API alignment):** `FALKORDB_INTERNAL_LABEL` must match the
sbom-graph-api setting (default `INTERNAL`). The scheduled task
`refresh_internal_centrality` updates `inDegree` / `outDegree` on
`Version:{label}` nodes: the number of distinct other projects that depend on
the version, and that it depends on, over `DEPENDENCY_VERSION` edges only (the
same definition as the API's centrality report, which computes its counts
live). Use **`INTERNAL_PREFIXES`** so ingestion and
enrichment agree on which packages receive that secondary label.

## Development

```bash
# Install dependencies (from this directory)
cd sbom-graph-enrichment
uv sync

# Run worker locally (requires Redis / FalkorDB reachable as broker + graph)
celery -A sbom_graph_enrichment.celery_app worker --loglevel=info -Q enrichment

# Run beat scheduler (separate process)
celery -A sbom_graph_enrichment.celery_app beat --loglevel=info

# Run tests
pytest
```

## Docker

The image is a multi-stage **distroless-style** build: the runtime stage installs
only wheels (including `sbom-graph-enrichment` at a pinned version). The
**`PYTHON_PACKAGE_VERSION`** build argument must match `[project].version` in
this directory’s `pyproject.toml` (the same version published to your PyPI).

### From the monorepo root

The repo root `build-images.sh` script builds the `sbom-graph-model` wheel when
needed, reads the version from `sbom-graph-enrichment/pyproject.toml`, and
passes `--build-arg PYTHON_PACKAGE_VERSION=…`:

```bash
# From the repository root (sbom-graph/)
./build-images.sh sbom-graph-enrichment

# Custom image tag
./build-images.sh --enr-tag myregistry/sbom-graph-enrichment:1.2.3 sbom-graph-enrichment
```

### Manual `docker build`

Use **`sbom-graph-enrichment/`** as the build context (same as CI and
`build-images.sh`):

```bash
cd sbom-graph-enrichment
docker build -t sbom-graph-enrichment:latest -f Dockerfile \
  --build-arg "PYTHON_PACKAGE_VERSION=$(grep -m1 '^version = ' pyproject.toml | cut -d'"' -f2)" \
  .
```

### Run the container

The default command starts a **Celery worker** on queue `enrichment`. Point
**broker and graph** at the same Redis host (FalkorDB); broker/result DB indexes
default to `1` and `2`.

```bash
docker run --rm \
  -e FALKORDB_HOST=host.docker.internal \
  -e FALKORDB_PORT=6379 \
  -e FALKORDB_GRAPH_NAME=acme-corp \
  -e FALKORDB_PASSWORD= \
  -e INTERNAL_PREFIXES='group:com.acme' \
  sbom-graph-enrichment:latest
```

**Celery beat** (scheduler) uses the same image; override the container command,
for example:

```bash
docker run --rm \
  -e FALKORDB_HOST=host.docker.internal \
  -e FALKORDB_GRAPH_NAME=acme-corp \
  sbom-graph-enrichment:latest \
  -A sbom_graph_enrichment.celery_app beat --loglevel=info
```

TLS between Celery and Redis uses **`CELERY_REDIS_SSL=true`** plus the same
`FALKORDB_CACERTS` / optional client cert variables as in the table below.
FalkorDB **graph** connections from the worker use **`FALKORDB_SSL=true`** when
talking to the server over TLS (see `persistence_helpers.py`).

## Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| **`INTERNAL_PREFIXES`** | _(empty)_ | Comma-separated `field:prefix` pairs so matching packages are treated as internal (`group`, `name`, `purl`). See [above](#marking-packages-as-internal-internal_prefixes). |
| `FALKORDB_HOST` | `localhost` | Redis / FalkorDB host (Celery broker + graph) |
| `FALKORDB_PORT` | `6379` | Redis port |
| `FALKORDB_PASSWORD` | _(empty)_ | Redis password |
| `FALKORDB_USERNAME` | _(empty)_ | Redis ACL user (the chart sets `sbom-enrichment`, `sbom-ingest` or `sbom-beat`); empty = `default` user |
| `FALKORDB_GRAPH_NAME` | `acme-corp` | FalkorDB graph name |
| `FALKORDB_SSL` | `false` | Set `true` for TLS when opening the **graph** client to FalkorDB |
| `FALKORDB_CACERTS` | _(empty)_ | CA bundle path for graph client TLS (and Celery when `CELERY_REDIS_SSL=true`) |
| `FALKORDB_CLIENT_CERT` / `FALKORDB_CLIENT_KEY` | _(empty)_ | Optional mutual TLS client certificate paths |
| `CELERY_BROKER_DB` | `1` | Redis logical DB for the Celery broker |
| `CELERY_RESULT_DB` | `2` | Redis logical DB for Celery results |
| `CELERY_REDIS_SSL` | `false` | Set `true` for `rediss://` broker and result backend |
| `ENRICHMENT_INTERVAL` | `3600` | Seconds between scheduled full enrichment runs |
| `ENRICHMENT_SOURCES` | _(empty)_ | JSON array of certifier names to run (empty = all), e.g. `'["osv","clearlydefined"]'`. A value that is not a JSON array of strings stops the worker and beat at start-up (it used to enable every certifier) |
| `ENRICHMENT_HTTP_TIMEOUT` | `30` | HTTP timeout (seconds) for outbound certifier requests |
| `TRUST_SCORE_ENABLED` | `true` | Enable trust score propagation beat task |
| `TRUST_SCORE_INTERVAL` | `7200` | Seconds between propagation runs |
| `TRUST_SCORE_ALPHA` | `0.4` | Blend weight (own vs inherited score) |
| `TRUST_SCORE_DECAY` | `0.8` | Depth attenuation for propagation, in `[0, 1]` (1 = no attenuation) |
| `TRUST_SCORE_MAX_DEPTH` | `20` | Maximum number of dependency levels whose scores reach a package (≥ 1); also bounds `min_path_score` and `dep_count`, and how far a dependency cycle is unrolled |
| `TRUST_SCORE_ALERT_THRESHOLD` | `4.0` | An effective score or weakest-path score (`min_path_score`) below this triggers a WARNING log |
| `TRUST_SCORE_WEIGHT_SECURITY_PRACTICES` | `0.3` | Category weight (must sum to 1.0 with other weights) |
| `TRUST_SCORE_WEIGHT_VULNERABILITY_PROFILE` | `0.35` | Category weight |
| `TRUST_SCORE_WEIGHT_MAINTENANCE_HEALTH` | `0.2` | Category weight |
| `TRUST_SCORE_WEIGHT_SUPPLY_CHAIN_HYGIENE` | `0.15` | Category weight |
| `OSSINDEX_USER` / `OSSINDEX_TOKEN` | _(empty)_ | Optional Sonatype OSS Index credentials |
| `ENRICHMENT_QUEUE_BACKPRESSURE_THRESHOLD` | `5000` | `enrich_all_packages` skips dispatch entirely if the `enrichment` broker queue depth exceeds this |
| `UPSTREAM_LATEST_ENABLED` | _(empty)_ | `true` or `false` turns the deps.dev upstream lookup on or off; empty follows the certifiers (on when `depsdev` is in the effective `ENRICHMENT_SOURCES`). Any other value turns it off |
| `UPSTREAM_LATEST_INTERVAL` | `600` | Seconds between `refresh_upstream_latest` runs (beat). Not a positive integer: 600, with a warning |
| `UPSTREAM_LATEST_TTL` | `86400` | Seconds before a package is asked again. Same rule as the API: empty or not an integer gives 86400; an integer is clamped to 1 s .. 365 days |
| `UPSTREAM_LATEST_BATCH` | `200` | Packages (deps.dev calls) per run |
| `UPSTREAM_LATEST_RUN_SECONDS` | `240` | Wall-time budget per run (capped at 250, below the 270 s soft limit) |
| `UPSTREAM_LATEST_RATE` | `60` | deps.dev calls per minute for this task (separate from the `depsdev` certifier's 150/min per worker process) |
| `UPSTREAM_LATEST_INTERNAL_BATCH` | `500` | Internal projects whose fields are recomputed per run |
| `FRESHNESS_ROWS_ENABLED` | `true` | `false` stops `refresh_freshness_rows` (beat entry and each run); the report then runs its live query |
| `FRESHNESS_ROWS_INTERVAL` | `600` | Seconds between `refresh_freshness_rows` runs (beat; 60 .. 86400) |
| `FRESHNESS_ROWS_RUN_SECONDS` | `600` | Wall-time budget per run (at most 780); past it the run stops before the flip |
| `FRESHNESS_ROWS_BATCH` | `100` | Consumer project names per write batch (1 .. 5000) |

## Kubernetes

For production installs use the umbrella chart under `helm/charts/sbom-graph/`, which
deploys FalkorDB, the API, enrichment worker/beat, and shared settings such as
`global.internalPrefixes`. See `helm/charts/sbom-graph/values.yaml` for
`enrichment.*` and `global.internalPrefixes`.
