# AGENTS.md — sbom-graph-enrichment

Technical context for the enrichment and ingest workers. The working
agreements, workflow and quality gates are in the
[root `AGENTS.md`](../AGENTS.md); everything there applies here.

Logging: `celery_app.py` installs `sbom_graph_model.log_redaction` at import,
so every record from every logger (Celery, kombu, httpx and our own) has
secrets masked. Run the gates with
`scripts/ci/check-project.sh sbom-graph-enrichment` from the repository root.

## Threat model

There is one threat model for the whole repository:
[`../threat-model.md`](../threat-model.md), assembled from
`../threat-model.parts/`. This sub-project's `threat-model.md` is only a
pointer to it. Findings that concern this component: T8, T9, T11, T17, I2, I3, I7, I9, I12, D2, D3, D5, D9, D11, D12, C7, C8, O1, O8. Open items found
when the component model was folded in: T17, D9, D11, D12 (O8 and C8 were fixed on 2026-12-30).

When a change affects a finding or a trust boundary, update the finding in
`../threat-model.parts/`, reassemble, and run the checks listed in the root
`AGENTS.md` ("Quality gates"). Cite findings by ID in code comments, for
example `# threat model S1`.

## Project Overview
Celery-based asynchronous enrichment pipeline that queries external APIs to enrich package metadata stored in FalkorDB.

## Project Structure
```
src/sbom_graph_enrichment/
├── celery_app.py          # Celery configuration, beat schedule, log redaction
├── tasks.py               # Celery shared tasks (enrich_package, enrich_all_packages, compute_trust_score, propagate_effective_scores, refresh_internal_centrality, refresh_version_flags, refresh_upstream_latest, refresh_freshness_rows)
├── freshness_rows.py      # refresh_freshness_rows run: switch, settings, lock; the graph work is sbom_graph_model.freshness_rows (design §15)
├── ingest_tasks.py        # Async SBOM/VEX ingest tasks (ingest_cyclonedx, ingest_spdx, ingest_sbom, ingest_vex) -- consumed via the dedicated `ingest` queue/worker pool, see docs/ingest-pipeline.md
├── ingest_app.py          # Celery app for the ingest worker pool: registers only ingest_tasks; ingest_strategy refuses other task names, Celery built-ins, link/link_error/chain/chord/group, ETA/expiry and unknown `source` values before execution (never raise Reject/other exceptions to refuse: Celery then runs errbacks and chord handling); IngestConsumer drops unregistered names without writing a result; no STARTED state. The listener can write the ingest queue, so treat every message there as untrusted (T11). New ingest tasks must be added to INGEST_TASK_NAMES
├── persistence_helpers.py # Per-worker Persistence and httpx.Client caching (the client is bounded_http.bounded_client)
├── bounded_http.py        # Shared httpx.Client with bounded bodies: gzip only, inflated in 64 KiB steps, 32 MiB cap, ResponseBodyRefused (a DecodingError)
├── upstream/              # refresh_upstream_latest (deps.dev GetPackage; docs/design/dependency-freshness-upstream.md)
│   ├── versions.py        # Per-ecosystem normalisation, pre-release rule, order (Maven ComparableVersion, PEP 440, SemVer/Go, NuGet, RubyGems); no dependency
│   ├── fields.py          # The stored upstream_* fields (§4.4); not_listed stores no upstream version
│   ├── client.py          # Bounded, validating GetPackage client: fixed base, per-request timeouts, 10 MB decoded cap, deadline, no redirects
│   └── refresh.py         # One run: enable rule, Redis lock, budgets, backfill, selection, internal libraries, writes
└── certifiers/
    ├── base.py            # Abstract Certifier base, Finding dataclass, FindingKind enum
    ├── outbound.py        # refuses_internal(purl): the InternalGuard check every outbound certifier makes
    ├── osv.py             # OSV.dev vulnerability certifier
    ├── license.py         # ClearlyDefined license certifier
    ├── scorecard.py       # OpenSSF Scorecard certifier
    ├── ossindex.py        # Sonatype OSS Index certifier
    ├── depsdev.py         # deps.dev project health certifier
    ├── eol.py             # endoflife.date EOL certifier
    ├── source_repo.py     # Source repository URL certifier (from deps.dev)
    └── trust_score.py     # Trust score calculator (compositor, not a Certifier)
tests/
├── conftest.py
├── test_certifiers.py
├── test_scorecard_certifier.py
├── test_ossindex_certifier.py
├── test_depsdev_certifier.py
├── test_eol_certifier.py
├── test_source_repo_certifier.py
├── test_ingest_tasks.py
├── test_trust_score_calculator.py
├── test_trust_score_tasks.py
├── test_upstream_versions.py, test_upstream_fields.py, test_upstream_client.py, test_upstream_refresh.py
├── test_upstream_refresh_falkordb.py   # real FalkorDB (skipped without SBOM_GRAPH_TEST_FALKORDB_HOST)
├── test_freshness_rows_task.py         # refresh_freshness_rows: switch, settings, lock, wiring
├── fixtures/upstream/                  # hand-made GetPackage fixtures (not network captures)
├── test_tasks.py
├── test_internal_never_sent.py, test_internal_never_sent_falkordb.py, test_bounded_http.py, test_queue_depth_tls.py
├── test_celery_app.py
├── test_security.py
└── test_persistence_helpers.py
```

## Certifiers
| Certifier | FindingKind | Notes |
|-----------|-------------|-------|
| osv | VULNERABILITY | OSV.dev |
| clearlydefined | LICENSE | ClearlyDefined |
| scorecard | SCORECARD | OpenSSF Scorecard. Runs after `source_repo` and is given only a deps.dev-derived repository URL (this run's `SOURCE_REPO` finding, else a stored `FROM_REPO` edge), never the SBOM's `HAS_SOURCE` claim (threat model T5); see `tasks._scorecard_repo_url` |
| ossindex | OSSINDEX | Sonatype OSS Index |
| depsdev | DEPSDEV | deps.dev project health, scorecard, licenses, advisory count; persists Version metadata + Scorecard nodes |
| eol | EOL | endoflife.date API, 30 req/min, maps PURL to product names |
| source_repo | SOURCE_REPO | deps.dev, 100 req/min, SSRF mitigation via host allowlist |

## Certifier Interface Pattern
Every certifier extends `Certifier` (from `base.py`) and implements:
- `name` property: short string identifier
- `enrich(purl, *, client)`: queries an external API, returns `list[Finding]`

A shared `httpx.Client` is passed in for connection pooling. Rate limiting is internal to each certifier using `_TokenBucket`.

## Outbound certifier rules
Every certifier that makes an outbound request (today all of `_CERTIFIERS`):
- **checks the internal guard first**: `if outbound.refuses_internal(purl): return []` at the top of `enrich` (and before any batch request, as `ossindex.enrich_batch` filters), before the purl is parsed or logged at any level. The guard (`sbom_graph_model.internal_guard.InternalGuard`, re-exported as `upstream.internal_guard`; the API's trust-check uses the same class) fails closed; never add a path around it. `enrich_all_packages` and `enrich_package` check too; keep all three.
- **uses only the client it is given** (the worker's `get_http_client()`, built by `bounded_http.bounded_client`), never its own `httpx.Client`, so every body is read under the cap and no content coding but gzip is inflated.
- never logs an internal purl, and never returns one in a task result (Celery logs results at INFO).
- lets `ResponseBodyRefused` propagate: `enrich_package` records it (`refused`, `enrichment_refused`) instead of retrying, and keeps the other certifiers' results.
- Tests: `tests/test_internal_never_sent.py` (every certifier, every spelling, zero requests), `tests/test_internal_never_sent_falkordb.py`, `tests/test_bounded_http.py` (decompression bomb under tracemalloc per certifier). Add the new certifier to their parameter lists.

## Adding a New Certifier
1. Create `certifiers/new_source.py` implementing the `Certifier` interface
2. Add a new `FindingKind` enum value in `base.py`
3. Register the certifier in `tasks.py` `_CERTIFIERS` dict
4. Add a `_persist_*` handler in `tasks.py` (e.g. `_persist_eol` stores EOL on Version nodes, `_persist_source_repo` creates/links SourceRepository nodes)
5. If the certifier contributes to trust scores, update `trust_score.py` category scoring
6. Add unit tests using `httpx.Response` mocking (see existing test files for pattern)

## Upstream latest (`refresh_upstream_latest`)
- Enrichment worker only; **never** add it to `ingest_app.INGEST_TASK_NAMES`. Beat entry `refresh-upstream-latest`, every `UPSTREAM_LATEST_INTERVAL` (600 s), with `expires` equal to the interval.
- Enable rule, checked inside the run (forged messages reach the worker directly): `UPSTREAM_LATEST_ENABLED=true` on, `false` off, empty means on exactly when `depsdev` is in the effective `ENRICHMENT_SOURCES` (empty = all). Internal libraries are computed either way (no external call).
- Lock: `SET enrichment:upstream_latest:lock <run-id> NX EX 300` in the broker DB, released by compare-and-delete `EVAL` (`upstream.refresh.RELEASE_SCRIPT`). Covered by the `sbom-enrichment` key pattern `~enrichment[^-A-Za-z0-9_.]*`; the ACL harness (`scripts/verify-falkordb-acl/neg.sh`) checks it. Residual (threat model D12): the `sbom-ingest` user can also set or delete it.
- Budgets: `UPSTREAM_LATEST_BATCH` (200), `UPSTREAM_LATEST_RUN_SECONDS` (240, capped at 250), five consecutive transient failures; `soft_time_limit=270`, `time_limit=290`, both below the lock. Own rate bucket `UPSTREAM_LATEST_RATE` (60/min). No task arguments, no `force`.
- Never send a key with an internal-labelled node or an internal node in the same `(project_group, project_name)`; check both `FALKORDB_INTERNAL_LABEL` and `INTERNAL`. Never put a response value in a URL; log the key and HTTP status only.
- Informational only (threat model T8): no `Finding`, no `compute_trust_score`; `tests/test_upstream_refresh.py::TestInformationalOnly` checks that the trust-score and policy paths never read the stored `upstream_*` fields.
- Graph tests: `tests/test_upstream_refresh_falkordb.py` (needs `SBOM_GRAPH_TEST_FALKORDB_HOST`), with the selection and write benchmark.

## Precomputed freshness rows (`refresh_freshness_rows`)
- Enrichment worker only; **never** add it to `ingest_app.INGEST_TASK_NAMES`. Beat entry `refresh-freshness-rows`, every `FRESHNESS_ROWS_INTERVAL` (600 s), `expires` equal to the interval. No arguments, no outbound calls (tests check both).
- The graph work is `sbom_graph_model.freshness_rows.rebuild`: it allocates a generation, clears older generations of the non-current slot (`A`/`B`), writes, and flips `GraphMeta {key: 'freshness_rows'}` in one write. Never delete from the current slot or delete a newer generation, never flip to an older generation, keep the "every row and summary still there" check inside the flip query (a separate count query leaves a gap, review 2 M1), never clear the previous slot within `GRACE_SECONDS` (330) of a flip; readers rely on all of these (design §15.4).
- The status, rank, pair and library-key Cypher fragments are shared with the API's live query (`freshness_rows.reason_case` and friends). Change them there only, and run `sbom-graph-api/tests/test_dependency_freshness_precomputed.py` (parity with the live query; needs FalkorDB).
- Lock `enrichment:freshness_rows:lock` (`NX EX 900`, compare-and-delete), `soft_time_limit=840`, `time_limit=870`; same D12 residual as the upstream lock.
- FalkorDB v4.24.1: do not batch or page by a range over an indexed string property (wrong results), and do not filter an `OPTIONAL MATCH` variable with `WITH m WHERE` (the filter is dropped); design §15.10.

## Testing Patterns
- Mock `httpx.Client` with `MagicMock(spec=httpx.Client)`
- Mock `_bucket.acquire` to skip rate limiting in tests
- Tests of requests for external packages use the `external_packages_only` fixture (`tests/conftest.py`): the real guard fails closed without a graph
- Use `_mock_response(status_code, json_data)` helper for building responses
- Propagation algorithm tests use pure-function `_propagate()` directly

## Enrichment Dispatch (`enrich_all_packages`)
- Freshness filter: only dispatches purls where `last_enriched_at` is null/older than 90% of `ENRICHMENT_INTERVAL`
- Dispatch-time guard: also skips purls whose `enrichment_queued_at` is within `2x ENRICHMENT_INTERVAL` (already queued, not yet completed) -- prevents beat from re-dispatching the same backlog every cycle when the worker pool falls behind
- Internal packages: never dispatched (`outbound.refused_internal`, one guard query per 1,000 purls; 20k purls with `force` in 0.55 s, `tests/test_dispatch_guard_cost_falkordb.py`; counted in `skipped_internal`, not stamped `enrichment_queued_at`, not logged by purl)
- Backpressure: checks the `enrichment` broker queue depth (direct Redis `LLEN`, through `_broker_redis` so the broker TLS options apply; threat model D18) before dispatching; skips the whole cycle if it exceeds `ENRICHMENT_QUEUE_BACKPRESSURE_THRESHOLD`
- Both guards exist because the freshness filter alone only excludes *completed* work -- a stalled worker pool previously caused unbounded backlog growth (filled Redis to `maxmemory`, OOM-looped the worker)

## Trust Score Architecture
- `TrustScoreCalculator.compute()` is a compositor that consumes findings from all certifiers
- 4 categories with configurable weights sum to direct_score (0-10 scale)
- `propagate_effective_scores` task runs periodically to compute inherited risk
- Bottom-up graph traversal with alpha blending and decay attenuation
- Trust score drop alerting: when a package's effective score or weakest-path score (`min_path_score`) falls below `TRUST_SCORE_ALERT_THRESHOLD`, the task logs WARNING with the top 20 at-risk packages (the average dilutes one weak dependency, so both are checked)

## Environment Variables
| Variable | Default | Description |
|----------|---------|-------------|
| **INTERNAL_PREFIXES** | "" | Comma-separated `field:prefix` pairs (`group`, `name`, `purl`) so matching packages are treated as internal in FalkorDB; same format as API / release listener. Umbrella Helm: `global.internalPrefixes`. |
| FALKORDB_HOST | localhost | FalkorDB / Redis host |
| FALKORDB_PORT | 6379 | FalkorDB port |
| FALKORDB_GRAPH_NAME | acme-corp | Graph name |
| **FALKORDB_INTERNAL_LABEL** | INTERNAL | Secondary label on internal `Version` nodes; must match API. Used when refreshing stored degree centrality. Helm: `sbomGraphApi.falkordbInternalLabel`. |
| FALKORDB_PASSWORD | "" | FalkorDB password |
| FALKORDB_USERNAME | "" | Redis ACL user (`sbom-enrichment`, `sbom-ingest`, `sbom-beat` in the chart); empty = `default` |
| FALKORDB_SSL | false | TLS for graph client (`persistence_helpers`) |
| FALKORDB_CACERTS | "" | CA path for graph TLS |
| CELERY_BROKER_DB | 1 | Redis DB for Celery broker |
| CELERY_RESULT_DB | 2 | Redis DB for Celery results |
| CELERY_REDIS_SSL | false | Use `rediss://` for broker and result backend |
| ENRICHMENT_INTERVAL | 3600 | Seconds between enrichment cycles |
| **CENTRALITY_REFRESH_ENABLED** | true | When true, Celery beat schedules `refresh_internal_centrality` |
| **CENTRALITY_REFRESH_INTERVAL** | 7200 | Seconds between centrality refresh runs (default 2 hours) |
| TRUST_SCORE_ENABLED | true | Enable trust score computation |
| TRUST_SCORE_INTERVAL | 7200 | Seconds between propagation runs |
| TRUST_SCORE_ALPHA | 0.4 | Blend weight (own vs inherited) |
| TRUST_SCORE_DECAY | 0.8 | Depth attenuation factor, in `[0, 1]` (1 = no attenuation) |
| TRUST_SCORE_MAX_DEPTH | 20 | Maximum propagation depth (≥ 1). `_propagate` runs one Jacobi round per level and stops early once nothing changes |
| OSSINDEX_USER | "" | Optional OSS Index username |
| OSSINDEX_TOKEN | "" | Optional OSS Index API token |
| ENRICHMENT_SOURCES | null | JSON list of certifier names to run (empty = all) |
| TRUST_SCORE_ALERT_THRESHOLD | 4.0 | Score below which packages trigger WARNING alerts |
| **ENRICHMENT_QUEUE_BACKPRESSURE_THRESHOLD** | 5000 | `enrich_all_packages` skips dispatch entirely if the `enrichment` broker queue depth exceeds this |
| **UPSTREAM_LATEST_ENABLED** | "" | `true`/`false` override; empty follows the effective certifier set (`depsdev`) |
| UPSTREAM_LATEST_INTERVAL | 600 | Seconds between `refresh_upstream_latest` runs |
| UPSTREAM_LATEST_TTL | 86400 | Seconds before a package is asked again |
| UPSTREAM_LATEST_BATCH | 200 | Packages per run |
| UPSTREAM_LATEST_RUN_SECONDS | 240 | Wall-time budget per run (capped at 250) |
| UPSTREAM_LATEST_RATE | 60 | deps.dev calls per minute, this task only |
| UPSTREAM_LATEST_INTERNAL_BATCH | 500 | Internal projects per run |

**Propagation benchmark** (`benchmarks/bench_propagate.py`, run with `uv run python benchmarks/bench_propagate.py`). `propagate_effective_scores` counts `dep_count` as *distinct* packages within `TRUST_SCORE_MAX_DEPTH`, using one Python-`int` bitset per package. On 2026-12-29 (Apple M-series, Python 3.14, 80k packages, defaults α 0.4, δ 0.8, depth 20):

| Graph | Edges | Time | Peak memory | dep_count median / max |
|-------|-------|------|-------------|------------------------|
| realistic (tiered libraries + 2,000 apps) | 429k | 7.8 s | 423 MiB | 9 / 4,868 |
| pathological (dense, deep random DAG) | 601k | 44.2 s | 815 MiB | 33,179 / 36,538 |

The former path-counting version took 4.9 s / 44 MiB on the realistic graph, but its counts grew as width^depth and approached the int64 limit. Re-run the benchmark when changing `_propagate`; memory must stay well inside the enrichment worker's 4 Gi limit at `concurrency: 2`.
