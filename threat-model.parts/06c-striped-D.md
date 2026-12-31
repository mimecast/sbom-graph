### Denial of Service

#### D1 — Oversized SBOM uploads could exhaust API memory or CPU — **Medium** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-400]`

- **Issue.** v1 S12. `MAX_CONTENT_LENGTH` is 50 MB, Gunicorn has worker timeouts and the pod has memory limits; parsing happens in the ingest worker, not the API request.
- **Example threat.** A user uploads a 2 GB CycloneDX file to knock the API over. Flask rejects it with 413 before reading the body.
- **Mitigation.** Already in place. T11 covers the broker path that skips this check.
- **Example mitigation.** `app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024` makes Werkzeug return 413 before reading the body; Gunicorn `timeout` and the pod memory limit backstop slow or large parses.
- **Refs.** v1 S12.

#### D2 — One request or schedule can fan out one enrichment task per package — **Medium** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-770]`

- **Issue.** v1 S16 and S20. `enrich_all_packages` dispatches in batches of 500. The on-demand `POST /api/v1/enrich/vulnerabilities` was removed on 2026-12-30 (maintainer decision, Brett Crawley): it returned 503 in every Helm deployment, because the API image lacks the enrichment package and the API's ACL user cannot push to the `enrichment` queue, and making it work would have let a compromised API pod enqueue any enrichment task (lead L11). It now returns 404. Celery uses `worker_prefetch_multiplier=1`, `task_acks_late=True` and `result_expires=86400`.
- **Example threat.** Before its removal, a user could call the enrich endpoint in a loop with 1000 purls each time to flood the broker. Batching and the per-request cap bounded each call, and the queue drained at the worker's pace; with the route gone, only beat schedules enrichment.
- **Mitigation.** Already in place: the user-facing trigger is gone, and beat is the only producer of `enrich_all_packages`.
- **Example mitigation.** `sbom-graph-api/tests/test_enrich_route_removed.py` checks the route returns 404 and that its schema and scope entry are gone; the back-pressure check that bounds beat's runs is D18.
- **Refs.** v1 S16, S20.

#### D3 — Trust-score enrichment could exhaust upstream API rate limits — **Medium** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-770]`

- **Issue.** v1 S28. Per-certifier token buckets (Scorecard 30/min, OSS Index 60 or 120/min, deps.dev 150/min, endoflife.date 30/min, plus OSV and source-repo lookups), batched dispatch and `TRUST_SCORE_INTERVAL` (default 7200 s). The ClearlyDefined certifier has no bucket (`certifiers/license.py`), and a failure in any certifier retries the whole task, re-running every certifier up to four times.
- **Example threat.** A graph with 100,000 packages triggers millions of upstream calls and an IP ban from deps.dev. The token buckets cap the rate per worker so the run takes longer but stays within limits.
- **Mitigation.** Mostly in place. Add a bucket to ClearlyDefined, retry only the failed certifier, and, with several worker replicas, move the per-process buckets to Redis.
- **Example mitigation.** Each certifier holds a token bucket (for example Scorecard at 30 requests per minute) that blocks the worker thread until a token is free, and `TRUST_SCORE_INTERVAL=7200` spaces full recomputations two hours apart.
- **Refs.** v1 S28. The freshness task (2026-12-30) has its own limits: 60 GetPackage calls per minute, one run at a time under the Redis lock `enrichment:upstream_latest:lock` (`SET NX EX 300`, released by compare-and-delete), `soft_time_limit` 270 s, and a 10-minute beat interval; in the default chart the task and the deps.dev certifier are both off, so a default deployment makes no deps.dev calls. Residual: the lock can expire under a run that outlives 300 s only if both time limits fail, and the certifier's real ceiling is 150 per minute × prefork children × replicas, with no limiter shared through Redis (a follow-up).

#### D4 — Heavy report endpoints load whole result sets into API memory — **Medium** 🟡
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-400]`

- **Issue.** `values.yaml` records that report endpoints materialise full result sets (about 10 KB per row) and that production OOM-killed at 2 Gi on 10,000-row project reports; the limit was raised to 8 Gi. PR #14 added pagination and streaming exports. Since 2026-12-30 version-scoped list queries filter in Cypher before `SKIP`/`LIMIT`, and version flags are maintained in batches of 500 projects (full backfill of 12,000 versions in 357 ms). Dependency walks now always cross external packages and filter only what they list, so a walk can be larger than before for callers that pass `internal_only=true` (dependants about 105 ms instead of 50 ms on the benchmark graph); it is still bounded by `MAX_TRANSITIVE_NODES`. The consumer-count backfill (12,000 versions: 921 ms on FalkorDB v4.24.1, 8.9 s on v4.18.11) holds about 940 bytes per reached node, roughly 1 GB per million nodes, reading 2,000 ids and writing 500 rows per batch. Each ingest's walk starts from the ingested versions only and stops at 100,000 nodes, marking the flags stale when it does. Requests with a VEX or defect-ID filter now fetch the filtered list before paging, so pages and totals agree but such a request reads the whole filtered set.
- **Example threat.** An authenticated user opens several tabs of `/reports/vulnerabilities?limit=100000`. Each request pulls every Defect row into one Gunicorn thread, the pod hits its memory limit, and the API restarts for everyone.
- **Mitigation.** Cap `limit` server-side for HTML views, and route large requests to the streaming export path.
- **Example mitigation.** `limit = min(int(request.args.get("limit", 500)), 2000)` in `routes/reports/_common.py`; larger pulls go to the streaming JSON or Excel export.
- **Refs.** `🟡 pagination and streaming merged (#14); server-side limit cap live since 2026-12-30`. Every `limit` is clamped to `MAX_LIMIT` 5000 (`utils/validation.py` `validate_limit`), below FalkorDB's result-set cap, and the chart sets query limits (D17). The dependency-freshness report's per-request aggregate is D16.

#### D5 — Reports cannot tell "never enriched" from "no known vulnerabilities" — **Medium** 🔴
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-636]`

- **Issue.** If present: when enrichment fails or has not yet run for a package, it has no Defect nodes, which looks the same in a vulnerability report as a clean package. `last_enriched_at` exists on Version nodes, but this pass did not confirm that reports or the trust gate show it. The same holds for stale data: trust scores carry `scored_at`, but nothing in the API or CLI compares it with an age limit (enrichment component model E4).
- **Example threat.** OSV is unreachable for a day because the egress policy was changed. Newly ingested packages are never enriched, the reports show them with zero vulnerabilities, and the trust gate passes them.
- **Mitigation.** Show enrichment state in reports and make the gate fail closed on packages never enriched.
- **Example mitigation.** `trust-check` returns `{"result": "unknown"}` with HTTP 409 when `last_enriched_at IS NULL` or `scored_at` is older than `TRUST_SCORE_MAX_AGE`; report rows show a "not yet enriched" or "stale" badge.
- **Refs.** STR·D8. A code pass over `routes/reports/` and `trust-check` would confirm.

#### D6 — The listener's Sonatype fetches had no timeout — **Low** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-400]`

- **Issue.** `get_cyclonedx_sbom` and `get_vex_document` called `session.get` with no timeout, so a stalled Sonatype server held one of the listener's two Gunicorn workers until Gunicorn's own 120-second timeout. §6i said these calls had timeouts; they did not. Since 2026-12-30 both use `timeout=SONATYPE_TIMEOUT` (10 s connect, 60 s read).
- **Example threat.** Sonatype's API hangs during an upgrade. Two release webhooks arrive and both workers block, so the listener stops answering, including `/health`, and Kubernetes restarts it in a loop.
- **Mitigation.** Set explicit connect and read timeouts on every outbound call.
- **Example mitigation.** Done: `session.get(url, ..., timeout=SONATYPE_TIMEOUT)`, tested in `tests/test_listener_hardening.py::TestSonatypeTimeouts`.
- **Refs.** `🟢 in the working tree on 2026-12-30, not yet committed`. Listener component model.

#### D7 — The listener enqueues the whole Sonatype response into Redis with no size cap — **Low** 🔴
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-400]`

- **Issue.** `response.json()` loads the Sonatype SBOM in full (`app.py:439,481`), it is re-serialised for hashing, and the whole document is sent as a Celery task argument (`app.py:292-305`). The API's 50 MB cap (D1) does not apply on this path. Sonatype is a trusted source (§13), and pod memory limits bound the damage.
- **Example threat.** A monorepo application produces a 400 MB SBOM in Sonatype. The listener OOMs while serialising it, and if it survives, the task message fills FalkorDB's Redis memory, which also holds the graph.
- **Mitigation.** Cap the response size before parsing, and reject or chunk oversized documents.
- **Example mitigation.** `session.get(..., stream=True)`, read at most `MAX_SBOM_BYTES` (50 MB, matching the API) from `response.raw`, and log and skip the release scan if it is exceeded.
- **Refs.** Listener component model row 12. Related D1, T11.

#### D8 — The listener accepts webhooks however deep the ingest queue is — **Low** 🔴
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-770]`

- **Issue.** The listener returns 202 for every valid webhook whatever the depth of the `ingest` queue or the health of its workers (`app.py:197-202`). The enrichment dispatcher has a backpressure check; the listener has none.
- **Example threat.** The ingest workers crash-loop on a bad image. Sonatype keeps delivering release webhooks, each is accepted with 202, and the backlog grows in Redis until FalkorDB runs out of memory.
- **Mitigation.** Check queue depth before enqueueing, and tell Sonatype to retry later when it is over a threshold.
- **Example mitigation.** Reuse the enrichment check: `if redis.llen("ingest") > INGEST_QUEUE_BACKPRESSURE_THRESHOLD: return 503 with Retry-After`.
- **Refs.** Listener component model, residual risks. Related D2, RR2.

#### D9 — Ingest retries every non-validation error as if it were transient, repeating partial writes — **Low** 🔴
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-755]`

- **Issue.** `ingest_tasks.py:416-422` catches every exception other than the processors' validation errors and retries it, up to three times. A `TypeError` from a malformed field (T16) is not transient, so the same SBOM is parsed four times and its partial writes repeated. MERGE keys make the repeats converge, but a document that always fails still leaves a partial graph.
- **Example threat.** A user uploads an SBOM with a non-string `version` in its last component. Four attempts each write all the earlier components and then fail, and the application's graph is left with a dependency set that looks complete but is missing its last entries (SF8).
- **Mitigation.** Retry only errors that can succeed on retry, and fail fast on the rest.
- **Example mitigation.** Retry on `redis.exceptions.ConnectionError`, `TimeoutError` and FalkorDB connection errors only; treat `TypeError`, `KeyError` and `ValueError` as validation failures and return `_safe_error`.
- **Refs.** Model component model #3; enrichment component model E13. Related T16, SF8.

#### D10 — VEX statement lists are not capped — **Low** 🔴
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-770]`

- **Issue.** CycloneDX and SPDX sections are capped at `MAX_SBOM_ENTRIES = 100_000`, but `vex.py:60-66` iterates every entry in `statements`. API uploads are still limited to 50 MB (D1); documents pushed straight onto the broker (T11) are not.
- **Example threat.** Someone holding the FalkorDB password pushes a VEX task with ten million tiny statements onto the `ingest` queue. One worker spends hours writing them, and all other ingest work queues behind it.
- **Mitigation.** Apply the same entry cap to VEX statements.
- **Example mitigation.** `if len(statements) > MAX_SBOM_ENTRIES: raise VEXValidationError("too many statements")` before the loop.
- **Refs.** Model component model #7.

#### D11 — Celery tasks have no hard or soft time limit — **Low** 🔴
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-400]`

- **Issue.** Neither the Celery configuration nor any task sets `time_limit` or `soft_time_limit` (no match anywhere in `src/` or the chart). Each HTTP call has a 30-second timeout and certifiers are rate-limited, but nothing bounds a whole `enrich_package` run or a large ingest parse.
- **Example threat.** A pathological SBOM makes one ingest parse run for hours. With `prefetch=1` and `acks_late`, that worker is lost for the duration, and a few such documents stop all ingest.
- **Mitigation.** Set soft and hard time limits on every task.
- **Example mitigation.** `task_soft_time_limit=300`, `task_time_limit=360` in `celery_app.conf`, with a larger per-task override on ingest; handle `SoftTimeLimitExceeded` by logging and returning a sanitised error.
- **Refs.** Enrichment component model, recommendation 5.

#### D12 — Dispatching with force=True skips the queued-at guard and the backpressure check — **Low** 🔴
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-770]`

- **Issue.** `enrich_all_packages(force=True)` bypasses both the `enrichment_queued_at` guard and the queue-depth backpressure check (`tasks.py:237-292`, `if not force`). Only an operator or a manual call can set it.
- **Example threat.** An operator runs a forced re-enrichment twice while the first is still queued. Every package is dispatched twice, the upstream APIs rate-limit the deployment (D3), and the backlog grows past the threshold that would normally stop it.
- **Mitigation.** Keep the backpressure check even when forcing, and let `force` only skip the freshness filter.
- **Example mitigation.** Move the `queue_depth > threshold` check outside the `if not force` block, and log a warning when a forced run is refused.
- **Refs.** Enrichment component model E9. Related D2, D3. The freshness task takes no arguments, so it has no `force` and a forged queue message can only start a run the lock and the TTL already bound. The precomputed freshness-rows task (`refresh_freshness_rows`, design `docs/design/dependency-freshness-upstream.md` §15, 2026-12-30) also takes no arguments, runs under its own lock (`enrichment:freshness_rows:lock`, covered by the existing `sbom-enrichment` key pattern; ACL harness case in `scripts/verify-falkordb-acl/neg.sh`) and a run budget, and does not clear the previous generation until 330 s after a flip. Residual, as for the upstream lock: the `sbom-ingest` user shares the key pattern, so a compromised ingest worker can hold the lock (rebuilds stop; the report serves the last generation with its `computed_at`, then the live query after `FRESHNESS_PRECOMPUTED_MAX_AGE`) or delete it, so that two runs overlap. What holds even then (design §15.4, revised after review 2): the delete re-reads the marker and never deletes from the current slot; a run deletes only generations older than its own, allocated before it deletes; the flip happens only if, in the same write query, the slot still holds every row and summary the run wrote, and only to a higher generation. So no generation becomes current unless it was complete, and the current one is never deleted from. What does not hold with two runs at once: the full grace period for a request still reading the previous generation, so such a request can see fewer rows; an export in that state (or one that simply outlives the grace period, since the gthread worker does not bound a streaming request) fails at its end-of-stream check with the SEC-007 error object or a 500, never a document that looks complete. The ingest worker has graph write access in any case, so the lock is not what protects these rows from it. A rebuild is graph write load: 500,000 rows took 40–45 s in write queries of at most 2.6 s; concurrent reads measured median 0.6 ms, p99 50 ms, max 0.2 s; each run also makes an RDB save likely under the chart's save rules (copy-on-write of about the graph's size measured, design §15.7).

#### D13 — CLI errors outside the API client print tracebacks and exit 1, the code reserved for policy violations — **Info** 🔴
`[STRIPED-D]` `[OWASP A10:2025]` `[CWE-755]`

- **Issue.** `sbom-graph-cli/src/sbom_graph_cli/cli.py:74-81` catches only `APIError` and `KeyboardInterrupt`. Connection errors, bad JSON, `RecursionError` and `AttributeError` print a Python traceback and exit 1, which the README reserves for policy violations. A probe confirmed the token does not appear in the traceback.
- **Example threat.** A CI step treats exit code 1 as "policy violation, open a ticket" and anything else as an infrastructure failure. During an API outage every build opens a false policy ticket, and the team learns to ignore them.
- **Mitigation.** Catch everything at the entry point, print one line, and use a distinct exit code.
- **Example mitigation.** `except httpx.HTTPError: click.echo("API unreachable", err=True); sys.exit(EXIT_API_ERROR)` and a final `except Exception` that exits with the same code.
- **Refs.** CLI component model C13 (its "no stack traces" claim was false).

#### D14 — The init-data job deleted the whole graph whenever it ran — **Medium** 🟢
`[STRIPED-D]` `[OWASP A02:2025]` `[CWE-1188]`

- **Issue.** The chart's init-data job (a `post-install` hook, enabled by default) ran `populate_acme_corp.py`, whose first query was `MATCH (n) DETACH DELETE n`. Any install against a FalkorDB that already held data, such as a reinstall that kept the PVC or an external FalkorDB via `connectHost`, erased the production graph and replaced it with demo data. Since 2026-12-30 `initData.enabled` defaults to `false` (`deploy.sh` enables it outside `--production`), and the script leaves a non-empty graph alone unless `initData.reset=true` (`INIT_DATA_RESET`).
- **Example threat.** An operator uninstalls the release to fix a stuck upgrade and installs it again, keeping the FalkorDB PVC. The post-install hook wipes months of ingested SBOMs, VEX statements and policy annotations, and fills the graph with the `acme-corp` demo, so every pipeline's gate now reads demo data.
- **Mitigation.** Never delete data by default; require an explicit, named reset.
- **Example mitigation.** `prepare_graph(graph, reset=reset_requested())` counts nodes and returns without writing when the graph is non-empty and reset is off. `sbom-graph-api/tests/test_populate_acme_corp_guard.py` (4 tests, failing first).
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`. Breaking change: `initData` default `false` (`GETTING_STARTED.md`).

#### D15 — No production code created the graph indexes, and the purl match key had none — **Low** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-400]`

- **Issue.** `Persistence.create_indexes()` was never called in production, so a Helm deployment had only the demo job's five indexes, and `Version.package_url`, the match key of most purl lookups, had no index at all. Every such lookup scanned all Version nodes. Since 2026-12-30 the API (`create_app`) and every worker process call `create_indexes()` at start-up (non-fatal; FalkorDB v4.24.1's "already indexed" reply counts as existing), and the list includes `Version.package_url` (19 indexes).
- **Example threat.** A graph grows to 42,000 Version nodes. An enrichment run that resolves 1,000 purls takes 2.3 s of FalkorDB time instead of 0.3 s, and because FalkorDB runs one query at a time per graph, report requests queue behind it and time out.
- **Mitigation.** Create every index at start-up, idempotently, including the purl key.
- **Example mitigation.** `_ensure_graph_indexes` in `app.py` and `_on_worker_process_init` in `persistence_helpers.py`; `tests/test_app_indexes.py`, `test_already_indexed_is_not_an_error`, and `tests/test_ingest_cost_falkordb.py` (2.24–2.28 s without, 0.29–0.35 s with the index).
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`. No uniqueness constraints exist, so concurrent MERGEs can still duplicate (T26).

#### D16 — The dependency-freshness report aggregates every consumer edge on each request — **Medium** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-400]`

- **Issue.** `/reports/dependency-freshness` (`services/dependency_freshness.py`) aggregates every internal consumer's direct dependencies on each request, then pages. At 12,000 versions a page takes about 40 ms. At 100,000 versions and 500,000 edges (124,979 rows), measured 2026-12-30 with the chart's query limits: an HTML page about 0.5 s, the summary page about 1.2 s, the totals about 1 s, and each 5,000-row export page about 1 s, so a full export is roughly 25 s of FalkorDB time. With `THREAD_COUNT 1`, every other query waits meanwhile. The review fixes of 2026-12-30 (keyset anchor before expansion, ecosystem separation) cut an export page that starts mid-graph from 982 to 746 ms but cannot remove the full aggregate.
- **Example threat.** On a large estate, a few users open the freshness report and start exports at once. Each holds FalkorDB for about a second per page, CI pipelines calling `trust-check` queue behind them and time out, and builds fail or skip the gate.
- **Mitigation.** Precompute the per-pair result in the enrichment task and serve pages from it (maintainer decision, Brett Crawley, 2026-12-30).
- **Example mitigation.** A generation-numbered precomputed table written by the enrichment worker after each refresh, swapped by flipping `GraphMeta {key: 'freshness_rows'}`, with the stale check still evaluated at read time and parity tests against the live query.
- **Refs.** `🟢 precompute fixed in the working tree 2026-12-30, verified 2026-12-31, not yet committed`: the enrichment beat task `refresh_freshness_rows` writes the rows and `PrecomputedFreshnessReader` (`services/dependency_freshness.py`) serves pages from them (`sbom-graph-enrichment/tests/test_freshness_rows_task.py`; the final gates of 2026-12-31 ran them against a real FalkorDB). Benchmark `tests/test_dependency_freshness_integration.py::test_freshness_scaled_benchmark`. Related D4, D17.

#### D17 — Helm FalkorDB had no query limits, and other deployments cut results silently at 10,000 rows — **Medium** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-400]`

- **Issue.** The chart replaced the FalkorDB image's entrypoint, so its `RESULTSET_SIZE`, `TIMEOUT` and queue limits never applied: production had no row cap, no read or write timeout and an unbounded queue, while `docker run`, the tests and the demo cut every result at 10,000 rows without an error (`docs/design/falkordb-query-limits.md`). Code that read a cut result computed wrong answers without noticing. Since 2026-12-30 the chart sets `resultsetSize` 10,000, `timeoutDefault` 30 s and `timeoutMax` 120 s; traversals and bulk reads keyset-page at 5,000 rows; and the query helpers raise `ResultCapReached` when a result reaches the cap, which routes turn into the generic 500 with a request ID.
- **Example threat.** A dependants walk on a popular library returns exactly 10,000 rows in a test environment and the report shows them as complete, so the CVE impact report misses the applications beyond the cut. In production the same query had no timeout, and one expensive request held the single query thread until the API's own timeout fired.
- **Mitigation.** One set of limits everywhere, paging below the cap, and a loud failure when a result could be cut.
- **Example mitigation.** `sbom_graph_model/result_cap.py` (`FALKORDB_RESULTSET_CAP`, `PAGE_ROWS = 5_000`, `ResultCapReached`), and `MAX_LIMIT = 5000` in `utils/validation.py`.
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`. Breaking changes: `MAX_LIMIT` 5000; a walk page that reaches the cap gives 500. Related D4.

#### D18 — With broker TLS on, the enrichment back-pressure check cannot connect, so it never applies — **Low** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-636]`

- **Issue.** `_enrichment_queue_depth` (`sbom-graph-enrichment/tasks.py`) opens `redis.Redis.from_url(BROKER_URL)` with none of the TLS options the Celery app uses (`broker_use_ssl`: the chart CA and client certificate). With `CELERY_REDIS_SSL=true`, the chart default, the connection cannot verify FalkorDB's certificate against the system CAs, the helper returns `None` ("unknown"), and the caller proceeds as if the queue were empty. The back-pressure threshold therefore never stops a scheduled run. This is read from the code, not run.
- **Example threat.** Upstream APIs slow down and the enrichment queue backs up past the threshold. The next scheduled `enrich_all_packages` should skip, but the depth check fails silently and dispatches another full set of tasks, so the backlog doubles and the workers fall further behind the rate limits (D3).
- **Mitigation.** Use the same TLS options as the Celery broker, and log when the depth cannot be read.
- **Example mitigation.** `redis.Redis.from_url(BROKER_URL, **(app.conf.broker_use_ssl or {}))`, as `_broker_redis` in the same module already does, plus a warning on failure; a test that the helper passes the CA options.
- **Refs.** `🟢 fixed in the working tree 2026-12-30, verified 2026-12-31, not yet committed`: `_enrichment_queue_depth` connects through `_broker_redis`, with the broker's TLS options (`sbom-graph-enrichment/tests/test_queue_depth_tls.py`). Related D2, D12.

#### D19 — The API and the workers defaulted to different graph names — **Low** 🟢
`[STRIPED-D]` `[OWASP A02:2025]` `[CWE-1188]`

- **Issue.** With `FALKORDB_GRAPH_NAME` unset, the API used `acme_corp` and the workers `acme-corp` (lead L12, confirmed). A deployment outside Helm that set neither wrote ingests to one graph and served reports and the trust gate from another, empty one. Since 2026-12-30 the API defaults to `acme-corp`, as the workers and the chart do.
- **Example threat.** A team runs the API and worker images with Docker Compose and sets only the FalkorDB host. Ingests succeed, but every report is empty and `trust-check` sees no data, so a gate that treats unknown packages as passing (SF6) passes everything.
- **Mitigation.** One default in every component.
- **Example mitigation.** `graph_name=os.environ.get("FALKORDB_GRAPH_NAME", "acme-corp")` in `config.py`; `tests/test_config.py` updated with a rule-14 comment.
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`. Breaking change: the API's default graph name.

#### D20 — Certifier responses are parsed with no size or decompression cap — **Low** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-409]` `[API10:2023]`

- **Issue.** The certifiers read third-party responses with `client.get().json()` (for example `certifiers/depsdev.py`), which accepts any body size and lets httpx inflate a compressed body in full. The freshness client (`upstream/client.py` `_read_body`) has the bounded reader: gzip or identity only, inflation in steps of the remaining allowance, a 10 MiB cap and a total cap on version strings.
- **Example threat.** A compromised or misbehaving upstream returns a 10 MB gzip body that inflates to several gigabytes. The enrichment worker inflates it in memory, is OOM-killed, and restarts into the same request on retry, so enrichment stops for every package.
- **Mitigation.** Read every certifier response through one bounded reader.
- **Example mitigation.** Move `_read_body` into a shared helper and use it in each certifier, with a decompression-bomb test measured with `tracemalloc`, as the freshness client's tests do.
- **Refs.** `🟢 fixed in the working tree 2026-12-30, verified 2026-12-31, not yet committed`: the worker's shared client is `bounded_http.bounded_client` (`persistence_helpers.get_http_client`), whose event hooks bound every response before httpx reads it, so the certifiers' `.json()` calls read through the cap (`sbom-graph-enrichment/tests/test_bounded_http.py`). Related I15, T8.

#### D21 — A non-string identity value from one SBOM made the upgrade repair fail on every run — **Medium** 🟢
`[STRIPED-D]` `[OWASP A04:2025]` `[CWE-1287]`

- **Issue.** Graphs written before T28's fix can hold a group, name, version or key stored as a number or list. `merge_duplicate_versions` sorted and compared these with strings and raised on the first one, so the repair T28 depends on failed on every run and no duplicate was merged (review M2, 2026-12-31). Since then it coerces with `coerce_identity`, skips a value that is not text and counts it as `invalid`, and carries on.
- **Example threat.** One SBOM in the history had `"version": 2` stored as an integer next to string versions of the same package. The operator runs the upgrade step, it fails, and every duplicate from T28 stays in the reports.
- **Mitigation.** Never let one bad stored value stop a graph-wide repair; report it instead.
- **Example mitigation.** Tests in `sbom-graph-model/tests/` that seed integer, float, boolean and list identities on a real FalkorDB and assert the repair completes with the right `invalid` count.
- **Refs.** `🟢 fixed in the working tree 2026-12-31, not yet committed`. Related T28, D22.

#### D22 — A non-string project name stopped the whole version-flag backfill — **Low** 🟢
`[STRIPED-D]` `[OWASP A04:2025]` `[CWE-1287]`

- **Issue.** `refresh_version_flags` in `sbom_graph_model/version_flags.py` sorted project names, so one node whose `project_name` was an integer, in a group with string names, raised `TypeError` (`int < str`) and stopped the backfill for every project (freshness review 2, L4). Since 2026-12-30 such names are skipped: the flag queries' string parameters could not match them anyway.
- **Example threat.** An uploader's SBOM, malformed by a buggy generator or on purpose, stores a project name as the integer `2024` in a group with string names. The next flag backfill raises on the sort and stops, so `is_latest` is never recomputed for any project. The default latest-version reports go stale estate-wide, and a team's newly released, patched version is not shown as current.
- **Mitigation.** Skip values the queries cannot match instead of failing the batch.
- **Example mitigation.** `sbom-graph-model/tests/test_version_flags_names.py`.
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`; recorded in v3.3. Related T18, D21.
