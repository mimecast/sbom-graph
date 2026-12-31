# FalkorDB query limits: one setting for Helm, `docker run` and tests

Status: implemented 2026-12-30 (chart and docs; the code backstop is in
`sbom-graph-model` and `sbom-graph-api`). Threat model: D4, and the finding for
unbounded production queries and the silent row cap. AGENTS.md rule 3 applies:
this changes a trust boundary's denial-of-service controls.

## 1. Problem

FalkorDB has five module settings that bound a query: `RESULTSET_SIZE`,
`TIMEOUT_DEFAULT`, `TIMEOUT_MAX`, `MAX_QUEUED_QUERIES` and
`QUERY_MEM_CAPACITY` (plus the legacy `TIMEOUT`). The image
`falkordb/falkordb-server:v4.24.1` sets three of them in
`FALKORDB_ARGS="MAX_QUEUED_QUERIES 25 TIMEOUT 1000 RESULTSET_SIZE 10000"`, but
only its own entrypoint (`/var/lib/falkordb/bin/run.sh`) reads that variable.
The chart replaces the command (`docker-entrypoint.sh redis-server --loadmodule
… THREAD_COUNT 1 OMP_THREAD_COUNT 1`), so the three deployments disagreed:

| Where | Row cap | Read timeout | Write timeout | Queue | Memory per query |
|---|---|---|---|---|---|
| Helm (before) | none (`RESULTSET_SIZE -1`) | none | none | unbounded (`4294967295`) | none |
| `docker run` dev, integration tests, demo | 10,000, silent | 1 s (legacy `TIMEOUT`) | none | 25 | none |

So production had no protection against one expensive query, and with
`THREAD_COUNT 1` one such query blocks every other query (§2.6). Development
and the tests had a silent 10,000-row cut that production did not have, so a
query that loses rows in tests passes in production, and the reverse.

## 2. Measurements (FalkorDB v4.24.1, Redis 8, 2026-12-30)

Containers were started with `docker run --rm -p 127.0.0.1:<port>:6379`,
either with the image entrypoint or with the chart's command line; the client
was redis-py 8.2.1 / falkordb-py 1.8.2 from `sbom-graph-api/.venv-ci`.

1. **Config names.** `GRAPH.CONFIG GET *` lists `TIMEOUT`, `TIMEOUT_DEFAULT`,
   `TIMEOUT_MAX`, `RESULTSET_SIZE`, `MAX_QUEUED_QUERIES`,
   `QUERY_MEM_CAPACITY` (bytes). All are accepted as `--loadmodule` arguments
   and by `GRAPH.CONFIG SET`. With the chart's command line before this change
   they read `0, 0, 0, -1, 4294967295, 0`: no limit at all.
2. **Row cap.** `UNWIND range(1,20000) AS x RETURN x` returns 10,000 rows with
   `RESULTSET_SIZE 10000`, with no error and nothing in the statistics. A
   collected list in one row is not cut (20,000 elements returned). Write
   statistics are not affected.
3. **Read timeout.** A read that runs past its timeout fails with
   `redis.ResponseError: Query timed out`. A per-query `timeout` overrides the
   legacy `TIMEOUT`. With `TIMEOUT_DEFAULT` set, a query without its own
   timeout gets the default, and a per-query `timeout 0` also gets the default
   (it is not a way to opt out).
4. **Per-query timeout above `TIMEOUT_MAX`** is rejected, not clamped:
   `ResponseError: The query TIMEOUT parameter value cannot exceed the
   TIMEOUT_MAX configuration parameter value`. `Persistence.run_query` passes
   `timeout=60000`, so `TIMEOUT_MAX` must be at least 60,000 or every model
   write and backfill query fails.
5. **Write timeout.** Without `TIMEOUT_MAX`/`TIMEOUT_DEFAULT` (the legacy
   mode, which Helm and the image both used), a write ignores its timeout:
   `UNWIND range(1,3000000) AS x CREATE (:N {v:x})` with `timeout 200`
   succeeds (3,000,000 nodes, 0.8 s). With `TIMEOUT_MAX` set, the same write
   fails with `Query timed out` and is **rolled back completely**: 0 nodes
   afterwards; a `MATCH (n) SET n.flag = true` over 3,000,000 nodes with
   `timeout 100` left 0 nodes flagged. The write is not stopped early: an
   8,000,000-node create took 2.09 s without a limit and 2.66 s to fail with
   `timeout 500`, so the server does all the work, holds the write lock, and
   then undoes it. A write timeout therefore turns an over-long write into a
   retriable failure with no partial state; it does not save the work.
6. **Client socket timeout.** With `socket_timeout=2.0`, a 6 s read raises
   `redis.exceptions.TimeoutError` (not `ResponseError`) after 2.0 s, with no
   retry (falkordb-py 1.8.2 configures none). The server keeps running the
   abandoned query to completion (`GRAPH.SLOWLOG` shows one 6.4 s execution),
   and with `THREAD_COUNT 1` the next query on another connection waited
   4.4 s for it. The chart sets `FALKORDB_SOCKET_TIMEOUT=60.0` for the API
   (the API's code default is 30 s); `Persistence` (enrichment, ingest, beat,
   init job) sets no socket timeout. So the server-side timeout must end a
   query *before* the client's 60 s, or the client gives up and the server
   keeps working for nobody.
7. **Queue.** With `THREAD_COUNT 1` and `MAX_QUEUED_QUERIES 2`, 8 concurrent
   slow reads gave 3 results and 5 `ResponseError: Max pending queries
   exceeded`, returned at once.
8. **`QUERY_MEM_CAPACITY`.** Given at load time (`--loadmodule …
   QUERY_MEM_CAPACITY 1048576`, and 1024), `GRAPH.CONFIG GET` reports the
   value but it is **not enforced**: a 3,000,000-row sort and large `collect`s
   succeed, with `THREAD_COUNT 1` and with the default thread count, and a
   later `GRAPH.CONFIG SET` to another non-zero value is still not enforced.
   It is enforced only after a runtime `GRAPH.CONFIG SET` to 0 and then to a
   non-zero value (`Query's mem consumption exceeded capacity`). The
   components' ACL users cannot run `GRAPH.CONFIG`, so the chart cannot apply
   it at runtime without a new privileged user.
9. **Conflicting settings stop the server.** `TIMEOUT_DEFAULT` above
   `TIMEOUT_MAX`, or the legacy `TIMEOUT` together with `TIMEOUT_MAX`, makes
   the module fail to load and `redis-server` exit. A `docker run` that adds
   `TIMEOUT_MAX` must therefore *replace* `FALKORDB_ARGS` (which contains
   `TIMEOUT 1000`), not append to it.
10. **Output buffer.** With `client-output-buffer-limit normal 1mb 0 0`, a
    ~9 MB reply closed the connection (`ConnectionError: Connection closed by
    server`); a 42 KB reply was unaffected.
11. **Workload.** `sbom-graph-api/tests/test_version_scope_benchmark.py`
    (12,000 versions, 33,200 edges) passes against the chosen settings with
    `THREAD_COUNT 1`; medians unchanged from the recorded numbers
    (refresh_all 950 ms, blast_radius 153–157 ms, dependants 148–164 ms,
    cve_impact_fan_in 1,689 ms over several queries). The Redis slow log over
    the run shows the slowest single read at 129 ms, the slowest single
    flag-refresh write at 957 ms, and the fixture's 5,000-edge `UNWIND`
    writes through `Persistence.run_query` at 6.3–9.9 s each.

## 3. Decision

The chart passes the limits explicitly after the `--loadmodule` path, through
`sbom-graph.falkordb.safeWord` (the value reaches `redis-server` through a
shell), from `falkordb.server.module`:

| Value | Default | Why |
|---|---|---|
| `resultsetSize` | `10000` | Same as the image, so `docker run`, tests and Helm cut at the same place. A safety net only: the code pages at ≤ 5,000 rows and raises `ResultCapReached` when a result reaches the cap, so a cut is an error, never silent data loss. Must be > 5,000 (checked at render time). |
| `timeoutDefault` | `30000` ms | Applies to every query without its own timeout: all API reads and writes. 230× the slowest measured API read (129 ms) and 30× the slowest measured single write (957 ms), and below the 60 s client socket timeout so the server stops a runaway query before the client abandons it (§2.6). Must be < 60,000 and ≤ `timeoutMax`. |
| `timeoutMax` | `120000` ms | Must be ≥ 60,000 because `Persistence.run_query` passes `timeout=60000` (§2.4); 2× that for headroom if a caller needs a longer explicit timeout. |
| `maxQueuedQueries` | `50` | The default topology has at most about 13 concurrent graph clients (API 2 workers × 4 threads, enrichment 2, ingest 2, beat 1); 50 is ~4× that. A longer queue would wait past `timeoutDefault` anyway, so refusing at once is kinder. Raise it with replicas. |
| `queryMemCapacity` | `0` (not passed) | Not enforced when given at load time in v4.24.1 (§2.8). Passed only if set non-zero, for a future image that enforces it. `maxmemory` remains the memory guard. |

Also `falkordb.server.clientOutputBufferLimitNormal` moves from `0 0 0`
(unlimited) to `256mb 0 0`: a hard 256 MB cap on one client's pending reply,
with no soft limit, so a single runaway reply cannot grow the server past its
cgroup limit. The largest planned replies are 5,000-row pages; at the
measured ~42 bytes per purl a 5,000-row page with 100-element lists is about
21 MB, 12× under the cap. A reply over the cap closes that client's
connection (`ConnectionError`), which the services report as a server error.

The chart also sets `FALKORDB_RESULTSET_CAP` (from `resultsetSize`) on the
API, the enrichment worker, the ingest worker, the beat and the init-data job,
so the code's backstop and the server agree.

The legacy `TIMEOUT` is not set: it cannot be combined with `TIMEOUT_MAX`
(§2.9) and it applies to reads only.

For `docker run` (development, integration tests, demo), use the same values
by replacing `FALKORDB_ARGS`:

```bash
docker run --rm -p 127.0.0.1:6390:6379 \
  -e FALKORDB_ARGS="RESULTSET_SIZE 10000 TIMEOUT_DEFAULT 30000 TIMEOUT_MAX 120000 MAX_QUEUED_QUERIES 50" \
  falkordb/falkordb-server:v4.24.1
```

Without `-e FALKORDB_ARGS` the image still gives the 10,000-row cap and the
code backstop still holds, but reads time out after 1 s and writes are not
bounded.

### 3.1 The code side: never rely on the cap

- **Paging.** Every traversal and bulk read either returns one row per key
  (lists collected inside the row, which FalkorDB does not cap) or is
  keyset-paged at `PAGE_ROWS` = 5,000 rows
  (`sbom_graph_model.result_cap`) until a short page: trust propagation
  reads (by node id), the enrichment dispatch read (by purl), the
  dependants and dependencies walks (by edge id, per batch), the blast
  radius and patch plan levels (2,000 purls per batch, by parent id), the
  package-vulnerabilities levels (by purl), source-repository impact (a
  bounded reverse BFS reusing the CVE impact hop, with node and edge caps),
  and the per-purl severity/VEX, per-version source-repository and
  per-severity summary aggregations. The node cap is checked per row, not
  per level, so one level of a hub package cannot read every parent. A walk
  that stops early (depth, node or edge cap) sets `truncated`, so statuses
  say `unknown` rather than `patched_in_latest`, and the dependencies API
  and package-vulnerabilities responses carry `truncated` /
  `transitive_truncated`. A page that fails (timeout, lost connection,
  `ResultCapReached`) raises: the request is a 500, never an answer with a
  hole in it.
- **Backstop.** `Persistence.run_query` and `FalkorDBService.execute_query`
  / `execute_write` raise `ResultCapReached` when a result has
  `FALKORDB_RESULTSET_CAP` rows or more (`check_cap=False` opts out, for a
  query whose own `LIMIT` is below the cap). The message is fixed text with
  no query or parameters. API routes let it propagate to the generic 500
  with the request ID.
- **Streamed JSON exports** read their first row before the response is
  built, so a source that fails at once is a clean 500 before the first
  byte. A failure after the first byte cannot change the 200; the stream
  stops without closing the document (still invalid JSON, TA-014) and ends
  with a terminal line `{"error": "Export failed before completion",
  "request_id": "..."}`. Excel exports are built before the response, so
  they always fail before the first byte.
- **Limits from users.** `validate_limit` accepts 1 to 5,000 (`MAX_LIMIT`,
  was 100,000; default 5,000, was 10,000).
- **Not yet paged.** Report queries outside the audit list that read a whole
  label without a `LIMIT` (for example the non-SemVer, unreleased-in-
  production, dependency-freshness and licence-conflict reports) are not
  paged; on a graph large enough to reach the cap they now fail with the 500
  instead of returning a silently cut table.

## 4. Consequences and risks

- **Writes now time out.** With `TIMEOUT_MAX` set, `Persistence.run_query`'s
  `timeout=60000` is enforced on writes for the first time. A write that runs
  past 60 s fails with `Query timed out` and is rolled back (no partial
  state), after doing all its work under the write lock. Celery retries would
  repeat that work. No measured write is close (slowest 9.9 s, a 5,000-edge
  fixture batch); ingest batches must stay sized so that holds.
- **Timeouts are errors, not short results.** A timed-out read raises
  `ResponseError`; routes return the fixed 500 with the request ID. A client
  socket timeout raises `redis.exceptions.TimeoutError`, which is not a
  `ResponseError`; handlers that catch only `ResponseError` must also handle
  it.
- **Queue refusals.** Under a burst beyond 50 queued queries, callers get
  `Max pending queries exceeded` immediately (a 500 with request ID), instead
  of waiting without bound.
- **Not a per-tenant control.** These limits bound one query. They do not stop
  an authenticated caller from sending many cheap queries; that is the API's
  rate limiting (D4).

## 5. Verification

- `helm lint`, `helm template` with default values and with
  `values-production.yaml --api-versions cert-manager.io/v1`; the render-time
  checks fail on a cap ≤ 5,000, `timeoutMax` < 60,000, `timeoutDefault` ≥
  60,000 or above `timeoutMax`, or a non-integer value.
- `scripts/verify-falkordb-acl/run.sh` starts FalkorDB with exactly the
  rendered container script and runs every component's client under its ACL
  user.
- The measurements in §2 can be repeated with the commands described there;
  nothing in them depends on a cluster.
