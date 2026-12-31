# Per-component FalkorDB identities (E4, S2, T11, I4, KC3)

Status: implemented in the working tree, 2026-12-30, not yet committed.

## Problem

Every component (API, enrichment worker, ingest worker, beat, release
listener, init-data job) logged in to FalkorDB, which is also the Celery
broker and result backend, as the Redis `default` user with one shared
password. FalkorDB could not tell them apart, so a compromised
internet-facing release listener could run `GRAPH.QUERY ... DETACH DELETE`,
`FLUSHALL` or `CONFIG SET` (S2, E4, kill chain KC3). The shared password was
also on the FalkorDB probe command lines (I4).

## Decision

With the bundled FalkorDB (`falkordb.enabled`) and `falkordb.acl.enabled`
(default `true`), each component has its own Redis ACL user and password, the
`default` user is off, and every user's rules are an explicit allow-list that
starts from `resetkeys resetchannels -@all`. Redis ACLs cannot restrict by
database number and cannot negate a key pattern, so nothing relies on either.
Every command is named individually (`+cmd`). No category grant is used
except `+@all` for `admin`.

Rules live in `helm/charts/sbom-graph/templates/_falkordb-acl.tpl`. As
rendered for `graphName: acme-corp`, broker DB 1, queue `ingest`:

Users that need both the graph and the broker use a Redis 7 ACL selector.
Their root permissions allow only `ping client|setinfo info graph.query
graph.ro_query` and the graph key. The `( ... )` selector allows only the
broker commands on the broker keys and channels. Redis runs a command if the
root permissions or one selector allow the command together with all its
keys, so `DEL acme-corp` (broker command, graph key) and `GRAPH.QUERY
ingest-x` (graph command, broker key) are both refused.

Queue keys are `~<q>` plus `~<q>[^-A-Za-z0-9_.]*`, which covers kombu's
priority lists (`<q>\x06\x16<n>`) and nothing named like another queue
(`ingest-other`, `ingestion`).

| User | Pods holding the password | Root: commands and keys | Selector: commands | Selector: keys and channels |
|---|---|---|---|---|
| `sbom-api` | API | `ping client\|setinfo info graph.query graph.ro_query`, `~acme-corp` | `select multi exec discard llen lpush sadd subscribe unsubscribe get` | `~ingest ~ingest[^-A-Za-z0-9_.]* ~_kombu.binding.ingest ~_kombu.binding_permanent.ingest %R~celery-task-meta-* &celery-task-meta-*` |
| `sbom-enrichment`, `sbom-ingest` | enrichment worker, ingest worker | as `sbom-api` | `select time multi exec discard watch unwatch brpop lpush rpush llen sadd srem smembers exists zadd zrem zrange zrangebyscore hset hget hdel get set setex del publish subscribe unsubscribe psubscribe punsubscribe evalsha eval script\|load script\|exists` | `~ingest ~ingest[^-A-Za-z0-9_.]* ~enrichment ~enrichment[^-A-Za-z0-9_.]* ~_kombu.* ~unacked* ~celeryev.* ~*.celery.pidbox* ~celery-task-meta-* &/1.celeryev/* &/1.celeryev/worker.* &/1.celery.pidbox &celery-task-meta-*` |
| `sbom-beat` | beat | `ping client\|setinfo select multi exec discard llen lpush sadd subscribe unsubscribe`, `~enrichment ~enrichment[^-A-Za-z0-9_.]* ~_kombu.binding.enrichment ~_kombu.binding_permanent.enrichment &celery-task-meta-*` | none | none |
| `sbom-listener` | release listener | `ping client\|setinfo select multi exec discard llen lpush sadd subscribe unsubscribe`, `~ingest ~ingest[^-A-Za-z0-9_.]* ~_kombu.binding.ingest ~_kombu.binding_permanent.ingest &celery-task-meta-*` | none | none |
| `sbom-init` | init-data job | `ping client\|setinfo info graph.query graph.ro_query`, `~acme-corp` | none | none |
| `probe` | FalkorDB container (probes) | `ping` | none | none |
| `admin` | FalkorDB container only (operators' `kubectl exec`) | `+@all`, `~*`, `&*` | none | none |
| `tls-reloader` (unchanged) | tls-reloader sidecar | `config\|set` | none | none |
| `default` | none | `off`, `-@all` | none | none |

Why each grant is there, observed with `MONITOR` against Celery 5.7.0,
kombu 5.7.0, redis-py 8.2.1 and falkordb-py 1.8.2, then confirmed by an
empty `ACL LOG` after a full run:

- **Producer** (`send_task`): `SELECT`, `MULTI`/`EXEC` with `LLEN` on the queue
  and its priority lists (`ingest\x06\x16{3,6,9}`), `SADD` on
  `_kombu.binding[_permanent].<queue>`, `LPUSH <queue>`, and
  `SUBSCRIBE`/`UNSUBSCRIBE celery-task-meta-<id>` (the Redis result backend
  subscribes on every `send_task`). No Lua, no streams.
- **API job status**: `GET celery-task-meta-<id>`, read-only (`%R~`).
- **Consumer**: `BRPOP`, kombu's ack emulation (`HSET`/`HDEL unacked`,
  `ZADD`/`ZREM`/`ZRANGE unacked_index`, a `SET`/`GET`/`DEL unacked_mutex`
  lock, `WATCH`), the binding-refresh and sweep Lua scripts (`SCRIPT LOAD`,
  `EVALSHA`, which call `SADD`, `TIME`, `ZADD`, `ZRANGEBYSCORE`, `EXISTS`,
  `DEL`, `ZREM`; Redis checks each `redis.call` against the same rules),
  pidbox and event queues (`<host>.celery.pidbox`, `<uuid>.reply.celery.pidbox`,
  `celeryev.<uuid>`), result writes (`SETEX`, `PUBLISH celery-task-meta-*`),
  and fanout channels. Both worker pools get both queues: they share kombu's
  `unacked` hash, and restoring an unacked message pushes it back onto its
  own queue.
- **PSUBSCRIBE is matched literally**: the worker's `PSUBSCRIBE
  /1.celeryev/worker.*` is refused by `&/*.celeryev/*`, so the exact pattern
  is listed. The DB number comes from `enrichment.celeryBrokerDb`.
- **Graph clients**: falkordb-py's constructor runs `INFO server` twice
  (sentinel and cluster detection), then `GRAPH.QUERY`/`GRAPH.RO_QUERY` with
  the graph name as first key (the module declares key specs, so `~acme-corp`
  applies). `GRAPH.DELETE`, `GRAPH.LIST`, `GRAPH.CONFIG`, `GRAPH.COPY` are not
  used and not granted.
- **`CLIENT SETINFO`**: redis-py tags each connection; denial is harmless but
  fills the ACL log.
- **Beat** sends only to `enrichment` and never touches the graph.
- **The API** enqueues only on `ingest`: `sbom_graph_enrichment` is not in
  the API image, so `POST /api/v1/enrich` already returns 503 there.

### Values that reach the start script

The FalkorDB container runs its start script with `sh -c`, and the ACL rules
are single-quoted words in it, so every value interpolated there is
validated at render time (`helm template` fails with the value's name):

| Value | Allowed | Why |
|---|---|---|
| `graphName` | `^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`, not starting with the ingest queue name, `enrichment`, `unacked`, `celery` or `_kombu` | Becomes `~<graph>`: no glob characters, no overlap with broker key patterns |
| `enrichment.ingest.queueName` | exactly `ingest` | The API, listener and `ingest_app` hard-code it; `*` would have granted every key |
| `enrichment.celeryBrokerDb` | `^(0\|[1-9][0-9]?)$` | Becomes a channel pattern |
| Single-word `falkordb.server.*` (maxmemory, policies, defrag, timeouts, appendonly, `module.threadCount`/`ompThreadCount`) | `^[A-Za-z0-9._]+$` | Unquoted in redis-server's argv: no space or `-`, so no extra options (`3gb --user evil on nopass ...` would add a superuser), and no shell syntax |
| `falkordb.server.save`, `clientOutputBufferLimitNormal`/`Replica` | `^[0-9a-z ]*$`, inside double quotes in the template | Multi-word, so kept quoted; no quote, `$`, backtick or backslash |

## Ingest worker: task allow-list (T11, KC3 step 4)

The listener and the API may `LPUSH` the `ingest` queue, and kombu takes the
task name, arguments, `delivery_info` and any callbacks from the message, so
until now a compromised listener could send
`compute_trust_score(purl, forged_findings)` to the ingest worker, or attach
`link`/`link_error`/chain/chord so the worker published follow-up tasks to
`enrichment` on its behalf.

The ingest worker now runs `celery -A sbom_graph_enrichment.ingest_app`
(`sbom-graph-enrichment/src/sbom_graph_enrichment/ingest_app.py`). Every
message is checked **before execution**, in the worker's task strategy
(`ingest_strategy`, set as `IngestOnlyTask.Strategy`, which Celery's
built-in tasks also use on this app). It refuses:

- any name outside `INGEST_TASK_NAMES`, built-ins included;
- a `group`, ETA or expiry header;
- a body that is not JSON `[args, kwargs, embed]`, or arguments that do not
  bind to the task's signature;
- any `callbacks`, `errbacks`, `chain` or `chord` in the embed;
- a `source` argument outside `{"api_upload", "webhook"}`.

A refused message is rejected without requeue through the consumer's own
reject callback. It is removed from the broker and from kombu's `unacked`
set, and nothing else happens: no task code, no STARTED or FAILURE result,
no errback, no chord or group update. The log line holds the task ID, name
and reason only, never the arguments.

Why at the strategy: raising anything (including `Reject`) while the task
runs goes through `backend.mark_as_failure`. That stores a FAILURE result
under the sender-chosen task ID and calls the message's errbacks and chord
handling. A re-review showed that `Reject` in `Task.__call__` still let a
`link_error=compute_trust_score` errback be published to `enrichment` (with
the forged task ID as its first argument, which is enough to rewrite a trust
score). It also showed that a forged chord with `group_id` made the worker
hit `NOPERM` on `celery-taskset-meta-*` and crash-loop on the restored
message.

Further defences:

- `IngestConsumer.on_unknown_task` drops unregistered task names without
  Celery's default FAILURE write, which would let a forged message overwrite
  another job's status.
- `task_track_started=False` and `IngestOnlyTask.track_started=False`: no
  STARTED write for any message. Consequently ingest jobs go from `PENDING`
  straight to `SUCCESS` or `FAILURE` (documented in `api_docs.html`).
- `IngestOnlyTask.__call__` repeats the check and raises `Ignore`, which
  stores nothing and calls nothing, in case a message ever reaches
  execution another way.

`source` and the task ID are still chosen by the producer: the listener can
send `source="api_upload"`, and an *accepted* ingest task sent with another
job's task ID overwrites that job's result. Both producers share one queue, and `delivery_info` is
part of the message, so the worker cannot tell them apart. Recording the
producer reliably needs signed messages (Celery's `auth` serializer with a
key per producer) or a queue per producer with a worker per queue. This is
still open (T11).

## Secrets

- `falkordb-secret.yaml` holds `<c>-password` and `<c>-password-sha256` for
  `c` in `api worker ingest beat listener init probe admin`. Each is re-used
  from the cluster's Secret by `lookup` or generated (`randAlphaNum 32`), the
  same as before. The `password` key is rendered only when ACL users are off.
- redis-server gets `--user <name> on "#<sha256>"` only, never a password
  (I4). Its start script refuses to start if any hash is missing, not 64
  characters long, or not lower-case hex.
- Each client pod gets only its own password, through `FALKORDB_USERNAME` and
  `FALKORDB_PASSWORD` (`sbom-graph.falkordb.credentialsEnv`). The FalkorDB
  container gets the plaintext only for `probe` and `admin`, the two users
  whose clients run there. It already holds the whole dataset, so the admin
  password gives it nothing new.
- Probes and `wait-for-falkordb` pass the password through `REDISCLI_AUTH`,
  set by the shell, not `-a` (I4). Each wait container uses its own pod's
  user, so it also checks that pod's credentials.
- `falkordb.existingSecret`: the chart renders no Secret and every reference
  points at the named one, which must hold the same keys. Each `*-sha256`
  must be the lower-case hex SHA-256 of its password exactly (`printf %s
  "$PW" | sha256sum`), or that component gets `WRONGPASS`. FalkorDB fails
  closed if a hash is missing or malformed.
- With ACL users off and the bundled FalkorDB, the shared password also goes
  to redis-server only as a hash: `--user default on resetpass "#<sha256>"
  ~* &* +@all` replaces `--requirepass`, and the Secret gains
  `password-sha256` (an `existingSecret` must add it). With an external
  FalkorDB nothing changes.
- The FalkorDB container's `REDISCLI_AUTH` holds the `admin` password (ACL
  users) or the shared password (ACL off), so operators and the probes run
  `redis-cli --user admin ...` with no password in argv (I4).
- **Credential checksum.** Passwords are computed once per render
  (`sbom-graph.falkordb.credentials`, memoised in `.Values`). FalkorDB and
  every client pod carry `checksum/falkordb-credentials`, a SHA-256 over
  them, so a change to the credentials rolls every pod together instead of
  leaving some with a stale password. Where `lookup` returns nothing
  (`helm template | kubectl apply`, Argo CD, Flux), every render generates
  new passwords. The checksum then makes every sync restart FalkorDB and all
  clients together, which is disruptive but consistent: no pod is left with
  a password the server no longer has. The supported GitOps setup is
  `existingSecret`, which NOTES.txt and `values.yaml` recommend. The chart
  does not `fail` without it, because it cannot tell `helm template` for
  review from `helm template` for deployment. With `existingSecret` the
  checksum covers that Secret's data when `lookup` can read it (helm
  install/upgrade), and is constant otherwise.
- NOTES.txt warns when `falkordb.password` is set with ACL users on, where it
  is ignored.
- The listener no longer gets `FALKORDB_GRAPH_NAME` (E4).

## Client code

`FALKORDB_USERNAME` (empty means the `default` user, so local development is
unchanged) is read by:

- `sbom-graph-api` `config.py` (`FalkorDBConfig.username`),
  `services/falkordb_service.py`, `services/ingestion_persistence.py`,
  `services/celery_client.py` and `scripts/populate_acme_corp.py`
- `sbom-graph-model` `Persistence(username=...)`
- `sbom-graph-enrichment` `persistence_helpers.py` and `celery_app.py`
- `sonatype-lifecycle-release-listener` `celery_client.py`

Broker URLs are built as `redis[s]://<user>:<password>@host:port/db`, with
both parts percent-encoded, so a password containing `@` or `/` cannot change
the host. kombu decodes them (tested). `_RedactSecretsFilter` in the three
Celery clients now matches `scheme://user:pw@` as well as `scheme://:pw@`. It
keeps the username and masks the password. The shared `log_redaction` layer
already handled both forms.

## Upgrade path

Upgrading an existing install generates every new password and drops the
old `password` key. That password is deliberately not re-used for any user,
because every pod held it, including the listener. FalkorDB restarts
(`Recreate`) with the new users, and every client Deployment rolls because
its environment changes. Until a client pod has rolled, it cannot
authenticate. Queued tasks and the graph are kept. Operator commands in
`docs/falkordb-backup-and-restore.md` and
`docs/sbom-graph-api-troubleshooting.md` now use `redis-cli --user admin`
with the password from the container's `REDISCLI_AUTH`.
`falkordb.acl.enabled=false` restores one shared password, given to
redis-server as a hash.
GETTING_STARTED.md has the upgrade notes.

## Failure modes

| Failure | Effect | Detection |
|---|---|---|
| A component needs a command or key its rules lack (new Celery/kombu feature, chord/group results, new queue) | That call fails with `NOPERM`; for a worker at start-up, `Unrecoverable error: NoPermissionError` and CrashLoop | Pod logs; `ACL LOG` as `admin`. Re-run `scripts/verify-falkordb-acl/run.sh` after any Celery, kombu, redis-py or falkordb-py upgrade |
| Hash missing or malformed in `existingSecret` | FalkorDB does not start (message names the variable) | FalkorDB pod log |
| Password and hash disagree in `existingSecret` | That component gets `WRONGPASS`; its wait container never finishes | Init container log |
| `enrichment.ingest.queueName` changed | `helm template` fails: only `ingest` is supported | Render error |
| External FalkorDB | ACL users are not created; components use the shared `password` | By design; documented |

## Residual risk

- **T11 is narrowed, not closed.** `sbom-listener` and `sbom-api` can still
  `LPUSH ingest` a forged *ingest* task (for example a crafted SBOM, or
  `source="api_upload"` from the listener), which the ingest worker
  processes with no API checks. They can no longer run any other task
  through it, nor make it publish follow-up tasks. Beat, init and probe
  cannot write the queue at all. Closing T11 needs worker-side re-validation
  of size and schema, plus message signing to record the producer.
- `sbom-ingest` has the same broker rights as `sbom-enrichment`: it can
  `LPUSH enrichment` and `PUBLISH` on the pidbox and event channels (remote
  control). Both pools share kombu's `unacked` hash, and restoring an
  unacked message pushes it back onto its own queue, so splitting their
  rights needs separate broker DBs or a kombu change. Not done.
- The listener still mounts the shared client certificate (see below).
- `sbom-listener` can `SUBSCRIBE celery-task-meta-*` and so see completion
  notices for every task (the record ID, app ID and counts). It cannot
  `PUBLISH`, `GET` results or read the graph. It can also fill the `ingest*`
  lists, which is a memory denial-of-service bounded by `maxmemory`.
- Graph users can still destroy graph data with Cypher (`MATCH (n) DETACH
  DELETE n` through `GRAPH.QUERY`). ACLs cannot tell reads from writes inside
  a query. That stays the job of R3 (audit outside the graph) and backups.
- The client certificate is still shared (`sbom-graph-client`). Redis 8.6
  has `tls-auth-clients-user` (it maps a certificate CN to an ACL user).
  Per-component certificates would give each pod a revocable identity of
  its own, but authorisation now rests on the per-user password, which is
  what KC3 needed. This is left as follow-up work: it needs a certificate per
  component in both TLS modes (`genSignedCert` per component, and a
  cert-manager `Certificate` per component) and per-Deployment volumes.
- falkordb-server v4.18.11 bundles Redis 8.6.3, which has the ACL
  key-permission bypass fixed in Redis 8.6.6 (#15478: `SORT`,
  `GEORADIUS`/`GEORADIUSBYMEMBER`, `XREAD`/`XREADGROUP`). None of those
  commands is granted to any user except `admin`, and the verification shows
  `NOPERM` for each, so the bypass is out of reach here. Upgrading the image
  is still recommended. The same verification passes unchanged on v4.24.1
  (Redis 8.10.2).

## How it was tested

- `scripts/verify-falkordb-acl/run.sh [image]` renders the chart (plain TCP,
  default genCA TLS, and production values with cert-manager) and starts
  FalkorDB with exactly the rendered container script and Secret values. It
  then:
  1. enqueues a real CycloneDX ingest through the listener's own
     `celery_client` (as `sbom-listener`) and through the API's (as
     `sbom-api`), consumes both with a real `celery worker -Q ingest` (as
     `sbom-ingest`, writing the graph), and reads both job states as
     `sbom-api` (`SUCCESS`);
  2. queries the graph through the API's `FalkorDBService`, runs real
     `celery beat` (as `sbom-beat`) and a real enrichment worker (as
     `sbom-enrichment`), and runs `populate_acme_corp.py` as `sbom-init`;
  3. checks that `ACL LOG` is empty;
  4. runs the allowed and `NOPERM` matrix for each user, including `SORT ...
     BY/GET` and `GEORADIUS*` against the graph key and `XREAD`/`XREADGROUP`
     against non-Celery keys;
  5. in cert-manager mode, runs the rendered probe (and the same probe with a
     wrong password), the tls-reloader's `CONFIG SET` over the Unix socket,
     every rendered `wait-for-falkordb` script, and a graph write over mTLS
     as `sbom-ingest` and as `sbom-listener` (`NOPERM`).

  6. checks that the selectors refuse `DEL`/`SET`/`EXPIRE`/`EVAL ... DEL` on
     the graph key for the graph users and `GRAPH.QUERY` on broker keys, and
     that queue patterns refuse `ingest-other`, `ingestion` and
     `enrichment-other`;
  7. sends ten forged messages through the listener's own `celery_client`
     (`scripts/verify-falkordb-acl/forge.py`): `compute_trust_score` on
     `ingest`; an unregistered task reusing an existing job's ID;
     `link_error=compute_trust_score` on `ingest_vex`,
     `celery.backend_cleanup` and `ingest_sbom(source="evil")` (task ID set
     to a purl); `link=` on `ingest_vex`; a chord with `group_id="g-evil"`;
     `celery.group`; `source="admin-override"`; and a `countdown`. It then
     checks that the worker is still running, that `ingest`, `enrichment`
     and `unacked` are empty, that no forged ID has a result, that the
     existing job is still `SUCCESS`, that no `celery-taskset-meta-g-evil*`
     key exists, and that a SHA-256 over every node's and edge's labels and
     properties is unchanged. Finally a genuine ingest sent afterwards must
     reach `SUCCESS`;
  8. checks that `checksum/falkordb-credentials` is identical on every
     Deployment and equals the SHA-256 of the rendered Secret's passwords;
  9. with `falkordb.acl.enabled=false`, checks that the default user has only
     a hash, that the plaintext is not in `/proc/1/cmdline`, that a wrong or
     empty password is refused, and that the listener and the ingest worker
     work with the password alone.

  It was run on falkordb v4.18.11 (Redis 8.6.3) and falkordb-server v4.24.1
  (Redis 8.10.2), with the same results.
- Unit tests: `sbom-graph-enrichment/tests/test_ingest_app.py` (allow-list,
  message checks, `Ignore` in the task, unknown-task handling, no
  `track_started`, and a fresh process showing no `tasks.*` registered) and
  `tests/test_ingest_worker_forgery.py` (a real worker thread on an
  in-memory broker: `link_error`, `link`, chord with `group_id`, and
  `countdown` forgeries publish nothing, store no result and write no group
  state, and the worker still processes a genuine task),
  `sbom-graph-api/tests/test_falkordb_acl_user.py`,
  `sbom-graph-model/tests/test_persistence_acl_user.py`,
  `sbom-graph-enrichment/tests/test_falkordb_acl_user.py`,
  `sonatype-lifecycle-release-listener/tests/test_celery_client_acl_user.py`.
- Not tested: `lookup`-based password reuse across a real `helm upgrade`
  (needs a cluster; the logic is the same as the existing reloader password's).
