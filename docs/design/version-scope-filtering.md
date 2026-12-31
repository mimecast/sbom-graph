# Design: latest-version and latest-minor filtering (`todo.md` section 18)

**Status:** implemented 2026-12-30 (see "What is not done" at the end).
**Why a design first:** it adds a parameter to existing endpoints, changes two
defaults and adds properties to `Version` nodes (root `AGENTS.md` rule 3).
**Threat-model findings touched:** T4, D4, SF5 (text handed to the threat-model
owner; this change does not edit `threat-model.parts/`).

## 1. Problem

A vulnerability report lists every affected version. An application that
fixed a CVE two releases ago looks the same as one whose current release is
still exposed. Only `/reports/applications` had a `latest_only` flag, and it
filtered in Python after the query (so pagination and counts were wrong), ran
one extra query per project (N+1), and fell back to alphabetical order for
non-SemVer projects.

## 2. Definitions

A **project** is the pair `(project_group, project_name)` (a missing group is
treated as `""`). Every `Version` node with that pair belongs to it; nodes that
differ only by `package_url` are the same version of the same project.

| Term | Definition |
|---|---|
| Release / pre-release | A version is a pre-release if its SemVer pre-release part is non-empty or it ends in `SNAPSHOT` (`1.2.0-rc.1`, `1.2.0-SNAPSHOT`, `1.2.0.SNAPSHOT`). Non-SemVer strings are pre-releases when they contain the tokens `snapshot`, `alpha`, `beta`, `rc`, `dev`, `preview` or `pre` as a separate word. |
| Candidates | The project's releases; if it has none, all its versions ("a project with only pre-releases"). |
| **Latest** (`is_latest`) | The highest candidate by SemVer precedence. Several strings with equal precedence (`1.0`, `1.0.0`, `v1.0.0`) are all latest. |
| **Latest minor** (`is_latest_minor`) | For each `major.minor` line, the highest candidate in that line (`2.3.7` and `2.4.1`). The latest version is always also a latest minor. |
| **Approximate ordering** | If any version of the project is not SemVer (`SEMVER_PATTERN`), the project is ordered by first SBOM ingest time (`min(SBOMRecord.ingested_at)` over `PRODUCED_BY_SBOM`), ties and missing timestamps broken by descending version string. Minor lines are undefined, so `is_latest_minor == is_latest`. Every version of such a project carries `latest_approximate = true`, and every response row carries it. |
| **Vulnerable in latest** | For a defect: the project's latest version is affected, and that version's most recent VEX statement for the defect is not `not_affected` or `fixed` (the per-version form of the existing `vex_filter=hide_not_affected` rule). |
| **Patched in latest** | For a defect: at least one version of the project is affected, but the latest is not (or VEX says the latest is `not_affected`/`fixed`). The UI label is "patched in latest release", never "safe": nothing records what is deployed (threat model SF5). |

## 3. Graph model

New properties on every `Version` node, written for a whole project at a time:

| Property | Type | Meaning |
|---|---|---|
| `is_latest` | bool | §2 |
| `is_latest_minor` | bool | §2 |
| `latest_version` | string | the project's latest version string (same on every node of the project) so rows can report it without another match |
| `latest_approximate` | bool | the project is ordered by ingest time |

A graph-level marker `(:GraphMeta {key: 'version_flags'})` with
`backfilled_at` records that the backfill has completed at least once.

Indexes: `Version.is_latest` and `Version.is_latest_minor` are added to
`create_indexes()` so a query that starts from latest versions can use them.

### 3.3 Consumer flags (maintainer decision on review finding 2, 2026-12-30)

The vulnerability views (`/reports/vulnerabilities` page, count and stats, and
`/api/v1/source/vulnerabilities`) apply `version_scope` and `internal_only` to
the **applications that consume** a vulnerable version, directly or
transitively, not to the version's own flags or labels. A CVE in `lib@1.0`
appears in the default view when the latest release of some internal
application still ships `lib@1.0`, even when `lib@2.0` exists and even when
`lib` is external. Filtering on the vulnerable node's own `is_latest` hid
exactly that case.

Precomputed on every `Version` node by `sbom_graph_model.consumer_flags`
(an application consumes itself):

| Property | Applications counted |
|---|---|
| `latest_internal_app_count` / `_sample` | internal, `is_latest` |
| `latest_minor_internal_app_count` / `_sample` | internal, `is_latest_minor` |
| `latest_app_count` / `_sample` | any label, `is_latest` |
| `latest_minor_app_count` / `_sample` | any label, `is_latest_minor` |
| `internal_app_count` | internal, any version |
| `consumers_approximate` | counts come from an ingest-time refresh, exact after the next backfill |
| `consumers_read_at` | when the computation that wrote them read the graph |

Samples hold up to 5 `name@version` strings. "Internal" is the
`FALKORDB_INTERNAL_LABEL` label (default `INTERNAL`). An application whose own
`is_latest` is missing counts as latest.

"Latest" is one definition everywhere: `is_latest` / `is_latest_minor` as
computed per internal project (group + name) over **all** of its ingested
versions, whether or not a version is an `Application`. The second review's
finding 4 (a component node with the same name and a higher version takes
"latest" from the application release) was decided by the maintainer on
2026-12-30: **by design**, the project's highest version is its latest; a
higher version ingested under a project's name becomes its latest, and ingest
ownership is the mitigation (threat model T4). The interim rule that also
treated the top `Application` release as latest was removed (§9, R1).

**Backfill (exact).** `refresh_all_consumer_flags` runs inside
`refresh_all_version_flags`, after the version flags and before the marker
(beat task `refresh-version-flags`, daily; also the demo loader). It pages all
Version ids and Application rows (`id(v) > $after … LIMIT 2000`), loads the
`DEPENDENCY_VERSION` edges with `UNWIND $ids … WHERE id(a) = i` in batches of
2,000, walks forward from every application in Python, and writes every node
in batches of 500. Its write skips nodes whose `consumers_read_at` is later
than its own start, so a slow backfill never overwrites a newer ingest
refresh. Rows are built and written 500 at a time. Memory, measured with
tracemalloc (second review, finding 6): about 780 bytes per reached node with
full samples (157 MB at 200,000 nodes; it was about 1.7 KB per node with
dict-based records and the full row list) plus about 160 bytes per node of
adjacency at three edges each, so roughly 1 GB per million reached nodes in
the enrichment worker (D4).

**Ingest-time refresh (safe direction).** `refresh_version_flags_safely`,
called by both ingest paths, now also runs `refresh_consumer_flags` after the
projects' version flags. The enrichment ingest tasks pass the ingested
`(group, name, version)` keys (`Persistence.version_keys_from_processed`), and
the walk starts from those nodes only: every new edge leaves one of them
(second review, finding 5). Without version keys (the API's `?sync=true`
ingest path in `routes/ingest.py` still calls it that way) it starts from
every version of the ingested projects, which is wider and slower but equally
safe. The walk uses the same batched edge query and stops at 100,000 nodes,
which marks the flags stale. In order, the refresh:

1. stamps `consumers_read_at` on every reached node, *before* reading them, so
   a backfill that started earlier skips them and one that wrote earlier is
   read below (second review, finding 2);
2. reads their stored counts, and the in-degree of the ingested nodes;
3. writes ingested nodes that nothing depends on exactly (their consumers are
   themselves) with a write that re-checks the in-degree in the same query,
   so an edge another ingest added meanwhile turns it into a no-op;
4. merges every other node with ops applied by the write query to the value
   stored *at write time* (second review, finding 1: two concurrent
   refreshes used to overwrite each other's "unknown" with a stale zero):
   - `max`: a count the ingested applications contribute to becomes the
     larger of the stored count and the contribution (a stored "unknown"
     becomes that lower bound), and their names join the sample;
   - `null`: a count that is `0` but sits downstream, within this ingest's
     reach, of a node whose stored count is non-zero or unknown may have been
     made non-zero by a new edge from another application's tree. It becomes
     unknown;
   - `keep`: everything else. No op stores a zero.

Touched nodes are marked `consumers_approximate = true`. So an ingest can
leave a count too high (for example, nodes that only the previous latest
release used), which shows *more* rows, but never too low. The next backfill
makes the counts exact. If the consumer refresh fails or hits the node cap,
or `apply_internal_label_for_prefix_rules` labels any node (newly internal
applications are not in the internal counts yet; second review, finding 3),
the marker gets `consumers_stale = true` with `consumers_stale_at`, which the
API reports as `version_flags_complete: false` with the banner. The
backfill's marker clears it only when it was set before the backfill started,
so a failure during a running backfill keeps the banner.

**Query.** `consumer_predicate(var)` (`utils/version_scope.py`) is one
constant text that reads `$version_scope` and `$internal_only`:

| version_scope | internal_only | listed when |
|---|---|---|
| latest | true | `coalesce(v.latest_internal_app_count, 1) > 0` |
| latest | false | `coalesce(v.latest_app_count, 1) > 0` |
| latest_minor | true | `coalesce(v.latest_minor_internal_app_count, 1) > 0` |
| latest_minor | false | `coalesce(v.latest_minor_app_count, 1) > 0` |
| all | true | `coalesce(v.internal_app_count, 1) > 0` |
| all | false | always |

The report query collects **every** affected version per defect with a
`listed` flag, keeps the defect when any version is listed, and pages after
that filter. The count and stats queries apply the same predicate before
`DISTINCT d`, so pages, totals and stats agree. The per-project status (is the
vulnerable project's own latest release affected) still sees every affected
version.

**Row fields.** `affected_versions` lists only the listed versions, each with
`consumer_count`, `consumer_sample`, `latest_consumer_count` and
`consumers_approximate`. The row adds:

- `consumer_status`: `vulnerable_in_latest` if an affected version that VEX
  does not mark `not_affected`/`fixed` is consumed by the latest release of an
  application in scope; `unknown` if none is but some count is missing;
  otherwise `patched_in_latest`;
- `consuming_apps`: up to 5 names, following the scope;
- `consuming_apps_min_count`: a lower bound, the largest per-version count
  (one application can ship several affected versions);
- `consumers_approximate`.

HTML adds a "Latest Applications" column; Excel adds four columns.

**Changed meaning of `internal_only` here.** On these two endpoints,
`internal_only=true` with `version_scope=all` now means "consumed by any
internal application version". An internal library that no application
consumes leaves the internal views. It is still listed with
`internal_only=false&version_scope=all`, which applies no filter.

### 3.1 Maintenance on ingest

`Persistence.refresh_version_flags(project_keys)` (sbom-graph-model), which
delegates to `sbom_graph_model.version_flags` (the queries and batching, over a
`run_query` callable so the demo loader can use it with a bare graph):

1. One read query per batch of 500 projects:
   `UNWIND $keys … MATCH (v:Version {project_name: k.name}) WHERE coalesce(v.project_group,'') = k.group OPTIONAL MATCH (v)-[:PRODUCED_BY_SBOM]->(s:SBOMRecord) RETURN … v.name, min(s.ingested_at)`.
   It returns one row per version string, never node payloads.
2. Flags are computed in Python by `sbom_graph_model.version_order` (pure
   functions, the only place the ordering rules live).
3. One write query per batch: `UNWIND $rows … SET v.is_latest = …`.

It is called after the SBOM record is linked (so the new version has an ingest
time) in both ingest paths: the worker (`ingest_tasks.process_cyclonedx/spdx`)
and the API's `?sync=true` path. Only the projects in that SBOM are
recomputed. A failure is logged with `logger.exception` and does not fail the
ingest: the graph is still correct, and §5 makes a missing or stale flag show
more rows, not fewer. The nightly reconcile repairs it.

### 3.2 Backfill and reconcile

`Persistence.refresh_all_version_flags()` pages through all distinct project
keys (`SKIP/LIMIT` over `DISTINCT [group, name]`, 500 at a time), refreshes
each batch, then writes the `GraphMeta` marker. Celery task
`sbom_graph_enrichment.tasks.refresh_version_flags` runs it; beat schedules it
as `refresh-version-flags` every `VERSION_FLAGS_REFRESH_INTERVAL` seconds
(default 86400, once a day; an interval like the centrality entries, not a
fixed time of day), and `VERSION_FLAGS_REFRESH_ENABLED=false` removes the
entry. Operators can run it once after upgrade with
`celery call sbom_graph_enrichment.tasks.refresh_version_flags`. The demo
loader (`sbom-graph-api/scripts/populate_acme_corp.py`) calls
`version_flags.refresh_all_version_flags` at the end.

## 4. Query changes

One predicate, one query text, scope as a parameter (so FalkorDB caches one
plan and no Cypher is built from input; rule 9):

```cypher
WHERE ($version_scope = 'all'
       OR ($version_scope = 'latest'       AND coalesce(v.is_latest, true))
       OR ($version_scope = 'latest_minor' AND coalesce(v.is_latest_minor, true)))
```

`FalkorDBService._scope_predicate(var)` returns this fragment for a fixed
variable name. Where the listed rows come from a single query (vulnerability
report, applications, source vulnerabilities, remediation priorities), the
predicate is in that query and in its `count_*` twin, before `SKIP/LIMIT`, so
pages and totals agree.

**Traversal reports are different.** Blast radius, patch plan, dependants,
vulnerability dependants, incident response and source impact walk the graph
breadth-first, one Cypher query per level. The walk must visit every version:
an application's *latest* release can depend on an *old* version of a library,
and pruning old versions would hide exactly that exposure. So the level
queries are unchanged in shape and return the flags with each node; the scope
selects which visited nodes are *listed*, as the existing `name` filter on
dependants already does. The directly affected versions (patch-plan level 0)
are always listed, because they are the cause. These endpoints already hold
the whole result in memory (D4) and paginate it in Python, so counts remain
correct.

Status (`vulnerable_in_latest` / `patched_in_latest`) is computed per project:

- Vulnerability report: each `affected_versions` entry carries `is_latest`,
  `is_latest_minor`, `latest_version`, `latest_approximate` and its own latest
  VEX status; a per-defect `project_status` list is derived from the full
  entry list in the row (no extra query).
- Traversal reports: a dependant project is `vulnerable_in_latest` if its
  latest version is among the reached dependants, else `patched_in_latest`.
  This is computed from the full traversal before the scope selects the rows.
- Patch-plan level 0 (the cause) uses `latest_defect_statuses`: the latest
  release of the affected project has the defect and its latest VEX
  statement is not `not_affected` / `fixed`. One batched query.
- Precedence is vulnerable > unknown > patched. "Patched in latest release"
  is a positive claim: any unflagged version seen for the project gives
  `unknown`, and so does a walk that stopped at `max_depth` or the node cap
  (`truncated: true` in blast radius and patch plan).

**`internal_only` on traversals selects the listing, like the scope.**
With `internal_only=true` now the default, a walk restricted to INTERNAL
nodes would miss every internal application that reaches a vulnerable
external library through another external package (app → spring-boot →
log4j). It would also find nothing at all for a CVE in an external library,
because defects hang off the library's own node. So the walks always cross
external nodes. `internal_only` filters the dependants and applications that
are listed (`hidden_external` counts the rest). The cause is listed whether
it is internal or not: patch-plan level 0, and the repository's own packages
in source impact. Found by the independent security review (2026-12-30,
finding 1).

**Less work per traversal (review finding 7).** Vulnerability dependants and
incident response call the dependants report with `with_paths=False`, which
skips the simple-path enumeration (they use only partitions and flags).
`get_blast_radius` passes the vulnerability it already fetched instead of
reading it again. The patch plan fetches contacts for every listed package in
one batched `UNWIND $purls` query, not one query per package.

## 5. Failure modes

| Situation | Behaviour |
|---|---|
| Graph upgraded, backfill not yet run | `coalesce(flag, true)`: unflagged versions count as in scope, so `latest` shows *more* rows (as `all` does for those projects), never fewer. Responses carry `meta.version_flags_complete = false` (marker missing) and the HTML report shows a banner. |
| Flag refresh fails during ingest | Same: the new version is unflagged and included; the old latest keeps `is_latest = true`; both are listed until the reconcile runs. |
| A version is removed | Nothing in the code deletes `Version` nodes today. If one is deleted by hand, run the backfill. |
| Non-SemVer project, no SBOM records (demo data loaded directly) | Ordered by descending version string, marked approximate. |
| Flags missing for some of a project's versions | Status `unknown`, never `patched_in_latest`. |
| Traversal truncated (depth or node cap) | Non-vulnerable statuses become `unknown`. Blast radius and patch plan return `truncated: true`, as does the dependants report in `stats.truncated`. `walk_transitive_dependants` detects both a depth cut-off (frontier left) and the node cap. |
| Consumer counts not computed (new nodes, before the backfill) | `coalesce(count, 1)`: listed, and `consumer_status` is `unknown`. |
| Consumer refresh fails or hits the 100,000-node cap at ingest | Counts may be stale. The marker gets `consumers_stale = true`, the API reports `version_flags_complete: false`, and the banner shows until the backfill runs. |
| Ingest moves an application's latest release | The ingest refresh adds the new release's consumption and never lowers counts, so libraries only the old release used stay listed (more rows) until the backfill. |
| Concurrent backfill and ingest | The ingest stamps every node it reaches before reading; the backfill does not overwrite nodes stamped after it started reading (`consumers_read_at`). A stale mark set while the backfill runs survives its marker. |
| Concurrent ingest refreshes | The merge runs in the write query against the stored value and never stores a zero, so one refresh cannot undo another's "unknown". |
| Prefix rules label existing nodes `INTERNAL` | Marked stale (banner) until the next backfill counts the newly internal applications. |
| Someone ingests a higher version number | It becomes latest, and older vulnerable versions leave the `latest` view (threat model T4). `all` still shows them; the scope is recorded in every export's metadata. |

## 6. API, defaults and migration impact

`version_scope` = `all | latest | latest_minor`, validated by
`validate_version_scope` (allow-list; an unknown value is a 400, not a silent
default, so a typo cannot hide rows). `latest_only=true` on
`/reports/applications` stays as an alias for `latest` (`latest_only=false`
means `all`). `internal_only` is parsed by `parse_internal_only`, which
distinguishes absent (default `true` on these endpoints) from an explicit
`false`/`0`/`no`.

**Defaults (maintainer decision, 2026-12-30):** `version_scope=latest` and
`internal_only=true` on the endpoints below, so the cheapest query is the
default. `todo.md` 18.4 had proposed keeping `all` as the default because of
SF5; the maintainer chose the efficient default, and the scope is shown in the
report title, the HTML toggle and every export's metadata so that a reader
can see they are looking at the latest releases of internal projects only.

| Endpoint | Scope applies to | New defaults |
|---|---|---|
| `/reports/vulnerabilities` | applications consuming an affected version (§3.3) | latest, internal |
| `/reports/vulnerability-dependants/<id>` | listed dependants | latest, internal |
| `/reports/incident-response/<id>` and `/graph` | listed dependants (level ≥ 1) | latest, internal |
| `/reports/dependants/<project>/<version>`, `/reports/dependants/purl/<purl>` | listed dependants | latest, internal |
| `/reports/source-impact` and `/graph` | listed affected packages/apps | latest, internal |
| `/reports/applications` | application versions | latest, internal |
| `/api/v1/package/<purl>/dependants` | listed dependants | latest, internal |
| `/api/v1/blast-radius/<purl>` | listed dependants | latest, internal |
| `/api/v1/patch-plan/<id>` | levels ≥ 1 | latest, internal |
| `/api/v1/source/vulnerabilities` | applications consuming an affected package (§3.3) | latest, internal |
| `/api/v1/analysis/remediation-priorities` | ranked packages | latest, internal |
| `/api/v1/package/<purl>/vulns` | not a filter: a purl is one version. Each vulnerability gets `latest_status` for the package's project. | unchanged |
| `/api/v1/patch-plan/evaluate` | not a filter: adds `latest_version` and `target_is_latest`. | unchanged |

**Migration impact.** Callers that relied on the old defaults now get fewer
rows. Scripts that want the old output pass `version_scope=all&internal_only=false`.
HTML links and toggles now always write `internal_only` explicitly (an absent
value means `true`). The CLI passes `--version-scope` and `--all-projects`
through and documents the defaults.

## 7. Tests

- `sbom-graph-model/tests/test_version_order.py`: SemVer ordering, pre-release
  exclusion, pre-release-only projects, several minor lines, Maven suffixes,
  non-SemVer by ingest time, missing timestamps.
- Model persistence tests for `refresh_version_flags` (query shape, batching,
  parameters only) and the backfill marker.
- Enrichment: flags refreshed after linking, refresh failure does not fail the
  ingest, the backfill task and its beat entry.
- API: validators; each endpoint's defaults, explicit `all`, `latest_minor`,
  `internal_only=false`, invalid scope → 400, `latest_only` alias.
- Real FalkorDB (`tests/test_version_scope_integration.py`, gated on
  `SBOM_GRAPH_TEST_FALKORDB_HOST`): ingest-like fixture with SemVer and
  non-SemVer projects, pre-releases, two minor lines, VEX `not_affected` on the
  latest; checks flags, the vulnerability report page/count parity with the
  filter on, status values, blast radius and dependants.
- Existing tests that asserted the old defaults are updated with a comment
  naming the requirement change (rule 14).

## 8. Benchmark plan

`sbom-graph-api/tests/test_version_scope_benchmark.py` (gated on the same
variable) builds a graph of 3,000 projects with 4 versions each
(12,000 `Version` nodes), 300 libraries with defects and dependency edges,
runs `refresh_all_version_flags`, then times the vulnerability report page and
count, `compute_blast_radius` and `get_transitive_dependant_purls` with
`version_scope=all` and `latest`. Numbers are recorded in the docstrings of
the methods; the test asserts a loose upper bound (about 10× the measured time).

### 8.1 Results (2026-12-30)

FalkorDB v4.18.11 in Docker on a developer laptop (Apple silicon). Graph:
300 internal libraries and 2,700 internal applications, 4 versions each
(12,000 `Version` nodes), 1,000 affected library versions over 300 defects,
33,200 `DEPENDENCY_VERSION` edges; the blast-radius root has 800 direct
dependants. Medians of 5 runs after one warm-up:

| Operation | `all` | `latest` |
|---|---|---|
| Vulnerability report, first page of 100 | 19.6 ms | 9.7 ms |
| Vulnerability count | 0.8 ms | 2.8 ms |
| `compute_blast_radius` | 152 ms | 156 ms |
| `get_transitive_dependants_scoped` | 47 ms | 50 ms |
| Applications report, first page of 100 | 57 ms | 16 ms |
| `refresh_all_version_flags` (12,000 versions) | 357 ms | |

The filter halves the paged list queries. Traversals cost the same either way,
as §4.2 expects: they walk every version, and the scope only shrinks the
listing and the contact lookups. The count is a few milliseconds slower with
the predicate but stays under 3 ms. Bounds in the test: vulnerability page
300 ms, count 100 ms, blast radius 1.5 s, dependants 600 ms, applications
600 ms, backfill 5 s.

These are the numbers from before §3.3 (the filter applied to the vulnerable
node's own flags).

### 8.2 Results after consumer scoping and the review fixes (2026-12-30)

Same graph and machine. The chart moved to FalkorDB v4.24.1, so the same
code was measured on both versions:

| Operation | v4.24.1 `all` | v4.24.1 `latest` | v4.18.11 `all` | v4.18.11 `latest` |
|---|---|---|---|---|
| Vulnerability report, first page of 100 | 30.6 ms | 29.3 ms | 32.9 ms | 30.2 ms |
| Vulnerability count | 9.5 ms | 6.6 ms | 10.4 ms | 7.0 ms |
| `compute_blast_radius` | 155 ms | 155 ms | 159 ms | 157 ms |
| `get_transitive_dependants_scoped` | 102 ms | 99 ms | 101 ms | 103 ms |
| Applications report, first page of 100 | 58 ms | 16 ms | 58 ms | 16 ms |
| `refresh_all_version_flags` with consumer backfill | 794 ms | | 8,865 ms | |
| Ingest-time refresh (one app + one library project) | 3.5 ms | | 3.7 ms | |

- The vulnerability page now collects every affected version per defect, so
  the `latest` page no longer gets cheaper than `all` (29 ms against 10 ms
  before). It stays well inside the 300 ms bound.
- The dependants walk doubled (≈50 → ≈100 ms) because it now crosses
  external nodes (review finding 1).
- The consumer backfill relies on `UNWIND … WHERE id(a) = i` id seeks. v4.24.1
  plans these as "Node By Label and ID Scan"; on v4.18.11 the backfill takes
  8.9 s and fails the 5 s bound. Run it on v4.24.1 or later.

After the second review's fixes (merge in the write query, stamping,
root writes, compact records, and the interim application-latest rule
that §9 R1 later removed), on v4.24.1:
`refresh_all_version_flags` with the backfill 921 ms, ingest-time refresh
5.2 ms, vulnerability page 30.9 / 30.5 ms, count 9.8 / 6.7 ms, blast radius
165 / 155 ms, dependants 108 / 105 ms, applications page 63 / 16 ms
(`all` / `latest`). The backfill and ingest numbers include the extra stamp
and in-degree queries; the report queries are unchanged within noise. With
`vex_filter` or a defect-id glob set, the vulnerability page now fetches the
filtered list before paging (finding 8), as the count already did.


## 9. CVE impact: direct dependants and affected applications (maintainer decision 2026-12-30)

### Requirements

- **R1.** "Latest" / "latest minor" is a property of a project (group +
  name) over all of its ingested versions: `is_latest` / `is_latest_minor`
  exactly as §2 computes them, everywhere. No application-only rule.
- **R2.** Every view of a project or application lists the latest version by
  default (`version_scope=latest`).
- **R3.** Searching for a CVE shows, under the default (`latest` + internal)
  and per scope:
  - **(a) direct dependants**: the latest (or latest-minor) version of each
    internal project that depends, over one `DEPENDENCY_VERSION` edge, on an
    affected version. A project whose latest release no longer depends on an
    affected version is not listed in that scope; under `all` it is listed
    with `patched_in_latest` where known;
  - **(b) affected applications**: the latest (or latest-minor) version of
    each internal application that reaches an affected version over any
    path, with at least one example path each (bounded). Older versions may
    be intermediate nodes on a path; only the reported endpoint is filtered.
  - The vulnerability list and `/api/v1/source/vulnerabilities` list a CVE
    when (a) or (b) is non-empty for it.
- **R4.** A new report, `/reports/cve-impact/<defect_id>` (HTML, JSON,
  Excel) and `/api/v1/vulnerability/<defect_id>/impact` (JSON).

### R1: one definition of latest

`consumer_flags` reads each application's own `is_latest` /
`is_latest_minor` (a missing flag still counts as latest: more rows). The
`_latest_among_apps` rule is removed.

### R3: direct-dependant counts on every Version node

Five more properties, per variant as in §3.3. Here a *dependant* is any
`Version` node `u` with `(u)-[:DEPENDENCY_VERSION]->(v)`, and "latest" /
"internal" are `u`'s own flags and label:

| Property | Direct dependants counted |
|---|---|
| `latest_internal_direct_count` / `_sample` | internal, `is_latest` |
| `latest_minor_internal_direct_count` / `_sample` | internal, `is_latest_minor` |
| `latest_direct_count` / `_sample` | any label, `is_latest` |
| `latest_minor_direct_count` / `_sample` | any label, `is_latest_minor` |
| `internal_direct_count` | internal, any version |

Unlike the consumer counts they are local (one hop), so they are computed
**exactly, in one Cypher statement per batch** (`DIRECT_REFRESH_QUERY`:
`UNWIND $ids … OPTIONAL MATCH (u:Version)-[:DEPENDENCY_VERSION]->(v)` and a
list comprehension per variant over `u`'s current flags). A statement runs
atomically in FalkorDB, so there is no read–merge–write race; an unflagged
dependant counts as latest. Samples hold up to 5 `name@version`.

- **Backfill:** every Version id, in batches of 500, after the version
  flags and the consumer backfill, before the marker.
- **Ingest:** the ingested nodes and their direct dependencies (every new
  edge ends at one of them), after the version flags. An ingest that moves a
  project's latest release can leave counts on the previous release's
  dependencies too high (more rows) until the backfill; a version only gains
  `is_latest` when it is the one being ingested, and its own out-edges are
  refreshed. A failure marks the flags stale, as in §3.3.
- **Missing:** `coalesce(…, 1)`, as for the consumer counts.

`consumer_predicate` becomes "consumed by an application in scope **or**
directly depended on by a project version in scope" (constant text, same
parameters). Vulnerability rows add `direct_status`, `direct_dependants`
(sample) and `direct_dependants_count` next to the consumer fields.
`direct_status` is `vulnerable_in_latest` when an exposed (VEX-aware)
affected version has a latest direct dependant in the `internal_only` scope,
`unknown` when a count is missing, otherwise `patched_in_latest`.

### R4: the CVE impact report

`FalkorDBService.get_cve_impact(defect_id, version_scope, internal_only,
max_depth)`:

1. Affected versions of the defect with their flags and their own latest VEX
   status (one query). Versions whose VEX says `not_affected` / `fixed` are
   listed but are not walked (not exposed).
2. **(a)** one query: `UNWIND $ids … MATCH (u:Version)-[:DEPENDENCY_VERSION]->(v)
   WHERE id(v) = i` returns every direct dependant with its flags, labels and
   the affected version it depends on. Endpoints are filtered in Python with
   `in_scope` and the INTERNAL label; the per-project status uses every
   dependant version of that project (`reached_project_statuses`, never
   truncated at one hop).
3. **(b)** a multi-source reverse breadth-first walk from the exposed
   affected versions, one batched query per level, keeping one parent per
   node (the first found, so a shortest path). Bounds: `max_depth`
   (validated, default 25) and 20,000 nodes; either cut-off sets
   `truncated`, and then a project with no latest version reached is
   `unknown`, never `patched_in_latest`. Applications (nodes with the
   `Application` label) are the endpoints, filtered by scope and label;
   each carries one example path (application → … → affected version, at
   most `max_depth + 1` nodes) and its project status.
4. VEX: an affected version cleared by VEX contributes nothing to (a) or
   (b). A dependant or application whose only affected versions are
   cleared therefore does not appear.

All Cypher is constant text with parameters (rule 9). The defect id is
validated with `validate_defect_id` (400 otherwise, 404 when unknown); scope
and `internal_only` with `parse_scope_args` (defaults `latest`, `true`).
Both endpoints are GET, so the token-scope map gives them `read`
(`required_scope`), which a test pins. The report is linked from each
vulnerability row and from the vulnerability-dependants and
incident-response pages. CLI: `sbom-graph query cve-impact <defect_id>`.

### R2: project and application views

Views of projects or applications that listed every version now take
`version_scope` (default `latest`) and filter the listed project /
application version in Cypher with `scope_predicate`:
`/reports/projects`, `/reports/application-risk-dashboard`,
`/reports/snapshots`, `/reports/unreleased-in-prod` and, for their
dependants (the endpoint being reported), `/reports/multi-version-deps/<project>`.
Views addressed to one explicit version (`…/<project>/<version>`, purl
routes, visualizations of one version) show what was asked for.

### Threat-model impact

- **T4:** a higher version ingested under a project's name becomes its
  latest, by design (R1); ingest ownership is the mitigation.
- **D4:** the impact walk is bounded (depth and 20,000 nodes) and batched
  per level; the direct refresh is one statement per 500 ids.
- **SF5:** statuses still say "latest release"; truncation gives `unknown`;
  missing counts list rows.

### 9.1 Results (2026-12-30, FalkorDB v4.24.1, same graph and machine as §8)

| Operation | Before §9 `all` / `latest` | After §9 `all` / `latest` |
|---|---|---|
| Vulnerability report, first page of 100 | 30.9 / 30.5 ms | 38.7 / 37.5 ms |
| Vulnerability count | 9.8 / 6.7 ms | 9.8 / 9.1 ms |
| CVE impact (`CVE-2026-00000`: 4 affected versions, 800+ application dependants) | (new) | 23.7 / 23.1 ms |
| `compute_blast_radius` | 165 / 155 ms | 156 / 154 ms |
| `get_transitive_dependants_scoped` | 108 / 105 ms | 148 / 147 ms |
| `refresh_all_version_flags` (version, consumer and direct backfills) | 921 ms | 1,017 ms |
| Ingest-time refresh, project keys / version keys | 5.2 ms / – | 11.2 / 9.8 ms |

The vulnerability page reads five more properties per affected version; the
direct backfill adds one statement per 500 ids. The dependants number moved
without a change to that query (it now builds its status from every reached
node, finding 7 of the second review, which is a list append); treat it as
run-to-run noise until a repeat run says otherwise. All stay under the loose
bounds in `tests/test_version_scope_benchmark.py`.

### 9.2 Independent review fixes (2026-12-30)

- **Result-set cap.** FalkorDB cuts every result at `RESULTSET_SIZE` rows
  without an error. The falkordb-server image sets 10,000 through
  `FALKORDB_ARGS`, which only its own entrypoint reads: `docker run`, the
  integration tests and the demo had the cap, but the Helm chart replaces
  the entrypoint, so a Helm deployment had no cap (and no query timeout)
  until the chart set the limits explicitly
  ([`falkordb-query-limits.md`](falkordb-query-limits.md)); it now passes
  `RESULTSET_SIZE 10000` too. Row-per-edge reads lost rows: the backfill
  wrote exact zeros and the impact report missed dependants. Now:
  - the edges read returns one row per source (`collect(id(b))`);
  - `Persistence._flag_rows` and the demo loader raise `ResultCapReached` on
    a result of 10,000 rows, so a refresh marks the flags stale and a
    backfill fails before its marker;
  - the version read halves a batch of projects that reaches the cap;
  - the impact queries and the full vulnerability list are keyset- or
    SKIP/LIMIT-paged at 5,000 rows, with `id(d)` ending the vulnerability
    order so pages are stable.
- **Planner.** `id(u) > $after` after an `UNWIND` of ids made FalkorDB scan
  every `u` per id (timed out at 2,000 ids); `WITH v, i` (and `WITH d` in
  the affected query) keeps the walk anchored.
- **One status for both sections.** A direct dependant's latest-release
  status comes from the whole walk, so a project whose latest release
  reaches the CVE transitively is vulnerable, not patched.
- **Bounds.** The walk stops at 20,000 nodes or 200,000 edges as well as
  `max_depth`; either sets `truncated`. The HTML page shows 1,000 rows per
  section (Excel and JSON carry all). 15,000 dependants of one version:
  1.7 s, 22 MB peak.
- Self-dependencies are ignored; links encode `/` in path segments and use
  the purl route or `project_group`; the stale banner and the CLI say counts
  may be out of date; `/visualizations/bipartite` defaults to latest
  dependants; unique-project counts use group and name.
