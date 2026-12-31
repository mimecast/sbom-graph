# Design: dependency freshness against the upstream latest release

**Status:** revision 4 (2026-12-30): §15 adds precomputed report rows (maintainer decision of 2026-12-30), implemented; its decisions are in §15.11. Revision 3, after two independent reviews:
The maintainer's decisions are recorded in §2 and §11. Not implemented. §12
lists how each review finding was handled. Three defects in existing code that
the reviews found are already fixed with tests, outside this design (§12):
`ENRICHMENT_SOURCES` failing open, `_get_purl_prefix`, and the patch-plan purl
prefix.

**Why a design first:** this change does all of the following (root
`AGENTS.md` rule 3):
- it sends package names to an external service (deps.dev) and stores its
  answers in the graph;
- it adds an enrichment task, a stored key with an index, and an SBOM-record
  field;
- it changes a report contract.

It needs a second review before implementation and a threat-model update when
it lands (§10).

## 1. Problem

The maintainer's question: **is the latest release of each internal
application, and of each internal library, on the latest version of each
library it depends on directly? If not, how far behind is it?** Internal
libraries are consumers too: their dependencies are ours to upgrade.

`/reports/dependency-freshness` (`FalkorDBService.get_dependency_freshness`)
does not answer it:

| Gap | Today |
|---|---|
| Which consumers | Every version of every node with an edge to the library. Old application releases and other libraries count the same as an application's latest release |
| How far behind | Three buckets: on latest, on the previous version, "stale". One patch behind and three majors behind are both "stale" |
| What "latest" means | The highest version **seen in our own SBOMs**. If every application uses `log4j-core` 2.17.0, the report says they are all on latest |
| Identity | Versions are grouped by `project_name` only, so two libraries with the same name in different groups are merged |
| Edges | The query follows `-[r]->`, any relationship type, so licence, defect and SBOM links are treated as dependencies |
| Size | Two unpaged reads of every version and every edge (query-limits audit row 13), and `count_dependency_freshness` recomputes the whole report for every page. Since the result-cap backstop landed, a large graph gets a 500 rather than a cut table |

The deps.dev certifier already calls deps.dev, but only `GetVersion` per purl.
It stores `depsdev_is_default` and `depsdev_published_at`: whether *this*
version is upstream's default, not *which* version is. The certifier is **off in
the default chart** (`enrichment.sources: '["osv","clearlydefined"]'`).

## 2. Decisions

Maintainer, 2026-12-30:

1. **Upstream latest comes from deps.dev** for external libraries. For internal
   libraries it is the project's latest ingested release (the single definition
   of "latest", `docs/design/version-scope-filtering.md` §9, R1).
2. **Direct dependencies only.** An application can upgrade only what it
   declares.
3. **The new view replaces the default** of `/reports/dependency-freshness`.
   Today's fleet-wide view stays as `scope=all`, with the group-name merge
   fixed.

Maintainer (Brett Crawley), 2026-12-30, on the questions in §11:

4. **When the lookup runs:** only when deps.dev is already enabled. That
   means `depsdev` is in the **effective** certifier set (an empty
   `ENRICHMENT_SOURCES` means every certifier, deps.dev included), or
   `UPSTREAM_LATEST_ENABLED=true`. An explicit `UPSTREAM_LATEST_ENABLED=false`
   turns it off either way. Wherever the lookup runs, the certifier already
   sends deps.dev these packages with their versions. A malformed
   `ENRICHMENT_SOURCES` now stops the worker at start-up rather than enabling
   every certifier (fixed 2026-12-30). The rule is checked inside the task,
   not only in beat, because a forged queue message reaches the worker
   directly. With the lookup off, external libraries show `unknown` with the
   reason "upstream lookup disabled", and internal libraries still work.
5. **Version comparison:** our own per-ecosystem comparators, with no new
   dependency. Where a version does not parse, the answer is `unknown`.
6. **Consumers:** the latest release of every internal project, applications
   and libraries alike (`consumer_type=any`, the default), because internal
   libraries are also consumers whose dependencies we upgrade.
   `consumer_type=application` narrows the view to projects typed as
   applications (§4.5).

## 3. deps.dev facts this design relies on

From https://docs.deps.dev/api/v3/ (read 2026-12-30). Only what the page
states is relied on:

- `GET /v3/systems/{system}/packages/{name}` (GetPackage) returns
  `packageKey.{system,name}` and `versions[]`. Each entry has
  `versionKey.{system,name,version}`, `publishedAt` (optional, "if
  available"), `isDefault`, `isDeprecated` and `deprecatedReason`.
- `isDefault` marks "the version that is installed when no version is
  specified". The page doesn't promise that a version is always marked, so
  this design handles none being marked.
- The page doesn't define the order of `versions[]`, so this design does not
  rely on it.
- Path parameters are percent-encoded, with `/` as `%2F` (npm example:
  `%40colors%2Fcolors`). Maven names are `group:artifact`. deps.dev
  canonicalises some names (PEP 503 for PyPI, lowercase for NuGet), so the
  returned `packageKey.name` can differ from the request.
- Systems: `GO`, `RUBYGEMS`, `NPM`, `CARGO`, `MAVEN`, `PYPI`, `NUGET`. Go
  covers only modules fetched through proxy.golang.org, so private Go modules
  come back 404, which is the correct outcome.
- No documented rate limit and no batch endpoint. Use is under the Google API
  Terms of Service, and "Clients are expressly permitted to cache data served
  by the API".

## 4. Design

### 4.1 Package identity: a stored `upstream_key`

Every external `Version` node (not carrying the configured
`FALKORDB_INTERNAL_LABEL`) gets `upstream_key = "<SYSTEM>:<canonical name>"`,
for example `MAVEN:org.apache.logging.log4j:log4j-core`, `NPM:@babel/core` or
`PYPI:zope-interface`. The name is canonicalised inside the key, not only in
the request: PEP 503 for PyPI, lowercase for NuGet. It is indexed
(`Version.upstream_key`). Without it, the
task cannot page by package:
- paging nodes by id splits a package across pages;
- `project_name`/`project_group` merge npm `foo` with PyPI `foo`;
- purl prefixes are broken by qualifiers.

- **Where the key is computed.** One pure function,
  `sbom_graph_model.upstream_key.upstream_key_for_purl(purl)`, used both at
  ingest and by the task. It applies the purl fixes in §4.2 and returns
  `None` for unsupported types and for purls with a `repository_url`
  qualifier (a private registry, §6).
- **Backfill.** Each task run first sets the key on up to 5,000 external nodes
  that have a `package_url`, no `upstream_key` and no `upstream_status`. It
  keyset-pages them by id and writes with `UNWIND`. Nodes whose key is `None`
  get `upstream_status = "unsupported"`, so they are not read again.
- **Never send a key that has an internal node.** Labels are fixed at ingest
  (`persistence.py`), so an older node can lack the `INTERNAL` label after
  `INTERNAL_PREFIXES` grows. Before each call, the task checks that no node
  with that key, or with the same `(project_group, project_name)`, carries
  the internal label. If one does, the key is marked `unsupported` (reason
  `internal`) and is not sent.

  *Added 2026-12-30 (independent review H1, High).* Internal nodes never
  carry a key, and the same library can be spelled differently elsewhere
  (`pkg:npm/%40acme/x` or `pkg:NPM/acme/x` for `pkg:npm/@acme/x`, or an SPDX
  supplier such as `Acme Corp` as its group), so those two checks missed it.
  Now:
  - **prefix rules match the canonical identity** as well as the raw strings
    (`sbom_graph_model.upstream_key.matches_internal_rules`, used by
    `Persistence.is_internal`): the purl with its type lower-cased and path
    decoded once, the npm scope with `@`, the purl namespace as a group,
    PEP 503 / lower-case PyPI / NuGet names; a `purl:` rule is normalised the
    same way. Ingest therefore never keys such a node, and the task's per-node
    rule check catches it too. A `key:` rule field over the upstream key was
    considered and not added: the canonical spellings cover the same cases
    with the existing fields;
  - **the task refuses any key that any internal node maps to**: once per
    run it reads every internal-labelled node's `package_url` (paged by id),
    derives the keys in Python and refuses every key in that set, in the
    lookup and in the backfill (which marks such nodes `unsupported`);
  - **the `depsdev` certifier** (§4.2 shares the parser) applies the same
    checks before each request through
    `sbom_graph_enrichment.upstream.internal_guard.InternalGuard`
    (rules with the overlay, the purl's nodes' labels and rules, the internal
    key set; reloaded every 5 minutes; fails closed). Before, it had no
    internal check at all;
  - when ingest adds the internal label to a node that another path keyed as
    external, it removes the key in the same query.

  Residual: an internal package with no internal-labelled node, no purl and
  no prefix rule that names it is still treated as external (as before).
- **The version string compared** with the upstream list is the purl's
  decoded version, without qualifiers or subpath, falling back to `v.name`.
  It is normalised per system before it is matched against the upstream list,
  and the upstream versions are normalised the same way:
  - **NuGet:** lowercase labels; drop leading zeros; `1.0` = `1.0.0`; drop a
    fourth `.0` component (NuGet's own normalisation).
  - **PyPI:** PEP 440 normalisation (`1.0.0-rc1` → `1.0.0rc1`, `1.0-post1` →
    `1.0.post1`), with epochs kept. Local versions (`+cu118`) are compared
    without the local part and flagged `variant`.
  - **Go:** a leading `v` is kept.
  - **Others:** unchanged.

  If the version still doesn't match any upstream version, the result is
  "not listed", which is the safe direction (§4.4).

### 4.2 Fix the purl-to-deps.dev mapping first

`certifiers/depsdev.py:purl_to_depsdev_params` becomes a thin wrapper over the
same parsing as `upstream_key_for_purl`. Each defect below gets a failing test
first:

- Qualifiers (`?type=jar`) and the subpath (`#…`) are not stripped, so they
  end up in the version.
- Purl components are not percent-decoded before re-encoding, so `%40babel`
  becomes `%2540babel`.
- `gem` → `RUBYGEMS` is missing.
- The purl type is not lowercased.
- A versionless purl (`pkg:npm/lodash`) returns `None`, but GetPackage needs no
  version.
- An empty name, `.` or `..` is not rejected. (`quote` leaves dots unencoded,
  and httpx may collapse dot segments; the host stays fixed, but the path is
  wrong.)

`Persistence._get_purl_prefix` took everything before the first `@`, so an
unencoded npm scope (`pkg:npm/@babel/core@7.0.0`) gave `pkg:npm/@`, which
matches every scoped package. A versionless purl got a trailing `@` that
never matched its own node. `FalkorDBService.evaluate_patch_plan` had the same
fault for versionless scoped purls. **Both are fixed already (2026-12-30), with
tests**: the version's `@` is the first one after the path's last `/`.

The GetPackage path uses the decoded name, encoded once with `quote(name,
safe="")`. Maven uses `group:artifact`, PyPI is PEP 503-normalised before the
call, and Go module paths keep their slashes as `%2F`.

### 4.3 Fetch: a bounded run every 10 minutes, under a lock

A new Celery task, `refresh_upstream_latest`, runs on the **enrichment
worker**, never the ingest worker, and is not added to the ingest allow-list.
Beat schedules it every `UPSTREAM_LATEST_INTERVAL` (default 600 s).

**One run at a time.** The task first takes a Redis lock:
```
SET enrichment:upstream_latest:lock <run-id> NX EX 300
```
If the lock is held, it exits.
- The lock lives in the broker database (`BROKER_URL`), as
  `_enrichment_queue_depth` already does. The `sbom-enrichment` ACL user
  already has `+set`, `+eval` and `+del`, and its key pattern
  `~enrichment[^-A-Za-z0-9_.]*` matches the `:` suffix, so no ACL change is
  needed. The ACL harness gets a case proving it.
- At the end of a run the lock is released with a compare-and-delete script
  (`EVAL "if redis.call('get',KEYS[1])==ARGV[1] then return
  redis.call('del',KEYS[1]) end return 0"`). A run therefore never deletes
  another run's lock.
- **Residual (D12, E4):** ACLs cannot restrict by database, and the
  `sbom-ingest` user shares the worker key patterns, including `+set` and
  `+del`. An ingest worker taken over through a hostile SBOM could hold the
  lock indefinitely (a `SET` with no `EX`) and so stop upstream refreshes, or
  delete it so that two runs overlap. Either way the report degrades to stale
  data, marked `unknown` after 3 × TTL. It is recorded, not mitigated here:
  separating the ingest user's key patterns from the enrichment queue's is an
  ACL change of its own (e4-s2 design).

**Bounded work.** Each run stops at the first of these limits:
- `UPSTREAM_LATEST_BATCH` packages (default 200);
- `UPSTREAM_LATEST_RUN_SECONDS` of wall time (default 240);
- five consecutive transient failures.

httpx timeouts apply to each read, not to a whole request, so a slow-drip
response could run past the budget. Every request therefore carries a
deadline, checked inside the `iter_bytes()` loop, that ends at the run's
deadline. The task has `soft_time_limit=270` and a hard `time_limit=290`, both
shorter than the lock's 300 s, so a run never outlives its lock. A run is also
far shorter than the broker's 1-hour visibility timeout (`task_acks_late=True`),
so a message is never redelivered while its run is still going. The beat entry
sets `expires` to the interval, so ticks queued behind an enrichment backlog
are dropped rather than run back to back. The run holds one of the worker's
two concurrency slots for at most 5 minutes in 10.

**Which packages.** Only those the report can show (§4.5): external
`upstream_key`s where at least one node has `latest_internal_direct_count > 0
OR latest_minor_internal_direct_count > 0`. These are the existing direct
flags, which count internal dependants of any type, so applications and
libraries both qualify. A missing count means "not yet eligible", never "in":
`latest_direct_count` and `coalesce(…, 1)` would admit every external package
with any dependant, because version flags are computed for external projects
too.
- A key is chosen when **any** of its nodes has no `upstream_checked_at` (a
  newly ingested version), or when its oldest check is older than
  `UPSTREAM_LATEST_TTL` (default 24 h). Never-checked keys come first.
- The read is one aggregate per run. It returns each chosen key with the
  distinct version strings and node ids it needs, with `LIMIT $batch`,
  through the result-cap backstop. It is a group-by scan over external nodes,
  measured in §8.

**Rate.** The task has its own bucket, `UPSTREAM_LATEST_RATE` (default
60/min). The lock means only one process uses it at a time.
- At those defaults, one run makes about 200 calls in about 200 s, and the
  task can check about 28,800 packages a day.
- The certifier's existing bucket is a module global: one per prefork child,
  so 150/min × concurrency × replicas. That ceiling is not changed here. §6
  states the combined ceiling honestly.

**Per package:** one GetPackage call, the parse and checks in §4.4, then one
parameterised `UNWIND` that writes the fields of §4.4 to every node with that
`upstream_key`.
- A 404 writes `upstream_status = "not_found"` and `upstream_checked_at`, so
  the package is not asked again until the TTL expires.
- Timeouts, 3xx, 429, 5xx and invalid responses write nothing and log at
  warning, with the package key and HTTP status only. The next run retries.

**No forced refresh.** The task takes no `force` argument: a forged message on
the enrichment queue must not be able to remove the TTL (D3, D12). An operator
who needs a fresh answer lowers `UPSTREAM_LATEST_TTL`.

**Internal libraries** get the same fields from the graph, without deps.dev,
in the same task, on the enrichment worker. Neither the ingest worker nor the
version-flags refresh does it, so ingest cost is unchanged. They have no
`upstream_key`. The task pages them by `(project_group, project_name)` under
their own bound (`UPSTREAM_LATEST_INTERNAL_BATCH`, default 500 projects per
run), choosing projects whose `latest_version` changed since their last check
or whose check is older than the TTL. Internal libraries are identified in
the report and summary by `(project_group, project_name)`.
- "Latest" is the project's `latest_version`.
- The order is the version-flags order, so `upstream_order_approximate`
  carries `latest_approximate`.
- `upstream_source` is `"ingested"`.
- The count covers only ingested versions, so `releases_behind` can
  undercount. §9 lists this as a limitation, along with internal libraries
  that are also published upstream.

### 4.4 Comparison rules and stored fields

**Pre-release, per ecosystem** (`upstream_prerelease(system, version)` in the
enrichment package; `version_order.is_prerelease` is not reused, because it
calls `33.3.1-jre` a pre-release and `2.0rc1` a release):

| System | Pre-release when |
|---|---|
| MAVEN | a qualifier token matches `alpha`, `a`, `beta`, `b`, `milestone`, `m\d*`, `rc`, `cr`, `snapshot`, `ea`, `preview` or `dev` (case-insensitive). `jre`, `android`, `final`, `ga`, `release` and `sp` are releases |
| PYPI | PEP 440 `a`, `b`, `rc` or `.dev` segments (after normalisation) |
| NPM, CARGO, NUGET | a SemVer `-` pre-release part |
| GO | a pseudo-version, or a SemVer `-` part |
| RUBYGEMS | any segment containing a letter |

**Version order, per ecosystem** (`upstream_compare(system, a, b)` returning
`-1`, `0`, `1` or `None`). Each comparator parses a numeric release tuple and
a qualifier that is ranked per ecosystem.
- **Maven** follows `ComparableVersion`: `alpha < beta < milestone < rc <
  snapshot < (release) < sp`, and an unknown qualifier ranks **above** a
  release.
- **Flavours** are handled first. Some qualifiers name a build variant, not a
  version: `jre` and `android` in Maven, a PyPI local version. They are split
  off, and two versions are compared within the same flavour. If the default
  is `33.3.1-jre` and our version is `33.3.1-android`, the relation is
  `equal` with `variant` set. If our flavour has no upstream counterpart, the
  versions are compared without the flavour and `variant` is set.
- **PyPI** uses PEP 440 order: epoch, release, pre-release, post-release,
  dev. It is our own implementation of the subset in the spec, tested on the
  spec's examples.
- If either version doesn't parse, the result is `None`.
- A Go pseudo-version `v1.5.1-0.2024…` sorts between `v1.5.0` and `v1.5.1`, as
  SemVer says.
- Each comparator is tested on real version lists recorded from deps.dev, such
  as Guava, Spring, Django, lodash and a Go module.

**Stored fields** (on each `Version` node):

| Property | Meaning |
|---|---|
| `upstream_key` | §4.1 |
| `upstream_latest_version` | deps.dev's `isDefault` version, even if it is a pre-release. For internal libraries, the project's latest ingested release. Null if none is marked (status `no_default`) |
| `upstream_latest_published_at` | its `publishedAt`, ISO-8601, or null |
| `upstream_relation` | `equal`, `behind`, `ahead` (this version orders above the default: a newer pre-release or an npm `next` tag), `not_listed` (this version is not in the upstream list) or `unknown` (the versions don't compare) |
| `upstream_releases_behind` | when `behind`: the number of upstream non-pre-release versions `v` with `this < v <= latest` in version order. The latest itself is counted, and deprecated versions are counted. Otherwise null. Never derived from publish dates |
| `upstream_gap` | when `behind`: `major`, `minor` or `patch`, from the first differing release-tuple component; `prerelease` when the release tuples are equal (a pre-release, a Go pseudo-version or a Maven qualifier behind its release). When `equal`: `none`. Otherwise `unknown` |
| `upstream_variant` | the two versions differ only in flavour (`-jre` / `-android`, a PyPI local version), or ours has no upstream counterpart flavour |
| `upstream_outdated_since` | when `behind`: the earliest `publishedAt` among upstream non-pre-release versions newer than this one in version order, which is when this version stopped being the latest. A later backport (2.9.5 after 3.0.0) does not move it. Null if no such date. The report computes days behind from it at request time, so the number is never a TTL old |
| `upstream_deprecated` | this version is `isDeprecated` upstream |
| `upstream_package_deprecated` | the default version is deprecated, or every version is |
| `upstream_source` | `deps.dev` or `ingested` |
| `upstream_status` | `ok`, `not_found`, `no_default`, `unsupported` (purl type not covered, or a private registry), `disabled` or `invalid` |
| `upstream_order_approximate` | internal libraries only, copied from `latest_approximate` |
| `upstream_checked_at` | when this was computed (UTC) |

Nothing else from the response is kept. In particular we don't store the
version list: npm packages can have thousands of versions.

`depsdev_is_default` (from the certifier's GetVersion) and
`upstream_latest_version` can disagree for up to one TTL after a release.
The report uses only `upstream_*`. The certifier's GetVersion call stays: it is
the only source of licences, advisories and links.

### 4.5 The report

`/reports/dependency-freshness`, in HTML, JSON and Excel. In the latest
scopes, consumers are always internal projects. The lookup is limited to what
internal releases use (§4.3), so a view over external consumers would be
mostly `unknown`. No API v1 route
wraps it today, and none is added. A CLI command is a later, separate change.

**Parameters:**

| Parameter | Values | Default | Notes |
|---|---|---|---|
| `scope` | `latest`, `latest_minor`, `all` | `latest` | `all` is today's view, with the group fix (below) |
| `consumer_type` | `any`, `application` | `any` | latest scopes only. `any`: every consuming project's latest release, applications and libraries alike. `application`: only projects labelled `Application`, a label set from the SBOM root's `type` (so some applications are typed `library`, and some libraries are typed `application`) |
| `internal_only` | `true`, `false` | `false` | `scope=all` only, with today's meaning: both ends internal. It is not used by the latest scopes, so its default and meaning don't change |
| `library` | glob | — | filter, applied before paging |
| `status` | `on_latest`, `behind`, `ahead`, `deprecated`, `unknown` | — | filter, applied before paging |
| `gap` | `major`, `minor`, `patch` | — | filter, applied before paging |

An invalid value returns a 400 with a fixed message. The parameter names are
the decision here; the exact names can change in review.

**Rows (latest scopes):** one per (consuming release, direct dependency
library), with duplicates removed. Each row shows:
- the consumer's group, name, version and purl;
- the library's group, name and the version used;
- `upstream_latest_version`, the status, `upstream_gap`,
  `upstream_releases_behind`, days behind (from `upstream_outdated_since`),
  `upstream_variant` and `upstream_deprecated`;
- `upstream_source` and `upstream_checked_at`;
- two flags:
  - `multiple_versions`: the consumer reaches more than one version of the
    library;
  - `direct_approximate`: the consumer's SBOMs carried no dependency graph
    (below).

**Status**, in this order of precedence:

1. `unknown`: no data, a status other than `ok`, `upstream_relation` of
   `not_listed` or `unknown`, or data older than 3 × TTL. The reason is shown.
2. `deprecated`: `upstream_package_deprecated`. Being on the latest release of
   a deprecated package is not current.
3. `on_latest`: `upstream_relation = equal`. **Only equality makes a row
   `on_latest`. A count of 0 never does**, and a missing value is never
   reported as `on_latest`.
4. `ahead`: `upstream_relation = ahead`.
5. `behind`: `upstream_relation = behind`.

For a `not_listed` row, the upstream latest version is **not shown**. A
private package whose name was squatted publicly at `99.0.0` must not appear
as an upgrade target (§6).

**Duplicates and several versions.** `create_dependency` matches the child by
`(name, project_name, project_group)`, so one SBOM edge can reach several
nodes split by purl. Edges also pile up across re-ingests: CycloneDX defaults
a missing version to `"UNKNOWN"`, so all unversioned releases share one node.
Edges carry no SBOM provenance. So:
- rows are deduplicated on (consumer group, name, version; library group,
  name, version);
- a consumer that reaches two versions of one library gets both rows, both
  flagged `multiple_versions`;
- the summary counts that (consumer, library) pair once, at its **lowest**
  version.

**"Direct" is approximate for some SBOMs.**
- **CycloneDX:** every component that the `dependencies` section does not
  mention is attached to the root ("Handle unlinked libraries" in
  `cyclonedx/processor.py`). That happens whether the section is missing or
  only partial, so transitive dependencies can look direct.
- **SPDX:** every document has a `DESCRIBES` relationship, and `CONTAINS`
  counts as a dependency, so a flat, syft-style document makes everything
  direct.
- **SBOM records:** every component is linked to every `SBOMRecord` it appears
  in, so "the consumer's records" also includes records where the consumer
  was only a dependency.

So ingest stores on each `SBOMRecord`:
- `root_purl` (and the root's version key);
- `unlinked_count`: components attached to the root only because nothing
  else mentioned them;
- `has_dependency_graph`: true only when `unlinked_count` is 0 and the root
  has its own dependency entry. For SPDX, the root must have `DEPENDS_ON`
  relationships, which `DESCRIBES` and `CONTAINS` do not count as.

A row is `direct_approximate` when **any** record whose root is the consumer
version lacks `has_dependency_graph`, because edges are never removed.
Records ingested before this change have no value and count as approximate.
Both ingest paths set these fields: the worker (`ingest_tasks.py`) and the
synchronous API path (`routes/ingest.py`).

**Summary.** Per library, it counts how many consuming releases are on latest,
a patch, minor or major behind, ahead, deprecated, or unknown. A library is
identified by `upstream_key` for external libraries, and by `(project_group,
project_name)` for internal ones. The summary is computed in Cypher, never in
Python, and is never unbounded:
- **HTML:** a second paged table on the same page, with its own page
  parameter (`summary_page`), ordered by most consumers behind.
- **JSON:** a `summary` array, paged like `data`, plus a `totals` object from
  one aggregate.
- **Excel:** a second sheet, streamed in pages. The existing `stats_builder`
  gives only a key/value sheet, so this needs a sheet-iterator hook (below).

**Order and paging.** Rows are ordered furthest behind first (status rank,
gap rank, releases behind, days behind), with consumer and library node ids
as the final keys.
- HTML uses the existing offset paging (`render_paged_report`) over the
  anchored, sorted query.
- Exports: `render_paged_report` streams exports through the offset
  `fetch_page` / `iterate_pages` in 1,000-row chunks. This change adds an
  optional export-iterator hook to it, used here to stream keyset pages of
  5,000 on (consumer id, library id), and a second hook for the summary
  sheet. That order is stable and unique but not furthest-behind, and the
  export says so.
- The `not_listed` rule (no upstream version shown) applies in HTML, JSON and
  Excel alike.
- The performance budget (§8) decides whether offset paging is fast enough at
  scale. If it isn't, HTML moves to a cursor.

**Query.** One fixed, parameterised text:
1. Anchor on the internal label (and `Application` for
   `consumer_type=application`), then filter by `is_latest` /
   `is_latest_minor`. `is_latest` is true for most external nodes, so it is a
   poor anchor; §8 checks which plan FalkorDB picks.
2. One `-[:DEPENDENCY_VERSION]->` hop.
3. Read the dependency's stored fields.

No path enumeration, and no deps.dev calls at request time.

**`scope=all`** keeps today's rows and columns, grouped by `(project_group,
project_name)`. With the group fix, two `utils` libraries in different groups
no longer merge, so their counts change. Libraries whose names are unique keep
the same numbers. Its two reads become paged.

**Contract.** The latest scopes return a new shape, with `report_type:
"dependency-freshness-v2"` and schema `/schemas/dependency-freshness-v2`.
`scope=all` keeps `dependency-freshness` and its schema, plus a
`project_group` field.

## 5. Failure modes

| Failure | Behaviour |
|---|---|
| deps.dev down or slow | Per-request `httpx.Timeout(connect=5, read=15, write=5, pool=5)`; the shared client's 30 s default is not used. After five consecutive transient failures the run stops. Stored fields stay; rows older than 3 × TTL show `unknown` with their check time |
| deps.dev returns a huge or compressed response | Read with `client.stream()` and `iter_bytes()`, which counts decoded bytes, capped at 10 MB (this also bounds a gzip bomb). Past the cap: `invalid` |
| Redirect, 429, 5xx | Transient: nothing written, retried next run. Redirects are not followed (httpx default) |
| Response for another package | `packageKey.system` and every `versionKey.system`/`name` must match the request after the system's normalisation. Otherwise `invalid` |
| No `isDefault` version | `no_default`, shown as `unknown`. Latest is never inferred |
| Version doesn't parse | `upstream_relation = unknown` unless it is string-equal to the default. Shown as `unknown` |
| Run interrupted | Packages already written keep their new values. Each package is one write, so none is half-updated. The lock is released by compare-and-delete, or expires after 300 s |
| Slow-drip response | The per-request deadline inside `iter_bytes()` ends it; the hard `time_limit` (290 s) ends the task before the lock (300 s) expires |
| Lookup disabled, or `ENRICHMENT_SOURCES` changed | Checked inside the task on every run; a disabled run exits at once and writes nothing |
| Two beats at once, or a redelivered message | The second run finds the lock held and exits |
| Result cap reached on a read | `ResultCapReached`: the run stops and logs; nothing is written for that page |

## 6. Security

- **Disclosure to a third party (new threat-model item, STRIPED I).** The task
  sends external package names to Google (deps.dev). The only thing that keeps
  private package names out is the `INTERNAL` label, which depends on
  `INTERNAL_PREFIXES` and is incomplete. The controls:
  - it runs only where deps.dev is already enabled (§2 item 4), checked in
    the task itself;
  - a key is never sent if any node with that key or project carries the
    internal label (§4.1), or matches an internal prefix rule from
    `INTERNAL_PREFIXES` or the admin overlay; the worker reads the overlay
    on each run and sends nothing external when it cannot (added during
    implementation, threat model L7);
  - rules match every canonical spelling of a purl, and a key that the purl
    of any internal-labelled node maps to is never sent, however that node is
    spelled or grouped; the `depsdev` certifier applies the same checks
    (review finding H1, §4.1);
  - the response is bounded before parsing: only `gzip` or `identity`
    content coding, inflated by the worker at most the 10 MiB cap at a time
    (httpx's own decoder inflates a whole raw chunk first), and at most
    2 MiB characters of version strings in total (review finding L4);
  - purls with a `repository_url` qualifier (a private registry) are never
    sent and are marked `unsupported`;
  - only names are sent, never versions (the certifier, when enabled, already
    sends both);
  - only packages that the latest (or latest-minor) release of an internal
    project uses directly are sent (`latest_internal_direct_count`, §4.3), not
    every external package that has a dependant.

  Residual: a private package that is not labelled internal and has no
  `repository_url` is still sent. Accepting that is a maintainer decision
  (§11).
- **Dependency confusion via the report.** A private name squatted publicly
  could make the report suggest "upgrade to 99.0.0". When our version is not
  listed upstream, the task **stores no upstream version on the node**: only
  `upstream_status`, `upstream_relation = not_listed` and the check time. The
  row is `unknown`. Hiding the value in the report alone would not be enough,
  because the project-details lookup and the graph visualisations
  (`FalkorDBService` `properties: node.properties`) return every property of
  a node. Residual: a squatter who also publishes our exact version number
  makes the row look listed. The report labels the column "deps.dev reports"
  and shows nothing as an action or a link.
- **Data trust (threat model T8).** deps.dev's answer is shown, never used to
  allow or block anything. The tests:
  - the task never emits a Finding and never calls `compute_trust_score.delay`;
  - a static test checks that `certifiers/trust_score.py`, `_propagate` and
    the API's trust-check and policy paths never reference `upstream_`;
  - an integration test changes the `upstream_*` fields on a fixture and
    checks that the gate result and scores don't change.
- **Input validation**, before anything is written:
  - version strings: 1–256 characters (`MAX_VERSION_LENGTH`), with no control
    characters and no Unicode format characters (category Cf, e.g. U+202E);
  - `publishedAt`: ISO-8601, between 1990 and now + 1 day;
  - booleans: must be booleans;
  - `versions[]`: at most 50,000 entries;
  - any failure marks the package `invalid` and writes nothing else from the
    response.
- **Output encoding.** HTML goes through Jinja autoescaping. No URL from the
  response is stored or linked. Spreadsheet cells use the existing CWE-1236
  guard (`exports/excel.py`, `exports/streaming.py`). It forces a leading `=`
  to text, which is sufficient for xlsx: openpyxl treats only `=` strings as
  formulas and writes every other string as a typed text cell, which Excel
  does not evaluate. The `+`, `-`, `@` cases matter for CSV, and there is no
  CSV export. A test checks that a version string such as `=HYPERLINK(...)`
  from deps.dev is written as text.
- **Requests.** HTTPS to the fixed base URL `https://api.deps.dev/v3`. The
  path is built only from our own purl components (§4.2), and no response
  value goes into this task's URLs. (The certifier's `_fetch_project` does put
  a response value into a path, percent-encoded, on the fixed host. That is
  unchanged.)
- **Rate and cost (D3).** This task: 60/min, one process at a time (the
  lock). The certifier: 150/min per prefork child, so 150 × concurrency ×
  replicas. In the default chart the certifier is off, and this task is off
  unless enabled, so the default deployment makes no deps.dev calls. A
  Redis-shared limiter for all deps.dev traffic would need `+incr` and
  `+expire` in the worker ACL; it is recorded as a D3 follow-up, not part of
  this change.
- **Queue messages.** The task takes no arguments (no `force`, no package
  list), so a forged message on the enrichment queue can only trigger a run
  the lock and the TTL already bound.
- **Network policy.** deps.dev is reachable through the worker's internet
  egress rule (443 to public addresses). Since 2026-12-30 that rule also
  excludes link-local (cloud metadata), CGNAT, loopback and reserved ranges,
  with a CI check (threat model C9). This design needs no policy change.
- **Logging.** Package keys and HTTP status only, never the response body
  (rule 10).
- **Personal data.** None: package metadata only.

## 7. Tests (failing first)

1. **`upstream_key_for_purl` and `purl_to_depsdev_params`:**
   - qualifiers and subpath are stripped;
   - `%40scope` is decoded, then encoded once;
   - the type is lowercased;
   - Maven gives `group:artifact`, PyPI is PEP 503-normalised, Go module paths
     work;
   - `gem` is mapped;
   - versionless purls work;
   - empty, `.` and `..` names, `repository_url` purls and unsupported types
     give `None`.

   Also `_get_purl_prefix` with an `@` in a qualifier.
2. **`upstream_prerelease`, `upstream_compare` and normalisation**, per
   ecosystem, on recorded real version lists:
   - NuGet `1.0` = `1.0.0` = `1.0.0.0`, leading zeros, case-insensitive
     labels;
   - PyPI `1.0.0-rc1` = `1.0.0rc1`, epochs, `.postN`, local versions as
     `variant`;
   - Maven: an unknown qualifier above a release; `ea`, `preview` and `dev`
     are pre-releases;
   - Guava `33.3.1-android` against default `33.3.1-jre` is `equal` with
     `variant`;
   - Guava's `-jre` and `-android` are releases;
   - PEP 440 `rc`, `b` and `a` are pre-releases;
   - Maven qualifier order holds;
   - Go pseudo-versions sort correctly;
   - an unparseable version gives `None`.
3. **Field computation:**
   - a backport (`2.9.5`, published after `3.2.0`) is `behind` with a `major`
     gap;
   - a wholly deprecated package is `deprecated`;
   - Guava `20.0-jre` against default `33.3.1-jre` is `behind`, not
     `on_latest`;
   - `ahead` for any version above the default;
   - releases behind includes the latest;
   - `upstream_outdated_since` is the earliest newer non-pre-release date, so
     a later backport does not move it, and days behind is never negative;
   - `upstream_gap = prerelease` when the release tuples are equal;
   - no default gives `no_default`;
   - a squatted `not_listed` node stores no upstream version at all.
4. **GetPackage handling with recorded fixtures** (no network in unit tests):
   - a canonicalised name is accepted or rejected correctly;
   - a mismatched `versionKey` gives `invalid`;
   - 3xx, 429 and 5xx are transient;
   - an oversized and a gzip-bomb response give `invalid`;
   - the per-request timeouts are used.
5. **Task:**
   - a second run exits while the lock is held, and a run releases only its
     own lock (compare-and-delete);
   - a slow-drip response is cut at the run deadline, and the hard time limit
     is below the lock's expiry;
   - the task checks the enable rule itself (a forged message on a disabled
     deployment sends nothing), including an empty `ENRICHMENT_SOURCES`
     (effective set includes deps.dev) and one without `depsdev`;
   - only keys with `latest_internal_direct_count` or
     `latest_minor_internal_direct_count` above 0 are chosen; a missing count
     is not chosen;
   - a new node of an already-checked key is picked up on the next run;
   - a key with any internal-labelled node, or whose project has one, is not
     sent;
   - internal libraries are paged by project under their own bound;
   - a run stops at its batch, time and failure budgets;
   - one call per package, however many versions;
   - the TTL and the never-checked-first priority are honoured;
   - a 404 is cached;
   - nothing is sent when the lookup is disabled, or for internal or
     `repository_url` packages;
   - the task takes no arguments.

   Plus an ACL harness case: the `sbom-enrichment` user can `SET … NX EX` the
   lock key.
6. **Ingest**, on both the worker and the synchronous API path:
   `root_purl`, `unlinked_count` and `has_dependency_graph` for CycloneDX
   with a full, a partial and no `dependencies` section, and for SPDX with
   `DEPENDS_ON` and with only `DESCRIBES` / `CONTAINS`.
7. **Report:**
   - the default lists the latest release of every internal project
     (applications and libraries) and its direct dependencies, and no older
     release;
   - `consumer_type=application` keeps only `Application`-labelled consumers;
   - duplicate rows are removed;
   - `multiple_versions` is set and the summary counts the lowest version;
   - `direct_approximate` is set;
   - `unknown` is never shown as on latest, and only equality is
     `on_latest`;
   - filters apply before paging;
   - the summary is paged in HTML, JSON and Excel and agrees with the rows;
   - the export iterator streams every row in keyset pages;
   - exports carry every row;
   - `scope=all` keeps `internal_only`'s meaning and default and separates
     same-named libraries in different groups;
   - the v2 schema validates.
8. **Security:** the three T8 tests (§6); no response value reaches a URL;
   nothing from the body is logged; a deps.dev version string beginning with
   `=` is written to xlsx as text.
9. **Real FalkorDB (v4.24.1) integration:** the report and summary on a
   generated graph; the benchmark (§8).

## 8. Performance

**Budget:**
- report page under 100 ms and summary page under 200 ms on the benchmark
  graph of `version-scope-filtering.md` §8 (12,000 versions, 33,200 edges);
- on a scaled graph (100,000 versions, 500,000 edges), check that the query
  stays anchored, and measure offset paging at the last page.

If offset paging is over budget at scale, HTML moves to a cursor before
release.

Also measure which anchor FalkorDB picks for the report query (the internal
label or the `is_latest` index) and pin the faster one in the query text.

**Task cost per run:**
- one aggregate read of at most `UPSTREAM_LATEST_BATCH` keys. It is a group-by
  scan over external nodes, not an index lookup, so measure it on both
  graphs; if it is over 1 s at 100,000 versions, keep a per-key
  `upstream_due_at` on a key node instead;
- one `UNWIND` write per package;
- at most 5,000 key backfills.

Record the numbers in the docstrings and add loose upper-bound tests (root
`AGENTS.md`, "Performance").

## 9. Limitations (documented in the report and README)

- **Internal libraries:** releases behind counts only ingested versions. An
  internal library that is also published upstream, where the newest release
  was never ingested, can show `on_latest` wrongly. Querying deps.dev for
  internal names would conflict with §6, so it isn't done.
- **"Application"** (only with `consumer_type=application`) comes from the SBOM
  root's `type`, so some applications are typed `library` and some libraries
  are typed `application`. The default view counts every internal project and
  does not depend on the label. A root marker on the SBOM record would fix
  the label; it is a follow-up, shared with the other reports that use it.
- **"Direct"** is approximate where the SBOM had no dependency graph (flagged
  per row).
- **Upstream data** is up to one TTL old, and `unknown` after 3 × TTL.
- **Go major versions** are separate modules (`example.com/m/v2`), so a
  consumer on v1 of a module whose v2 exists shows `on_latest` for v1.
- **Renames and relocations** (Maven relocations, renamed npm packages) are
  invisible: the old name keeps its own latest.
- **"Default"** is what each registry says is installed when no version is
  named. deps.dev describes it as system-specific, commonly the greatest
  version, so `ahead` and `behind` follow the registry's own tag (for example
  npm `latest`), not necessarily the greatest version number.
- **The lock** can be held or deleted by a compromised ingest worker (§4.3
  residual), which delays refreshes but cannot change data.

## 10. Documentation and threat model when this lands

- **Threat model:**
  - a new STRIPED-I item: package-name disclosure to deps.dev, with its
    controls and residual;
  - T8: the upstream data is informational only, and the dependency-confusion
    residual;
  - D3: the task's own rate, and the certifier's real ceiling;
  - D12: no `force`, and the lock;
  - the data-flow and external-service tables (`07d-6i`) gain GetPackage;
  - a coverage note under API10:2023 (unsafe consumption of APIs);
  - the personal data schema: no change (no personal data).
- **Docs:**
  - `api_docs.html` and the API `README.md`: the new default view, the
    parameters, columns, statuses, v2 schema and limitations;
  - the enrichment `README.md` and `AGENTS.md`: the task, its settings, the
    lock;
  - `SPECIFICATION.md`: the data flow, `upstream_key` and its index,
    `SBOMRecord.has_dependency_graph`;
  - `GETTING_STARTED.md` and Helm `values.yaml`: `UPSTREAM_LATEST_ENABLED`,
    `UPSTREAM_LATEST_INTERVAL`, `UPSTREAM_LATEST_TTL`, `UPSTREAM_LATEST_BATCH`,
    `UPSTREAM_LATEST_RUN_SECONDS`, `UPSTREAM_LATEST_RATE` on the enrichment
    worker and beat.
- **Release notes:**
  - the default view of `/reports/dependency-freshness` changes, and the old
    view is `scope=all`;
  - `scope=all` now separates same-named libraries in different groups.

## 11. Maintainer decisions (Brett Crawley, 2026-12-30)

1. **Disclosure: accepted.** When deps.dev is enabled (`depsdev` in the
   effective certifier set, or `UPSTREAM_LATEST_ENABLED=true`; §2 item 4), the
   task sends the names of external packages that an internal project's
   latest release uses directly. The residual in §6 is accepted: a private
   package that is not labelled internal, shares no project with an internal
   node, and has no `repository_url` qualifier is still sent. Otherwise the
   lookup is off. The second review recommended an explicit opt-in only; the
   maintainer's rule is kept, because wherever it enables the lookup the
   certifier already sends deps.dev the same packages with their versions.
2. **Comparators: our own**, per ecosystem, with no new dependency. The second
   review recommended `packaging` for PEP 440. It is only a dev dependency
   today, so using it at run time would need approval (rule 16). The design
   implements the PEP 440 subset it needs and tests it on the spec's
   examples.
3. **Consumers: every internal project's latest release** by default,
   including internal libraries, because their dependencies are ours to
   upgrade too. `consumer_type=application` is a filter.

## 12. Review 1 (2026-12-30): how each finding was handled

| Finding | Where |
|---|---|
| B1 "0 behind" taken as on latest | §4.4 `upstream_relation`; only equality is `on_latest`; deprecated versions counted; `ahead` for any version above the default |
| B2 our ordering and pre-release rule wrong for upstream lists | §4.4 per-ecosystem rules; no inferred latest; `None` → `unknown`; §11 item 2 |
| B3 redelivery and concurrent runs | §4.3 lock, bounded runs, 10-minute beat, `soft_time_limit` |
| B4 no package identity | §4.1 `upstream_key`, index, backfill, compared version string |
| SF1 bucket and rate claims | §4.3, §6 D3 restated; Redis limiter a follow-up |
| SF2 disclosure to Google | §2 item 4, §6 new item, §11 item 1 |
| SF3 fetch only what the report shows | §4.3 direct-flag filter |
| SF4 D12 cited wrongly; forcing | §4.3 no `force`; §6 queue messages |
| SF5 `DEPENDS_ON` | §4.5 `DEPENDENCY_VERSION` |
| SF6 duplicates and several versions | §4.5 deduplication, `multiple_versions`, lowest version |
| SF7 "direct" not always direct | §4.5 `has_dependency_graph`, `direct_approximate`; §9 |
| SF8 `Application` anchor | §4.5 `consumer_type` (default `any`, so the label is not needed); §9; §11 item 3 |
| SF9 contract changes | §4.5 parameters (`internal_only` unchanged), v2 schema, no API route, CLI later |
| SF10 unbounded summary | §4.5 paged summary and a totals row |
| SF11 keyset vs offset paging | §4.5 HTML offset, exports keyset; §8 measure at scale |
| SF12 negative days behind | §4.4 days since the first newer release, never negative |
| SF13 internal libraries | §4.3 computed in the task; §9 limitations |
| SF14 vacuous T8 test | §6 three tests |
| SF15 response handling | §5 timeouts, streaming cap, transient codes, key checks |
| Nits: purl defects | §4.2 |
| Nit: Cf characters, 256 limit | §6 input validation |
| Nit: CSV injection guard | Not applied: the xlsx guard on `=` is sufficient, and there is no CSV export (§6) |
| Nit: network policy | Fixed in the chart, with a CI check (threat model C9); §6 |
| Nit: §7.5 contradiction | §4.5 `scope=all` paragraph |
| Nit: unverified §3 quotes | §3 trimmed to what the page states |
| Nit: squatted name | §4.5 hidden upstream version; §6 dependency confusion |
| §10 answers | TTL 24 h with 3 × TTL to unknown (§4.5); default used even if pre-release (§4.4); deprecated as a status (§4.5); GetVersion kept (§4.4) |

## 13. Review 2 (2026-12-30): how each finding was handled

| Finding | Where |
|---|---|
| B1 fetch filter admitted every external package with a dependant | §4.3 `latest_internal_direct_count`, missing means not eligible; `consumers=all` removed (§4.5); §6 and §11 item 1 restated |
| B2 enable rule ambiguous and fails open | §2 item 4: effective set, checked in the task; malformed `ENRICHMENT_SOURCES` fixed in code with tests (`parse_enrichment_sources`), so it stops start-up; explicit opt-in recommended but the maintainer's rule kept (§11 item 1) |
| SF1 `EVAL` is granted; ingest user shares the lock key | §4.3 compare-and-delete release; residual recorded (D12, E4); lock in the broker DB |
| SF2 lock not actually safe | §4.3 deadline inside `iter_bytes()`, hard `time_limit` 290 s, beat `expires`; §5 |
| SF3 `_get_purl_prefix` described wrongly | §4.2; fixed in code with tests, and the same fault in `evaluate_patch_plan` |
| SF4 `has_dependency_graph` under-specified | §4.5 `root_purl`, `unlinked_count`, SPDX `DEPENDS_ON` only, root records only, any-record rule, both ingest paths |
| SF5 comparator cases | §4.1 normalisation (NuGet, PyPI); §4.4 flavours and `variant`, Maven unknown qualifiers above release, `ea`/`preview`/`dev`, `upstream_gap = prerelease` |
| SF6 new nodes wait a TTL | §4.3 any node unchecked selects the key; versions folded into the aggregate |
| SF7 internal libraries unspecified | §4.3 paged by project under their own bound; §4.1 backfill excludes the internal label and never sends a key that has an internal node |
| SF8 export paging and summary rendering | §4.5 export-iterator and summary-sheet hooks; summary in HTML, JSON, Excel; `not_listed` in every format |
| SF9 days behind | §4.4 `upstream_outdated_since` (earliest newer non-pre-release), days computed at request time |
| SF10 missing limitations | §9 Go majors, renames, registry default, lock |
| Nit: key canonicalisation | §4.1 |
| Nit: §8 index claim and anchor | §4.5 query anchor; §8 measure both |
| Nit: summary identity for internal libraries | §4.5 summary |
| Nit: §1 any edge type, count recomputes | §1 table |
| Nit: hidden value still on the node | §6: not stored at all for `not_listed` |
| §11 answer 3 (keep `application` default) | Not applied: the maintainer chose every internal project's latest release, because internal libraries are consumers whose dependencies we upgrade (§11 item 3) |

## 14. Independent review (2026-12-30): how each finding was handled

| Finding | Where |
|---|---|
| H1 internal names reach deps.dev (canonical spellings, supplier groups, twins) | §4.1 added note, §6: canonical rule matching in the model, internal key set in the task and the backfill, the same guard in the `depsdev` certifier |
| L1 `UPSTREAM_LATEST_TTL` unbounded, and differs from the API for 0 / negative | `Settings.from_env`: the API's rule (empty or not an integer gives 86,400; an integer is clamped to 1 .. 31,536,000 s) |
| L2 `UPSTREAM_LATEST_INTERVAL` parsed with `int()` at import | `celery_app.upstream_latest_interval`: not a positive integer gives 600, with a warning |
| L4 inflation before the size check; costly long version lists | `client._read_body` inflates gzip itself with a bounded `max_length`, refuses other codings, asks for gzip only; `MAX_VERSION_CHARS` = 2 MiB |

## 15. Precomputed rows (revision 4, 2026-12-30)

**Decision (maintainer, Brett Crawley, 2026-12-30):** store a precomputed
result for the latest-scope report so that it is fast on large graphs.

### 15.1 Problem

Every request runs the §4.5 aggregate over every consumer edge. On the scaled
graph of §8 (100,000 versions, 500,000 edges, 124,979 rows) a page takes about
0.5 s, the summary page 1.2 s, the totals 1 s and each 5,000-row export page
1 s, and the HTML page needs all three. At 12,000 versions a page is about
40 ms. The cost is the aggregate, not the offset (§8), so a cursor does not
help.

### 15.2 What is stored

All of it on the graph, written by the enrichment worker
(`sbom_graph_model.freshness_rows`; task `refresh_freshness_rows`).

| Node | One per | Carries |
|---|---|---|
| `FreshnessRow` | distinct (consumer id, library id) row of any of the four variants | `gen`; `cid`, `lid`; the consumer's group, name, version, purl; the library's group, name, version, purl and `lib_key`; copies of the library's `upstream_*` fields (status, relation, checked-at, latest and its date, gap, releases behind, outdated since, variant, deprecated, package deprecated, source, order approximate, key); `multiple_versions`, `direct_approximate`; `status_w` and `reason_w` (the status as of the build); `pos_<variant>` (its position in each variant's report order) |
| `FreshnessSummary` | (variant, library) | `gen`, `pos` (summary order), `lib_key`, the representative's group, name, shown latest, source, internal flag, and the ten summary counts |
| `GraphMeta {key: 'freshness_rows'}` | graph | `slot`, `generation`, `computed_at`, `flipped_at`, `internal_label`, `rows`, `totals_<variant>` (the twelve totals), `fresh_min` / `stale_max` (§15.3), `next_generation`, `build_seconds` |

The **four variants** are `latest` / `latest_minor` × any consumer /
`Application` only (`L`, `LA`, `M`, `MA`). They are not just filters over one
row set: the live query groups consumer nodes by (group, name, version)
*after* the scope and `Application` filters, so a release split over two nodes
(one `Application`, one not, or with different flags) has a different
representative id and a different dependency set per variant. The writer
therefore computes the representative consumer and library ids per variant in
one pass (`c1`/`l1` … `c8`/`l8` in `build_query`), and a row carries the label
of every variant that produces it (`FreshnessRow<slot><variant>`, e.g.
`FreshnessRowAL`).

Booleans are stored only when true, and absent values stay absent, so a row
holds about 20 properties.

**Indexes: none.** Every read scans one variant label of one slot, which is a
label-matrix scan of exactly the rows it needs; a position page filters that
scan (18 ms over 124,979 rows). An index on `pos_*` would cost memory in both
slots for a few milliseconds. FalkorDB v4.24.1 also returns wrong results for
range scans of string indexes (§15.10), which rules out keyset paging on an
indexed string.

**Memory** (measured, `GRAPH.MEMORY USAGE`): about 565 bytes of attributes per
row plus label matrices. The scaled graph has 124,979 `latest` rows but
499,930 rows in all, because every version there is the latest of its minor
line, so `latest_minor` covers every edge. One slot took about 300 MB and the
graph grew from about 130 MB to 812 MB with both slots full. A graph with
`latest_minor` rows about twice the `latest` rows needs about 200 MB per
slot. Both slots are kept (§15.4), so plan for twice that; the chart's
FalkorDB `maxmemory` is 14 GB.

### 15.3 What is still computed at request time

`stale` (data older than 3 × `UPSTREAM_LATEST_TTL`) depends on the request
clock and the API's TTL, and with it the status, the `status` and `gap`
filters, the order, the pairs' lowest version, the summary and the totals.
`days_behind` depends on the clock only.

- Rows store `upstream_checked_at`. The reader recomputes `unknown_reason`
  and `status` from the stored fields with **the same Cypher fragments as the
  live query** (`reason_case`, `status_case`, the rank keys and
  `pairs_cypher` live in `sbom_graph_model.freshness_rows`, and the live query
  now uses them too).
- `days_behind` is computed in Python from `upstream_outdated_since`, as before.
- The stored order, summary and totals are a shortcut, used only when the
  request has no `status`, `gap` or `library` filter **and** no row's
  staleness has changed since the build. The writer records, among rows whose
  staleness depends on the clock (status `ok` with a check time), the oldest
  check time of a row that was fresh (`fresh_min`) and the newest string check
  time of a row that was stale (`stale_max`). The marker query returns
  `consistent = fresh_min >= stale_before AND NOT stale_max >= stale_before`
  for the request's own cut-off, so a different API TTL or a later clock is
  handled exactly.
- Otherwise the reader aggregates the variant's stored rows with the
  request's filters and clock (no edge expansion, no deduplication): 156 ms
  for a filtered page and 358 ms for filtered totals at the scaled size.

### 15.4 Generations: readers never see a half-written table

Revised after the second review (review 2, M1 and M2): the first version
checked the row count in a query of its own before the flip, which left a
gap a second run could delete into, and it assumed the API's 300 s timeout
bounds every request, which it does not for a streaming export.

- Two slots, `A` and `B`, each with its own labels (`FreshnessSlotA`,
  `FreshnessRowA<variant>`, `FreshnessSummaryA<variant>`). A run first
  allocates a new `generation` (above both `next_generation` and the current
  `generation`, unique per run), then clears the slot that is not current,
  writes rows, positions, summaries and totals into it, and then **flips** the
  marker in one write (`slot`, `generation`, `computed_at`, totals).
- **What the writer guarantees**, for any interleaving of runs (including two
  runs after the lock expired or was deleted, D12):
  1. The current slot is never deleted from: the delete query re-reads the
     marker in the same query.
  2. A run deletes only nodes of generations below its own, so a run never
     deletes rows of a newer run that writes the same slot.
  3. The flip happens only if, **in the same query**, the slot holds every
     row and every summary node the run wrote (`flip_query`); otherwise the
     run returns `rows_lost`. FalkorDB runs one write query at a time per
     graph, so no delete can fall between that check and the `SET`.
  4. The flip only moves to a higher generation; otherwise `superseded`.
  5. A run that hits its budget stops before the flip; the current slot keeps
     serving, and a later run clears the partial one.
  Together: a generation that becomes current was complete when it became
  current, and the current generation is never deleted from.
- **What readers rely on beyond that:** a reader reads the marker once per
  request (`PrecomputedFreshnessReader` is created per request), and every
  query of the request names that slot's labels and filters `gen = $gen`. A
  request that began before a flip keeps reading the previous generation,
  which is no longer current, so guarantee 1 does not cover it. It is kept by
  the **grace period**: the previous slot is not cleared until 330 s after the
  flip (`GRACE_SECONDS`); a run that starts sooner returns `grace`. That
  bounds ordinary page requests, which finish well inside the API's 300 s
  timeout. It does **not** bound a streaming export: the chart runs gunicorn
  with gthread workers (`gunicorn.conf.py`), whose timeout is a heartbeat of
  the worker process, not a limit on a request. An export that outlives the
  grace period plus one interval (two flips) loses its slot. The reader
  detects this at the end of the stream: when a page comes back short, it
  counts the generation's nodes and compares the count with the totals the
  flip recorded; if they differ it raises `FreshnessRowsChanged`, so the JSON
  stream ends with its error object (SEC-007, never a document that looks
  complete) and an Excel export becomes a 500. A slow exporter retries and
  reads the new generation.
- Two runs at once (the D12 residual) can also shorten the grace period: the
  grace check is made at the start of a run from the marker it read, so a run
  that started just before another's flip may clear the previous slot sooner.
  Readers are still never served a partial generation as complete: a page
  request in flight may then see fewer rows (the case M2 covers for exports),
  and the next request reads the new generation.
- The marker is graph data. The reader accepts only `A` or `B` as slot (it
  names labels in query text), a generation in 1 .. 2^53, totals that are
  lists of non-negative integers (otherwise it recomputes them from the
  rows), and a slot that holds at least one node of the generation;
  otherwise it runs the live query (`not_built`, `empty`).

Tests: `tests/test_dependency_freshness_precomputed.py::TestGenerationSwap`
(a reader created before a flip keeps its generation; readers in a second
thread during a rebuild see the old or the new snapshot only; grace; the
current slot is never deleted; a delete of one row or one summary between
the last write and the flip aborts it, and the review's race serves no
partial generation; a run never deletes a newer run's rows; a slow export
across two rebuilds raises, for rows, the stored summary and the recomputed
summary; budget abort; the next run clears the previous generation), and the
unit tests in `tests/test_dependency_freshness_precomputed_unit.py` and
`sbom-graph-model/tests/test_freshness_rows.py`.

### 15.5 Who writes it, when, and how stale it can be

- **The enrichment worker**, which already has graph write, in a new task
  `refresh_freshness_rows`, scheduled by beat every
  `FRESHNESS_ROWS_INTERVAL` (600 s) with `expires` equal to the interval. It
  is not in the ingest worker's allow-list, takes no arguments and makes no
  outbound calls.
- **Lock:** `SET enrichment:freshness_rows:lock <run-id> NX EX 900`,
  compare-and-delete release, `soft_time_limit=840`, `time_limit=870`. The
  `sbom-enrichment` key pattern already covers the key (no ACL change; ACL
  harness case added); residual D12 as for the upstream lock (§15.8).
- **Budget:** `FRESHNESS_ROWS_RUN_SECONDS` (600, at most 780); writes in
  batches of `FRESHNESS_ROWS_BATCH` (100) consumer project names, so a
  (group, name, version) consumer group is never split.
- **Staleness:** a graph change (an ingest, a version-flag or consumer-flag
  refresh, an upstream refresh) appears after the next run: at most one
  interval plus one run (about 11 minutes at the defaults on the scaled
  graph). Upstream *staleness* is always current (§15.3). The report shows
  `computed_at` (the time the build started reading) on the HTML page, in
  the stats and Excel summary sheet ("Rows computed at") and in JSON
  (`precomputed`: `source`, `computed_at`, `generation`, `live_reason`).
- **Not done:** rebuilding after each ingest (one full rebuild per SBOM) or
  chaining from `refresh_upstream_latest` (it would need an edit inside that
  task, which is being changed separately); see §15.11.

### 15.6 Parity with the live query

The precomputed path must return what the live query returns. Kept by
construction where possible, and tested on the same graph:

- one Cypher text for the status precedence, the rank keys, the library key
  and the pair aggregation (§15.3); a unit test checks both paths contain it;
- the consumer side as in `_core`: internal label, scope flags with a missing
  flag counting as in scope, `Application` for `consumer_type=application`,
  grouping on (group, name, version) per variant, the consumer's own project
  excluded, consumers without a project name, with an empty one, or with one
  that is not a string kept (review 2, L4: the last two were dropped);
- the dependency side as in `_core`: one `DEPENDENCY_VERSION` hop,
  deduplicated on (group, name, version, purl type) so npm and PyPI `foo@1.0.0`
  stay two rows (review L3), lowest node id as representative;
- `multiple_versions` and `direct_approximate` from the representative nodes,
  as in the live projection;
- the summary's display fields (group, name, shown latest, source, internal)
  from the stored row of the representative library, carried through the
  aggregation as a list that starts with the library id and the consumer id
  (`STORED_DISPLAY`), never from the node with that id: ids are reused after
  a delete such as `merge_duplicate_versions` (review 2, L3). (library id,
  consumer id) is unique, so when rows of one library differ (the node
  changed during a build) the lowest consumer id's row is shown, whatever the
  read order (review 3); each display field is wrapped in a list (`[]` for
  null, read with `head()`) because of §15.10 defect 4;
- the library glob over the stored library name (all nodes of a deduplicated
  group share it, so filtering before or after deduplication is the same);
- the not-listed rule (§15.8);
- exports: keyset on (consumer id, library id), the same cursor as the live
  export (the review-M2 anchor is not needed: no expansion happens).

`tests/test_dependency_freshness_precomputed.py::TestParity` builds the
integration fixture plus an ecosystem split, a consumer release split over an
`Application` and a `Library` node (different representative per variant),
a consumer without a name, consumers named `''` and `42`, and a row that
turns stale two hours after the build. For every variant × status × gap and every variant × glob (116
combinations) it compares rows (one page and 3-row pages), count, totals,
summary (one page and 2-row pages), the export iterator and the summary
export with the live reader; and again at a later clock and with a 30-day
TTL. All identical.

### 15.7 Performance

Scaled graph (100,000 versions, 500,000 edges, 124,979 `latest` rows),
FalkorDB v4.24.1 in Docker with `TIMEOUT_DEFAULT 30000`, `TIMEOUT_MAX 120000`,
Apple-silicon laptop, medians of 5, page size 100. First run on 2026-12-30;
"after review 2" is the run after the review-2 fixes, same graph builder.

| Read | Live | Precomputed | After review 2 |
|---|---|---|---|
| First page | 434–501 ms | 25 ms | 26 ms |
| Last page (offset 124,900) | about 670 ms (§8) | 18 ms | 19 ms |
| Count | about 480 ms (§8) | 0.4 ms (stored totals) | 0.8 ms |
| Summary page | 1,064–1,211 ms | 6 ms | 6 ms |
| Totals | 849–953 ms | 0.5 ms | 0.9 ms |
| Export page (5,000 rows) | about 1,000 ms (§8) | 375 ms | 385 ms |
| `status=behind` page / totals | — | 156 / 358 ms | 151 / 321 ms |
| `status=behind` summary page | — | 454 ms (display by node id) | 567 ms (display carried, L3) |
| `status=behind` summary export page (5,000) | — | 601 ms | 720 ms |
| End-of-export size check (M2) | — | — | 11 ms, once per export |
| `latest_minor` page (499,930 rows) | — | 84 ms | 86 ms |

Each precomputed number includes the marker read and, after review 2, the
check that the slot holds the generation (together under 1 ms). Carrying the
summary's display fields through the aggregation (L3) costs about 25 % on the
recomputed summary paths; the stored-order summary is unchanged. On the
12,000-version graph: page 7 ms (live 37), summary 4 ms (live 55), totals
0.8 ms (live 48), filtered page 17 ms, filtered summary 27 ms, export page
222 ms (live 328).

**Rebuild:** 40–45 s for 499,930 rows on the scaled graph. Measured per query
kind after review 2 (two runs): 52 build batches, 27 s in all, at most 0.6 s
each; positions 2.4 s (`latest` 0.2 s, `latest_minor` 0.9 s and 1.1 s for
its 499,930 rows); summaries 6.5 s (at most 2.6 s for one variant); totals
3.4 s (at most 1.5 s); the flip with its counts 0.25 s. 1.6 s for 33,174
rows on the 12,000-version graph. Reads during a scaled rebuild: median
0.6 ms, p99 50 ms, max 198 ms. Loose upper bounds are in
`tests/test_dependency_freshness_precomputed.py` (`test_precomputed_benchmark`,
`test_precomputed_scaled_benchmark` with `SBOM_GRAPH_TEST_FRESHNESS_SCALED=1`).

**Ceiling.** The positions, summary and totals queries each read a whole
variant in one query, so they must finish inside `TIMEOUT_MAX` (120 s in the
chart; `TIMEOUT_DEFAULT` 30 s applies when no timeout is passed). The slowest
is the summary build, 2.6 s for 499,930 rows; scaling linearly, a variant of
about 5 million rows reaches 30 s, and the positions query (1.1 s per 500,000
rows, one `collect` of the variant) about 13 million. Past that a run fails
with a timeout and stops before the flip; the current generation keeps
serving until `FRESHNESS_PRECOMPUTED_MAX_AGE`, then the report runs live.
Memory binds sooner: at about 600 bytes per row and two slots, 5 million rows
a variant is several GB.

**Operating cost: persistence.** Each run deletes and creates about a million
nodes at the scaled size (the previous slot's rows and the new ones), in
about 60 write queries. FalkorDB counts each write query as one change, so
with the chart's `--save "900 1 300 100 60 10000"` the `300 100` and `900 1`
rules start an RDB `BGSAVE` about every run or two at the default 600 s
interval, besides the saves ingest would cause anyway. Each `BGSAVE` forks
the server and copies on write every page the run changes while it saves:
measured `rdb_last_cow_size` 830 MB for a save that overlapped a scaled
rebuild, with the graph at 819 MB (`GRAPH.MEMORY USAGE`). Plan memory headroom
for that (the pod needs about the graph's size again during such a save), or
lengthen `FRESHNESS_ROWS_INTERVAL`.

**Interval and maximum age.** The chart refuses an
`enrichment.freshnessRows.interval` at or above
`sbomGraphApi.freshnessPrecomputedMaxAge` (unless the rows are turned off):
with such values every report would run live between rebuilds.

### 15.8 Security and threat model

- The rows and summaries hold only values already on the graph's nodes,
  readable by the same users through the same report. No personal data.
- **Not-listed rule in stored data:** no upstream version (or its date) is
  stored on a row unless the version is listed and the lookup succeeded, and a
  summary shows one only from a listed `ok` node. The report's own checks
  (`map_row`, `shown_latest`, `json_row`) still apply. Test:
  `TestStoredData::test_not_listed_stores_no_upstream_version`.
- **No outbound calls:** the task and module import no HTTP client (test), so
  nothing, internal names included, goes to deps.dev.
- **Rule 9:** query texts are built from constants (labels from two fixed
  tables, the internal label checked as an identifier in both services); every
  value is a parameter. The marker's `slot` comes from the graph, so the
  reader accepts only `A` or `B` (test with an injection-shaped value).
- **T8:** informational only, unchanged: no Finding, no trust score, no gate
  reads the rows (test on the task's code).
- **D-series:** a rebuild is bounded write load (§15.7); the result cap is
  respected (name pages of 5,000, and every write query returns one row).
  **D12 residual:** the `sbom-ingest` user shares the `enrichment*` key
  pattern, so it can hold the new lock (rebuilds stop: the report serves the
  last generation with its `computed_at`, then the live query after
  `FRESHNESS_PRECOMPUTED_MAX_AGE`) or delete it (two runs overlap). With two
  runs at once, what §15.4 guarantees still holds: no generation becomes
  current unless it was complete in the flip query, and the current
  generation is never deleted from. What it does not guarantee is the full
  grace period for a request reading the previous generation: such a request
  can see fewer rows, and an export in that state fails rather than ending
  early. Note that the ingest worker also has graph write access, so the lock
  is not what stands between a compromised ingest worker and these rows.
  Recorded in D12; separating the ingest user's key patterns is the e4-s2
  follow-up.
- **Fallback:** the live query runs when there is no generation, the marker
  cannot be read, it was built for another internal label, its `slot` is not
  `A`/`B` or its generation is out of range, its slot holds no node of its
  generation (`empty`), it is older than `FRESHNESS_PRECOMPUTED_MAX_AGE`
  (default 6 h), or that setting is 0. The page says which ("Rows computed live for this
  request: …"), and JSON gives `live_reason`.

### 15.9 Configuration

| Setting | Where | Default |
|---|---|---|
| `FRESHNESS_ROWS_ENABLED` | enrichment worker and beat (`enrichment.freshnessRows.enabled`) | `true` |
| `FRESHNESS_ROWS_INTERVAL` | beat (`enrichment.freshnessRows.interval`) | 600 s (60 .. 86,400) |
| `FRESHNESS_ROWS_RUN_SECONDS` | worker (`enrichment.freshnessRows.runSeconds`) | 600 s (at most 780) |
| `FRESHNESS_ROWS_BATCH` | worker (`enrichment.freshnessRows.batch`) | 100 names (1 .. 5,000) |
| `FRESHNESS_PRECOMPUTED_MAX_AGE` | API (`sbomGraphApi.freshnessPrecomputedMaxAge`) | 21,600 s; 0 turns the precomputed rows off |

The build uses `UPSTREAM_LATEST_TTL` and `FALKORDB_INTERNAL_LABEL`, which the
chart already gives the worker and the API from the same values.

### 15.10 FalkorDB v4.24.1 defects found while building this

Corrected after the second review (L5, L6), and defect 3 added.

1. **An upper bound on an indexed string is not applied.** `MATCH (n:S)
   WHERE n.v >= 'app-0' AND n.v <= 'app-1087'` on an index of `S.v` also
   returned `'app-1999'`; the same with `<`, and with a single-sided `<=`.
   A single-sided `>` (or `>=`) is exact. The first prototype batched
   consumers by name ranges and wrote rows up to four times; batches now
   select names with `IN $names`, and the name pages use a single `>` on a
   projected value after `DISTINCT`. Tests:
   `TestFalkorDBRangeScans` (single-sided `>` exact; the upper-bound defect
   recorded as a non-strict `xfail`, so it shows when FalkorDB fixes it;
   consumer-name paging exact with the index). The reviewer searched the
   other keyset queries and found none that put an upper bound on an indexed
   string.
2. **A `WITH ... WHERE` filter on a variable of an `OPTIONAL MATCH` that is
   the query's first clause is dropped from the plan.** `OPTIONAL MATCH
   (m:GraphMeta …) WITH m WHERE m.slot <> $slot MATCH (n:Slot) DELETE n`
   deleted the current slot. The delete guard compares against a collected
   list (`WITH collect(…) AS current WHERE NOT $slot IN current`), with a
   test. After a leading `MATCH`, as in `flip_query`, the filter holds
   (tested by the flip tests of §15.4).
3. **Equality with the empty string through a string index finds nothing.**
   `MATCH (v:V) WHERE v.n = ''` and `v.n IN ['']` return no node once `V.n`
   is indexed (and the planner pushes `WITH v WHERE v.n IN $names` into the
   index too). The writer selected consumers named `''` with `IN $names`, so
   they had no rows (review 2, L4). The empty name now goes in the batch for
   names that are not non-empty strings, whose predicate (`NOT
   coalesce(c.project_name > '', false)`) is not index-backed. Other code
   that compares an indexed property with a parameter that may be `''` was
   not audited (§15.11).
4. **`min()` over lists that contain a null does not follow the earlier
   elements.** `min([[10,1,'a'],[10,2,null]])` returned `[10,2,null]`, and
   the result depended on the input order when two lists tied on the first
   element (review 3). The carried summary list therefore holds no null: its
   display fields are one-element lists, or `[]` for null. Test:
   `TestSummaryRepresentative` (two rows of one library id, differing in a
   nullable field, in both orders).

### 15.11 Decisions for the maintainer

1. **Keep both slots between runs (twice the memory) or delete the old slot
   after the grace period in the same run.** Recommendation: keep both. It
   costs memory (about 300 MB per slot on the scaled graph) but no run ever
   waits, and a reader on the previous generation is safe for a whole
   interval, not just 330 s.
2. **Precompute `latest_minor` as well as `latest`.** It is up to four times
   the rows where most versions head a minor line. Recommendation: yes (both
   are report scopes, and `latest_minor` live is slower still); turn it off
   later only if memory requires.
3. **Staleness bound: beat interval only, or also rebuild after each
   `refresh_upstream_latest` run.** Recommendation: interval only (600 s).
   Upstream staleness is evaluated at request time anyway, and chaining needs
   an edit inside `refresh_upstream_latest`.
4. **`FRESHNESS_PRECOMPUTED_MAX_AGE` (6 h): when the worker stops, serve old
   rows (with their date) or the slow but current live query.**
   Recommendation: 6 h, i.e. 36 missed runs before falling back.
5. **Accept the D12 residual for the new lock** (the same residual as the
   upstream lock), until the ingest user's key patterns are separated.
   Needs a named maintainer's approval in the PR (root `AGENTS.md`, "Who
   decides").
6. **Report FalkorDB's four defects (§15.10) upstream**, and decide whether
   to audit other comparisons on indexed string properties, in particular
   equality with a value that may be `''` (defect 3), which this change did
   not audit.
