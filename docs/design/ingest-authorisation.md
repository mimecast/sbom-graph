# Design: ingest authorisation and assertion provenance (T4, T7, T9, T11, S5)

**Status:** draft, **revision 5** (2026-12-30). It has had three independent
reviews ("not ready", "not ready (closer)", "ready with changes") and a final
check ("ready for implementation once three short text changes are made").
Not implemented. Appendices D, E, F and G list how each finding was handled,
and the probes behind each.
Every decision in §12 needs a named maintainer before implementation starts
(root `AGENTS.md`, "Who decides").

**Why a design first:** this change adds and changes endpoints, changes
authorisation, adds data stores (an application registry, service principals,
an ingest ledger), adds personal-data fields (`uploaded_by`), changes a queue
contract and a trust boundary (listener to API), and changes Helm secrets and
ACL users (root `AGENTS.md` rule 3). It needs a second independent review
before implementation and a threat-model update when it lands (§11).

**Builds on work in progress elsewhere (2026-12-30), not part of this design:**

- **L8:** `Version` is `MERGE`d on its identity properties only (`name`,
  `project_name`, `project_group`, `package_url`), labels are set afterwards,
  `Application` wins over `Library`, and `Persistence.merge_duplicate_versions()`
  (`persistence.py:504`) de-duplicates old graphs on request.
- **L7:** the configured internal label is applied at ingest.
- **L4:** `create_license` no longer resets `risk_category` (`persistence.py:1814-1870`).
- **Indexes:** `create_indexes()` (`persistence.py:2951`) gains
  `Version.package_url` and is called at API and worker start-up.

**S7 decisions that shape this design (maintainer, 2026-12-30):** every LDAP
API token is refused at upgrade and must be re-created; with LDAP and no
service bind a token's expiry is capped at its minting session
(`routes/auth.py:1732-1753`); tokens are capped at 365 days
(`utils/validation.py:64`) and can only be minted from an interactive session.
None of that suits an unattended listener, so §3.6 adds service principals.

**Line numbers** are from the working tree on 2026-12-30. Other agents are
editing `persistence.py`, `falkordb_service.py` and `routes/auth.py`, so lines
may move.

**Reading guide.** §1-§2 problem and requirements; §3 ownership; §4 how
assertions are stored and read; §5 provenance and messages; §6 VEX; §7
interfaces; §8 migration; §9 tests; §10 performance; §11 threat model; §12
decisions; §13 open questions. Appendix A is the full reader
table; B the test list; C the benchmark plan; D-F the three reviews; G the final check.

---

## 1. Problem

Anyone who can sign in can write facts about anyone else's software. These
were confirmed on a real FalkorDB v4.24.1 (reproductions in the session
scratchpad: `leads/test_graph_leads.py`, `test_api_leads.py`, `acl_repro.py`,
`test_api_jobstatus.py`; moved into the test suites by §9).

| ID | Severity | What happens | Where |
|---|---|---|---|
| **H-A** | High | Every user holds `ingest` (`BASE_SCOPES`, `utils/token_scopes.py:25`). Nothing ties the uploader to the application named in the SBOM. A fake `payments-portal@99.0.0` with no dependencies sets `is_latest=false` on the real 1.2.0, because flags group by `(project_group, project_name)` only (`version_flags.py:48-65`), and every default view (`version_scope=latest`, `utils/version_scope.py:60-81`) then shows the victim's application with no dependencies (lead L6b). | `routes/ingest.py:136-298` |
| **H-B** | High | Dependency edges are global. `create_dependency` (`persistence.py:1630-1715`) `MERGE`s one shared `DEPENDENCY_VERSION` edge, never removed and not tied to the SBOM that asserted it. Trust propagation reads every edge (`persistence.py:2286-2366`, `tasks.py:613-697`). App X's SBOM can claim library Z depends on abandoned packages and drop Z's and app Y's `effective_score` below the gate's default 5.0 (`api_v1.py:985-1044`), or pad a failing app above it (lead L5). Flags, centrality, freshness and about 25 report queries read the same edges (Appendix A). | `persistence.py:1630-1715` |
| **H-C** | High | One `Defect` node per CVE ID. `create_defect` (`persistence.py:1133`) sets `severity`, `cvss`, `cvss_string`, `cwes` `ON MATCH` from any SBOM's `ratings`. One upload made CVE-2021-44228 `low` / 0.1 everywhere (lead L3). | `persistence.py:1133` |
| **C1** (review) | Critical | **A purl is not bound to the project key.** CycloneDX takes `group` and `purl` from separate fields, unchecked (`cyclonedx/processor.py:178,186,219,227`). Trust scores, trust links, propagation adjacency, SBOM-record links and VEX links are all keyed by `package_url` (`create_trust_score` `MERGE {purl}` at `persistence.py:2128-2185`, `link_version_to_trust_score` `:2210`, `_PROPAGATION_EDGES_PAGE_QUERY` `:2286`, `link_version_to_sbom_record` `:2467`, `link_vex_to_version` `:1464`, `get_trust_score_for_purl` `falkordb_service.py:7051`). So a node with *your* coordinates and *my* purl speaks for me. Any ownership rule that checks only coordinates is bypassed. | several |
| **M** | Medium | Provenance is missing or forgeable. VEX is ordered by the document's own `timestamp`, as a string (`falkordb_service.py:3704-3731`), so `9999-01-01` or `zzz` wins (lead L6a). No uploader on `VexStatement` or `SBOMRecord`. VEX authors are not scoped to products (T7). `SBOMRecord` `MERGE`s on a producer-chosen `record_id` with `ON MATCH SET` (`persistence.py:2368-2465`). Queue messages are trusted as sent (T11). `sbom-ingest` and `sbom-enrichment` may `SET` any `celery-task-meta-*` key (`_falkordb-acl.tpl:158`), and `GET /ingest/jobs/<id>` returns the stored result verbatim (`routes/ingest.py:410`) to any signed-in user (S5, lead L10). | several |

Threat-model findings addressed: **T4**, **T7**, **T9**, **T11**, **S5**,
**E4** (further), **R3** in part, and the §3.5 schema rows for `Version`,
`Defect`, `SBOMRecord`, `VexStatement`, `TrustScore` and `DEPENDENCY_VERSION`.

## 2. Requirements

| # | Requirement | Fixes |
|---|---|---|
| R1 | Only a principal that owns an application (or an admin) can ingest an SBOM whose root is that application. | H-A, T4 |
| R2 | Only the owner's SBOM can change facts about the owner's project: its versions, flags, dependencies and trust score. A project is identified by its key **and** its purl namespace, which must agree. | H-A, H-B, C1, T9 |
| R3 | A consumer's SBOM can describe a library only in the consumer's own context. It cannot change the library's global facts, nor anyone else's. | H-B, C1, T9 |
| R4 | Shared vulnerability and licence nodes hold only authoritative values. An SBOM's ratings count only in the context of the SBOM that reported them, never globally, in either direction. | H-C |
| R5 | Every `SBOMRecord` and `VexStatement` records who uploaded it, how they authenticated, the application it was authorised for and the server's ingest time. | M, R2, R3 |
| R6 | The worker accepts only ingest messages the API authorised, exactly as authorised, at most once. | M, T11 |
| R7 | Only the submitter (or an admin) can read a job's status; the response holds only allow-listed, type-checked fields. | S5, L10 |
| R8 | VEX is ordered by server ingest time; future timestamps are refused; a VEX author writes only about products they own, unless they hold a global VEX role. | M, T7 |
| R9 | The listener is a service principal with its own allowed applications and a credential that does not depend on an interactive login. | T11, E4, S7 |
| R10 | Every phase is safe to ship on its own: no phase leaves readers and writers disagreeing. | review H2, M7 |
| R11 | Ingest and propagation stay inside loose, tested performance and storage bounds. | "Performance" gate |

**Non-goals.** Signed SBOMs and "is this SBOM true?" checks: an owner can
still lie about their own application (§11). Per-user read restrictions (I1).
Annotation scoping (E1), which can reuse the registry later.

**Who these guarantees hold against.** API-level principals (users, API
tokens, the listener's service principal) and broker-only principals. They do
**not** hold against a component with a graph-write credential: the API, the
ingest worker, the enrichment worker and the init job all have
`+graph.query` on the graph key (`_falkordb-acl.tpl:149,164-166`). Such a
component can set `owner_edge`, `application_id`, `uploaded_by` or
`Defect.severity` directly, and the message MAC (§5.3) does not help there.
§5.6 adds a reconciliation check against the API's own ledger, which detects
but does not prevent this (review M3).

## 3. Ownership

### 3.1 What is owned: a project key bound to a purl namespace

Version flags, "latest", consumers and freshness group versions by
`(project_group or "", project_name)` (`version_flags.py:48-65`). Trust
scores, VEX and SBOM-record links group by `package_url` (C1). An owned
project must therefore name **both**, and they must agree.

A registry **application** has:

- `application_id` (uuid4, server-generated), a name, and the legacy `app_id`
  / `public_app_id` values, so `Version.app_id` stays as it is today;
- one or more **owned projects**, each a project key
  `(project_group, project_name)` **plus** the canonical purl identity it uses,
  `(purl_type, purl_namespace, purl_name)` (for
  `pkg:maven/com.acme/payments-portal`: `("maven", "com.acme",
  "payments-portal")`). A multi-module product owns several. Each key and each
  purl identity belongs to at most one application (`UNIQUE`);
- an optional `sonatype_public_id`;
- owners (§3.2).

**Canonical purl identity (review 2, N6).** Revision 2 compared purl
*prefixes* with "starts with", which has no boundary: the owner of
`pkg:maven/com.acme/payments-portal` would also pass for
`payments-portal-admin`, and case or percent-encoding variants failed the
other way. Revision 3 never compares purl strings. A new
`sbom_graph_model.identity.purl_identity(purl) -> PurlIdentity | None` parses a
purl into `(type, namespace, name)`: type lower-cased; each segment
percent-decoded strictly; qualifiers (`?...`), subpath (`#...`) and version
removed; then the per-type case and name rules in the table below. What it
reuses from `sbom_graph_model/upstream_key.py`, and what it must not, is the
next paragraph. Ownership is **equality** of the parsed triple. Unparseable
purls have no identity.

| Type | Namespace | Name |
|---|---|---|
| `npm` | lower-case, `@` added if missing | lower-case |
| `pypi` | none (must be empty) | PEP 503 (lower-case, runs of `-_.` → `-`) |
| `nuget` | none | lower-case |
| `github`, `bitbucket` | lower-case (purl specification) | lower-case |
| `composer` | lower-case | lower-case |
| `maven`, `golang`, `docker`, `cargo`, `gem` and every other type | as written (case-sensitive) | as written |

The table is the per-type table of the test that §3.1 requires to ship before
phase 0 (review 3 final check, L2).

**What may be reused, and what may not (review 3, I1).** `_canonical_name`
builds deps.dev's *name*, not an identity. For a type that `upstream_key.py`
does not map it returns only the last segment (`_canonical_name(None, …)` →
`name`), so `pkg:github/acme/repo` and `pkg:github/evil/repo` would both give
`repo`, and `docker/library/nginx` would give `nginx`. It also does not
lower-case npm: `%40Acme/X` stays `@Acme/X`, although this section requires
lower-case.

So `purl_identity` reuses only:
- `_split`, for type, path, version and qualifiers;
- `_decode_segment`, for strict per-segment decoding (or `_decoded_path`,
  which applies it to every segment);

and builds the triple **per type** itself. The namespace is every segment
but the last, joined with `/`; the name is the last segment. On top of that
come the case and name rules of §3.1, and the npm `@` rule.

The functions added to `upstream_key.py` on 2026-12-30 are not identities
either, and must not be used for ownership:
- `identity_forms` returns several spellings, and for unmapped types adds
  only the last segment as a name.
- `matches_internal_rules` and `normalise_purl_prefix` are prefix matching for
  `INTERNAL_PREFIXES` rules. `normalise_purl_prefix` decodes the whole path
  once, so `%2F` becomes `/`, which `_decode_segment` refuses inside a
  segment.

They remain right for their own purpose (internal labelling). The table test
covers two namespaces with the same name for an unmapped type (`github`,
`docker`), and npm case.

**Purl consistency.** `purl_matches_key(identity, group, name)` compares the
identity with the coordinates under per-type rules: maven namespace = group;
npm namespace = scope (`@scope`, decoded); pypi has no namespace (group must
be empty); golang namespace and name together = module path. It is **strict
on an empty group** for namespaced types: `("", "x")` does not match
`pkg:maven/com.acme/x` (review 2, LOW). The rules for each type are a table,
with a table-driven test, and **ship before phase 0** (review 2, N7).

| Result | When | Effect |
|---|---|---|
| consistent | the type has rules and they hold | normal |
| **twin** | the type has rules and they fail; **or** the key or the purl identity is registered and the other half is not the same registered project | `purl_conflict = true`; flags `false` at write (§4.4); never owner-asserted; never linked by purl to `TrustScore`, `SBOMRecord` or `VexStatement`; shown with a warning |
| unchecked | the type has no rules yet (deb, rpm, apk, docker, cargo, ...) and neither half is registered | `purl_unchecked = true`, **kept with its purl links** as today, never owner-asserted unless both halves are registered to the same project; reports show it as unchecked |

Revision 2 made every unchecked type a twin (D18), which would silently strip
trust scores and VEX links from whole ecosystems in phase 0 (review 2, N7).
An unchecked purl can still speak for an *unregistered* package, which is
today's behaviour and the residual in §11; it can never speak for a
registered one.

**SPDX coordinates (review 2, N7).** `spdx/processor.py:248-258` sets `group`
from the free-text `supplier` (`"Organization: ..."`) and uses the purl only
when there is no supplier, so honest SPDX packages with a supplier would be
twins, and an SPDX root with a supplier could never be accepted. The processor
changes to derive `group` and `name` from the purl whenever a purl is present,
and to store the supplier as its own `supplier` property. Without a purl it
keeps today's rule. Migration: §8.2.

**The root.** The SBOM root (CycloneDX `metadata.component`, SPDX `DESCRIBES`,
`spdx/processor.py:203-224`) is derived by one shared function,
`sbom_graph_model.identity.sbom_root(doc)`, called by the API before enqueue
and by the worker after parsing. A root is refused (403 at the API, refused
message at the worker) unless its key is one of the application's owned
projects and its purl, if present, has exactly that project's registered
identity.

**Components.** For every non-root component the worker decides with the
**graph projection of the registry** (§3.3.1), not only with the uploader's
signed grant, because only the projection says what *other* applications own
(review 2, N2):

| Component | Treated as | Effect |
|---|---|---|
| key and purl identity both registered to **this** application (sub-module) | owned | owner edges, flags, scores (§4) |
| key or purl identity registered to **another** application | foreign | sighting only, `ON CREATE` properties only; flags `false` (§4.4) |
| one half registered to this application, the other half to another or unregistered | twin | as above; the SBOM is still accepted, the conflict is audited |
| unregistered, consistent or unchecked | external | sighting; global facts only from authoritative sources (§4.8) |
| purl inconsistent with key | twin | as above |

This closes the reviewer's three C1 scenarios: an owner of `(evil, x)` cannot
give a component libz's purl and have its edges move libz (twin, never
owner-asserted, never purl-linked); cannot give their root the victim's purl
(root refused); and cannot pass a VEX ownership check on a purl (§6.2 compares
parsed identities, and links only to consistent nodes).

### 3.2 Owners

An owner entry is `(owner_type, owner_name)`:

| `owner_type` | Matches | Resolved |
|---|---|---|
| `ldap_group` | full group DN in the user's `memberOf` | from the per-request cached directory entry (`routes/auth.py:673-700`), the read that already gives admin and VEX-author status |
| `local_group` | a local group (new, admin-managed) | from the user store, per request |
| `principal` | one named user account | exact username |
| `service` | one service principal (§3.6) | its identity `svc:<id>`, never resolved against LDAP or the user store |

Resolved per request, never from a token claim (as E3, T7). With LDAP and no
service bind, a browser session may use its login-time groups; API tokens
have none there, so they match only `principal` entries. The existing role
code compares group **CNs** (`ldap_service.py:577-605`), so two groups with
one CN in different OUs both match; ownership compares full DNs (D2). Local
mode has no groups today (`user_storage.py:110-146`); this design adds
`local_groups` and `local_group_members` (D2).

### 3.3 Where the registry lives: the API's SQLite store

| Option | For | Against |
|---|---|---|
| **A. API SQLite store** (same file as users and tokens) | Transactions and `UNIQUE` constraints, so two concurrent claims cannot both win. No graph-write credential can grant itself ownership. The API already resolves identity there. | Single pod (RR2). Workers and the listener cannot read it, so the API passes its decision on in a signed message (§5.3). |
| B. A graph node | Workers and reports read it directly. | No constraints in FalkorDB; four components hold graph-write credentials (§2, "Who these guarantees hold against"). |

**Recommendation: A** (D1). Tables (SQLAlchemy, created by `create_all`):

| Table | Columns | Constraints |
|---|---|---|
| `applications` | `id`, `name`, `legacy_app_id`, `legacy_public_app_id`, `sonatype_public_id`, `created_by`, `created_at`, `disabled_at`, `revision` | `sonatype_public_id` unique when set |
| `application_projects` | `application_id`, `project_group` (`""` for none), `project_name`, `purl_type`, `purl_namespace`, `purl_name` | `UNIQUE(project_group, project_name)`, `UNIQUE(purl_type, purl_namespace, purl_name)` |
| `application_owners` | `application_id`, `owner_type`, `owner_name` | unique triple |
| `local_groups`, `local_group_members` (D2) | | unique names |
| `service_principals`, `service_credentials` (§3.6) | | |
| `ingest_ledger` (§5.6) | `record_id` (PK), `job_id`, `application_id`, `uploaded_by`, `principal_type`, `token_jti`, `document_sha256`, `issued_at`, `kind` (`sbom` or `vex`) | kept as long as the graph keeps the record |
| `ingest_jobs` (§5.5) | `job_id` (PK), `submitted_by`, `record_id`, `created_at` | swept after 7 days |

Every registry write increments a **global** registry revision (one row in a
`registry_meta` table, incremented in the same transaction) and stamps it on
the changed application (`applications.revision`). The revision travels in the
signed grant (§5.3). `docs/falkordb-backup-and-restore.md` must now cover the
API's `/data` volume too.

#### 3.3.1 A read-only projection of the registry in the graph (review 2, N2)

Revision 2 left workers and the scheduled flag refresh (enrichment worker,
`tasks.py:930-947`) blind to the registry: they could not tell "owned by
another application", could not detect a registered key with no authorised
release (§4.4 rule 4 fell back to rule 5, so a forged `99.0.0` became latest
again), could not see a newer revision, and a worker's recompute with stale
signed ownership could overwrite the API's recompute after a registry change.

So the API writes a **projection** in the same request as every registry
change, after the SQLite transaction commits. SQLite stays the authority; the
projection is a copy that workers can read.

```text
(:RegisteredApplication {application_id, revision, disabled, deleted})
(:RegisteredProject {project_group, project_name, purl_type, purl_namespace,
                     purl_name, application_id, revision, deleted})
(:GraphMeta {key: 'registry', revision})
```

**Writes are per node and conditional (review 3, F4).** The API runs four
gunicorn workers (`gunicorn.conf.py:16`, `GUNICORN_WORKERS` default 4), and
the SQLite commit and the graph write are separate steps, so two registry
changes can reach the graph in either order. Revision 3 used a plain `MERGE`
and `DELETE`: a delayed revision-7 `MERGE` arriving after a revision-8 delete
brought the deleted node back (the reviewer probed this). Revision 4:

```cypher
UNWIND $nodes AS n
MERGE (r:RegisteredProject {project_group: n.group, project_name: n.name})
WITH r, n WHERE coalesce(r.revision, -1) < $rev
SET r += n.props, r.revision = $rev
```

- The same `WHERE coalesce(x.revision, -1) < $rev` guards every node, and the
  `RegisteredApplication` node too. A write carrying an older revision than
  the node changes nothing.
- **Removal is a tombstone, never `DELETE`:** `deleted = true` with the new
  revision. A late older write cannot bring it back, because it is guarded by
  the revision like any other write. Readers treat a tombstone as absent.
  Tombstones are kept; there are at most a few per removed project.
- Each write also stamps the application's `RegisteredApplication` node, so an
  application with **no projects left**, or a disabled one, is still visible
  (review 3, F5). Its `revision` is "the application's projection revision"
  used by §4.6 and §5.3.
- `GraphMeta.registry.revision` is set last, and only upward
  (`SET m.revision = CASE WHEN m.revision IS NULL OR m.revision < $rev THEN $rev ELSE m.revision END`).

**Epoch: repair and restore (final check, R1).** The revision guard also
blocks *corrective* writes. The reviewer probed two cases:
- a node tampered to `application_id = EVIL` at revision 8 is not repaired by
  a re-projection at revision 8;
- a node set to revision 10¹² ignores every legitimate later write.

The benign case is worse. Restoring an older SQLite `/data` backup beside a
newer graph backup makes every later registry change silently lose to the
graph's higher revisions, so step 0 uses stale ownership.

Revision 5 therefore guards on **(epoch, revision)**:
- `registry_meta` holds an `epoch` (uuid4) beside the revision. Every
  projected node and `GraphMeta.registry` carry both.
- A write applies when the node's epoch differs from `$epoch`, or when the
  epochs are equal and the node's revision is lower:
  `WHERE r.epoch IS NULL OR r.epoch <> $epoch OR coalesce(r.revision, -1) < $rev`.
- **A repair is a new epoch.** At API start-up, the API compares
  `GraphMeta.registry` and the highest node `(epoch, revision)` with SQLite.
  It starts a new epoch if any of these holds:
  - the graph's epoch is unknown to SQLite (a restore, or tampering);
  - the graph's revision for the current epoch is at or above SQLite's
    while their contents differ;
  - §5.6 found a mismatch.

  To start a new epoch, the API writes a new `epoch` in SQLite, then writes
  the full state under it: every live node, a tombstone for every projected
  node SQLite does not have, then `GraphMeta.registry`. Older-epoch writes
  still in flight then lose, because their epoch differs and the full state
  was written after them.
- The API reads the state it projects **and** `(epoch, revision)` in **one
  SQLite transaction**, so a projection is never a mix of two revisions.
- The restore runbook (`docs/falkordb-backup-and-restore.md`) says to restart
  the API after restoring either store. Start-up then re-projects under a
  new epoch.
- Step 0 (§5.3) compares the envelope's revision only within the same epoch.
  A grant from an older epoch is re-checked against the projection's
  contents (step 0 items 2-3); its revision is ignored.

**When a write fails**, the request answers 503 with a fixed message. The
SQLite change stays, and `registry_meta.projected_revision` stays behind.

- A 60 s timer in each gunicorn worker writes **only when there is something
  to fix**: either `projected_revision` is behind SQLite's revision, or §5.6
  recorded a mismatch. It then writes the full state at the current
  `(epoch, revision)`, or under a new epoch after a mismatch (above).
- The same check runs at start-up and before every registry request.
- Otherwise the timer reads one SQLite row and writes nothing, so four
  workers do not rewrite the projection every minute.
- The admin page shows "registry projection behind" until
  `projected_revision` catches up.

**Indexes:** `RegisteredProject(project_group, project_name)`,
`RegisteredProject(purl_name)` (the triple is compared after the index
narrows by name), and `RegisteredApplication(application_id)`.

**Readers:** the ingest worker (§3.1 component classification, §4.4, §4.6,
§5.3), the flag refresh and the owner-edge refresh. Nobody reads the
projection as authority for *granting* ingest: that stays in the API.

**Reconciliation:** §5.6 compares the projection with SQLite and re-projects
from SQLite. A graph-write principal can tamper with the projection, as with
every other graph fact (§2). The reconciliation repairs such an edit within
one pass and reports it.

### 3.4 First registration

| Option | Squatting risk |
|---|---|
| A. Admin pre-registration only | None; an admin step per application |
| B. Claim on first upload | **High**: anyone can claim a key before its team, and every key already in the graph is unregistered at upgrade. Rejected |
| C. A + delegated namespaces (an admin grants a group a `project_group` prefix and a purl namespace; members self-register under it) | Limited to the prefix |

**Recommendation: A now, C later** (D3). Keys and purl identities already in the
graph at upgrade are never claimable by upload.

### 3.5 Admin override and auth disabled

- An admin may ingest for any **registered** application; each such upload is
  audited (`ingest_admin_override`) and `uploaded_by` names the admin. An
  admin API token needs both `admin` and `ingest` scopes. An admin may not
  ingest for an unregistered key without registering it first (D15).
- **`AUTH_ENABLED=false`** (E5) is single-tenant development mode. There is no
  identity, so no ownership check. Each upload is recorded with
  `principal_type = "anonymous"` and `authorised = true`, and is treated as the
  owner of its own root's key and purl identity (as if that project were
  registered to it). `DESCRIBES` and owner edges are written normally;
  purl-consistency and twin rules still apply. Start-up logs a warning that
  ingest authorisation is off (review LOW).

### 3.6 The listener and service principals

The webhook carries no user identity, only Sonatype's IDs (`app.py:174-195`),
verified by HMAC over the body (S3).

**Path: the listener calls the API** (D5, unchanged from revision 1). It posts
the SBOM to `POST /ingest/cyclonedx` and VEX to `POST /ingest/vex`, naming the
application by `sonatype_public_id`. The API authorises it with the same
`authorise_ingest()` as everyone. The listener loses its broker credentials
and the `sbom-listener` ACL user is deleted (closes T11 and E4 for the
internet-facing pod). The rejected alternative, the listener signing its own
queue messages, needs the worker to know the registry, which it cannot read.

**Credential: a service principal, not a user's API token.** A user API token
does not work here: in LDAP mode it must belong to a directory entry and is
checked against it on each use (`routes/auth.py:236-256`); every LDAP token
ends at this upgrade (S7); with no service bind its expiry is capped at the
minting session; it can only be minted from an interactive login; and it
lasts at most 365 days. Any of these would stop webhooks.

| Property | Service principal |
|---|---|
| What it is | A row in `service_principals` (`id`, `name`, `created_by`, `created_at`, `disabled_at`). Exists in local and LDAP mode alike; not a user and cannot sign in |
| Identity (review 2, N9) | Everywhere a principal is named (owner entries, `ingest_jobs.submitted_by`, `uploaded_by`, audit `actor`) it is **`svc:<id>`**, never its display name, so it cannot collide with a user. It is never looked up in LDAP, the user store or the admin and VEX-author checks (`current_admin_status`, `routes/auth.py:413-431`, compares names). Local user creation and LDAP login refuse any username starting with `svc:` **case-insensitively** (`SVC:`, `Svc:`; compared after Unicode NFKC and `casefold()`; review 3, I8) (a fixed 400 or a failed login) |
| Rights | Scopes chosen at creation from `ingest`, `vex` and a new **`jobs`** scope (own jobs and `GET /api/v1/service/whoami` only); never `read`, which grants every `GET` (`token_scopes.py:required_scope`), nor `admin` or `annotate`. Ownership through `service` owner entries only |
| Credential | Admin-issued secret `sgsp_<id>_<random 32 bytes>`, shown once; stored as SHA-256 in `service_credentials` (`principal_id`, `hash`, `created_at`, `not_after`, `revoked_at`). Sent as `Authorization: Bearer ...`; recognised by its prefix before JWT parsing; compared with `hmac.compare_digest` |
| Lifetime | `not_after` chosen by the admin, at most 365 days. Not tied to any session, LDAP entry or S7 rule |
| Rotation | Up to two live credentials per principal. The admin issues a new one, updates the listener's Secret, rolls the listener, then revokes the old one |
| Expiry warning | 30 days before `not_after`: a warning in the API log once a day, a banner on the admin page, and the listener logs a warning at start-up and daily (it reads `not_after` from `GET /api/v1/service/whoami`) |
| Audit | Creation, credential issue, revocation and every ingest by the principal (`principal_type = "service"`) |
| Upgrade step | Before phase 2 (§8.3), an admin creates `sonatype-listener`, grants it the Sonatype applications, issues a credential and stores it in the Secret named by `listener.apiCredential.existingSecret`. The chart refuses to render phase-2 listener settings without that value |

Its blast radius is the applications an admin granted it. Who can create
applications in Sonatype is an organisational control, recorded as an
assumption.

**Responses to Sonatype** (fixes the revision-1 inconsistency between §7.3 and
Appendix B.2): API 202 → listener 202; API 403 → listener 403 `{"error": "Application
not authorised for ingest"}` and an audit-level log with the public ID and
request ID; API unreachable, 5xx or credential expired → listener 503
`{"error": "Ingest pipeline not available"}`. Whether Sonatype retries a failed
webhook was not checked (§13).

### 3.7 One decision function for every path

```python
@dataclass(frozen=True)
class IngestGrant:
    application_id: str
    registry_revision: int
    root_key: tuple[str, str]
    owned_projects: tuple[tuple[str, str, str], ...]   # (group, name, purl identity)
    principal: str
    principal_type: str            # session | api_token | service | anonymous
    token_jti: str | None
    admin_override: bool
    authorised: bool               # False only in audit mode for a would-deny

def authorise_ingest(sbom: dict, requested_application: str | None) -> IngestGrant:
    """Raise IngestForbidden (403, fixed message) unless the principal may ingest this root."""
```

Called by `upload_cyclonedx`, `upload_spdx` and `upload_sbom`, async and
`?sync=true`, before anything is enqueued or written.

## 4. Assertions belong to the SBOM that made them

### 4.1 Two kinds of dependency edge

Revision 1 turned `DEPENDENCY_VERSION` into one edge per record. The review
showed that explodes every variable-length reader (H2): with 40 parallel edges
per hop, `MATCH (a)-[:DEPENDENCY_VERSION*1..3]->(x)` returns 65,640 paths for
3 reachable nodes (re-measured on our own container, Appendix D). Revision 2 keeps
the existing edge as the single global fact and adds a separate type for the
per-record view:

| Edge | One per | Means | Properties |
|---|---|---|---|
| `DEPENDENCY_VERSION` (existing) | `(parent, child)`, as today | the global fact | `owner_edge` (bool, derived and maintained, §4.6); `legacy` on pre-upgrade and phase 0-2 edges; `global_edge` (bool, materialised, below) |
| `RECORD_DEPENDENCY` (new) | `(parent, child, record_id)` | what one SBOM asserted, used in that SBOM's own context | `record_id` |

Readers of the global fact filter `{global_edge: true}`. Readers of a record's
context traverse `RECORD_DEPENDENCY` with `{record_id: $record_id}`. Both are
**map filters inside the pattern**, which work in variable-length patterns on
v4.24.1 and cut the traversal while it runs (probed: 3 paths in 1.3-1.8 ms
instead of 65,640). No reader needs a join to `SBOMRecord`, and none uses
`EXISTS { }`, which does not parse on v4.24.1 (probed, H3).

**`global_edge` (review 3, I3).** The `count`-mode rule ("an edge counts while
it is legacy and has no owner verdict") is `coalesce(d.owner_edge, d.legacy =
true)`. That is an expression, and a map filter in a variable-length pattern
can only compare a property with a value. Filtering with `all(...)` after the
paths are enumerated would bring back the H2 blow-up. So the value is
**materialised** as a boolean, `global_edge`, and written together with
`owner_edge`:

| Event | `global_edge` |
|---|---|
| edge created before the cut-over (`legacy = true`, `owner_edge` unset) | `true` in `count` mode, `false` in `ignore` mode |
| §4.6 sets `owner_edge` | `= owner_edge`, in the same `SET` |
| switch from `count` to `ignore` (D12) | one batched pass: `global_edge = coalesce(owner_edge, false)` |
| every flag refresh while the mode is `ignore` | the same pass again. It is idempotent, so it catches an ingest that read `count` before the switch and created an edge with `global_edge = true` after it (final check, M1) |
| switch back from `ignore` to `count` | the reverse pass: `global_edge = coalesce(owner_edge, legacy = true)`, re-run by the refresh while the mode is `count` |

Readers filter `{global_edge: true}`. Propagation alone filters
`{owner_edge: true}` (§4.8), and §7.7 states the difference.

Coverage test (§9.1): every Cypher constant that names `DEPENDENCY_VERSION`
must carry `{global_edge: true}` or `{owner_edge: true}` (or be on an
allow-list with a reason, such as the migration); every `RECORD_DEPENDENCY` pattern must carry
`{record_id: ...}`; an unfiltered `RECORD_DEPENDENCY*` fails the test.

### 4.2 Other assertions

| Assertion | Global fact when | Else |
|---|---|---|
| `V -[:VERSION_DEFECT]-> D` | always shown (adding a finding is the fail-safe direction); gains `source` (`sbom`/`enrichment`) and `first_record_id` | — |
| SBOM `ratings` for D | **never**: kept on `(s:SBOMRecord)-[:REPORTED_RATING]->(d)` | shown only in the context of record `s` (§4.7) |
| `V -[:HAS_LICENSE]-> L` | always shown (licence views take the worst risk, `falkordb_service.py:4344`); gains `first_record_id` | — |
| `L.risk_category` | never from an SBOM (L4 fix in progress elsewhere) | — |
| `V` properties (`type`, `app_id`, `public_id`, `repo`, `scan_ids`) | V is owned by the record's application (root or sub-module) | `ON CREATE` only |
| `V` flags | §4.4 | — |

### 4.3 Graph model

```text
(:SBOMRecord {record_id, application_id, registry_revision, root_group, root_name,
              uploaded_by, principal_type, token_jti?, source, issued_at,
              ingested_at, document_sha256, authorised, complete, current,
              superseded_at?, superseded_by?, counts..., legacy?, adopted_by?})
(s:SBOMRecord)-[:DESCRIBES]->(root:Version)               # one per record
(s:SBOMRecord)-[:ASSERTS_OWNED]->(module:Version)         # owned non-root nodes
(p:Version)-[:DEPENDENCY_VERSION {owner_edge?, owner_edge_revision?, legacy?, global_edge}]->(c:Version)
(p:Version)-[:RECORD_DEPENDENCY {record_id}]->(c:Version)
(s:SBOMRecord)-[:REPORTED_RATING {severity, cvss, cvss_string, cwes}]->(d:Defect)
(:Version {..., purl_conflict?, purl_unchecked?, flags_reason?, supplier?})
(:VexRecord {record_id, application_id, uploaded_by, principal_type, token_jti?,
             issued_at, ingested_at, document_sha256, complete})          # §6.1
(:VexRecord)-[:ASSERTS]->(:VexStatement {..., statement_id = uuid5(record_id, i),
                                         issued_at, document_timestamp, legacy?})
(:RegisteredApplication {...}), (:RegisteredProject {...}), (:GraphMeta {key: 'registry' | 'schema' |
                     'migration_lock' | 'owner_edges_dirty', ...})        # §3.3.1, §8.1
(:TrustScore {..., propagation_stale?})                                   # §4.9
```

`current` is true on at most one complete, authorised record per root version
(§4.5). Indexes added to `create_indexes()`: relationship range indexes on
`RECORD_DEPENDENCY.record_id` (probed: used as `Edge By Index Scan`),
`SBOMRecord(record_id)` (exists), `SBOMRecord(current)`,
`VexRecord(record_id)`, `VexRecord(issued_at)`, and the §3.3.1 indexes.

### 4.4 Version flags for registered keys (review H1; review 2 N2, N4, N5)

Today a missing flag counts as latest (`coalesce(v.is_latest, true)`,
`utils/version_scope.py:60-81`; the centrality readers do the same), and
`WRITE_FLAGS_QUERY` writes by `(project_name, version, group)` to every
matching node (`version_flags.py:57-66`). So a forged node of a registered key
that the refresh never writes stays null and shows as latest, and a twin of
the real latest inherits `is_latest = true`.

New rules for **registered keys** (a key is registered when the projection,
§3.3.1, has a `RegisteredProject` for it). The worker and the flag refresh
both read the projection, so rule 4 works for them too (N2):

1. **Authorised versions** of a key are nodes that are `DESCRIBES` or
   `ASSERTS_OWNED` targets of a current authorised record of the key's
   registered application, and are not twins.
2. Flags are computed over authorised versions only and **written by node
   ID** (`UNWIND $rows AS r MATCH (v) WHERE id(v) = r.id SET ...`).
3. Every other node of the key gets `is_latest = false`, `is_latest_minor =
   false` and `flags_reason = "not_authorised"` **when it is created** (in the
   same `MERGE`, `ON CREATE SET`) and again at each refresh.
4. A registered key with no authorised version at all: every node gets
   `false` and `flags_reason = "no_authorised_release"`. Reports list such keys
   as "registered, no release ingested" rather than hiding them. Registration
   offers **adoption** to avoid that state (§8.2).
5. **Unregistered keys**, internal (`INTERNAL_PREFIXES`) or external, keep
   today's behaviour: every sighting counts and `latest_approximate = true`.
   Revision 2 applied rules 3-4 to unregistered internal keys as well; but an
   unregistered key can never have an authorised record, so every internal
   library that is never a record root would have vanished from latest views,
   centrality and freshness at phase 3 (review 2, N5). The freshness report's
   "latest ingested release" for an unregistered internal library is therefore
   still forgeable by any uploader: residual in §11, closed by registering the
   library.

**From which phase H-A is closed (review 2, N4).** Revision 2 shipped these
rules in phase 3, so even under enforcement an attacker's own authorised SBOM
listing `payments-portal@99.0.0` as a *component* still flipped the victim's
latest through `READ_VERSIONS_QUERY` (`version_flags.py:48-56`, every node of
the key). Revision 3 ships rules 1-4 **with enforcement in phase 2**, and in
phase 1 computes them in audit form (the refresh logs, per registered key,
which nodes rules 1-4 would demote, and changes nothing). **H-A is closed from
phase 2.** §8.3 says so.

Sub-modules: an owner's SBOM writes `ASSERTS_OWNED` to each component whose
key and purl identity the application owns (§3.1), so a library or module
that is never a record root still gets flags from its owner (review H1).

### 4.5 Writes on ingest, in order (review M1, H5)

All values are parameters; formatted text is limited to the hard-coded labels
the code already uses (rule 9).

1. **Refuse replays.** If an `SBOMRecord` with this `record_id` exists and is
   complete or superseded, stop and return its stored summary: no write. If it
   exists and is incomplete, this is a retry of the same signed message:
   continue (every later step is idempotent).
2. **Create the record**, `complete = false`, `current = false`:
   `MERGE (s:SBOMRecord {record_id: $record_id}) ON CREATE SET s.application_id
   = $application_id, ...`, no `ON MATCH SET`.
3. **Nodes.** Each `MERGE` returns `id(n)`. Owned nodes: `ON CREATE` and
   `ON MATCH`. Others: `ON CREATE` only. Twins get `purl_conflict`. Rule 3 of
   §4.4 sets flags on creation. `(s)-[:DESCRIBES]->(root)` and
   `(s)-[:ASSERTS_OWNED]->(module)` by node ID. `PRODUCED_BY_SBOM` by node ID,
   not by purl (today `link_version_to_sbom_record` links every node with the
   purl, `persistence.py:2467`; C1).
   **More than one match (review 3, I2).** An identity `MERGE` that matches
   two or more nodes (L8 duplicates not yet merged, or the SPDX coordinate
   migration, §8.2) is never written to on every match. Step 3 matches first
   (`MATCH … RETURN id(n) ORDER BY id(n)`). If there is more than one match,
   it uses the **lowest** id, logs `version_identity_duplicate` with the
   count and the key (never personal data), and counts it in the record's
   summary. Every later step uses that one id.
4. **Edges**, by node ID, batched with `UNWIND`:

   ```cypher
   UNWIND $edges AS e
   MATCH (p:Version) WHERE id(p) = e.parent
   MATCH (c:Version) WHERE id(c) = e.child
   MERGE (p)-[:RECORD_DEPENDENCY {record_id: $record_id}]->(c)
   MERGE (p)-[d:DEPENDENCY_VERSION]->(c)
   ON CREATE SET d.legacy = $before_cutover,
                 d.global_edge = $before_cutover AND $legacy_count_mode
   ```

   `owner_edge` is never set here: §4.6 sets it after the record is current.
   Until the phase-3 cut-over (`$before_cutover = true`) a new global edge is
   marked `legacy` and its `owner_edge` is left **unset**, not `false`, so the
   `count`-mode predicate (§8.2) counts it exactly like a pre-upgrade edge.
   Revision 2 set `owner_edge = false` here, which made every phase-0 to
   phase-2 edge invisible once readers switched (review 2, N5). Matching by node ID also removes today's
   `package_url STARTS WITH` matches (`persistence.py:1630-1715`), which scan
   every `Version` even with a `package_url` index (probed).
5. **Defects:** `MERGE (d:Defect {id: $id})` with no property `SET`;
   `MERGE (s)-[r:REPORTED_RATING]->(d) ON CREATE SET r.severity = $severity, ...`;
   `MERGE (v)-[x:VERSION_DEFECT]->(d) ON CREATE SET x.source = 'sbom', x.first_record_id = $record_id`.
6. **Complete:** `SET s.complete = true, s.counts... ` (the summary counts are
   stored, so job status can be answered after Celery's result expires, §5.5).
7. **Become current, supersede only earlier records.** For the root version,
   among complete authorised records, the current one is the greatest
   `(issued_at, record_id)`. In one query:

   ```cypher
   MATCH (new:SBOMRecord {record_id: $record_id})-[:DESCRIBES]->(root:Version)
   MATCH (other:SBOMRecord)-[:DESCRIBES]->(root)
   WHERE other.complete AND other.authorised AND other.superseded_at IS NULL
   WITH root, other ORDER BY coalesce(other.issued_at, '') DESC, other.record_id DESC
   WITH root, collect(other) AS rs
   WITH root, head(rs) AS winner, tail(rs) AS losers
   SET winner.current = true
   FOREACH (o IN losers | SET o.current = false, o.superseded_at = $now, o.superseded_by = winner.record_id)
   RETURN [o IN losers | o.record_id] AS gone
   ```

   `coalesce(…, '')` matters: on v4.24.1 a null sorts **first** under `DESC`,
   so a record without `issued_at` (a legacy one) would win over every real
   one forever. The reviewer probed this: adopted `legacy1` beat `r-new`,
   issued 2027-01-05 (review 3, F1). Adoption also sets `issued_at` (§8.2),
   so this is a second guard.
   Two concurrent uploads of one version therefore agree on the winner
   whatever order they finish in, and a replayed *older* message (refused at
   step 1 anyway) could never supersede a newer one. Then delete the losers'
   record edges with the index-friendly form, passing `gone` as a parameter
   (probed: `UNWIND $gone AS r MATCH ()-[e:RECORD_DEPENDENCY {record_id: r}]->() DELETE e`
   is an `Edge By Index Scan`; `WHERE e.record_id IN gone` on a collected
   variable is an `All Node Scan`), in batches of `PAGE_ROWS`.
8. **Owner edges** for the affected parents (§4.6), then **flags** (§4.4).

A crash between 6 and 7 leaves a complete record that is not yet current;
readers ignore it, and the next ingest of that version or the scheduled flag
refresh (which re-runs step 7 for any root with a complete record that is
newer than its current one) finishes the job. A crash between 2 and 6 leaves
an incomplete record that no reader uses and that a Celery retry completes.

### 4.6 Maintaining `owner_edge` (review M6; review 2 N1, N2)

`DEPENDENCY_VERSION.owner_edge` is true iff some **current**, authorised,
non-legacy record whose application owns **that parent** (key and purl
identity, per the projection, §3.3.1) has a matching `RECORD_DEPENDENCY`.

Revision 2's query passed one list of "owning records" for a whole batch of
parents. Ingest step 8 passes every parent in the record, including foreign
libraries, so an attacker's record `Ratt` that owns `(evil, x)` made
`libz -> abandoned` an owner edge as well. Probed on this design's container:
with `parents = [p1 (evil,x), p2 (libz)]` and `owning = ["Ratt"]`, the
revision-2 query set `libz -> abandoned` to `owner_edge = true` (review 2, N1).
Revision 3 passes **a list per parent**:

```cypher
UNWIND $rows AS row
MATCH (p:Version) WHERE id(p) = row.pid
OPTIONAL MATCH (o:SBOMRecord)-[:DESCRIBES|ASSERTS_OWNED]->(p)
WHERE o.current = true AND o.authorised = true AND o.application_id IN row.apps
WITH p, row, count(o) > 0 AS has_owner_record
MATCH (p)-[d:DEPENDENCY_VERSION]->(c:Version)
WHERE d.owner_edge_epoch IS NULL OR d.owner_edge_epoch <> row.epoch
   OR coalesce(d.owner_edge_revision, -1) <= row.revision
OPTIONAL MATCH (p)-[r:RECORD_DEPENDENCY]->(c)
OPTIONAL MATCH (s:SBOMRecord {record_id: r.record_id})
WHERE s.current = true AND s.authorised = true AND s.application_id IN row.apps
WITH d, row, has_owner_record, count(s) > 0 AS owned
SET d.owner_edge = CASE WHEN has_owner_record THEN owned ELSE null END,
    d.global_edge = CASE WHEN has_owner_record THEN owned
                         ELSE (d.legacy = true AND $legacy_count_mode) END,
    d.owner_edge_revision = row.revision, d.owner_edge_epoch = row.epoch
```

This is revision 5's form, changed for M2 and for R1's epoch. The
reviewer's re-probe covered revision 4's currency part (F3). The
`has_owner_record` branch and the `DESCRIBES|ASSERTS_OWNED` alternation were
**not probed**; `test_unadopt_restores_legacy_count` must fail first. A new
registry epoch (§3.3.1) also writes `owner_edges_dirty` for every key, so the
owner-edge refresh recomputes every edge under the new epoch.

- **No current owner record means no verdict (final check, M2).** When a
  parent has no current authorised record of an owning application (none
  yet, or after `unadopt`, a disable or a removal), §4.6 does not set
  `owner_edge = false` on its edges. That would hide legacy edges that
  counted before adoption. Instead it sets `owner_edge` to null and
  `global_edge` to its legacy-count value
  (`legacy = true AND $legacy_count_mode`). The query gets the flag
  `row.has_owner_record`, also decided inside the query, by matching a current
  authorised `SBOMRecord` of `row.apps` that `DESCRIBES` or `ASSERTS_OWNED`
  the parent.
- `row.apps` holds the application IDs that **own `row.pid`**: normally one,
  or none. The caller decides them from the projection, using that node's key
  and purl identity. A foreign parent gets an empty list and therefore
  `owner_edge = false`. Probed in review 2: per-row lists leave
  `libz -> abandoned` false and `(evil,x) -> dep` true.
- **Which records are current is decided inside the query (review 3, F3).**
  Revision 3 passed `row.records`, a list of current records read by the
  caller earlier. Two recomputes at the *same* registry revision, one with a
  stale list, therefore overwrote each other in both directions. The
  reviewer's probe: a run at revision 5 that still believed the superseded
  `Rz1` current set `good` to false and set an edge dropped in the correction
  to true.

  FalkorDB runs write queries one at a time per graph. Reading `s.current`
  in the same query that sets `owner_edge` is therefore atomic against step 7
  of another ingest. The reviewer probed this shape: `good` true, `dropped`
  false, `abandoned` false.
- `row.revision` is the projection's `GraphMeta.registry.revision` **read by
  the caller at the start of its run**, never the revision in a signed
  message. The `WHERE` makes the write monotonic: a recompute based on an
  older registry state cannot overwrite one based on a newer state. Probed: a
  later run with revision 4 left an edge written at revision 5 unchanged
  (review 2, N2).

When it runs:

| Trigger | Who | Scope |
|---|---|---|
| Ingest step 8 | worker | parents in this record and in the records it superseded, each with its own list |
| Registry change (key or purl identity moved or removed, application disabled; owner changes do not matter) | API, after writing the projection, in the same request, bounded to `PAGE_ROWS` parents; if more, it writes `GraphMeta {key: 'owner_edges_dirty'}` with the keys, and the owner-edge refresh (§8.1) finishes them | parents with those keys |
| Grant that no longer matches the registry | worker at step 0 (§5.3) | that record |

Between a registry change and the recompute, at most `PAGE_ROWS` parents are
stale only when the API's synchronous pass overflows; the dirty marker is
shown on the admin page until cleared.

### 4.7 Defect fields (review M7)

Revision 1's "max of reported ratings" let any uploader raise an unenriched
CVE to critical for everyone, and phase 0 would have left new CVEs with no
severity because readers were not changed with the writes. Revision 2:

| Field | Global value (library and estate views) | In a record's own context (its application's views) |
|---|---|---|
| `severity` | enrichment (OSV, OSS Index) only; else `null` with `severity_source = "unrated"`, sorted last and labelled "not yet rated" | the record's `REPORTED_RATING.severity`, labelled "reported by your SBOM", if enrichment has none |
| `cvss` (number) | enrichment only. Enrichment does not write it today (`tasks.py:367-380`), and readers use `COALESCE(d.cvss_score, d.cvss)` (`falkordb_service.py:3381, 3439, 3754`); enrichment gains a CVSS v3.x base-score calculation from the OSV vector it already stores (pure Python, no dependency; D16) | reported value |
| `cvss_string` | enrichment (`cvss_vector`) | reported value |
| `cwes` | enrichment where OSV provides CWE IDs; else `null` | reported value |
| `description` | enrichment summary | not taken from SBOMs |
| `aliases` | enrichment | not taken from SBOMs |

Readers change **in the same phase as the writes** (§8.3, phase 0): the
estate views read the enrichment fields; the application views take
`coalesce(d.<field>, r.<field>)` with `r` the `REPORTED_RATING` of that
application's current record. A false SBOM rating can therefore move only the
uploader's own view.

**Phases 0 and 1 (review 2, LOW).** Before phase 2 no record is authorised, so
none is current, and application views have no record context. In those
phases an unenriched CVE shows "not yet rated" in **every** view, including
the uploader's own. This is deliberate: treating unauthorised phase-0 records
as context would show an attacker's ratings in the victim's view, because
anyone can still upload the victim's root then. The release notes say so.

### 4.8 Who may assert a library's own dependencies (decision D4)

| Option | Global facts about library Z from | Weakness |
|---|---|---|
| **O1. Owner-only** | Z's owner's SBOM (owner edges) if Z is registered; external Z: none | external libraries lose transitive risk in their *global* score |
| O2. Quorum (k independent applications assert it) | as today, filtered | anyone owning k applications wins |
| O3. Authoritative upstream (deps.dev dependency graph) | deps.dev for external, owner for internal | new external data flow; needs its own design |
| O4. Per-context only | nothing global | a library-only gate call has no context |

**Recommendation: O1 now, O4 for application scores, O3 as its own design.**

- **Application roots:** `effective_score` and `min_path_score` of each
  current root are computed over its own record's `RECORD_DEPENDENCY` edges.
  Propagation is keyed **by node ID** internally; the result is written to the
  root's `TrustScore` by purl only if the root is not a twin (C1).
- **Registered libraries:** over owner edges.
- **External libraries:** `effective_score = direct_score`, with
  `propagation = "no_authoritative_edges"` in the gate response, until O3.
  Gate results for some external libraries change at upgrade (§7.7).
- Propagation adjacency (`_PROPAGATION_EDGES_PAGE_QUERY`, `persistence.py:2286`)
  becomes node-ID based and reads `{owner_edge: true}` only; twins are left
  out, so two nodes sharing a purl can no longer merge their edges in the
  purl-keyed adjacency.

Residual: an owner can pad or prune their own application's tree (T4, T9).

### 4.9 Storage and retention (review H4)

Revision 1 assumed supersede bounded storage. It does not: supersede only
covers the same root version, so every older release would keep a full copy
of its library edges, roughly applications × releases × edges (500 × 200 ×
4,000 = 400 million) in an in-memory database. Revision 2:

Two kinds of `RECORD_DEPENDENCY` edge are treated differently (review 2, N3):

| Kind | Example | Retention |
|---|---|---|
| **Owned-parent** edge: the parent is owned by the record's application (root or sub-module) | `payments-portal@1.0 -> lib`, `acme-lib@1.0 -> dep` in acme-lib's own SBOM | **kept** for every current record, whatever its version's flags. There is one per owned node per current record, so this grows like today's root edges, not with the library tree |
| **Foreign-parent** edge: the parent is someone else's or external | `jackson-databind -> jackson-core` in an application's SBOM | kept only for current records of root versions that are `is_latest` or `is_latest_minor`, or among the last `RECORD_EDGE_RETAIN_VERSIONS` (default 3, D17) versions of their key; deleted by the flag refresh otherwise (batched `UNWIND $ids`) |

Revision 2 pruned both kinds. Because `owner_edge` is backed by owned-parent
record edges, an internal library `Z@1.0` still used by old applications would
have lost its owner edges at the next recompute, fallen back to a direct-only
trust score, and lost the global edges for good at phase 4; and §5.6 would have
reported every pruned edge as a mismatch. Keeping owned-parent edges keeps
`owner_edge` backed for as long as its record is current, and §5.6 checks
exactly that set.

What pruning does remove: the record-context *library* tree of old releases.
`SBOMRecord`, `DESCRIBES`, `PRODUCED_BY_SBOM` and owned-parent edges stay, so
`version_scope=all` still lists old releases, their direct dependencies and
their components. Their record-context propagation can no longer be
recomputed, so the old root's `TrustScore` is frozen: it gets
`propagation_stale = true` and keeps its `scored_at`, and the trust gate
returns `stale: true` and `record_edges_pruned: true` for it (review 2, LOW)
rather than presenting an old score as current.

`DEPENDENCY_VERSION` stays one edge per pair, as today.

Estimate: foreign-parent edges ≈ 500 applications × about 5 retained versions
× 4,000 edges ≈ 10 million, plus owned-parent edges ≈ applications × releases
× direct dependencies (500 × 200 × 30 ≈ 3 million), plus today's edges. §10
benchmarks memory with a release history, and D17 sets the retention.

## 5. Provenance and message integrity

### 5.1 What is recorded

| Field | On | Source |
|---|---|---|
| `uploaded_by` (`svc:<id>` for a service), `principal_type`, `token_jti` | `SBOMRecord`, `VexRecord`, ledger | API's verified identity |
| `application_id`, `registry_revision`, `root_group`, `root_name` | `SBOMRecord`, ledger | grant |
| `issued_at` | `SBOMRecord`, `VexRecord`, ledger | API clock, at signing; inside the MAC |
| `ingested_at` | `SBOMRecord`, `VexRecord` | worker clock; ordering tie-break only |
| `source` | `SBOMRecord` | `api_upload` or `webhook`, derived from the principal (a service principal flagged as Sonatype), never from the body |
| `authorised` | `SBOMRecord` | false for audit-mode would-deny uploads (§8.3), stale grants (§4.6) and old-format messages (§8.1); true for adopted legacy records (§8.2) |

`uploaded_by` is personal data with a purpose (accountability for what the
gate trusts); it joins the personal data schema with the record's lifetime
as retention (D11).

### 5.2 `record_id` and job IDs

`record_id` (uuid4) and `job_id` (uuid4) are generated by the API. The API
passes `task_id=job_id` to `send_task` (`routes/ingest.py:93` today lets
Celery choose). VEX gets a real `record_id` too.

There is **no de-duplication by document hash** across jobs (revision 1 had
one; it returned another job's `record_id`, a false answer). An identical
re-upload creates a new record, which supersedes the old one in §4.5 step 7.

### 5.3 Authenticated ingest messages (review H5)

- **Task arguments:** `(envelope, mac, document)`. Nothing else: `project_url`
  and every other option now live in the envelope.
- **Envelope:** `{"v": 1, "task", "job_id", "record_id", "application_id",
  "registry_revision", "root": [group, name], "owned_projects": [[group, name,
  purl_type, purl_namespace, purl_name], ...], "legacy_app_id", "legacy_public_app_id", "project_url",
  "source", "uploaded_by", "principal_type", "token_jti", "authorised",
  "admin_override", "document_sha256", "issued_at"}`.
- **MAC:** HMAC-SHA256 over the canonical JSON of the envelope
  (`sort_keys=True, separators=(",", ":")`), key `INGEST_MESSAGE_KEY` (32
  random bytes, mounted file). The document is covered through
  `document_sha256`, which the worker recomputes. Standard library only.
- **Worker checks**, in `ingest_strategy` (`ingest_app.py`) before execution,
  using today's refuse-without-result path: MAC valid (`hmac.compare_digest`,
  current or previous key); `task` equals the task name; `job_id` equals the
  Celery task ID; `issued_at` within `INGEST_MESSAGE_MAX_AGE` (7 days). In the
  task, **step 0** (review 3, F5; replaces revision 3's revision-only check,
  which missed an application with no projected projects left and ignored
  `disabled`):
  1. If the envelope's `registry_revision` is higher than
     `GraphMeta.registry.revision`, the projection is behind: retry later.
  2. Otherwise the projection must hold a `RegisteredApplication` for the
     envelope's `application_id` that is neither `disabled` nor `deleted`.
  3. The envelope's root key, and **each** `owned_projects` entry, must be a
     live (not tombstoned) `RegisteredProject` of that application, with the
     same purl identity.
  4. If any check in 2 or 3 fails, the record is written with
     `authorised = false` and audited (`ingest_grant_stale`), with the
     application ID and the key. A revision that is merely lower is not a
     failure, because an owner change also bumps it.

  Then the document hash must match and the parsed root must equal `root`.
  Then §4.5 step 1 refuses any record
  that already exists complete or superseded. VEX messages use the same checks
  and their own record node (§6.1).
- **Replay:** a re-sent old envelope under its original task ID within 7 days
  reaches step 1 and is refused, because its record is complete. A modified
  `project_url` breaks the MAC. A re-sent message whose first run crashed
  completes the same record, which is the retry Celery would do anyway.
- **Never logged:** the key; the MAC only as "valid"/"invalid". New cases in
  each service's log-secret tests.

**Why HMAC and not only ACLs.** With the listener moved to the API, only
`sbom-api` produces on `ingest`; but the worker users can also `LPUSH ingest`
(kombu restores unacked messages to their queue) until §5.4 lands, and with an
external FalkorDB or `falkordb.acl.enabled=false` every component shares one
password. The MAC makes grants unforgeable by broker-only principals in all of
these. It does nothing against graph-write principals (§2). Ed25519 would stop
the ingest worker from signing, but adds `cryptography` to the enrichment image
for no gain (that worker already writes the graph). Recommendation: HMAC (D6).

### 5.4 Separate broker identities for ingest and enrichment (review M4)

| Setting (ingest app only) | Purpose |
|---|---|
| kombu transport options `unacked_key`, `unacked_index_key`, `unacked_mutex_key` = `ingest_unacked*` | own unacked state (options exist in kombu 5.7.0, `kombu/transport/redis.py` docstring; reviewer and this revision both checked) |
| result backend `global_keyprefix = "ingest:"` | own result keys (Celery 5.7.0 `backends/base.py:1205-1213`) |
| `worker_enable_remote_control = False`, `worker_send_task_events = False` | no pidbox or event traffic, so an enrichment worker cannot `revoke`, `shutdown` or `cancel_consumer` ingest workers |
| `control_exchange`, `event_exchange` renamed (`ingest-control`, `ingest-ev`) | defence in depth if remote control is ever re-enabled |

ACL rules then split (`_falkordb-acl.tpl:158`): `sbom-ingest` gets `~ingest*`,
`~ingest_unacked*`, `~ingest:celery-task-meta-*` and no pidbox or `celeryev`
patterns; `sbom-enrichment` keeps `enrichment`, `unacked*`, pidbox and events
and loses every `ingest` pattern; `sbom-api` gets `GET` on
`ingest:celery-task-meta-*` only. **Still unverified:** a live run of
`scripts/verify-falkordb-acl/run.sh` with an empty `ACL LOG` under these
rules; it gates the ACL change.

### 5.5 Job status bound to the submitter (S5, L10)

- At enqueue the API writes `ingest_jobs` (§3.3).
- `GET /ingest/jobs/<id>`: **404 `{"error": "Job not found"}`** unless the
  caller is the submitter (same username, or the same `svc:<id>` with any of its
  credentials) or an admin.
- The response is built from an allow-list, never passed through
  (`routes/ingest.py:410` today): `status` from a fixed set, integer counts,
  `record_id` equal to the stored one, `format` from a fixed set, `error`
  mapped from a fixed `error_code`. A mismatch returns the fixed failure body
  and logs the job ID.
- **After Celery's result expires** (`result_expires` 86,400 s): the API looks
  up the `SBOMRecord` by the stored `record_id` and answers from its stored
  counts (`SUCCESS`) or, if none exists after 24 hours, `{"state": "EXPIRED"}`.
  No job stays `PENDING` for ever.
- No result MAC (D7): with §5.4, only the ingest worker can write ingest
  results, and it already writes the graph.

### 5.6 Ledger reconciliation (review M3)

The API's `ingest_ledger` row is written in the same request that signs the
grant, outside the graph. A scheduled API-side check (daily, and on the admin
page on demand) compares each `SBOMRecord` and `VexStatement` with the ledger:
a record or statement without a ledger row, or with a different `uploaded_by`,
`application_id` or `document_sha256`, is reported as a provenance mismatch
(audit event and admin banner). It also checks:

- that every `owner_edge = true` edge is backed by an **owned-parent**
  `RECORD_DEPENDENCY` of a current authorised record whose application owns
  the parent. Owned-parent edges are never pruned (§4.9), so retention cannot
  cause false mismatches; foreign-parent record edges are not checked (review
  2, N3);
- that the registry projection (§3.3.1) equals the SQLite registry: every
  project, purl identity, application ID, disabled state and the revision.

For the projection, SQLite is the authority, so a difference is **repaired**.
The check starts a **new epoch** (§3.3.1) and writes the full state under it,
because a write at the current revision cannot pass the guard (final check,
R1). It then reports what it changed. For
provenance there is nothing to repair from, so a difference is only reported.
It detects a graph-write principal rewriting provenance after the fact, and
undoes a projection edit within one pass; it prevents neither.

## 6. VEX

### 6.1 Ordering and timestamps

- **A VEX record per upload (review 2, N8).** Revision 2 had no record node
  for VEX, and `vex.py:108` mints a new uuid4 `statement_id` on every run, so
  a re-sent Monday envelope saying `not_affected` was processed again within
  the 7-day window, got a newer `ingested_at`, and overrode Tuesday's
  `affected`. Revision 3 adds
  `(:VexRecord {record_id, application_id, uploaded_by, principal_type,
  token_jti, issued_at, ingested_at, document_sha256, complete})`, written
  `ON CREATE` only, with `(:VexRecord)-[:ASSERTS]->(:VexStatement)`, and a
  ledger row (`kind = "vex"`). The worker refuses a VEX message whose
  `record_id` already has a complete `VexRecord` (same rule as §4.5 step 1);
  an incomplete one is a retry and is completed. Statement IDs become
  deterministic (`uuid5(record_id, index)`), so a retry rewrites the same
  statements instead of adding copies.
- **Ordering by the signed time.** `_latest_vex_status` and every Cypher reader
  that picks "the latest statement" order by the record's **`issued_at`** (the
  API clock, inside the MAC), then `ingested_at`, then `statement_id`. A
  replay cannot get a newer `issued_at` without the key. The document's own
  value is kept as `document_timestamp` for display only. Every `issued_at` is
  written in one canonical form: RFC 3339, UTC, `Z`, millisecond precision.
  Values are compared as strings, so legacy and new values must be spelled
  alike (`test_issued_at_format_canonical`).
- **`issued_at` on each statement.** It is copied from the `VexRecord` onto
  each `VexStatement` with `ON CREATE SET` (review 3, I4). Readers then order
  statements without a join, as they do today.
- **Legacy statements (review 3, I4).** They have no `VexRecord`. If they all
  took `issued_at` = 1970, their order would fall to the random uuid4
  `statement_id`, which loses today's order. The migration instead sets each
  legacy statement's `issued_at` to its parsed `document_timestamp`, clamped
  to the migration time; an unparseable value becomes 1970. Legacy statements
  keep their order among themselves, and every new statement still outranks
  them, because any new `issued_at` is later than the migration.
- A document or statement `timestamp` that does not parse as RFC 3339, or is
  more than 5 minutes in the future, is refused at the API: `400 {"error":
  "VEX timestamp is invalid or in the future", "statement": <index>}`. The
  worker repeats the check and returns `VEX_VALIDATION_ERROR` (D9).

### 6.2 Product scoping (T7)

1. Each product purl must have the purl identity (§3.1, equality of the parsed triple) of a project the uploader
   owns (registry), else `403 {"error": "VEX statement names a product you do
   not own", "statement": <index>}`. An admin or a member of a new global VEX
   authority (`LDAP_VEX_GLOBAL_GROUPS`, local flag `is_vex_global`) may name
   any product. The VEX-author role (`routes/auth.py:434-466`) is still needed.
2. `HAS_VEX` is linked by node ID to consistent (non-twin) nodes of the owned
   project only; today `link_vex_to_version` links every node with the purl
   (`persistence.py:1464`; C1).
3. A statement whose product is an application and whose subcomponents name a
   library applies **in that application's context only**:
   `(app)-[:HAS_VEX]->(s)-[:REFERS_TO]->(d)`, `s.subcomponents` (purls).
   Application views treat d as not exposing that application; library views
   are unchanged.
4. A statement by the library's owner or a global VEX authority applies
   globally, as today.
5. `POST /api/v1/vex/auto-stub` (`api_v1.py:939-982`) applies the same check
   and records provenance. It creates a `VexRecord`, with a server-generated
   `record_id` and `issued_at` set to the API clock, plus a ledger row
   (`kind = "vex"`). Its statements carry that `issued_at`, so §6.1's
   ordering holds for stubs too (review 3, I5).
6. The listener's VEX goes through `POST /ingest/vex` as its service
   principal. **Not verified:** whether Sonatype's VEX export names the
   application or components as products (§13).

## 7. Interface changes

### 7.1 API

| Endpoint | Change |
|---|---|
| `POST /ingest/cyclonedx`, `/ingest/spdx`, `/ingest/sbom` (async and sync) | Optional body field `application`. Body `app_id` / `public_app_id` must equal the registry's legacy values, else `400 {"error": "app_id does not match the registered application"}`. `403 {"error": "Not authorised to ingest for this application", "request_id": ...}` for an unregistered key, a foreign key, a root purl whose identity is not the owned one, or a non-owner: one message for all, so the endpoint does not reveal which keys exist. `503 {"error": "Ingest pipeline not available"}` while the graph schema version is behind (§8.1) |
| `POST /ingest/vex`, `POST /api/v1/vex/auto-stub` | §6 |
| `GET /ingest/jobs/<id>` | §5.5 |
| `GET /api/v1/applications`, `GET /api/v1/applications/mine` | New; `read` scope |
| `POST/PUT/DELETE /api/v1/applications...` (create, projects with purl identities, owners, disable) | New; admin, `admin` scope, audited; writes the projection (§3.3.1), then triggers §4.6 recompute; 503 with a fixed message if the projection write fails |
| `GET /api/v1/applications/<id>/adoptable`, `POST .../adopt`, `POST .../unadopt` | New; admin; lists (with source, time, tool, counts and the version flag), adopts and un-adopts legacy records (§8.2); audited |
| `POST /auth/admin/service-principals`, `.../credentials`, `.../revoke` | New; admin browser session only (like token minting today); audited |
| `GET /api/v1/service/whoami` | New; a service principal's ID, scopes and credential `not_after` |
| `GET /api/v1/package/<purl>/trust-check` | Adds `propagation`, the `record_id` used, and `stale` / `record_edges_pruned` for frozen scores (§4.9) |
| `GET /api/v1/admin/provenance-check` | New; §5.6 result, admin |

Token scope map (`utils/token_scopes.py:42-56`): new write endpoints map to
`ADMIN`. A new `JOBS` scope covers `GET /ingest/jobs/<id>` and
`GET /api/v1/service/whoami` only, and is not in `BASE_SCOPES`; job status
also stays reachable with `read` for user tokens (N9). Optional per-token application allow-list (D10). All errors: fixed
message plus `request_id`, never exception text (rule 10). `api_docs.html`
documents every change.

### 7.2 CLI

`sbom-graph ingest --application <id>`; on 403 it prints the fixed message and
suggests `sbom-graph applications mine`; a 404 job is "job not found (or not
yours)"; `EXPIRED` is shown as such.

### 7.3 Listener

Broker client and settings removed. An HTTP client posts to
`SBOM_GRAPH_API_URL` with the service credential from a mounted file
(`SBOM_GRAPH_API_CREDENTIAL_FILE`), TLS verified, with connect and read
timeouts as its Sonatype client has (threat-model D6). Responses to Sonatype
as in §3.6. Its `log_redaction.py` stays byte-identical to the model's; the
`sgsp_` credential shape is added to the shared redaction patterns (and so to
both copies) with a test.

### 7.4 Worker

Task signatures `(envelope, mac, document)`; old signatures are refused and
logged by task name and ID only.

### 7.5 Helm

| Change | Detail |
|---|---|
| Secret `sbom-graph-ingest-keys` | `ingest-message-key`, `ingest-message-key-previous`. Mounted as files into the API and ingest worker only. Generated with `lookup` / `randAlphaNum 64` on `helm install` only; on upgrade the existing value is kept. Where `lookup` returns nothing (`helm template`, Argo CD, Flux) a new key would be generated on every render, refusing queued messages, so `ingestKeys.existingSecret` is required for GitOps and NOTES.txt says so. The chart never fills `-previous`; rotation is an operator step (`docs/`): copy current to previous, set a new current, roll API and ingest worker together (a `checksum/ingest-keys` annotation on both) |
| Listener | Loses `FALKORDB_*`, `CELERY_*` and the client certificate; gains `apiUrl` and `apiCredential.existingSecret` (no inline value, I2) |
| ACL users | `sbom-listener` removed; `sbom-ingest` / `sbom-enrichment` split (§5.4) |
| Values | `ingestAuthorisation.mode: enforce` (or `audit`), `ingestAuthorisation.legacyEdges: count`/`ignore`, `recordEdgeRetainVersions: 3` |

### 7.6 Demo init job

`populate_acme_corp.py` writes with `CREATE` (`:1976`, `:2047`, `:2063`). It
writes the new shape: an `SBOMRecord` per application version (`complete`,
`current`, `authorised`, `uploaded_by = "demo"`), `DESCRIBES`,
`RECORD_DEPENDENCY`, and `DEPENDENCY_VERSION` with `owner_edge = true` and
`global_edge = true` (final check, M1). The
registry entries live in the API's store; open question Q3.

### 7.7 Breaking changes

1. Every ingest needs a registered application whose project key and purl
   identity match the root.
2. Body `app_id` / `public_app_id` must match the registry.
3. Other users' jobs return 404; expired jobs return `EXPIRED`.
4. VEX with future timestamps, or about products you do not own, is refused.
5. Trust-gate results change: applications are scored from their own SBOM;
   external libraries score `direct` only until O3.
6. CVEs not yet enriched show no global severity ("not yet rated").
7. Old release versions lose their record-context dependency views after
   retention (§4.9).
8. The listener needs a service-principal credential and access to the API.
9. Ingest task signatures change. Old queued messages are still processed
   through the phase-0 and phase-1 releases (as `authorised = false`), and
   refused from phase 2 on (§8.1).
10. Components whose purl disagrees with their coordinates are flagged twins
    and lose purl-keyed links.
11. **Readers disagree in phases 3-4 while `legacyEdges: count` lasts (review
    3).** Propagation and trust scores read only `{owner_edge: true}` (§4.8),
    while reports, centrality, freshness and the other readers in Appendix A
    read `{global_edge: true}`, which still counts legacy edges. So at phase 3
    an external library's trust gate goes to `direct` only
    (`propagation: "no_authoritative_edges"`), while the dependency reports
    still show the legacy edges below it. The trust-check response and the
    report footers say which edge set they used. The difference ends when
    D12 switches to `ignore`.

## 8. Migration and rollout

### 8.1 Schema-version gating (review LOW: no post-upgrade hook)

Revision 1 used a Helm post-upgrade hook. With `helm --wait`, the hook runs
only after Deployments are ready, while workers wait for the migration: a
deadlock, and the API would have started on an unmigrated graph. Revision 2
reuses the start-up path the parallel work adds for `create_indexes()`.
Review 2 (N10 and a LOW) found four more problems in revision 2's version;
revision 3 fixes them as follows.

**One owner.** Only the **ingest worker** runs migrations. The enrichment
worker's scheduled flag refresh (`tasks.py:930-947`) and the owner-edge
refresh check `GraphMeta {key: 'schema'}.version` first and skip with a log
line while it is behind; they never migrate.

**The lock** is one conditional query, so an expired lock can be taken and a
live one cannot (probed on this design's container: A takes it; B is refused
while it is held; B takes it after expiry; A's heartbeat after losing it
returns nothing, so A stops):

```cypher
MERGE (m:GraphMeta {key: 'migration_lock'})
WITH m WHERE m.owner IS NULL OR m.owner = $me OR m.until < timestamp()
SET m.owner = $me, m.until = timestamp() + $ttl_ms
RETURN m.owner
```

**Server clock (review 3, I6).** Revision 3 passed `$now` and `$until` from
the pod, and compared them as strings. A pod whose clock ran ahead could take
a live lock; the reviewer probed this. Revision 4 uses only FalkorDB's
`timestamp()` (integer milliseconds on v4.24.1) for both the comparison and
the expiry, so pod clocks do not matter.

Re-probed on this design's container for revision 4: A took the lock and got
`until` = `timestamp()` + 120,000. B was refused while the lock was held. B
took it once `until` was in the past.

The holder repeats the same query as a **heartbeat** every 30 s with
`$ttl_ms = 120000`, and stops migrating as soon as the heartbeat returns no row. Each
migration step is idempotent and batched, so a lost lock or a crash loses at
most one batch.

**Not in the probe-checked path (review 3, I7).** Today the ingest worker
Deployment has no probes at all (`enrichment-ingest-worker-deployment.yaml`,
`-Q ingest`). Revision 3 assumed a readiness probe. Revision 4 gates
**consumption**, not readiness:

- The worker starts with `-Q ingest-hold`, a queue nobody publishes to. It is
  covered by the `~ingest*` ACL pattern (§5.4).
- A worker bootstep runs the migration in a background thread. When `version`
  is current, the thread hands the queue over to the event loop with
  `consumer.call_soon(consumer.add_task_queue, "ingest")` (final check, R3).
  It never calls `add_task_queue` directly from the thread:
  - `Consumer.add_task_queue` (Celery 5.7.0,
    `celery/worker/consumer/consumer.py:706-726`) changes `task_consumer` and
    calls `cset.consume()` on the loop's connection;
  - Celery's own `add_consumer` control command schedules it the same way
    (`celery/worker/control.py:636-642`);
  - `Consumer.call_soon` passes it to `hub.call_soon`, which is thread-safe in
    kombu 5.7.0 (`kombu/asynchronous/hub.py:260-274`).

  This is a call inside the worker process, not a remote-control broadcast,
  which §5.4 disables. `ingest` stays defined in the ingest app's
  `task_queues`, so `select_add(queues["ingest"])` uses its exchange and
  routing key rather than building a default queue (`consumer.py:713-714`).
  `test_ingest_worker_consumes_after_migration` runs with the **prefork** pool,
  the chart's pool.
- Workers that lose the lock poll `version` every 30 s, and add the queue
  the same way when it becomes current.
- No readiness probe is added. A probe that stayed false through a long
  migration would fail `helm upgrade --wait`, and with `--atomic` would roll
  the release back mid-migration. Only a liveness probe is added: an `exec`
  probe that checks the age of a heartbeat file. (`celery inspect` is not
  used, because remote control is off, §5.4.) The file is touched every 30 s
  **from the consumer's event loop** (`hub.call_repeatedly`, a timer
  registered by a consumer bootstep), not from a free thread (final check,
  L3). A wedged event loop therefore fails the probe, while a long migration
  thread does not. The file lives on a writable `emptyDir` mounted at
  `/run/sbom-heartbeat`, because the pod runs with `readOnlyRootFilesystem`.
- The release notes give the expected migration time from benchmark C.4, and
  say not to use `--atomic` with a `--timeout` shorter than that. Nothing in
  the chart waits for the migration. The API
answers ingest with 503 (fixed message) while `version` is behind; reads
continue (phase-0 readers handle both shapes). Operator override:
`python -m sbom_graph_model.migrate --status` shows the lock and progress,
`--break-lock` clears a lock whose owner pod is gone (audited in the worker
log), and `--run` migrates from a shell if the worker cannot.

**Rolling updates.** During an upgrade old API pods enqueue old-format messages
and old workers may receive new ones. Revision 2 dropped old messages (the user
got 202, then `EXPIRED`). Revision 3 uses **one bridging release** for the
phase-0 upgrade:

- Phase 0 needs no signed envelope (there is no registry yet), so in the
  phase-0 release the **API still sends today's format**, and new workers
  accept today's format as well as the new one. An old-format message is
  processed as today's shape plus the phase-0 additions, with
  `authorised = false` and `source` as claimed; it is never current. Old and
  new pods of either kind can therefore run side by side.
- Today's workers refuse unknown arguments *without* requeue (`ingest_app.py`
  strategy), so the new format must never reach one. It cannot: the API
  switches to the new format only in the **phase-1 release**, and only once
  `GraphMeta.schema.version` shows phase 0 complete, which only phase-0
  workers set. A schema version does not prove that no *old* worker is still
  consuming, for example a scaled-down Deployment left from a manual
  rollback. So the phase-1 runbook adds a step before the switch (review 3,
  I7): confirm that every pod consuming `ingest` runs a phase-0 image or
  later (`kubectl get pods -l app.kubernetes.io/component=enrichment-ingest-worker -o jsonpath=...`
  for the image tag), and that `CLIENT LIST` for the `sbom-ingest` user shows
  no connection from another pod.
- The **phase-2 release** removes old-format acceptance; by then no API pod
  sends it. A stray old-format message is refused and logged by task name and
  ID, and its job reports `EXPIRED` (§5.5).

**`merge_duplicate_versions()` stays manual.** Its docstring
(`persistence.py:504-553`) says not to run it automatically, and it deletes
nodes. The migration does **not** call it. Instead, the migration logs its
`dry_run` count, and **phase 1 is gated** on that count being zero: the
operator takes a backup (`docs/falkordb-backup-and-restore.md`), runs
`python -m sbom_graph_model.merge_duplicate_versions --dry-run`, then without
`--dry-run`, then confirms zero.

**The merge must keep record edges apart (final check, R2).** Today's merge
moves every relationship with `MERGE` on the **type only**
(`_MOVE_EDGE_PATTERNS`, `persistence.py:510-513`, then `ON CREATE SET n +=
properties(r)`). Two `RECORD_DEPENDENCY` edges from different records between
the same pair would therefore collapse into one, and keep only the first
record's `record_id`; the reviewer's probe kept only R1 of `{R1}`, `{R2}`.

Before phase 0 writes any `RECORD_DEPENDENCY`, the merge changes as follows:
- It moves `RECORD_DEPENDENCY` keyed by record:
  `MERGE (k)-[n:RECORD_DEPENDENCY {record_id: r.record_id}]->(o)`, and the
  same in the reverse pattern.
- After moving, it recomputes §4.6 (`owner_edge`, `global_edge`) for the
  kept node and for its neighbours' edges to it. The single
  `DEPENDENCY_VERSION` that survives keeps only the kept node's properties.
- It runs §4.4.

Other relationship types: no relationship in today's code is `MERGE`d with a
property key (checked: a search of `sbom-graph-model`, `sbom-graph-api` and
`sbom-graph-enrichment` for property-keyed relationship patterns found none).
`VERSION_DEFECT`, `PRODUCED_BY_SBOM`, `HAS_VEX`, `DESCRIBES` and
`ASSERTS_OWNED` are one per pair, so a merge on type is right for them.
`REPORTED_RATING` and `ASSERTS` do not touch `Version`. `RECORD_DEPENDENCY`
is therefore the only parallel type. The coverage test (§4.1) also fails if a
new property-keyed relationship type on `Version` is not listed in the
merge's per-key table.

### 8.2 Existing data

| Data | Migration | Afterwards |
|---|---|---|
| L8 duplicates | **manual**, by the operator, after a backup and a dry run (§8.1); phase 1 is gated on a zero dry-run count | — |
| SPDX nodes keyed by supplier (N7, review 3 I2) | For `sbom_format = 'spdx'` nodes whose purl gives a different group or name: set `project_group` and `project_name` from the purl, and keep the old group as `supplier`.<br>Because identity includes the purl, a rewritten node can duplicate the CycloneDX node of the same package. Such duplicates are **counted and logged**, not merged automatically: D23 keeps `merge_duplicate_versions()` manual, and it runs *after* this step. Until then, §4.5 step 3 writes only to the lowest id and logs each multi-match.<br>Then, in the same migration step: re-run internal labelling (the other work's `INTERNAL_PREFIXES` labelling), recompute `upstream_key` for the rewritten nodes, then run the flag refresh | SPDX packages with a supplier are no longer twins; the duplicate count feeds the phase-1 gate |
| Indexes | `create_indexes()` at start-up (parallel work), plus §4.3's and §3.3.1's | — |
| `SBOMRecord` without provenance | `legacy = true`, `complete = true`, `authorised = false`; `DESCRIBES` back-filled from `root_*` fields where present | never current, unless **adopted** (below) |
| `DEPENDENCY_VERSION` | `legacy = true`, `owner_edge` unset, `global_edge = true` in `count` mode. Edges created in phases 0-2 get the same (§4.5 step 4) | `legacyEdges: count`: readers filter `{global_edge: true}`, which is the materialised `coalesce(owner_edge, legacy = true)` (§4.1, I3). An edge counts while it is legacy and has no owner verdict; once §4.6 gives its parent a verdict, the verdict decides. `ignore`: a batched pass sets `global_edge = coalesce(owner_edge, false)` |
| Adoption at registration (review 2 N5; review 3 F1, F2) | See "Adoption" below | without adoption, the key shows `no_authorised_release` until its owner ingests |
| `Defect` ratings | `severity_source = "legacy"`; values kept for the legacy context only; global views show them labelled "legacy, unverified" until enrichment overwrites them | re-enrichment at the normal schedule's batch size (D2/D3 controls, rate limits): packages with legacy-rated defects are queued first, no `force=True` burst. Volume: the number of distinct purls with a legacy-rated defect, which the migration logs as a count |
| `VexStatement` | `legacy = true`, `document_timestamp` = old `timestamp`; no `VexRecord`; `issued_at` = the parsed `document_timestamp`, clamped to the migration time (1970 if unparseable) (§6.1, I4) | legacy statements keep their relative order; any new statement outranks every legacy one |
| Flags | full `refresh_all_version_flags` after the above, with §4.4 rules | — |
| Registry | empty. The migration writes a report (counts and project keys only, no personal data) of every root key from `SBOMRecord.root_*`, **and** every key of an `:Application`-labelled node, **and** every key matching `INTERNAL_PREFIXES`, with their purls' identities (§3.1), `app_id`, `public_id`, record count and last ingest. Old records lack `root_*` fields, hence the other two lists (review LOW). An admin CLI command imports a reviewed CSV | — |

**Adoption.** Before the upgrade, anyone could upload any root. A legacy
record's `root_*` fields came from the SBOM itself, and a node's outgoing
`DEPENDENCY_VERSION` edges are the union of every SBOM that ever listed it.
Revision 3 copied those edges into the adopted record. That would turn a
pre-upgrade attack, such as a root `payments-portal@99.0.0` uploaded by
another team or edges planted by another team's SBOM, into an authoritative
fact (review 3, F2). Revision 4 narrows adoption as follows.

1. **What the admin sees.** For each version of a newly registered key that
   has **no** current authorised record, the page lists every complete legacy
   record whose root it is. Each entry shows its `source`, `ingested_at`,
   `tool_name` and `tool_version` (where recorded), `document_hash`, and its
   component count.
2. **Suspicious versions are flagged (advisory; two uploads of the same fake
   version defeat it, D21).** A version is flagged "seen in only
   one record; above every version seen in more than one record" when it is
   higher than the highest version of the key that appears in more than one
   legacy record. Such versions are pre-selected as *not* adopted.
3. **Adopting one record** does the following:
   - marks that record `authorised = true` and `adopted_by = <admin>`;
   - sets `issued_at` to the adoption time, so step 7 orders it correctly
     (F1);
   - makes it current;
   - writes owned-parent `RECORD_DEPENDENCY` edges from the root **only to
     children in that record's own `PRODUCED_BY_SBOM` component set**, not
     all of the root's outgoing edges (F2). Twins are excluded, because
     legacy `PRODUCED_BY_SBOM` links were made by purl (C1);
   - runs §4.6 and §4.4 for the key;
   - is audited (`legacy_record_adopted`, with the admin, the record ID and
     the edge count).
4. **`POST /api/v1/applications/<id>/unadopt`** reverses an adoption, and is
   also audited (`legacy_record_unadopted`). It:
   - sets `authorised = false` and `current = false`. `adopted_by` and the
     adoption-time `issued_at` stay on the record as history;
   - deletes the record edges it wrote;
   - re-runs step 7 for the version (an earlier adopted or newer authorised
     record may become current);
   - runs §4.6 and §4.4.

Adoption still accepts what the chosen legacy record said, and that record
could itself be forged. This is a risk acceptance per project (D21).

**Honest limit:** legacy edges may already contain attacks (H-B), and nothing
can tell a forged legacy edge from a real one. The clean path is for each
owner to re-ingest their latest release (the listener can re-fetch Sonatype
releases), then switch `legacyEdges` to `ignore`. How long `count` lasts is a
risk acceptance (D12).

### 8.3 Phases (review H2, M2, M7: each safe alone)

| Phase | Writers | Readers | Safe because |
|---|---|---|---|
| 0 (bridging release, §8.1) | `SBOMRecord` provenance and `complete` (all `authorised = false`: no registry yet, so nothing becomes current); `DESCRIBES`; `RECORD_DEPENDENCY` alongside the unchanged `DEPENDENCY_VERSION` (`legacy = true`, `owner_edge` unset); `REPORTED_RATING`; `Defect` fields from enrichment only; node-ID links for `PRODUCED_BY_SBOM`, VEX, trust; purl identity, per-type consistency table, `purl_conflict` / `purl_unchecked`; SPDX coordinates from the purl; `VexRecord` and VEX ordering; job status allow-list (S5) | **changed in the same release:** Defect fields per §4.7 (unenriched CVEs "not yet rated" everywhere); VEX ordering; job status. Everything that reads `DEPENDENCY_VERSION` is unchanged and still sees one edge per pair | no variable-length reader sees parallel edges; Defect writers and readers change together |
| 1 | registry and its projection (§3.3.1), adoption, service principals, `authorise_ingest` in **audit** mode, HMAC envelope, ledger. Would-deny uploads get `authorised = false`; allowed ones `authorised = true` and become current. §4.4 rules in **audit form** (logged, not written). Gate: zero L8 dry-run count | unchanged | no reader treats `current` or the projection as authoritative yet; `owner_edge` is still never set |
| 2 | **enforce** mode; **§4.4 flag rules written**; listener via the API; VEX scoping; broker split | flag readers unchanged in code, but now read flags computed by §4.4 | **H-A is closed from here** (N4): a non-owner cannot ingest the root, and components cannot move a registered key's flags |
| 3 | `owner_edge` recompute over all records of phases 1-2 (only `authorised` and adopted ones count; phase-0 and would-deny records are legacy); `$before_cutover = false`; retention §4.9 | switch to `{global_edge: true}` (`count` mode; propagation `{owner_edge: true}`, §7.7) / `RECORD_DEPENDENCY {record_id}`; coverage test enforced; per-record propagation | ownership is evaluated at the cut-over with the registry as it then is; adopted and re-ingested projects keep their edges; unregistered internal libraries keep theirs as legacy and keep `latest_approximate` flags (N5) |
| 4 | `legacyEdges: ignore`; stop creating `DEPENDENCY_VERSION` for non-owner assertions; delete edges with `owner_edge = false` | `{owner_edge: true}` only | owned-parent record edges are never pruned (§4.9), so owner edges of old releases stay backed (N3) |

H-A stays open in phases 0 and 1, and audit mode is a temporary risk
acceptance with an end date (D13). H-B and C1 for registered projects close at
phase 3; for unregistered libraries, H-B stays open in `count` mode until
phase 4 (D12).

## 9. Tests (failing first)

Each confirmed weakness gets its reproduction as a failing test first (rule
14). Graph tests run on a real FalkorDB container, as
`tests/test_upstream_ingest_falkordb.py` does, and are reported as not run if
Docker is missing (rule 11).

Appendix B lists every test: B.1 regressions from the reproductions and both
reviews, B.2 negative authorisation per path.

### 9.1 Coverage, secrets, migration, performance

- Reader coverage test (§4.1).
- Log-secret tests: the HMAC key and `sgsp_` credentials never logged,
  including on MAC failure, credential failure and broker error.
- Migration: an old-shape graph built by today's code migrates; a second run
  changes nothing; the lock is respected; `legacyEdges` modes behave as §8.2.
- Performance and storage bounds: §10.

## 10. Performance and storage

| Step | Expected cost |
|---|---|
| `authorise_ingest` | two indexed SQLite reads; groups from the cached directory entry; well under 1 ms |
| HMAC and document hash | negligible beside parsing (the hash is already computed once today) |
| Edge writes by node ID | likely faster than today's `STARTS WITH` matches, which scan all `Version` nodes (probed) |
| Two edges per assertion (global + record) | about twice today's edge writes for retained records |
| Supersede and retention deletes | `Edge By Index Scan` on `record_id` (probed), bounded by one SBOM's size per record |
| `owner_edge` recompute | per parent in the record, one traversal of its out-edges |
| Flags | node-ID writes; the authorised-version read follows `DESCRIBES` / `ASSERTS_OWNED` |
| Consumer flags | from `PRODUCED_BY_SBOM` of current records instead of a transitive walk |
| Propagation | global pass over owner edges, plus one `_propagate` per current retained record: **unknown, must be measured** |
| Memory | about 13 million extra edges (§4.9): **must be measured** |

The benchmark plan, with its bounds, is Appendix C.


## 11. Threat-model impact

| Finding | Change | Residual |
|---|---|---|
| **T4** | Medium → Low once enforced (phase 2 for flags, phase 3 for edges) | an owner can submit a false SBOM for their own application; **unregistered** keys' "latest seen", internal or external, can still be moved by any uploader's components (closed per key by registering it); unchecked purl types can still speak for unregistered packages; adoption accepts pre-upgrade edges (D21) |
| **T9** | Medium → Low | self-padding of one's own application (gate on `min_path_score` too; SF7 still lets the caller pick thresholds) |
| **T7** | product scoping, application-context VEX, node-ID links | global VEX authorities and admins can suppress globally (audited); no second reviewer |
| **T11** | closed for the listener; grants unforgeable by broker-only principals; replay refused | a holder of `INGEST_MESSAGE_KEY` (API or ingest worker) can forge grants; both already write the graph |
| **S5** | 🔴 → 🟢 | admins read every job |
| **E4** | listener has no broker access | a stolen service credential ingests for the listener's applications until revoked or expired |
| **R3** | provenance recorded; ledger reconciliation detects graph-side rewrites | prevention still impossible for graph-write principals (§2) |
| §3.5 schema | `Version` twins and flag reasons; `Defect` no longer last-writer-wins; `SBOMRecord` server-generated IDs, `authorised`, `current`; new relationships; `TrustScore` written only for non-twin nodes | — |
| Owner changes (final check, L4) | — | owner entries are **not projected**. Removing an owner therefore does not invalidate grants already signed for them, which stay valid in the queue for up to `INGEST_MESSAGE_MAX_AGE` (7 days). Mitigation: §5.3 step 0 still refuses grants whose projects moved; a disabled application or a removed project invalidates them; an admin who must stop in-flight work disables the application, then re-enables it |
| Personal data | `uploaded_by` on records and statements; ledger; `ingest_jobs` (7 days); `principal` owner entries | retention D11 |
| New candidates | graph-write principal rewrites provenance (M3); registry tampering by an admin; CN collision if D2 stays on CNs; service-credential theft; HMAC key exposure through a Secret backup or a GitOps render; purl-consistency rules wrong for an ecosystem (false twins hide real data, missed twins re-open C1); registry projection tampered with or behind (§3.3.1) | add to `threat-model-candidates/` |

## 12. Decisions for the maintainer

Agents cannot accept risk. Each row needs a named maintainer and a date.
Rows marked **new** or **changed** differ from revision 1; "r3" marks changes
in revision 3.

| # | Decision | Options | Recommendation |
|---|---|---|---|
| D1 | Registry storage | SQLite / graph | **SQLite** |
| D2 | Owner identities | LDAP CN / full DN; local groups or usernames | **full DN; add local groups** |
| D3 | First registration | admin / claim on upload / admin + namespaces | **admin now, namespaces later** |
| D4 | Library facts and propagation | O1 / O2 / O3 / O4 | **O1 + O4 now, O3 as its own design**; accept direct-only scores for external libraries meanwhile |
| D5 (**changed**) | Listener path and credential | via API with a service principal / via API with a user token / signed direct enqueue | **via API with a service principal** (§3.6); a user token cannot survive the S7 rules |
| D6 | Message integrity | HMAC / ACLs only / Ed25519 | **HMAC** |
| D7 | Result integrity | allow-list / plus result MAC | **allow-list** |
| D8 | VEX scoping | product scoping / record-and-show | **product scoping** |
| D9 | Future VEX timestamps | refuse / clamp | **refuse** (5-minute skew) |
| D10 | Per-token application allow-list | yes / no | **yes, optional** |
| D11 | `uploaded_by` and ledger retention | record lifetime / pseudonymise after N days | **record lifetime** |
| D12 | Legacy edges | `count` until a fixed date / `ignore` from day one | **`count` with a fixed end date** (risk acceptance) |
| D13 | Audit-mode period | none / up to N weeks | **two weeks at most** (risk acceptance) |
| D14 | Keep `?sync=true` | keep / remove | **keep**, same checks |
| D15 | Admin override | any registered app, audited / never | **any registered app, audited** |
| D16 (**new**) | Global CVSS number for unenriched or vector-only CVEs | compute the base score from the OSV vector in enrichment (pure Python) / leave `null` until a source gives a number | **compute from the vector** |
| D17 (**changed** r3) | Record-context edge retention | prune all kinds / keep owned-parent edges always and prune foreign-parent edges past latest + latest-minor + last N / sticky `owner_backed` flag / everything | **keep owned-parent always; prune foreign-parent past latest + latest-minor + last 3**, revisited after benchmark 4 |
| D18 (**changed** r3) | Types without consistency rules | twin unless registered (r2) / unchecked: keep links, never owner-asserted, twin if either half is registered | **unchecked** (N7); the per-type table ships before phase 0 |
| D19 (**new**) | Twins in the graph | flag and keep / refuse the whole SBOM | **flag and keep** (refusing would let one bad component block an upload); roots are always refused |
| D20 (**new**) | Service-credential maximum lifetime | 90 / 365 days | **365 days** with the 30-day warning, matching the token cap |
| D21 (**changed** r4) | Adopting legacy records at registration | admin adopt step, narrowed (§8.2) / owners must re-ingest | **narrowed adopt step**, audited, with `unadopt`. **Risk acceptance per project:** the adopted record's root version may be one planted before the upgrade (for example `99.0.0` by another team), and its own components may include edges that record's uploader planted. The admin sees source, time, tool and counts, and the suspicious-version flag, but cannot prove a legacy record genuine. The flag is **advisory only**: uploading the fake `99.0.0` twice before the upgrade defeats it (final check, L1). The source, time and tool shown are what the admin relies on |
| D22 (**new** r3) | Registry visibility for workers | graph projection written by the API, reconciled / workers call the API / signed full registry in each message | **projection** (§3.3.1), guarded by (epoch, revision), repaired under a new epoch (r5) |
| D23 (**new** r3) | `merge_duplicate_versions()` at upgrade | automatic in the migration / manual with backup and dry run, gating phase 1 | **manual, gating phase 1** |
| D24 (**new** r3) | Rolling upgrade of the queue format | bridging release accepting both formats / reject with requeue / stop the world | **bridging release** (§8.1) |
| D25 (**new** r3) | Service-principal scopes | `read` / new `jobs` scope | **`jobs`** |
| D26 (**new** r3) | When H-A closes | phase 3 (r2) / phase 2 with audit form in phase 1 | **phase 2** |

## 13. Open questions

1. **Sonatype root coordinates and purls.** Does a Sonatype CycloneDX
   export's `metadata.component` carry a purl, and what group and name? The
   registry's purl identities for Sonatype applications depend on it. Not verified.
2. **Sonatype VEX products** (§6.2 rule 6), and **whether Sonatype retries a
   failed webhook** (§3.6). Not verified.
3. **Demo registry seed**: seed demo applications at API start-up when demo
   data is enabled, or leave the demo unregistered?
4. **Multi-replica API (RR2).** The registry, service principals, ledger and
   job table add to the single-pod SQLite state; they move with the token
   store when the API scales out.
5. **Annotations (E1)** could reuse the registry next.

---

## Appendix A. Which edges each reader may read

Definitions: **owner edge** = `DEPENDENCY_VERSION {global_edge: true}` for
every reader below except propagation, which uses `{owner_edge: true}` (§4.1,
§7.7). The two are the same once `legacyEdges` is `ignore`;
**record edges of R** = `RECORD_DEPENDENCY {record_id: R}` where R is the
current record of the application version in context. Line numbers are from
`falkordb_service.py` unless stated, 2026-12-30.

| Reader | Today | New rule |
|---|---|---|
| Version flags (`version_flags.py:48-66`) | every node of the key | §4.4 |
| Consumer flags (`consumer_flags.py:107, 153, 243, 411`) | forward walk over every edge from every `:Application` | consumers of V = latest roots of current authorised records whose `PRODUCED_BY_SBOM` set contains V; no walk |
| Direct flags (`direct_flags.py:59-60`) | one edge | owner edges |
| Propagation (`persistence.py:2286-2366`, `tasks.py:613-697`) | every edge, by purl | §4.8, by node ID |
| Centrality (`persistence.py` `_DEGREE_QUERY`; `_centrality_core` ~4184-4257) | every edge | owner edges |
| Dependency freshness (~2813-2898; `dependency_freshness.py:229, 278`) | consumers' direct edges | owner edges from latest roots |
| Library version usage (~3130) | every dependant | owner edges, or appearance in a current record |
| Vulnerability by ID (~3821), CVE impact | reverse walk | owner edges, first hop also by record membership |
| Licence summary / conflicts (~4498, ~4610) | every edge | record edges in application context, else owner edges |
| Licence risks for versions, `_child_purls` (~5146-5167) | every edge | as above |
| Policy violations, total dependants (~5396, ~5446: `Application-[:DEPENDENCY_VERSION*1..5]`) | variable length over every edge | `*1..5 {owner_edge: true}` |
| Parents of purls (`_PARENTS_OF_PURLS_QUERY` ~5716) | every edge | owner edges |
| Patch plan (~5824) | reverse levels | owner edges |
| Source-repo impact `_per_seed_reach` (~6688) | every edge | owner edges |
| Trust risk path (~7110: `*1..5` from a purl) | every edge | application context: `RECORD_DEPENDENCY*1..5 {record_id}`; library: `*1..5 {owner_edge: true}` |
| Most depended (~7175), remediation priorities (~7211), trust gaps (~7259) | every edge | owner edges |
| Application risk dashboard (~7484), risk outliers (~7534) | every edge from the app | record edges |
| Risk simulation (~8048: `*1..20`) | every edge | `*1..20 {owner_edge: true}` |
| Demo loader (`populate_acme_corp.py:2047`) | writes plain edges | writes §7.6 shape |

## Appendix B. Tests

### B.1 Regressions from the reproductions and the review

| Test | From | Must show after the fix |
|---|---|---|
| `test_fake_higher_version_does_not_move_latest` | L6b | root refused for a non-owner; a component `payments-portal@99.0.0` in the attacker's own SBOM gets `is_latest = false` at creation; 1.2.0 stays latest with its dependencies |
| `test_null_and_twin_nodes_never_latest` | H1 | a node of a registered key created by a foreign SBOM, and a twin of the real latest (same coordinates, other purl), are never in `version_scope=latest`, before and after a refresh |
| `test_registered_submodule_gets_flags` | H1 | a module asserted by `ASSERTS_OWNED` gets flags; a registered key with no release gets `no_authorised_release` |
| `test_purl_twin_as_component` | C1 | owner of `(evil, x)` ships `(evil, x, 9)` with libz's purl: libz's `TrustScore`, global score and `HAS_VEX` unchanged; the node is `purl_conflict` |
| `test_purl_twin_as_root` | C1 | a root `(evil, x)` with the victim application's purl is refused at the API and at the worker; the victim's `TrustScore` is unchanged |
| `test_vex_purl_ownership` | C1, T7 | VEX naming the victim's purl is refused; a statement on an owned purl links only to the owned, consistent node |
| `test_foreign_sbom_cannot_lower_library_score`, `..._cannot_pad_other_app` | L5 | as revision 1 |
| `test_sbom_rating_stays_in_its_context` | L3, M7 | CVE-2021-44228 global severity is enrichment's; team B's `low` and a third team's `critical` show only in their own application views |
| `test_unenriched_cve_shows_unrated` | M7 | a new CVE with only SBOM ratings is "not yet rated" globally, rated in the reporter's view |
| `test_license_risk_not_reset` | L4 | covered by the parallel work; kept here as a regression |
| `test_vex_future_timestamp` | L6a | ordering by the signed `issued_at`; `9999-01-01` and `zzz` refused |
| `test_replay_old_vex_envelope` | N8 | Monday's `not_affected` envelope re-sent on Wednesday (within 7 days) after Tuesday's `affected`: refused by the existing `VexRecord`, no statement added, status stays `affected`; a retry of an incomplete record rewrites the same `uuid5` statements |
| `test_job_status_owner` | S5, L10 | other user 404; submitter and admin 200; injected fields dropped; after result expiry the record's counts are returned; `EXPIRED` after 24 h with no record |
| `test_varlen_reader_with_parallel_record_edges` | H2 | with N = 40 record edges per hop, every reader in Appendix A returns the same rows and stays under its time bound |
| `test_replay_old_envelope` | H5 | an old message re-sent under its task ID after the owner's correction changes nothing; a changed `project_url` fails the MAC |
| `test_concurrent_same_version` | M1 | two uploads of one version finishing in either order leave the later `(issued_at, record_id)` current |
| `test_crash_between_complete_and_current` | M1 | the application stays visible (previous record still current); the refresh finishes the supersede |
| `test_audit_mode_would_deny_not_authorised` | M2 | would-deny records are never current and never make `owner_edge` true at the phase-3 cut-over |
| `test_registry_change_invalidates_owner_edges` | M6 | moving a key to another application, removing it, or disabling the application sets the old owner's edges to `owner_edge = false` (synchronously, or via the dirty marker and refresh) |
| `test_stale_registry_revision` | M6, N2 | a grant signed before a key was removed is written `authorised = false` (projection revision higher); a grant newer than the projection is retried |
| `test_owner_edge_recompute_two_parents` | N1 | one batch with an owned parent `(evil, x)` and a foreign parent `libz`, attacker record listing both edges: `(evil,x)->dep` true, `libz->abandoned` false (probed form of the query, §4.6) |
| `test_owner_edge_revision_monotonic` | N2 | a recompute at revision 4 after one at revision 5 changes nothing |
| `test_worker_sees_foreign_and_unreleased_keys` | N2 | with the projection only (no SQLite), the worker classifies another application's key as foreign and the refresh gives a registered key with no authorised record `no_authorised_release`; a forged `99.0.0` is not latest |
| `test_projection_reconciliation` | N2 | a projection node edited or deleted in the graph is reported by §5.6; a failed projection write answers 503 and is retried |
| `test_flags_enforced_in_phase_2` | N4 | with phase-2 settings (enforce, no `owner_edge` yet), an attacker's own authorised SBOM listing `payments-portal@99.0.0` as a component does not move the victim's latest; in phase 1 the audit log names the node and nothing changes |
| `verify-falkordb-acl` additions | L10, M4 | `sbom-enrichment`: `NOPERM` on `SET ingest:celery-task-meta-x`, `LPUSH ingest`, and `PUBLISH` on the ingest control exchange; ingest workers ignore a `revoke`/`shutdown` broadcast; `sbom-listener` gone; empty `ACL LOG` in real traffic |
| `test_provenance_reconciliation` | M3 | a `SET s.uploaded_by` or `SET d.owner_edge = true` done directly in the graph is reported |
| `test_retention_prunes_record_edges` | H4, N3 | after a refresh only retained versions keep foreign-parent `RECORD_DEPENDENCY`; owned-parent edges of every current record stay; internal library `Z@1.0` used only by old releases keeps `owner_edge = true` after the refresh and after phase 4; §5.6 reports no mismatch; the old root's trust check returns `stale: true` |
| `test_phase3_cutover_keeps_real_data` | N5 | an adopted project and an unregistered internal library keep their edges and latest flags across the cut-over; a phase-0 edge (unset `owner_edge`) counts in `count` mode; an unadopted registered key shows `no_authorised_release` |
| `test_adopt_legacy_record` | N5, F1, F2 | Adoption by an admin:<br>• makes the record current and authorised, with `issued_at` = adoption time;<br>• copies only root edges whose child is in that record's own `PRODUCED_BY_SBOM` set (an edge planted by another team's SBOM is not copied);<br>• is audited.<br>A later authorised ingest `r-new` of the same version becomes current over the adopted `legacy1` (the reviewer's probe case). A version above the highest multi-record version is flagged. `unadopt` reverses the adoption and is audited. A non-admin gets 403 |
| `test_supersede_orders_null_issued_at_last` | F1 | a record without `issued_at` never wins step 7 over one with it |
| `test_owner_edge_currency_in_query` | F3 | Two recomputes at the same revision:<br>• one run while `Rz1` is current;<br>• one run after `Rz2` supersedes it, with `good` kept and `dropped` removed in the correction.<br>In either order the end state is `good` true, `dropped` false, `abandoned` false |
| `test_projection_out_of_order` | F4 | A rev-8 tombstone followed by a delayed rev-7 `MERGE` leaves the tombstone. A rev-7 update after a rev-8 update changes nothing. A failed write is re-projected by the timer without a registry request. §5.6 repairs a projection node edited in the graph |
| `test_step0_application_state` | F5 | Each of these makes the record `authorised = false` and audited:<br>• the application has no projects left;<br>• the application is disabled;<br>• an `owned_projects` entry is tombstoned or has a different identity;<br>• the root key has moved to another application.<br>An owner change alone (lower revision, same projects) stays authorised |
| `test_purl_identity_unmapped_types` | I1 | `pkg:github/acme/repo` ≠ `pkg:github/evil/repo`; `pkg:docker/library/nginx` ≠ `pkg:docker/evil/nginx`; `pkg:npm/%40Acme/X` has identity `("npm", "@acme", "x")`; `identity_forms`, `matches_internal_rules` and `normalise_purl_prefix` are not called by ownership code |
| `test_identity_multi_match` | I2 | With two nodes of one identity (one SPDX node after the coordinate migration, one CycloneDX node), step 3 writes only to the lowest id and logs `version_identity_duplicate`. The migration then re-runs internal labelling, `upstream_key` and the flag refresh |
| `test_global_edge_materialised` | I3 | `global_edge` equals `coalesce(owner_edge, legacy = true)` after creation, recompute and the `ignore` switch. Every variable-length reader filters by it (coverage test) |
| `test_legacy_vex_order_kept` | I4 | Legacy statements migrated with different `document_timestamp` keep their order, and a future one is clamped. Every new statement outranks them. `issued_at` is on each new statement |
| `test_auto_stub_vex_record` | I5 | `POST /api/v1/vex/auto-stub` creates a `VexRecord` with `issued_at` and a ledger row |
| `test_migration_lock_server_clock` | I6 | A pod clock set ahead cannot take a live lock. `until` comes from `timestamp()` |
| `test_ingest_worker_consumes_after_migration` | I7, R3, L3 | With the prefork pool, the worker consumes only `ingest-hold` until `version` is current, then adds `ingest` through `consumer.call_soon`, using the `task_queues` definition. The liveness file is touched from the event loop throughout. There is no readiness probe in the rendered chart, and the `emptyDir` is mounted |
| `test_projection_repair_new_epoch` | R1 | Each of these is overwritten by the next start-up or §5.6 pass under a new epoch:<br>• a node tampered to `application_id = EVIL` at the current revision;<br>• a node at revision 10¹².<br>After restoring an older SQLite backup beside a newer graph, the next registry change is applied, and step 0 uses it. The timer writes nothing when nothing is behind |
| `test_merge_keeps_record_edges` | R2 | Two duplicates with `RECORD_DEPENDENCY {R1}` and `{R2}` to one child keep both edges after the merge. `owner_edge` and `global_edge` are recomputed on the kept node |
| `test_global_edge_ignore_pass_idempotent` | M1 | An ingest that read `count` before the switch, and wrote after it, is corrected by the next refresh. The reverse pass restores legacy counting. The demo loader writes `global_edge = true` |
| `test_unadopt_restores_legacy_count` | M2 | After `unadopt`, the root's legacy edges have `owner_edge` null and count again in `count` mode. `adopted_by` and `issued_at` stay on the record |
| `test_issued_at_format_canonical` | I4 | Legacy (clamped `document_timestamp`) and new `issued_at` values use one canonical form: RFC 3339, UTC, `Z`, fixed millisecond precision. They therefore sort correctly as strings |
| `test_svc_username_case_insensitive` | I8 | `SVC:x`, `Svc:x` and a full-width `ｓvc:x` are refused at user creation and LDAP login |
| `test_purl_consistency_rules` | C1, N6, N7 | table-driven, per type: npm scopes (`%40`), PEP 503 names, case of type, qualifiers and subpath ignored, `payments-portal-admin` ≠ `payments-portal`, `("", "x")` ≠ `pkg:maven/com.acme/x`; unchecked types keep their links; malformed percent-encoding has no identity |
| `test_spdx_coordinates_from_purl` | N7 | an SPDX package with supplier `Organization: Acme Ltd` and purl `pkg:maven/com.acme/x@1` gets `("com.acme", "x")`, `supplier` kept; an SPDX root with a supplier is accepted for its owner; the migration step converts old nodes |
| `test_service_principal_identity` | N9 | owner entry `principal: svc:<id>` set by a user does not grant a service; a user named `svc:...` cannot be created or log in; a service with `jobs` reads its own jobs and whoami and gets 403 on every other `GET`; a user named like the service's display name does not see its jobs |
| `test_migration_lock` | N10 | conditional lock: second pod refused while held, takes over after expiry; the first pod stops on a failed heartbeat; readiness false and liveness true while migrating; `--break-lock` audited |
| `test_rolling_upgrade_messages` | N10 | phase-0 worker processes a today's-format message as `authorised = false`; the API does not send the new format until the schema version shows phase 0 complete |
| `test_merge_duplicates_not_automatic` | N10 | the migration never calls `merge_duplicate_versions()`; phase 1 refuses to enable while the dry-run count is non-zero |

### B.2 Negative authorisation, per path

| Path | Cases |
|---|---|
| API async and `?sync=true`, all three formats | unregistered key; foreign key; root purl whose identity is not the owned one; `payments-portal-admin` for the owner of `payments-portal` (N6); case and percent-encoding variants of an owned purl accepted; owner removed from an LDAP group (cache window, injected time); disabled application; mismatched `app_id`; `application` naming another application; per-token allow-list (D10); admin override audited; admin `ingest`-only token refused for another team; hybrid CycloneDX/SPDX document with differing roots (T6) |
| VEX upload and auto-stub | product not owned; owned; global authority; application-context statement hides the CVE for that application only |
| Service principal | wrong secret; revoked; expired; disabled principal; scope `ingest` only refused on `/ingest/vex`; cannot reach admin or annotate endpoints; cannot read another submitter's job; works with LDAP on, with and without a service bind |
| Listener | API 403 → listener 403; API unreachable or credential expired → 503; no broker variables in the pod; expiry warning logged |
| CLI | 403 message shown; API-error exit code, not the policy-violation code (threat-model D13) |
| Queue forgery | no MAC, wrong MAC, other document hash, `job_id` ≠ task ID, `task` mismatch, old envelope, root ≠ envelope, old signature format: each refused with no result and no graph change (reuse `forge.py` and the graph checksum from the e4-s2 harness) |
| Auth disabled | uploads recorded `anonymous`; ownership of the root key assumed; warning logged |

## Appendix C. Benchmark plan

**Benchmark plan** (FalkorDB v4.24.1 in Docker, numbers recorded in the
docstrings and the PR, each with a loose upper-bound test in CI's FalkorDB job):

1. Ingest of the 2,000-component SBOM (`test_upstream_ingest_falkordb.py`,
   about 1.8 s today) into a graph holding 200 applications with **20 releases
   each**: bound ≤ 1.5× today.
2. Re-ingest of the same version (supersede): ≤ 1.5× a first ingest.
3. Propagation over 500 applications × 3 retained versions × 2,000
   components from a pool of 80,000 packages (`benchmarks/bench_propagate.py`
   shape; about 8 s and 420 MiB for today's global pass): ≤ 3× time, ≤ 1.5×
   peak memory. If exceeded, cache results by subtree before raising the bound.
4. FalkorDB `used_memory` after loading that graph with release history,
   compared with today's shape: the number goes to D17.
5. Flag and consumer backfill on the same graph: ≤ today.
6. Every Appendix A reader with 40 record edges per hop on its path: within
   1.2× of the single-edge graph.
7. `authorise_ingest`: 10,000 calls over 1,000 applications, 99th percentile
   ≤ 1 ms.

## Appendix D. Review 1 (2026-12-30): how each finding was handled

Each finding was checked against the code and, where it was about FalkorDB
behaviour, re-probed on this design's own container
(`ingauth-design`, falkordb-server v4.24.1, port 16629, removed afterwards).
Revision 1's probe ran on another agent's container; that should not have
happened, and its results were re-checked here.

| # | Finding | Verified | Outcome |
|---|---|---|---|
| C1 | purl not bound to the project key | Agree. `processor.py:178,186,219,227`; purl-keyed writes at `persistence.py:1464, 2128-2185, 2210, 2286, 2467`; `falkordb_service.py:7051` | §3.1 purl identities in the registry (prefixes in r2), root binding, twin rule; §4.5 node-ID links; §4.8 node-ID propagation; §6.2; tests in Appendix B.1; L8 before phase 1; D18, D19 |
| H1 | null flags count as latest; flags written to every coordinate match | Agree. `version_scope.py:60-81`; `version_flags.py:57-66` | §4.4: explicit `false` at creation and refresh, node-ID writes, `ASSERTS_OWNED`, `no_authorised_release`, internal keys included |
| H2 | parallel edges explode variable-length readers | Agree; re-measured 65,640 paths / 3 nodes | §4.1: one global edge plus `RECORD_DEPENDENCY`; §8.3 phases; coverage rule against unfiltered traversal |
| H3 | `EXISTS { }` does not parse; joins plan as a label scan; map filters work | **Mostly agree.** `EXISTS { }` fails to parse; `exists((a)-[...{owner_edge:true}]->())` also fails; the `MATCH` join plans as a `Value Hash Join` over a label scan of `SBOMRecord`; map filters with parameters inside variable-length patterns work. **Disagree on one point:** a pattern comprehension with `WHERE` (`[(a)-[e:DEPENDENCY_VERSION]->(b) WHERE e.owner_edge \| b.i]`) **did parse and return the right result** on v4.24.1 in our probe. Not used by the design either way | §4.1 denormalised `owner_edge`, no joins, no subqueries |
| H4 | storage grows with release history | Agree | §4.9 retention, D17, benchmark 4 |
| H5 | replay and `project_url` outside the MAC | Agree | §5.3 everything in the envelope; §4.5 step 1 refuses existing records; step 7 supersedes only earlier `(issued_at, record_id)` |
| M1 | supersede before complete; races; delete plan | Agree on order and races. **Nuance on the delete plan:** `WHERE e.record_id IN $param` (a parameter list) *does* use the edge index (`Edge By Index Scan`); the reviewer's `All Node Scan` happens when the list is a collected variable, which revision 1 used. Both now use `UNWIND` | §4.5 steps 6-7 and the crash cases |
| M2 | audit-mode records persist as facts; phase-0 edges unowned | Agree | `authorised` flag; phase-3 recompute treats phase-0 and would-deny records as legacy |
| M3 | graph-write principals bypass all of this | Agree | §2 stated plainly; §5.6 ledger reconciliation; new candidate |
| M4 | pidbox and events shared | Agree; the Celery settings exist (`celery/app/defaults.py`: `worker.enable_remote_control`, `control.exchange`, `event.exchange`) | §5.4 |
| M5 | listener token lifetime; 4xx vs 202 | Agree; `routes/auth.py:236-256, 1732-1753`, `validation.py:64`; tokens are minted only from a session | §3.6 service principals; responses made consistent; D5, D20 |
| M6 | ownership frozen at write time | Agree | §4.6 recompute on registry change, `registry_revision` in the grant, `owned_projects` signed |
| M7 | max rating raises noise; phase-0 readers; cvss/cwes SBOM-only | Agree; `tasks.py:367-380` writes no `cvss`; readers `COALESCE(d.cvss_score, d.cvss)` at `falkordb_service.py:3381, 3439, 3754` | §4.7 per-field table, ratings only in their own context, readers in phase 0, D16 |
| LOW | post-upgrade hook deadlock | Agree | §8.1 schema-version gating at worker start-up, building on the parallel `create_indexes()` work |
| LOW | forced re-enrichment burst | Agree | §8.2 normal batch size, legacy-rated packages first, count logged |
| LOW | registration report misses old records | Agree | §8.2 three lists |
| LOW | HMAC key regenerated by GitOps renders; `-previous` never filled | Agree | §7.5 `existingSecret` required for GitOps, operator rotation, checksum annotation |
| LOW | `AUTH_ENABLED=false` unspecified | Agree | §3.5 |
| LOW | hash de-dup returns another job's `record_id`; 7-day jobs vs 1-day results; `task_id` | Agree | §5.2 no de-dup, `task_id=job_id`; §5.5 record fallback and `EXPIRED` |
| LOW | unregistered internal libraries in freshness | Agree | §4.4 applied to `INTERNAL_PREFIXES` keys in r2; **reversed in r3** (Appendix E, N5): unregistered internal keys keep `latest_approximate`, residual in §11 |
| Tests | eight missing | Agree | all in Appendix B.1 |

## Appendix E. Review 2 (2026-12-30): how each finding was handled

Checked against the current tree and probed on this design's own container
(`ingauth-design`, falkordb-server v4.24.1, `127.0.0.1:16629`, removed
afterwards; script `probe5.py` in the session scratchpad, not committed).

**Settled disagreements from review 1.** M1: the reviewer accepted that
`IN $param` (a parameter list) uses the edge index and only a collected
variable does not; the design uses `UNWIND $gone` either way. H3: revision 2
said a pattern comprehension parsed; that was the two-node form. The
single-node form the reviewer meant (`[(a)-[e]->() | e]` style without a
second bound node, with and without `WHERE`) **fails to parse** on v4.24.1
(probe5). The design keeps the denormalised `owner_edge`, so neither form is
used.

| # | Finding | Verified | Change in revision 3 |
|---|---|---|---|
| N1 (High) | one owning-records list for a whole batch of parents | **Agree, reproduced:** revision 2's query with parents `[(evil,x), libz]` and owning `["Ratt"]` set `libz -> abandoned` to `owner_edge = true` | §4.6 per-row `row.records` (replaced in r4 by `row.apps` with currency decided in the query, Appendix F, F3), filled only from records whose application owns that parent; probed: `libz -> abandoned` false, `(evil,x) -> dep` true; `test_owner_edge_recompute_two_parents` |
| N2 (High) | workers and the refresh cannot see the registry; stale recomputes win | Agree. The scheduled refresh runs in the enrichment worker (`tasks.py:930-947`) and has no SQLite access | §3.3.1 `RegisteredProject` + `GraphMeta.registry` projection written by the API in the same request; §4.4 and §3.1 read it; §4.6 `owner_edge_revision` guard (probed: a revision-4 run left a revision-5 edge unchanged); §5.3 step 0 stale or ahead grant; §5.6 reconciles it; D22; four tests |
| N3 (High) | retention removes the edges that back `owner_edge`; phase 4 deletes them | Agree | §4.9 owned-parent record edges are never pruned, foreign-parent edges are; §5.6 checks only the retained set; frozen scores marked stale; D17 changed; `test_retention_prunes_record_edges` extended |
| N4 (High) | H-A open through phase 2 | Agree: `READ_VERSIONS_QUERY` reads every node of the key (`version_flags.py:48-56`) | §4.4 rules written from phase 2, audit form in phase 1; §8.3 states H-A closes at phase 2; D26; `test_flags_enforced_in_phase_2` |
| N5 (Medium) | phase-3 cut-over hides real data | Agree | §8.2 adoption at registration (D21); §4.4 rules 3-4 only for registered keys, unregistered internal keys keep `latest_approximate`; §4.5 step 4 leaves `owner_edge` unset on phase 0-2 edges, and the `count` predicate is `coalesce(owner_edge, legacy = true)`; two tests |
| N6 (Medium) | purl "starts with" has no boundary | Agree | §3.1 canonical `(type, namespace, name)` identity, equality only, built on `upstream_key.py`'s parsing (`_split`, `_decode`, `_canonical_name`); registry columns changed; table tests; the hardening of `upstream_key.py` by other work is a dependency, not done here |
| N7 (Medium) | SPDX coordinates make honest packages twins; unchecked types all twins | Agree: `spdx/processor.py:248-258` takes `group` from the supplier text | §3.1 SPDX group and name from the purl, `supplier` kept; §8.2 migration step; `purl_unchecked` keeps links unless a half is registered; table ships before phase 0; D18 changed; `test_spdx_coordinates_from_purl` |
| N8 (High) | VEX replay not refused; `ingested_at` lets a replay win | Agree: `vex.py:108` mints a uuid4 per statement on every run | §6.1 `VexRecord` refused if complete, `uuid5(record_id, index)` statement IDs, ordering by signed `issued_at` then `ingested_at`; `test_replay_old_vex_envelope` |
| N9 (Medium) | service-principal names collide with users; "own jobs only" not expressible with `read` | Agree: `current_admin_status` (`routes/auth.py:413`) and owner checks compare names; `read` covers every `GET` (`token_scopes.py:74`) | §3.2, §3.6 identity `svc:<id>` everywhere, never resolved in LDAP, `svc:` user names refused; new `jobs` scope; D25; `test_service_principal_identity` |
| N10 (Medium) | rolling update drops messages; lock not conditional; migration in the probe path; automatic `merge_duplicate_versions()` | Agree. Today's strategy rejects refused messages with `requeue=False` (`ingest_app.py:148-169`); the merge docstring says not to run it automatically (`persistence.py:504-553`) | §8.1 bridging release and format switch gated on the schema version (D24); one conditional lock query with heartbeat (**probed**: A takes it, B refused while held, B takes it after expiry, A's heartbeat then returns no row); background migration with readiness held and liveness unaffected; operator `--status`, `--break-lock`, `--run`; merge manual with backup and dry run, gating phase 1 (D23); three tests |
| LOW | one owner of the migration | Agree | §8.1: only the ingest worker migrates; the enrichment refreshes skip while the schema is behind |
| LOW | empty group with a namespaced type | Agree | §3.1 strict; in the table test |
| LOW | phase 0-1 context ratings | Agree | §4.7 states "not yet rated" everywhere in phases 0-1, and why phase-0 records are not used as context |
| LOW | stale TrustScores after pruning | Agree | §4.9 `propagation_stale`; trust-check `stale`, `record_edges_pruned` (§7.1) |

### E.1 What revisions 2 and 3 did not verify

- A live ACL run under the §5.4 rules (`scripts/verify-falkordb-acl/run.sh`).
- Every number in §10: targets, not measurements. The only measurements are
  the existing ones quoted and the probes in this section.
- Sonatype export shapes and webhook retry behaviour (§13).
- That the per-ecosystem purl rules in §3.1 match how real SBOM tools fill
  `group` (for example npm scopes); the table-driven test is where that will
  be settled.
- The step-7 query **was** run on v4.24.1 with three records issued in the
  order a, c, b and run as c: b became current, a and c were superseded by b,
  and the query returned `["c", "a"]`. Concurrency between two writers was
  not exercised (FalkorDB runs write queries one at a time per graph, which
  is what the design relies on; not separately verified).
- That Appendix A lists every reader; the coverage test enforces completeness.
- Revision 3's probes covered only the §4.6 query (N1 and the revision
  guard), the lock query, and the single-node comprehension. Not run: the
  projection writes, the adoption copy, the SPDX migration step, the VEX
  record refusal, the readiness/liveness split, and a real rolling upgrade
  with mixed pods. Each has a test in Appendix B that must fail first.
- That `purl_identity` can reuse `upstream_key.py` unchanged: today that module
  maps only deps.dev systems and is being hardened by other work; the reuse
  plan was read from the code, not tried.

## Appendix F. Review 3 (2026-12-30): how each finding was handled

The reviewer's verdict was "ready with changes", with no redesign. I accepted
every item. Revision 4 ran one probe of its own, on this design's container
(`ingauth-design`, v4.24.1, `127.0.0.1:16629`, removed afterwards): the
server-clock lock of §8.1. It confirmed that `timestamp()` returns
milliseconds, that a held lock is refused, and that an expired one can be
taken.

The other probe results quoted below are the **reviewer's**. This revision
did not re-run them; the tests in Appendix B.1 reproduce each one and must
fail first.

| # | Finding | Checked | Change |
|---|---|---|---|
| F1 (High) | an adopted legacy record wins step 7 for ever (null `issued_at` sorts first under `DESC`) | reviewer's probe: `legacy1` beat `r-new` | §4.5 step 7 orders by `coalesce(other.issued_at, '')`; adoption sets `issued_at` (§8.2); `test_adopt_legacy_record`, `test_supersede_orders_null_issued_at_last` |
| F2 (High) | adoption makes pre-upgrade attacks authoritative | agree. `create_sbom_record` stores `ingested_at`, `tool_name`, `tool_version` and `document_hash` (`persistence.py`), so they can be shown | §8.2 "Adoption": the list shows each legacy record with its details and flags versions above the highest multi-record version; edges are copied only to the record's own `PRODUCED_BY_SBOM` children, twins excluded; audited `unadopt` (§7.1); D21 widened |
| F3 (Medium) | a same-revision recompute with a stale record list wins both ways | reviewer's probe; FalkorDB's one-writer-per-graph rule is relied on, not separately verified | §4.6: currency is decided inside the query, and the caller passes only `row.apps`; the probed-correct shape is used; `test_owner_edge_currency_in_query` |
| F4 (Medium) | projection writes out of order; a delayed `MERGE` revives a deleted node; retry only on a request | agree: `gunicorn.conf.py:16` (4 workers); SQLite commit and graph write are separate | §3.3.1: per-node `WHERE coalesce(r.revision, -1) < $rev`; tombstones instead of `DELETE`; a 60 s re-projection timer; §5.6 re-projects from SQLite; `test_projection_out_of_order` |
| F5 (Medium) | step 0 misses an application with no projects left, and does not check `disabled` | agree | new `RegisteredApplication` node; §5.3 step 0 requires the application to be live and every owned project live with the same identity, otherwise `authorised = false` and audited; `test_step0_application_state` |
| I1 | `_canonical_name` is not an identity for unmapped types; npm case | agree, read in `upstream_key.py:136-161`. The new `identity_forms` (274), `normalise_purl_prefix` (317) and `matches_internal_rules` (343) were also read: they are multi-spelling and prefix helpers, and `normalise_purl_prefix` decodes the whole path once | §3.1: reuse only `_split` and `_decode_segment` (or `_decoded_path`); triple built per type; the new helpers are not used for ownership; `test_purl_identity_unmapped_types` |
| I2 | the SPDX migration creates identity duplicates that phase 0 keeps writing to | agree | §4.5 step 3 uses the lowest id and logs multi-matches; §8.2 counts duplicates for the manual merge, then re-runs labelling, `upstream_key` and the flag refresh; `test_identity_multi_match` |
| I3 | the `count` predicate cannot be a map filter | agree | §4.1 materialised `global_edge`; §4.5 step 4, §4.6 and §8.2 maintain it; `test_global_edge_materialised` |
| I4 | legacy VEX statements lose their order | agree | §6.1: legacy `issued_at` = `document_timestamp` clamped to the migration time; `issued_at` denormalised onto each statement; `test_legacy_vex_order_kept` |
| I5 | the auto-stub has no `VexRecord` | agree | §6.2 item 5; `test_auto_stub_vex_record` |
| I6 | the lock uses pod clocks | agree; re-probed with `timestamp()` | §8.1; `test_migration_lock_server_clock` |
| I7 | the ingest worker has no probes; a readiness gate fails `--wait` or `--atomic`; old consumers | agree: no probe in `enrichment-ingest-worker-deployment.yaml`; `Consumer.add_task_queue` exists in Celery 5.7.0 (`consumer.py:706`) | §8.1: start on `ingest-hold` and add `ingest` after migrating; liveness only; release-notes timeout; phase-1 runbook check; `test_ingest_worker_consumes_after_migration` |
| I8 | `svc:` refusal is case-sensitive | agree | §3.6: NFKC plus `casefold()`; `test_svc_username_case_insensitive` |
| §7.7 | count-mode readers disagree in phases 3-4 | agree | §7.7 item 11 |

### F.1 What revision 4 did not verify

- The reviewer's probes for F1, F3 and F4 were not re-run here.
- The tombstone and conditional-write projection, the adoption narrowing, the
  `global_edge` maintenance, the legacy VEX clamp, the `ingest-hold` to
  `add_task_queue` hand-over, and the liveness heartbeat file were not built
  or probed. Each has a test in Appendix B that must fail first.
- That `add_task_queue` called from a bootstep thread is safe while the
  consumer runs (thread-safety in Celery 5.7.0 was not checked). The fallback
  is to call it through the worker's event loop (`hub.call_soon`); also not
  checked.
- That no other code path writes `DEPENDENCY_VERSION` without
  `global_edge`. The coverage test is meant to find any.
- Everything listed in E.1 that is still open: the live ACL run, the §10 and
  Appendix C numbers, Sonatype shapes and retries, and concurrency between
  two writers.

## Appendix G. Final check (2026-12-30): how each item was handled

Verdict: "ready for implementation once three short text changes are made".
The checker closed F1, F3, F5, I1-I6, I8 and §7.7, and re-probed F1 and F3
on the revision-4 text.

Revision 5 ran no FalkorDB probe; the probe results quoted here are the
checker's. The Celery and kombu line references were read from the installed
5.7.0 packages, in the listener's `.venv-ci`, and the version was checked
there.

| # | Item | Checked | Change |
|---|---|---|---|
| R1 (must) | the revision guard blocks repair and restore | agree | §3.3.1 **(epoch, revision)** guard; a new epoch for every repair, a restore or tampering; one SQLite transaction for the state and its revision; the timer writes only when behind or after a mismatch; §5.6 repairs through a new epoch; the §4.6 guard includes the epoch; a restore runbook step; `test_projection_repair_new_epoch` |
| R2 (must) | the merge collapses `RECORD_DEPENDENCY` | agree: `persistence.py:510-513`, `MERGE` on type, `ON CREATE SET n += properties(r)`. No other property-keyed relationship type found | §8.1: the merge moves `RECORD_DEPENDENCY` keyed by `record_id`, then recomputes §4.6 and §4.4; the coverage test guards new parallel types; `test_merge_keeps_record_edges` |
| R3 (must) | thread-unsafe hand-over | agree: `consumer.py:706-726`, `control.py:636-642`, `hub.py:260-274` | §8.1: `consumer.call_soon(consumer.add_task_queue, "ingest")`; `ingest` kept in `task_queues`; prefork test |
| M1 | `global_edge` gaps | agree | §4.1 table: the `ignore` pass is idempotent and re-run by the refresh; a reverse pass; §7.6 demo sets `global_edge = true` |
| M2 | `unadopt` hides legacy edges | agree | §4.6: no current owner record → `owner_edge` null and `global_edge` from the legacy count; §8.2: `adopted_by` and `issued_at` stay; `test_unadopt_restores_legacy_count` |
| L1 | the suspicious-version flag is defeated by two uploads | agree | D21 and §8.2: the flag is advisory |
| L2 | stale `_canonical_name` reuse; namespace case | agree | §3.1 paragraph corrected; per-type case table (github, bitbucket, composer lower-case) |
| L3 | heartbeat from a free thread; read-only root | agree | §8.1: `hub.call_repeatedly` from a consumer bootstep; `emptyDir` |
| L4 | owner removal does not invalidate in-flight grants | agree | §11 residual row |
| I4 extra | timestamp format | agree | §6.1 canonical form; `test_issued_at_format_canonical` |

### G.1 What revision 5 did not verify

- **Not probed:**
  - the epoch guard and the new-epoch repair;
  - the `has_owner_record` branch of §4.6 and its
    `[:DESCRIBES|ASSERTS_OWNED]` alternation on v4.24.1;
  - the per-key `RECORD_DEPENDENCY` move in the merge.

  Each has a failing-first test in Appendix B.1.
- `hub.call_repeatedly` for the liveness timer exists
  (`kombu/asynchronous/hub.py:283`), but it was not run.
- The prefork hand-over was not run.
- The search for property-keyed relationship patterns was a text search; a
  pattern built dynamically would not have been found.
- Everything still open in F.1 and E.1.
