# AGENTS.md — sbom-graph-model

Technical context for the model library. The working agreements, workflow and
quality gates are in the [root `AGENTS.md`](../AGENTS.md); everything there
applies here.

This is a library: it must not configure logging, read secrets on import, or
start threads. Applications (the API, the enrichment workers) do that.

## Threat model

There is one threat model for the whole repository:
[`../threat-model.md`](../threat-model.md), assembled from
`../threat-model.parts/`. This sub-project's `threat-model.md` is only a
pointer to it. Findings that concern this component: T4, T6, T16, R2, I8, I12, E6, D1, D9, D10, and the no-exposure Cypher-injection row STR·T2 in §6e. Open items found
when the component model was folded in: T16, D9, D10, I12.

When a change affects a finding or a trust boundary, update the finding in
`../threat-model.parts/`, reassemble, and run the checks listed in the root
`AGENTS.md` ("Quality gates"). Cite findings by ID in code comments, for
example `# threat model S1`.

## Shared modules other sub-projects rely on

- **`log_redaction`**: `install_redaction()` wraps the log record factory so
  every record has secrets masked (root `AGENTS.md` rule 10). The API and the
  enrichment workers call it at start-up. The release listener carries a
  byte-identical copy, checked by its `tests/test_log_redaction_copy.py`, so
  after changing this file, copy it to
  `sonatype-lifecycle-release-listener/src/sonatype_lifecycle_release_listener/`.
  Add a test in `tests/test_log_redaction.py` for every new secret shape, and
  keep the adversarial-input (linear time) tests passing.
- **`k8s_service_host`**: see below.
- **`internal_guard`**: `InternalGuard`, used by every enrichment certifier
  (through `sbom_graph_enrichment.upstream.internal_guard`, a re-export) and by
  the API's trust-check. It fails closed: never add a path that treats a
  load failure as "external". Its tests are in the enrichment project
  (`tests/test_depsdev_internal_guard.py`) and here (`tests/test_internal_guard_ready.py`).
- **`upstream_key`**: `upstream_key_for_purl`, `upstream_version_for_purl` and
  `parse_upstream_purl` are the only place a purl becomes a deps.dev package
  identity. Ingest (`Persistence.create_project_version`) and the enrichment
  task's deps.dev path both use them
  (`docs/design/dependency-freshness-upstream.md` §4.1, §4.2), so keep the
  signatures stable and add a case to `tests/test_upstream_key.py` for every
  purl rule you change. Its output names packages to an external service:
  keep the rejections (`repository_url`, unsupported types, dot or empty
  segments, control and format characters).
- **`freshness_rows`**: the precomputed rows of the dependency-freshness
  report (`docs/design/dependency-freshness-upstream.md` §15), written by the
  enrichment task `refresh_freshness_rows` and read by the API. It also holds
  the status, rank, pair and library-key Cypher fragments that the API's live
  query uses, so the two cannot drift. Changing a fragment changes both: run
  `sbom-graph-api/tests/test_dependency_freshness_precomputed.py` (parity,
  needs FalkorDB). Keep the reader-safety invariants of `rebuild` (allocate
  before deleting, delete only older generations and never the current slot,
  check rows and summaries inside the flip query, flip only forward, grace
  period; design §15.4), the not-listed rule in stored data, and the summary
  display taken from stored rows, never from a node by id (ids are reused).

## Domain Context

- **Ingest-time freshness fields** (`docs/design/dependency-freshness-upstream.md`):
  `create_project_version` writes `upstream_key` on external nodes only, in
  the same MERGE query, guarded by `NOT n:INTERNAL` and the configured
  `FALKORDB_INTERNAL_LABEL`. The processors' `dependency_graph`
  (`SbomDependencyGraph`) goes to `create_sbom_record(dependency_graph=...)`;
  both ingest paths (the enrichment worker's `ingest_tasks.py` and the API's
  synchronous `routes/ingest.py`) must pass it. Never backfill a guess: a
  record without `has_dependency_graph` means approximate.

- **Internal prefix functionality**: The `Persistence` class supports `internal_prefixes` to mark projects as INTERNAL based on configurable field prefixes (`group`, `name`, `purl`). Use `parse_internal_prefixes()` to parse env strings and `is_internal(project)` to check a project. Rules match the raw values and every canonical spelling of the purl (`upstream_key.matches_internal_rules`, review finding H1); keep that in step with `upstream_key` so no spelling of an internal package gets a key. Document any changes to this behavior.

- **Version identity (lead L8, decision F1)**: a Version is identified by `name`, `project_name`, `project_group`, `package_url` only; type and internal labels are set after the lookup (`Application` wins; the configured internal label is added, never removed). Never put a label back in a Version identity pattern. A missing identity value is equal only to a missing value: build every Version write and lookup by identity with `Persistence._identity_match` (present fields in the map, `IS NULL` guards for the missing ones), never with a map that just leaves the null fields out. FalkorDB's MERGE cannot carry the guards, so `create_project_version` is a guarded `OPTIONAL MATCH` + conditional `CREATE` + guarded `MATCH` in one query; keep the guard on the `OPTIONAL MATCH` itself (FalkorDB v4.24.1 drops a `WITH ... WHERE` after a leading `OPTIONAL MATCH`; `EXISTS {}` is unsupported), and test changes on a real graph (`tests/test_identity_missing_falkordb.py`). The `*_by_name` links take `package_url=`; pass it whenever the component has one, and they match a missing version as `IS NULL` (review L2). Ingest links the `SBOMRecord` by identity too (`link_version_to_sbom_record_by_name`, review M1); the purl-only `link_*` methods are for package-level facts (licence from ClearlyDefined, trust score, VEX, policy, contact). Values read from documents go through `identity_text.coerce_identity` (review M2): numbers become text, other types raise `IdentityTypeError`, whose message names the type only; never log the value. The repairs count such nodes as `invalid` and never fail on them. Identity text (those four values, and any purl used to find a Version) goes through `identity_text.normalise_identity` before it reaches a query: FalkorDB v4.24.1's index cannot find a blank or whitespace-padded string and returns padded values for the stripped one (review D3). Never store or look up raw identity text; a blank `project_name` is refused. `merge_duplicate_versions` is the one-off repair for older graphs (it normalises first, then merges by the whole normalised tuple, never across groups); it cannot split occurrences that ingest mis-merged before F1. `report_mismerges` is the read-only report of those (pairs with evidence, and the pre-2.0.0 SBOM records not re-ingested); keep it read-only, and keep its pairing rule in step with `_identity_match` (`tests/test_report_mismerges_falkordb.py`).

- **Keyed node keys (decision F2)**: the other indexed string keys (`Persistence.KEYED_NODE_KEYS`: `Defect.id`, `License.spdx_id`, `PointOfContact.email`, `SourceRepository.url`, `TrustScore.purl`, `SBOMRecord.record_id`, `PolicyAnnotation.annotation_id`, `VexStatement.statement_id`) are normalised at every write and lookup in `Persistence` (licences through `_license_key`) and where the processors and the VEX reader build them; a blank key is not written. Add a new indexed string key to `KEYED_NODE_KEYS` and normalise it the same way. `merge_duplicate_keyed_nodes` (script flag `--keyed-entities`) repairs older graphs and leaves blank-key nodes in place. In repair queries, find nodes by `UNWIND $ids AS i MATCH (n) WHERE id(n) = i` (an id seek); `id(n) IN $ids` scans the label and made the repair ten times slower.

- **Kubernetes host resolution (`k8s_service_host.resolve_k8s_service_link_host`)**: Returns the input host unchanged by default. Service-link ClusterIP fallback (reading `<NAME>_SERVICE_HOST` env vars injected by kubelet when `enableServiceLinks: true`) is **opt-in** via `FALKORDB_USE_SERVICE_LINK=true`. The opt-in default exists because the Python redis client validates TLS certificates against the host in the connection URL; substituting a ClusterIP causes `CERTIFICATE_VERIFY_FAILED: IP address mismatch` because the cert SAN is the cluster DNS name. Only enable the opt-in when TLS to FalkorDB is disabled AND cluster DNS is unavailable in the pod. Helm deployments should additionally set `enableServiceLinks: false` on the pod spec so kubelet does not inject the env vars at all.
