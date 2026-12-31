# sbom-graph-model

A Python library for parsing CycloneDX, SPDX, and OpenVEX documents and persisting the extracted data into a [FalkorDB](https://www.falkordb.com/) graph database. Designed as a reusable component for both bulk importers and webhook-driven microservices that process SBOMs produced during release pipelines.

## Architecture

The library models software supply-chain data as a property graph with the following structure:

```
Project ──HAS_VERSION──▶ Version ──DEPENDENCY_VERSION──▶ Version
                             │
                             ├──VERSION_DEFECT──▶ Defect
                             ├──VERSION_VEX──▶ VexStatement
                             ├──VERSION_SOURCE──▶ SourceRepository
                             ├──HAS_TRUST_SCORE──▶ TrustScore
                             └──PRODUCED_BY_SBOM──▶ SBOMRecord
```

### Modules

| Module | Purpose |
|---|---|
| `sbom_graph_model.model` | Data models — enums (`RiskStatus`, `DefectType`, `ProjectType`, `VexStatus`), node classes (`Project`, `Version`, `Defect`, `License`, `SBOMRecord`, `VexStatement`, `PolicyAnnotation`, `PointOfContact`, `SourceRepository`, `TrustScore`), and edge classes. |
| `sbom_graph_model.persistence` | FalkorDB persistence layer — parameterised Cypher queries for creating nodes, edges, indexes, and computing centrality scores. |
| `sbom_graph_model.cyclonedx` | CycloneDX SBOM processor — parses CycloneDX JSON, extracts components, dependencies, and vulnerabilities, then persists them via the persistence layer. |
| `sbom_graph_model.spdx` | SPDX SBOM processor — parses SPDX 2.3 JSON, extracts packages, relationships, licenses, and source repositories. |
| `sbom_graph_model.vex` | OpenVEX processor — parses OpenVEX documents and persists VEX statements linked to defects and versions. |
| `sbom_graph_model.vcs` | VCS utilities — `parse_repo_url`, `is_known_git_host`, `KNOWN_GIT_HOSTS` for normalising and validating repository URLs. |
| `sbom_graph_model.upstream_key` | Package identity for deps.dev — `upstream_key_for_purl`, `upstream_version_for_purl`, `parse_upstream_purl` (see [Upstream package identity](#upstream-package-identity)). Import from the module; it is not re-exported from the package. |
| `sbom_graph_model.internal_guard` | `InternalGuard`: whether a purl names an internal package (internal label, prefix rules in any spelling, or the deps.dev key of an internal node), failing closed. The workers ask it before every external request; the API's trust-check asks it too. `ready()` says whether its answer is exact. Import from the module. |

## Requirements

- Python >= 3.14
- A running [FalkorDB](https://www.falkordb.com/) instance accessible over TLS with authentication enabled

## Installation

The project uses [uv](https://docs.astral.sh/uv/) for dependency management and [Hatchling](https://hatch.pypa.io/) as the build backend.

```bash
# Clone the repository
git clone <repository-url>
cd sbom-graph-model

# Install dependencies with uv
uv sync
```

To install the package into another project:

```bash
uv add sbom-graph-model
```

### Building the wheel

Other projects in the monorepo (e.g. `sonatype-lifecycle-release-listener`) depend on the built
wheel from `dist/`. Build it with:

```bash
cd sbom-graph-model
uv build
```

This produces `dist/sbom_graph_model-<version>-py3-none-any.whl`. The repo
root build script (`./build-images.sh`) runs this automatically before building
Docker images that depend on it.

## Usage

### Connecting to FalkorDB

All connections to FalkorDB **must** use TLS and authentication.

```python
from sbom_graph_model import Persistence

persistence = Persistence(
    host="falkordb.example.com",
    port=6380,
    graph_name="appsec",
    password="your-password",
    ssl=True,
    ssl_ca_certs="/path/to/ca-cert.pem",
)

# Create indexes for query performance (idempotent; returns counts)
persistence.create_indexes()  # {"created": n, "existing": n, "failed": n}
```

With TLS, the server certificate must name the host you connect to: a DNS
host name is verified (`ssl_check_hostname=True`). The `falkordb` client
turns verification off by default, so every client in this repository sets it
from one rule, `sbom_graph_model.falkordb_tls.hostname_check_kwargs`. An
IPv4-literal host cannot be verified against the chart's certificates (they
name the Service's DNS names), so it needs mutual TLS
(`ssl_certfile`/`ssl_keyfile`) and is refused without it (CWE-297). Before
2026-12-30 no DNS host name was verified.

`create_indexes()` is safe to call at every start: FalkorDB v4.24.1 has no
`IF NOT EXISTS`, and its "already indexed" reply counts as existing. Any other
failure is logged once at ERROR with its traceback and counted, never raised.
The API (`create_app`) and every enrichment and ingest worker process
(`worker_process_init`) call it at start-up; before 2026-12-30 nothing in
production did. The indexes include `Version.package_url`, the match key of
the purl lookups (1,000 lookups over 42,000 Version nodes: 2.3 s without it,
0.3 s with it; `tests/test_ingest_cost_falkordb.py`).

`Persistence` also accepts `socket_timeout` and `socket_connect_timeout`
(seconds, default no limit), passed to the FalkorDB client.

### Version identity

`create_project_version` finds or creates a `Version` node by its identity
properties only: `name`, `project_name`, `project_group` and `package_url`.
**A missing value is equal only to a missing value** (decision F1,
2026-12-31): a field that the component does not have must be missing on the
node too, and a field it has must be equal. So a no-group, no-purl
`left-pad@1.3.0` is its own node, never the `acme` group's node with a purl.
FalkorDB's `MERGE` cannot say "missing", so the write is one query that looks
the node up with `IS NULL` guards for the missing fields and creates it when
there is none (FalkorDB runs a writing query under the graph's write lock, so
concurrent ingests of one identity still make one node). The same exact match
is used by `create_dependency`, `create_version_defect`, the `scan_ids`
append and the `*_by_name` links; the `*_by_name` methods take a
`package_url=` keyword (without it, only a node without a purl matches), and
a missing version matches the node stored without one (review L2), so a
version-less component gets its licence and source edges. Ingest links each
occurrence to its `SBOMRecord` the same way (review M1);
`link_version_to_sbom_record(purl, ...)` links every node with the purl and
is not for ingest. A dependency or defect end with neither a group nor a purl
is now linked to the one node without either (it was refused as ambiguous),
and a purl must be equal, not only share the prefix up to the version.

**Identity values must be text** (review M2, 2026-12-31;
`identity_text.coerce_identity`). A number is stored as its decimal text, so
a version `1` and `"1"` are one node. Any other type (a bool, a list such as
`"group": ["acme"]`, a map) is refused with a warning that names the type,
never the value: the processors skip that component (dropping the field would
give it another package's identity), a root component with one makes the
document invalid, and a licence, repository URL or vulnerability id of such a
type is skipped alone. `Persistence` refuses such a value too. Labels are set after the
lookup, in the same query:

- exactly one type label, and `Application` wins: a package that is the root
  of its own SBOM and a component of another is one `Application` node (the
  `type` property follows the label);
- the internal label (`FALKORDB_INTERNAL_LABEL`, default `INTERNAL`) is added
  when the prefix rules say so, and never removed by ingest; adding it also
  removes an `upstream_key` that another ingest path set;
- `upstream_key` is set only when the node has neither `INTERNAL` nor the
  configured label after that.

**Identity text is normalised** (`sbom_graph_model.identity_text`, review D3,
2026-12-30). FalkorDB v4.24.1's index trims ASCII whitespace from a string
when it indexes it but not when it looks it up: on an indexed graph a lookup of
`""`, `" "` or `" acme"` finds nothing (so `MERGE` made a new node on every
ingest and no edge could find it), and a lookup of `"acme"` also returned
nodes stored as `" acme"`. So the four identity values are stripped of
leading and trailing ASCII whitespace, and a value that is then empty is null
(`"group": ""` is no group). Both processors do this when they parse, and
every `Persistence` method that finds a `Version` by identity or purl does it
again, so a direct caller gets the same result. An empty or blank
`project_name` is refused (warning logged, nothing written): no node is
stored without one. A blank
version is treated as a missing one (the processors' `UNKNOWN` for a root).

Before 2026-12-30 the type and internal labels were part of the MERGE pattern,
and blank or padded identity text was stored as given, so one package could
have two or more nodes. To merge those, run once after upgrading (not run
automatically; idempotent):

```bash
# Same variables as the enrichment workers: FALKORDB_HOST, FALKORDB_PORT,
# FALKORDB_GRAPH_NAME, FALKORDB_USERNAME, FALKORDB_PASSWORD, FALKORDB_SSL,
# FALKORDB_CACERTS, FALKORDB_CLIENT_CERT, FALKORDB_CLIENT_KEY,
# FALKORDB_INTERNAL_LABEL.
python -m sbom_graph_model.merge_duplicate_versions --dry-run   # counts only
python -m sbom_graph_model.merge_duplicate_versions             # merge, then refresh flags
python -m sbom_graph_model.merge_duplicate_versions --skip-flags
```

It prints a JSON summary (`normalised`, `groups`, `removed`, `flags`, and
`keyed` with `--keyed-entities`, below). It
first puts every node's identity in the normalised form above (`normalised`
counts the nodes changed; the dry run counts them too), reading the
identities in pages by node id. Each group of nodes with equal normalised
identity properties (a missing value equal only to missing, so `""` and null
are one) is then merged into its lowest-id node: every
relationship moves to it with its properties (an equal one it already has
wins; edges inside the group are dropped), labels are united by the rules
above, properties are united with the kept node's values winning,
`scan_ids` are joined, and a node that ends up internal loses `upstream_key`.
It never merges across groups: a node without a group (or purl) stays apart
from one with it. A number stored as identity becomes its text; a node with
another type of identity value is skipped and counted as `invalid` (left in
place), so the run never fails on it. The same is available as
`Persistence.merge_duplicate_versions(dry_run=...)`. On 100,000 Version nodes
with 1,000 duplicates it took 3.2 s (dry run) and 6.2 s (repair), with a peak
of 54 MB of Python memory.

**Upgrading past decision F1 (2026-12-31).** Before it, an occurrence with a
missing group or purl was merged into an existing node of the same name and
version that had them, and its `scan_ids` and edges were added there. Those
past mis-merges are **not undone** by any tool: the graph no longer records
which occurrence each edge or scan id came from, so the node cannot be split
back. Re-ingesting the affected SBOMs creates the correct separate nodes and
edges (the wrongly added edges and scan ids stay on the grouped node until it
is cleaned up by hand or the graph is rebuilt).

To find what to re-ingest and check, run the read-only report (same
environment variables as the repair; it never writes):

```bash
python -m sbom_graph_model.report_mismerges > mismerges.json
python -m sbom_graph_model.report_mismerges --max-items 100   # shorter lists
```

It prints JSON with complete `counts` and lists capped by `--max-items`
(default 1,000; `truncated` says when a list was cut):

- `pairs`: a *specific* node and an *under-specified* node of the same
  project, whose present identity fields are equal to the specific node's and
  which lacks at least one of its fields (`missing_fields`: `name`,
  `project_group` or `package_url`). That is the form which merged into the
  specific node before F1. `evidence`, strongest first: `shared_parent` (a
  parent depends on both; `shared_parent_ids` are the parents whose edge to
  the specific node is suspect), `shared_record` (one SBOM record is linked
  to both), `coexisting` (both exist; a node created by re-ingesting under
  2.0.0 shows up here too). `specific_record_ids` are the SBOM records linked
  to the specific node, one of which may have described the under-specified
  form.
- `records_not_reingested`: SBOM records ingested before 2.0.0 (they have no
  `has_dependency_graph`, which every 2.0.0 ingest writes) for which no 2.0.0
  record has the same `document_hash`. A mis-merge that left neither node
  behind leaves no other trace, so these are the SBOMs to re-ingest.

Identities are compared in their stored form, so it gives the same answer
before and after `merge_duplicate_versions`; a node whose identity is not
text or a number is counted as `invalid`. On 100,000 Version nodes with 5,000
pairs and 10,000 records it took 4.9 s, with a peak of 48 MB of Python memory.

**Other keyed nodes** (decision F2, 2026-12-31). `Defect.id`,
`License.spdx_id`, `PointOfContact.email`, `SourceRepository.url`,
`TrustScore.purl`, `SBOMRecord.record_id`, `PolicyAnnotation.annotation_id`
and `VexStatement.statement_id` are indexed string keys with the same index
defect. Every `Persistence` method that writes or looks up one of them, the
processors and the VEX reader normalise it the same way
(`normalise_identity`; for a licence after the freetext clean-up), and a blank
key means "no such entity": nothing is written, and a warning without the
value is logged. To repair a graph written before, add `--keyed-entities`:

```bash
python -m sbom_graph_model.merge_duplicate_versions --keyed-entities --dry-run
python -m sbom_graph_model.merge_duplicate_versions --keyed-entities
```

`keyed` then holds, per `Label.property`, the keys `normalised`, the
duplicate `groups` merged into their lowest-id node (relationships, labels and
properties as above, the kept node's values winning) and the nodes `removed`;
`blank` counts nodes whose key is blank, and `invalid` those whose key is not
text or a number; both are left in place for a person to decide on (no lookup
can reach them). The same is available as
`Persistence.merge_duplicate_keyed_nodes(dry_run=...)`; on 100,000 `Defect`
nodes with 1,000 duplicates it took 1.4 s (dry run) and 4.1 s, peak 23 MB.

### Licence risk category

`create_license` always sets `risk_category` on a new `License` node
(`unknown` unless given), but on an existing one only a real classification
(`permissive`, `weak_copyleft`, `strong_copyleft`, `proprietary`) replaces it.
SBOM ingest passes `unknown` for every licence, so it never downgrades a
licence the enrichment workers classified (before 2026-12-30 every ingest did).

### Internal prefix configuration

Projects can be marked as INTERNAL based on configurable field prefixes (e.g., group, name, or purl). Use `internal_prefixes` to supply a list of `(field, prefix)` tuples, or parse from an environment variable with `parse_internal_prefixes()`:

```python
from sbom_graph_model import Persistence

# Parse from env string: "field:prefix,field:prefix,..."
prefixes = Persistence.parse_internal_prefixes("group:com.acme,name:acme-")

persistence = Persistence(
    host="localhost",
    port=6379,
    graph_name="test",
    password="",
    internal_prefixes=prefixes,
)

# Check if a project matches any internal prefix
if persistence.is_internal(project):
    # Project receives INTERNAL label in the graph
    ...
```

- **`internal_prefixes`** — List of `(field, prefix)` tuples. Supported fields: `group`, `name`, `purl`. A project is INTERNAL if any of its field values start with the corresponding prefix.
- **`parse_internal_prefixes(env_value)`** — Static method to parse a comma-separated string like `"group:com.acme,name:acme-"` into the list format expected by the constructor.
- **`is_internal(project)`** — Returns `True` if the project matches any configured internal prefix, as spelled in the SBOM or in any canonical spelling of its purl (below).

Rules are matched against the raw `group`, `name` and `purl` *and* against the
canonical identity that `upstream_key` (the name sent to deps.dev) is built
from (`sbom_graph_model.upstream_key.matches_internal_rules`): the purl with
its type lower-cased and its path percent-decoded once, an npm scope with its
`@`, the purl's namespace as a group (so an SPDX component whose group is its
supplier still matches `group:com.acme` through `pkg:maven/com.acme/...`),
and PEP 503 / lower-case names for PyPI / NuGet. A `purl:` rule is normalised
the same way, so `purl:pkg:npm/%40acme/`, `purl:pkg:NPM/@acme/` and
`purl:pkg:npm/acme/` are one rule. Matching is still a prefix match on each
spelling. Before 2026-12-30 only the raw strings were compared, and
`pkg:npm/%40acme/x`, `pkg:npm/acme/x`, `pkg:NPM/@acme/x` or a supplier group
looked external (review finding H1). A `key:` rule over the upstream key
itself was considered and not added: the canonical spellings cover the same
cases with the rule fields operators already use. The admin back-fill
(`apply_internal_label_for_prefix_rules`) matches the same way: it reads every
`Version`'s group, name and purl in id pages, decides in Python
(`upstream_key.rule_matches` over `identity_forms`) and labels by id. A node it
labels loses `upstream_key` and, unless `upstream_source` is `ingested`, the
stored deps.dev answer (`UPSTREAM_LOOKUP_FIELDS`); an ingest that finds a node internal does the same.
Before 2026-12-30 it compared the raw values in Cypher, so nodes internal only
by a canonical spelling stayed unlabelled until their next ingest.

### Processing SBOMs (CycloneDX, SPDX, OpenVEX)

**CycloneDX:**

```python
import json
from sbom_graph_model.cyclonedx import CycloneDXProcessor

processor = CycloneDXProcessor(persistence=persistence)

with open("sbom.cdx.json") as f:
    sbom_data = json.load(f)

projects, dependencies, defects = processor.process_cyclone_dx_json(
    app_id="lifecycle-hash",
    public_app_id="my-application",
    gitlab_project_url="https://gitlab.example.com/org/my-application",
    json_data=sbom_data,
)
```

**SPDX:** Use `sbom_graph_model.spdx.SPDXProcessor` for SPDX 2.3 JSON documents.

**Is "direct" really direct?** After processing, each processor's
`dependency_graph` attribute is an `SbomDependencyGraph`: the root's purl and
version key (`root_purl`, `root_project_group`, `root_project_name`,
`root_version`), `unlinked_count` and `has_dependency_graph`. Pass it to
`Persistence.create_sbom_record(..., dependency_graph=processor.dependency_graph)`
so the `SBOMRecord` says whether its root's dependency edges can be trusted
(`docs/design/dependency-freshness-upstream.md` §4.5):

- **CycloneDX:** components that the `dependencies` section does not mention
  are attached to the root, so they look direct; `unlinked_count` counts them.
  `has_dependency_graph` is true only when `unlinked_count` is 0 and the root
  has its own `dependencies` entry. A `dependencies` entry without `dependsOn`
  is a leaf.
- **SPDX:** `has_dependency_graph` is true only when the root has a
  `DEPENDS_ON` relationship to a package in the document; `DESCRIBES` and
  `CONTAINS` do not count. `unlinked_count` is always 0.

Records ingested without these fields (before 2026-12-30) have none of them,
and readers must treat them as approximate.

**OpenVEX:** Use `sbom_graph_model.vex.VexProcessor` to parse OpenVEX documents and persist VEX statements.

### Working with models directly

```python
from sbom_graph_model import Project, Version, Defect, RiskStatus, ProjectType

project = Project()
project.name = "my-service"
project.group = "com.example"
project.type = ProjectType.Application
project.purl = "pkg:maven/com.example/my-service@1.0.0"

version = Version()
version.version = "1.0.0"
version.project = project

persistence.create_project_version(version)
```

### Upstream package identity

`create_project_version` sets `upstream_key` (`"<SYSTEM>:<canonical name>"`,
e.g. `MAVEN:org.apache.logging.log4j:log4j-core`, `NPM:@babel/core`,
`PYPI:zope-interface`) on every external `Version` node whose purl deps.dev
covers. Internal nodes (by `INTERNAL_PREFIXES` in any canonical spelling, or
already carrying `INTERNAL` or `FALKORDB_INTERNAL_LABEL`) get no key. `create_indexes` adds an
index on `Version.upstream_key`; the ingest write does not need it, and
readers that page by key are only slower without it. The key comes from one
pure function, also used by the enrichment task that asks deps.dev for the
latest release:

```python
from sbom_graph_model.upstream_key import (
    parse_upstream_purl,
    upstream_key_for_purl,
    upstream_version_for_purl,
)

upstream_key_for_purl("pkg:npm/%40babel/core@7.0.0?x=y")   # "NPM:@babel/core"
upstream_key_for_purl("pkg:deb/debian/curl@7.5")           # None (not covered)
upstream_version_for_purl("pkg:npm/lodash", "4.17.21")     # "4.17.21" (fallback)
parse_upstream_purl("pkg:golang/golang.org/x/net@v0.17.0")
# UpstreamPurl(system="GO", name="golang.org/x/net", version="v0.17.0")
```

Systems: `GO`, `RUBYGEMS`, `NPM`, `CARGO`, `MAVEN`, `PYPI`, `NUGET` (purl types
`golang`, `gem`, `npm`, `cargo`, `maven`, `pypi`, `nuget`). Qualifiers and
subpath are stripped, and each component is percent-decoded once. Maven names
are `group:artifact`, npm `@scope/name`, PyPI PEP 503, NuGet lowercase, Go the
module path. The result is `None` for other types, a `repository_url`
qualifier (a private registry, never sent to deps.dev), and an empty, `.`,
`..` or otherwise invalid path segment. To build a deps.dev path, encode the
parsed `name` once with `urllib.parse.quote(name, safe="")`.

## Security Requirements

- **TLS only** — The persistence layer enforces TLS for all FalkorDB connections (`ssl=True` by default).
- **Authenticated access** — A password is required when constructing a `Persistence` instance.

## Development

### Running tests

```bash
uv run pytest
```

### Running tests with coverage

```bash
uv run pytest --cov=sbom_graph_model --cov-report=html
```

### Project structure

```
sbom-graph-model/
├── src/
│   └── sbom_graph_model/
│       ├── __init__.py              # Public API exports
│       ├── model.py                 # Data models (nodes, edges, enums)
│       ├── persistence.py           # FalkorDB persistence layer
│       ├── cyclonedx/
│       │   ├── __init__.py
│       │   └── processor.py         # CycloneDX SBOM parser
│       ├── spdx/
│       │   └── processor.py        # SPDX 2.3 processor
│       ├── upstream_key.py          # deps.dev package identity (upstream_key)
│       ├── identity_text.py      # normalised form of identity text and node keys (D3, F2)
│       ├── merge_duplicate_versions.py  # one-off: merge duplicate Version (and keyed) nodes
│       ├── report_mismerges.py  # read-only: suspected pre-2.0.0 mis-merges, records to re-ingest
│       ├── vex.py                   # OpenVEX processor
│       └── vcs.py                   # VCS utilities (parse_repo_url, etc.)
├── tests/
├── pyproject.toml                   # Project metadata and dependencies
├── Jenkinsfile                      # CI/CD pipeline
├── sonar-project.properties         # SonarQube configuration
└── README.md
```

## CI/CD

The project uses a Jenkins pipeline (`Jenkinsfile`) with the `mc-pipe` shared library. Builds run on `rocky` agents and support packaging via `pyproject.toml`.

## Public API

All public types are re-exported from the top-level package:

```python
from sbom_graph_model import (
    # Enums
    RiskStatus,
    DefectType,
    ProjectType,
    VexStatus,
    # Node models
    Version,
    Project,
    Defect,
    License,
    SBOMRecord,
    VexStatement,
    PolicyAnnotation,
    PointOfContact,
    SourceRepository,
    TrustScore,
    # Edge models
    VersionDefect,
    DependencyVersion,
    HasVersion,
    # Persistence
    Persistence,
    # VCS utilities
    KNOWN_GIT_HOSTS,
    is_known_git_host,
    parse_repo_url,
)
```

## License

Open Source - MIT

## Contributing

Contact the Brett Crawley for contribution guidelines.
