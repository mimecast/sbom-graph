# 06 — Software Factory (SF-)

Taxonomy: "Software Factory Threat Taxonomy" by Jonathan Brett Crawley, ostering.com, licensed under CC BY-NC-ND 4.0.

| Prompt | Element | Outcome | ID | Title | Category | Severity | Note |
|---|---|---|---|---|---|---|---|
| SF-WS-A | Operator workstation running `release.sh --push` and `deploy.sh` | finding | SF2 | Images are built, tagged and pushed from a workstation by `release.sh`, outside any reviewed pipeline | Software Factory | Medium | registry push and kube credentials sit on the workstation |
| SF-WS-K | AI coding agents used on this repository (`AGENTS.md`, `cursor.json`) | no exposure | — | — | — | — | agents run under developer review and AGENTS.md security gates; no agent holds release credentials in the design |
| SF-WS-Q | IDE extensions on developer machines | not in scope | — | — | — | — | workstation estate is managed outside this repository |
| SF-WS-J | `.vscode/`, `.cursor/` and git hooks in the repository | no exposure | — | — | — | — | no editor tasks, dev container or committed hooks in the repository |
| SF-WS-10 | `pyproject.toml` dependency names | no exposure | — | — | — | — | every declared package is a known PyPI project; SF1 covers versions |
| SF-WS-9 | `release.sh` and `build-images.sh` on a workstation | finding | SF2 | — | Software Factory | Medium | local build and push skip every pipeline control |
| SF-WS-8 | `uv` and Docker versions on build workstations | finding | SF2 | — | Software Factory | Medium | toolchain versions differ per machine and are not recorded |
| SF-WS-7 | Pre-commit checks for the repository | no exposure | — | — | — | — | `.gitleaks.toml` defines the secret scan; O3 covers enforcement in CI |
| SF-WS-6 | Assistant context sent to model providers | not in scope | — | — | — | — | governed by AGENTS.md privacy-mode rule and the organisation's AI policy |
| SF-WS-5 | Agent-authored changes in this repository | no exposure | — | — | — | — | AGENTS.md requires threat modelling, SAST and review for agent output |
| SF-WS-4 | Remote development environments | not in scope | — | — | — | — | none defined by the repository |
| SF-WS-3 | Local clones holding `values.yaml` overrides | finding | I2 | — | STRIPED-I | Medium | inline secrets in Helm values end up in local files and shell history |
| SF-WS-2 | `uv` and pip index configuration on workstations | finding | SF3 | Internal package names are not registered on PyPI, so a build without the local wheels can resolve an attacker's package | Software Factory | Medium | user-level index config can redirect resolution |
| SF-VC-A | Branch protection on `mimecast/sbom-graph` `main` | not in scope | — | — | — | — | GitHub organisation settings are outside the material reviewed; see Assumptions & Limitations |
| SF-VC-K | Release tags on `mimecast/sbom-graph` | finding | SF2 | — | Software Factory | Medium | images are tagged from whatever the workstation checked out, not from a protected tag |
| SF-VC-Q | Maintainer accounts on GitHub | not in scope | — | — | — | — | organisation SSO and MFA policy outside the repository |
| SF-VC-J | Deploy keys and GitHub apps on the repository | not in scope | — | — | — | — | organisation settings outside the material reviewed |
| SF-VC-10 | Contributors to `mimecast/sbom-graph` | no exposure | — | — | — | — | internal repository with named maintainers |
| SF-VC-9 | Pull request review of large generated changes | no exposure | — | — | — | — | AGENTS.md multi-agent review and SecurityAgent gate apply to every change |
| SF-VC-8 | Commit signatures | finding | C2 | — | Container | Medium | no provenance ties an image to a signed commit |
| SF-VC-7 | `git+` URLs and repository references in manifests | no exposure | — | — | — | — | no dependency is fetched by repository name |
| SF-VC-6 | Git history of the repository | no exposure | — | — | — | — | `.gitleaks.toml` present; no credential found in the tree; O3 covers CI enforcement |
| SF-VC-5 | Repository visibility | not in scope | — | — | — | — | organisation setting |
| SF-VC-4 | GitHub.com hosting | no exposure | — | — | — | — | SaaS, not self-hosted |
| SF-VC-3 | GitHub audit log | not in scope | — | — | — | — | organisation setting |
| SF-VC-2 | Sonatype IQ webhook into `/webhook` | finding | T10 | — | STRIPED-T | Low | signed but replayable |
| SF-ID-A | API tokens held by downstream CI jobs for `trust-check` | finding | S1 | — | STRIPED-S | High | tokens can be minted with no expiry and cannot be revoked |
| SF-ID-K | Workload identity federation | no exposure | — | — | — | — | the system uses no OIDC federation for CI |
| SF-ID-Q | API tokens available to pull-request builds in consumer pipelines | finding | IA1 | API tokens carry the creating user's full rights, so a token issued only to read the gate can also ingest, upload VEX and delete annotations | Identity | Medium | |
| SF-ID-J | API tokens created at `/auth/tokens/create` | finding | IA1 | — | Identity | Medium | no scope claim exists |
| SF-ID-10 | Image or artifact signing keys | finding | C3 | — | Container | Medium | nothing is signed |
| SF-ID-9 | Registry push credential used by `release.sh --push` | finding | SF2 | — | Software Factory | Medium | |
| SF-ID-8 | `docker login` state on build workstations | finding | SF2 | — | Software Factory | Medium | credentials persist in `~/.docker/config.json` |
| SF-ID-7 | Rotation of `JWT_SECRET_KEY`, FalkorDB password and Sonatype credentials | finding | S2 | — | STRIPED-S | Medium | one shared FalkorDB secret means rotation touches every component at once |
| SF-ID-6 | Kubernetes Secrets in the release namespace | finding | I2 | — | STRIPED-I | Medium | |
| SF-ID-5 | FalkorDB credential across environments | no exposure | — | — | — | — | the chart generates a random password per install |
| SF-ID-4 | FalkorDB password copied into API, worker, listener and init-job pods | finding | S2 | — | STRIPED-S | Medium | |
| SF-ID-3 | Personal API tokens per user | finding | S1 | — | STRIPED-S | High | no expiry required; no owner review |
| SF-ID-2 | Debug logging of secrets | no exposure | — | — | — | — | exception detail at debug level only; no secrets logged |
| SF-BS-A | Build host running `build-images.sh` | finding | C2 | — | Container | Medium | no provenance can show what host built an image |
| SF-BS-K | Working tree used by `build-images.sh` | finding | SF2 | — | Software Factory | Medium | builds use whatever is checked out locally, including uncommitted changes |
| SF-BS-Q | Released images versus repository source | finding | SF2 | — | Software Factory | Medium | |
| SF-BS-J | `uv build` backends declared in `pyproject.toml` | no exposure | — | — | — | — | hatchling or setuptools only, no third-party plugins |
| SF-BS-10 | `python:3.14-slim` builder toolchain | finding | C1 | — | Container | Low | pulled by tag |
| SF-BS-9 | Remote build cache | no exposure | — | — | — | — | no shared remote cache |
| SF-BS-8 | `uv pip install` during `docker build` | finding | SF1 | No lockfile exists, so every image build resolves floating `>=` ranges from PyPI | Software Factory | Medium | |
| SF-BS-7 | Image build output | finding | C2 | — | Container | Medium | builds are not reproducible and not attested |
| SF-BS-6 | Generated code | no exposure | — | — | — | — | no code generators in the build |
| SF-BS-5 | Remote execution workers | no exposure | — | — | — | — | builds run locally |
| SF-BS-4 | Gunicorn and Flask settings in images | no exposure | — | — | — | — | no debug mode in images; `FLASK_DEBUG` not set |
| SF-BS-3 | Image layers | no exposure | — | — | — | — | secrets arrive at run time from Kubernetes Secrets; `.dockerignore` excludes `.git` and env files |
| SF-BS-2 | Build inputs recorded by `build-images.sh` | finding | C2 | — | Container | Medium | tool versions and resolved dependencies are not recorded |
| SF-DR-A | Python wheels installed in the builder stage | no exposure | — | — | — | — | wheels run no install scripts; sdists would, and SF1 covers resolution |
| SF-DR-K | `sbom-graph-model`, `sbom-graph-api` and sibling names on PyPI | finding | SF3 | — | Software Factory | Medium | `uv pip install ./deps/*.whl "sbom-graph-api==..."` falls back to the index when a wheel is missing |
| SF-DR-Q | `>=` ranges in every `pyproject.toml` | finding | SF1 | — | Software Factory | Medium | |
| SF-DR-J | Declared dependency names | no exposure | — | — | — | — | names checked against PyPI during the dependency review (§8.2) |
| SF-DR-10 | Ownership of declared PyPI projects | finding | SF1 | — | Software Factory | Medium | an unpinned range picks up a new owner's release |
| SF-DR-9 | Lockfiles | finding | SF1 | — | Software Factory | Medium | none exist to review |
| SF-DR-8 | Maintainers of declared dependencies | finding | SF1 | — | Software Factory | Medium | |
| SF-DR-7 | Automated dependency update bots | no exposure | — | — | — | — | none configured |
| SF-DR-6 | PyPI metadata versus installed wheels | no exposure | — | — | — | — | wheels install what their metadata declares |
| SF-DR-5 | Transitive dependencies of the API image | finding | C2 | — | Container | Medium | no image SBOM lists them |
| SF-DR-4 | Resolver versus scanner trees | finding | SF1 | — | Software Factory | Medium | without a lockfile the scanned tree and the built tree can differ |
| SF-DR-3 | Vendored code | no exposure | — | — | — | — | none in the repository |
| SF-DR-2 | Availability of PyPI packages at build time | no exposure | — | — | — | — | build fails closed if a package disappears |
| SF-SG-A | Scanners run against this repository | finding | O3 | — | Cross-cutting | Medium | CI scanners since 2026-12-30: binaries digest-pinned, actions SHA-pinned, read-only tokens, no secrets in CI |
| SF-SG-K | `/package/<purl>/trust-check` and the CLI's exit code | no exposure | — | — | — | — | no score returns `pass: false`; CLI exits non-zero on any error |
| SF-SG-K | `/package/<purl>/policy` for a purl absent from the graph | finding | SF6 | Policy gate returns pass for packages that are not in the graph at all | Software Factory | Low | |
| SF-SG-Q | `min_score` and `min_confidence` on `trust-check` | finding | SF7 | Trust-gate thresholds are chosen by the caller in query parameters, so the governed team sets its own bar | Software Factory | Medium | |
| SF-SG-Q | Averaged `effective_score` read by `trust-check` and the propagation alert | finding | SF9 | The trust gate and the low-score alert read only the averaged score, so one very weak dependency among healthy ones passed | Software Factory | Medium | mitigated 2026-12-30 (`min_path_score`) |
| SF-SG-K | `trust-check` for an internal package | finding | SF10 | The trust gate could pass an internal package on a stored score from a public-name lookup | Software Factory | Medium | decision B1; mitigated 2026-12-30 |
| SF-SG-J | Bad annotations and VEX that suppress findings | finding | E2 | — | STRIPED-E | High | |
| SF-SG-10 | Gate thresholds in consumer pipeline definitions | finding | SF7 | — | Software Factory | Medium | |
| SF-SG-9 | SBOM ingested versus image deployed | finding | T4 | — | STRIPED-T | Medium | nothing binds an ingested SBOM to an artifact digest |
| SF-SG-8 | Enrichment of components missing from an SBOM | finding | SF8 | The graph cannot tell an incomplete SBOM from a complete one, so omitted components read as absent | Software Factory | Low | |
| SF-SG-7 | LLM reviewers in the gate | no exposure | — | — | — | — | no model in the decision path |
| SF-SG-6 | SBOM parsers in `sbom-graph-model` | no exposure | — | — | — | — | JSON-only parsing, schema checks and a size cap (D1) |
| SF-SG-5 | OSV and OSS Index data freshness | finding | D5 | — | STRIPED-D | Medium | |
| SF-SG-4 | SAST, SCA and IaC scanning of this repository | finding | O3 | — | Cross-cutting | Medium | |
| SF-SG-3 | Graph contents visible to every user | finding | I1 | — | STRIPED-I | Medium | |
| SF-SG-2 | Report volume | no exposure | — | — | — | — | reports are ranked by severity and blast radius |
| SF-PV-A | Image provenance | finding | C2 | — | Container | Medium | no provenance is produced at all |
| SF-PV-K | Admission of unsigned images | finding | C3 | — | Container | Medium | |
| SF-PV-Q | Signer identity checks | finding | C3 | — | Container | Medium | |
| SF-PV-J | Signing keys | finding | C3 | — | Container | Medium | |
| SF-PV-10 | Build level read as source trust | finding | C2 | — | Container | Medium | |
| SF-PV-9 | Attestation subject digests | finding | C2 | — | Container | Medium | |
| SF-PV-8 | Transparency log monitoring | finding | C3 | — | Container | Medium | |
| SF-PV-7 | Completeness of provenance | finding | C2 | — | Container | Medium | |
| SF-PV-6 | Policy fallback to unsigned images | finding | C3 | — | Container | Medium | |
| SF-PV-5 | Verifier trust roots | finding | C3 | — | Container | Medium | |
| SF-PV-4 | `deploy.sh` and manual `helm upgrade` | finding | SF2 | — | Software Factory | Medium | |
| SF-PV-3 | Attestation store | finding | C2 | — | Container | Medium | |
| SF-PV-2 | SLSA or signing claims in the README | no exposure | — | — | — | — | the project claims no SLSA level |
| SF-RG-A | Maintainer accounts for declared PyPI dependencies | finding | SF1 | — | Software Factory | Medium | |
| SF-RG-K | Image tags `1.0.1` and `v4.24.1` | finding | C1 | — | Container | Low | |
| SF-RG-Q | Internal image registry used by `release.sh --registry` | finding | SF2 | — | Software Factory | Medium | a re-run of `release.sh` overwrites the same tag |
| SF-RG-J | Virtual repositories | finding | SF3 | — | Software Factory | Medium | |
| SF-RG-10 | PyPI and Docker Hub infrastructure | finding | C1 | — | Container | Low | |
| SF-RG-9 | Proxies and mirrors | no exposure | — | — | — | — | builds pull from PyPI and Docker Hub directly |
| SF-RG-8 | Names close to `sbom-graph-*` on PyPI | finding | SF3 | — | Software Factory | Medium | |
| SF-RG-7 | Cross-ecosystem mirroring | no exposure | — | — | — | — | Python and OCI only |
| SF-RG-6 | Registry-hosted payloads | no exposure | — | — | — | — | the system downloads no executable content at run time |
| SF-RG-5 | Popularity signals in Scorecard and deps.dev data | finding | T8 | — | STRIPED-T | Medium | stars and downloads feed trust scores |
| SF-RG-4 | Images pushed by `release.sh` | not in scope | — | — | — | — | registry visibility is operator-provided |
| SF-RG-3 | Registry retention | not in scope | — | — | — | — | operator-provided |
| SF-RG-2 | PyPI and Docker Hub availability | no exposure | — | — | — | — | builds fail closed |
| SF-BM-A | `POST /ingest/cyclonedx`, `/ingest/spdx`, `/ingest/sbom` | finding | T4 | — | STRIPED-T | Medium | unsigned, unbound to a digest |
| SF-BM-K | Components omitted from ingested SBOMs | finding | SF8 | — | Software Factory | Low | |
| SF-BM-Q | `POST /ingest/vex` | finding | T7 | — | STRIPED-T | Medium | |
| SF-BM-J | SBOM version stored per application | finding | T4 | — | STRIPED-T | Medium | |
| SF-BM-10 | Purl matching in persistence and enrichment | no exposure | — | — | — | — | purls are normalised at persistence (`persistence.py:732`) before matching |
| SF-BM-9 | CycloneDX and SPDX JSON parsers | no exposure | — | — | — | — | schema-validated, size-capped (D1) |
| SF-BM-8 | Reports and blast radius visible to every user | finding | I1 | — | STRIPED-I | Medium | |
| SF-BM-7 | FalkorDB graph `acme-corp` | finding | R3 | — | STRIPED-R | Low | |
| SF-BM-6 | VEX `not_affected` statements | finding | SF4 | VEX not_affected statements never expire and are not re-checked when the component's SBOM changes | Software Factory | Low | |
| SF-BM-5 | SPDX and CycloneDX models in `sbom-graph-model` | no exposure | — | — | — | — | each format is parsed natively into one model; no converter |
| SF-BM-4 | Dependency relationships | no exposure | — | — | — | — | relationships are the core of the graph |
| SF-BM-3 | Use of ingested SBOMs | no exposure | — | — | — | — | the graph is the consumer and drives the gates |
| SF-BM-2 | Applications without an SBOM | finding | SF8 | — | Software Factory | Low | |
| SF-IM-A | `python:3.14-slim`, `gcr.io/distroless/python3-debian13:nonroot` | finding | C1 | — | Container | Low | |
| SF-IM-K | Dockerfile `FROM` lines | finding | C1 | — | Container | Low | |
| SF-IM-Q | Image layers | no exposure | — | — | — | — | no secret enters the build; see SF-BS-3 |
| SF-IM-J | `uv pip install` in the builder | finding | SF1 | — | Software Factory | Medium | |
| SF-IM-10 | Docker builder on the workstation | finding | SF2 | — | Software Factory | Medium | builder runs with the developer's Docker daemon rights |
| SF-IM-9 | Container start-up | no exposure | — | — | — | — | images fetch nothing on start |
| SF-IM-8 | `falkordb/falkordb-server` | no exposure | — | — | — | — | official publisher image, version-pinned; C1 covers the digest |
| SF-IM-7 | Final image stage | no exposure | — | — | — | — | distroless nonroot |
| SF-IM-6 | Image rebuild cadence | finding | C2 | — | Container | Medium | no scan gate notices an old image |
| SF-IM-5 | Build context | no exposure | — | — | — | — | `.dockerignore` excludes `.git`, IDE and CI folders |
| SF-IM-4 | Wheels copied into `/app/dependencies` | finding | C2 | — | Container | Medium | no image SBOM lists the copied packages |
| SF-IM-3 | Multi-arch images from `--multi-arch` | finding | C2 | — | Container | Medium | neither variant is scanned or signed |
| SF-IM-2 | Image labels | no exposure | — | — | — | — | no downstream tool trusts labels |
| SF-RT-A | Container runtime on cluster nodes | not in scope | — | — | — | — | operator-provided |
| SF-RT-K | Pod security contexts | no exposure | — | — | — | — | no privileged containers; capabilities dropped |
| SF-RT-Q | Host mounts and namespaces | no exposure | — | — | — | — | none in the chart |
| SF-RT-J | Nodes shared with other workloads | not in scope | — | — | — | — | node pools are operator-provided |
| SF-RT-10 | seccomp on every pod | finding | C4 | — | Container | Low | |
| SF-RT-9 | Service-account tokens in pods | finding | C6 | — | Container | Low | |
| SF-RT-8 | Container daemon API | not in scope | — | — | — | — | operator-provided |
| SF-RT-7 | Runtime drift detection | not in scope | — | — | — | — | operator-provided |
| SF-RT-6 | FalkorDB root filesystem | finding | C5 | — | Container | Low | |
| SF-RT-5 | User namespaces | finding | C5 | — | Container | Low | root init containers map to root |
| SF-RT-4 | `resources` limits | no exposure | — | — | — | — | limits on every container |
| SF-RT-3 | Image unpacking | not in scope | — | — | — | — | runtime is operator-provided |
| SF-RT-2 | Pod logs | finding | R2 | — | STRIPED-R | Medium | logs on stdout only |
| SF-OR-A | Kubernetes control plane | not in scope | — | — | — | — | operator-provided |
| SF-OR-K | Roles created by the chart | no exposure | — | — | — | — | the chart creates no Role or binding |
| SF-OR-Q | Admission webhooks | not in scope | — | — | — | — | none installed by the chart |
| SF-OR-J | Admission policy for the release namespace | finding | C3 | — | Container | Medium | |
| SF-OR-10 | Chart Secrets in etcd | finding | I2 | — | STRIPED-I | Medium | |
| SF-OR-9 | Operators | no exposure | — | — | — | — | the chart installs none |
| SF-OR-8 | `helm/charts/sbom-graph/` | no exposure | — | — | — | — | first-party chart with no third-party subcharts |
| SF-OR-7 | NetworkPolicy templates | finding | C7 | — | Container | Medium | |
| SF-OR-6 | Release namespace as boundary | not in scope | — | — | — | — | namespace isolation is operator-provided |
| SF-OR-5 | Node credentials | not in scope | — | — | — | — | operator-provided |
| SF-OR-4 | `automountServiceAccountToken` | finding | C6 | — | Container | Low | |
| SF-OR-3 | API audit logging | not in scope | — | — | — | — | operator-provided |
| SF-OR-2 | Cluster version | not in scope | — | — | — | — | operator-provided |
| SF-DL-A | GitOps controller | no exposure | — | — | — | — | no GitOps controller; Helm is run directly |
| SF-DL-K | CD controller | no exposure | — | — | — | — | no CD controller is deployed |
| SF-DL-Q | Promotion between environments | finding | C1 | — | Container | Low | the same tag is redeployed, not a digest |
| SF-DL-J | Deployment approvals | finding | SF2 | — | Software Factory | Medium | no approval step exists |
| SF-DL-10 | `deploy.sh` with cluster credentials | finding | SF2 | — | Software Factory | Medium | |
| SF-DL-9 | Release channel to other teams | no exposure | — | — | — | — | internal deployment only |
| SF-DL-8 | Shared clusters between staging and production | not in scope | — | — | — | — | operator-provided |
| SF-DL-7 | `values.yaml` feature switches | finding | O2 | — | Cross-cutting | Low | `initData.enabled: true` loads demo data |
| SF-DL-6 | `--values` and `--set` overlays to `helm upgrade` | no exposure | — | — | — | — | overlays come from the operator only; no tenant values |
| SF-DL-5 | `helm rollback` | finding | SF5 | Deployments leave no record of who deployed which image digest | Software Factory | Low | rollback restores a tag whose content may have changed |
| SF-DL-4 | Canary rollout | no exposure | — | — | — | — | single replica, no progressive delivery |
| SF-DL-3 | Helm release history | finding | SF5 | — | Software Factory | Low | |
| SF-DL-2 | Preview environments | no exposure | — | — | — | — | no preview environments exist |
| SF-T10 | Trust chain from PyPI through `uv` to the image and Helm | finding | SF1 | — | Software Factory | Medium | |
| SF-T9 | Tags, versions and `>=` ranges | finding | C1 | — | Container | Low | |
| SF-T8 | Workstation holding push and deploy rights | finding | SF2 | — | Software Factory | Medium | |
| SF-T7 | Builder stage running `uv pip install` | finding | SF1 | — | Software Factory | Medium | |
| SF-T6 | sbom-graph as the guard for downstream pipelines | finding | S2 | — | STRIPED-S | Medium | the gate's store is writable with one shared credential |
| SF-T5 | SBOM checked versus image shipped | finding | T4 | — | STRIPED-T | Medium | |
| SF-T4 | `values.yaml` and Dockerfiles | finding | O3 | — | Cross-cutting | Medium | configuration changes get no security gate |
| SF-T3 | Compromised trust scores propagating to consumers | finding | T9 | — | STRIPED-T | Medium | |
| SF-T2 | PyPI, Docker Hub and the upstream APIs | finding | T8 | — | STRIPED-T | Medium | |
| SF-T1 | Audit fields and logs in the attacked systems | finding | R3 | — | STRIPED-R | Low | |
