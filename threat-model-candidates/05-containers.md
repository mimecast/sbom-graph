# 05 — Containers (CN·)

| Prompt | Element | Outcome | ID | Title | Category | Severity | Note |
|---|---|---|---|---|---|---|---|
| CN·IM1 | `FROM python:3.14-slim`, `gcr.io/distroless/python3-debian13:nonroot`, `falkordb/falkordb-server:v4.24.1` (was v4.18.11) | finding | C1 | Base and runtime images are referenced by mutable tag, not digest | Container | Low | |
| CN·IM2 | `ARG PYTHON_PACKAGE_VERSION` in three Dockerfiles | no exposure | — | — | — | — | only a version string passes as a build arg |
| CN·IM3 | Final stage `gcr.io/distroless/python3-debian13:nonroot` | no exposure | — | — | — | — | distroless, no shell or package manager, non-root |
| CN·IM4 | `build-images.sh` image outputs | finding | C2 | Images ship without a per-image SBOM, vulnerability gate or build provenance | Container | Medium | |
| CN·IM5 | `uv pip install ./deps/*.whl` in the builder stage | finding | SF1 | No lockfile exists, so every image build resolves floating `>=` ranges from PyPI | Software Factory | Medium | |
| CN·IM6 | Builder host running `build-images.sh` | finding | C2 | — | Container | Medium | no provenance attestation |
| CN·RG1 | `sbomGraphApi.image.tag: 1.0.1` and `falkordb.image.tag` | finding | C1 | — | Container | Low | |
| CN·RG2 | Image registry push credentials used by `release.sh --push` | finding | SF2 | Images are built, tagged and pushed from a workstation by `release.sh`, outside any reviewed pipeline | Software Factory | Medium | |
| CN·RG3 | Pod image references in chart templates | finding | C3 | No signature verification or admission policy constrains what the namespace runs | Container | Medium | |
| CN·RG4 | `falkordb/falkordb-server` from Docker Hub | no exposure | — | — | — | — | single named public image, version-pinned; digest covered by C1 |
| CN·RG5 | Image registry pull authentication | not in scope | — | — | — | — | registry is operator-provided |
| CN·RT1 | FalkorDB fix-permissions init and `_helpers.tpl:421` wait container | finding | C5 | FalkorDB pod runs root init containers and a writable root filesystem | Container | Low | |
| CN·RT2 | Volume definitions in chart templates | no exposure | — | — | — | — | no hostPath mounts; PVC, Secret and emptyDir only |
| CN·RT3 | `securityContext.capabilities` in chart templates | no exposure | — | — | — | — | `drop: [ALL]`, no escalation; one `CHOWN` init |
| CN·RT4 | Pod `securityContext` in chart templates | finding | C4 | No seccomp profile is set on any workload | Container | Low | |
| CN·RT5 | `resources` blocks in chart templates | no exposure | — | — | — | — | limits on every container |
| CN·RT6 | `enrichment-ingest-worker` parsing uploaded SBOMs | no exposure | — | — | — | — | restricted security context, JSON-only parsing, no execution path |
| CN·OR1 | Kubernetes API server and kubelet | not in scope | — | — | — | — | control plane is operator-provided; chart creates no RBAC |
| CN·OR2 | Human and CI cluster authentication | not in scope | — | — | — | — | operator-provided |
| CN·OR3 | Roles and RoleBindings created by the chart | no exposure | — | — | — | — | chart creates no Role, ClusterRole or binding |
| CN·OR4 | `automountServiceAccountToken` in pod specs | finding | C6 | Service-account tokens are auto-mounted into pods that never call the Kubernetes API | Container | Low | |
| CN·OR5 | `enrichment-networkpolicy.yaml` and the FalkorDB Service | finding | C7 | — | Container | Medium | v1 S5 |
| CN·OR5 | `enrichment-networkpolicy.yaml` pod selection | finding | C8 | The enrichment NetworkPolicy did not select the ingest-worker pods | Container | Low | mitigated 2026-12-30; from the enrichment component model |
| CN·OR5 | `enrichment-networkpolicy.yaml` internet egress `ipBlock` exceptions | finding | C9 | The enrichment worker's internet egress rule reached link-local cloud metadata and other non-public ranges | Container | Medium | mitigated 2026-12-30; found in the deps.dev design review |
| CN·OR6 | Release namespace: no Kyverno, Gatekeeper or ValidatingAdmissionPolicy in `templates/` | finding | C3 | — | Container | Medium | |
| CN·OR7 | Chart Secrets `falkordb-secret.yaml`, `sbom-graph-api-secret.yaml`, `sonatype-secret.yaml` | finding | I2 | — | STRIPED-I | Medium | etcd encryption is operator-provided |
| CN·OR8 | API audit logging and runtime detection | not in scope | — | — | — | — | operator-provided cluster capability |
