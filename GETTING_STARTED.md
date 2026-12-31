# Getting Started -- Full Deployment Guide

This guide walks through deploying the entire **sbom-graph** stack from
source on a local Kubernetes cluster (macOS) or a remote Linux cluster.

---

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Clone and Build](#clone-and-build)
3. [Releases and Local Builds](#releases-and-local-builds)
4. [TLS Certificates](#tls-certificates)
5. [Helm Values Reference](#helm-values-reference)
6. [Deploy Locally (macOS)](#deploy-locally-macos)
7. [Deploy Remotely (Linux)](#deploy-remotely-linux)
8. [Deploy with `deploy.sh`](#deploy-with-deploysh)
9. [Verify the Deployment](#verify-the-deployment)
10. [Post-Install: Retrieve Auto-Generated Secrets](#post-install-retrieve-auto-generated-secrets)
11. [Configure Sonatype Lifecycle Webhook](#configure-sonatype-lifecycle-webhook)
12. [Upgrading](#upgrading)
13. [Uninstalling](#uninstalling)
14. [Troubleshooting](#troubleshooting)

---

## Prerequisites

### Software Requirements

| Tool | Minimum Version | Purpose |
|------|-----------------|---------|
| **Python** | 3.14+ | Building the model library and running tests |
| **uv** | 0.4+ | Python dependency management ([install](https://docs.astral.sh/uv/getting-started/installation/)) |
| **Docker** | 24+ | Building container images |
| **Helm** | 3.12+ | Deploying the Kubernetes chart |
| **kubectl** | 1.28+ | Interacting with the Kubernetes cluster |
| **cert-manager** | 1.12+ | Production only: issues and renews the FalkorDB certificates under the production profile ([install](https://cert-manager.io/docs/installation/)). Not needed for local clusters. |
| **yq** | 4+ | Updating Helm `values.yaml` during local builds (`release.sh`, `sync-helm-tags.sh`); use [mikefarah/yq](https://github.com/mikefarah/yq) ([install](https://github.com/mikefarah/yq#install)) |

Install **yq** on macOS with Homebrew:

```bash
brew install yq
```

### Local Kubernetes (macOS)

You need one of the following to run Kubernetes locally:

| Option | Notes |
|--------|-------|
| **Docker Desktop** | Enable Kubernetes in *Settings > Kubernetes*. Simplest option. |
| **OrbStack** | Lightweight Docker Desktop alternative with built-in K8s. |
| **Rancher Desktop** | Open-source alternative with containerd or dockerd backend. |
| **minikube** | `brew install minikube && minikube start` |
| **kind** (Kubernetes in Docker) | `brew install kind && kind create cluster` |

After setup, verify your cluster is running:

```bash
kubectl cluster-info
kubectl get nodes
```

### Remote Kubernetes (Linux)

Any Kubernetes 1.28+ cluster with:

- `kubectl` configured with a valid kubeconfig (`~/.kube/config`)
- Helm 3 installed on your workstation
- A container registry accessible from the cluster (to push images)
- A `StorageClass` that supports `ReadWriteOnce` PersistentVolumeClaims

Install Helm on Linux:

```bash
curl https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash
```

---

## Clone and Build

### 1. Clone the Repository

```bash
git clone https://github.com/<org>/sbom-graph.git
cd sbom-graph
```

### 2. Build Docker Images

To deploy a published release instead of building, skip to
[Installing a published release](#installing-a-published-release).

Run `build-images.sh` from the **repository root**. The script uses each
**subproject directory** as the Docker build context for that image (matching
the release workflow). It needs `uv` and Docker with BuildKit (Docker 23+,
or Podman 4.3+, for `--build-context`).

```bash
./build-images.sh
```

This builds four things in order:

1. The `sbom-graph-model` Python wheel
2. The `sbom-graph-api` Docker image (default tags: `sbom-graph-api:<safe-version>` and `:latest`)
3. The `sonatype-lifecycle-release-listener` Docker image (same pattern)
4. The `sbom-graph-enrichment` Docker image (same pattern)

Each image installs exactly the third-party packages pinned in its
sub-project's `uv.lock`, checked against the hashes recorded there, plus this
repository's own wheels, which the script builds into `<sub-project>/dist/`.
Base images are pinned by digest. If you change a dependency in a
`pyproject.toml`, run `uv lock` in that sub-project and commit the updated
`uv.lock`; CI fails while the lock is out of date.

#### Custom Tags (for pushing to a test registry)

Images built on a workstation are unsigned and have no provenance. Push them
only to registries used for testing; production should run the signed images
that the release workflow publishes.

```bash
./build-images.sh \
  --adv-tag registry.example.com/sbom-graph-api:v1.0.0 \
  --rl-tag registry.example.com/sonatype-lifecycle-release-listener:v1.0.0
```

#### Remote Clusters

If deploying to a remote cluster, push images to a registry the cluster
can pull from:

```bash
docker push registry.example.com/sbom-graph-api:v1.0.0
docker push registry.example.com/sonatype-lifecycle-release-listener:v1.0.0
docker push registry.example.com/sbom-graph-enrichment:v1.0.0
```

#### Local Clusters

For **Docker Desktop** and **OrbStack**, locally built images are
available to Kubernetes automatically.

For **minikube**, load images into the minikube VM:

```bash
minikube image load sbom-graph-api:latest
minikube image load sonatype-lifecycle-release-listener:latest
minikube image load sbom-graph-enrichment:latest
```

For **kind**, load images into the kind cluster:

```bash
kind load docker-image sbom-graph-api:latest
kind load docker-image sonatype-lifecycle-release-listener:latest
kind load docker-image sbom-graph-enrichment:latest
```

### 3. Install the CLI (Optional)

The `sbom-graph-cli` is a standalone command-line tool for ingestion, querying,
policy annotation, and report export. Install it for scripting and CI/CD use:

```bash
uv pip install -e sbom-graph-cli
```

Verify installation:

```bash
sbom-graph --help
```

The CLI communicates with the sbom-graph API via HTTP; it does not require
direct access to FalkorDB.

---

## Releases and Local Builds

### How releases are made

Releases are built only in GitHub Actions, by
[`.github/workflows/release.yml`](.github/workflows/release.yml); nothing that
users install is built on a workstation.

1. Set every version with `scripts/bump-version.sh <version>` and merge the
   change to `main` through a pull request.
2. Tag the merge commit `v<version>` and push the tag.
3. The workflow checks that the tag is on `main` and that every
   `pyproject.toml` version matches it, then re-runs every CI gate.
4. After a maintainer approves the `release` environment, it publishes:
   - the three images to `ghcr.io/<owner>/` for `linux/amd64` and
     `linux/arm64`, each with an SBOM and provenance attestation, a cosign
     keyless signature and a GitHub build-provenance attestation;
   - the Helm chart to `oci://ghcr.io/<owner>/charts/sbom-graph`, with every
     image (FalkorDB included) referenced by digest, signed and attested;
   - `sbom-graph-model` and `sbom-graph-cli` to TestPyPI and then PyPI,
     through trusted publishing;
   - a GitHub Release with the wheels, sdists, checksums, image SBOMs and the
     chart package.

Run the workflow manually (**Actions → Release → Run workflow**) for a dry
run: it builds everything and publishes nothing.

### Installing a published release

```bash
# Verify the chart and the images before deploying them. The identity is
# the release workflow on a v* tag of this repository.
OWNER=<owner>; VERSION=<version>
cosign verify "ghcr.io/${OWNER}/charts/sbom-graph:${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "^https://github.com/${OWNER}/sbom-graph/.github/workflows/release.yml@refs/tags/v"
gh attestation verify "oci://ghcr.io/${OWNER}/sbom-graph-api:${VERSION}" \
  --repo "${OWNER}/sbom-graph" --signer-workflow "${OWNER}/sbom-graph/.github/workflows/release.yml"

# The chart already points at the release's images by digest.
helm install sbom-graph "oci://ghcr.io/${OWNER}/charts/sbom-graph" --version "${VERSION}"

# The CLI and the model library:
pip install sbom-graph-cli==${VERSION}
```

Run the same `cosign verify` and `gh attestation verify` commands for
`sbom-graph-enrichment` and `sonatype-lifecycle-release-listener`. To enforce
this in the cluster, configure an admission policy (Kyverno `verifyImages`
or Sigstore policy-controller) that admits `ghcr.io/<owner>/*` images only
with a signature from that workflow identity.

### Local builds (`release.sh`)

`release.sh` is for local development and test clusters only; it does not
make releases. It automates building, tagging, pushing, and Helm
synchronisation in a single command. It reads versions from each sub-project's
`pyproject.toml` and only rebuilds images whose tags don't already exist locally.

Requires **yq** (see [Prerequisites](#prerequisites)) to update
`helm/charts/sbom-graph/values.yaml`.

```
./release.sh [--registry REGISTRY] [--push] [--force-build] [--load-minikube] [--dry-run]
```

| Flag | Description |
|------|-------------|
| `--registry REGISTRY` | Docker registry prefix (e.g. `ghcr.io/org`). Also accepted via `REGISTRY` env var. |
| `--push` | Push built images to the remote registry. |
| `--force-build` | Rebuild all images from scratch (`--no-cache`), overwriting existing local tags. |
| `--load-minikube` | Load images into minikube's container runtime (overwrites existing). Sets `pullPolicy: Never` in Helm values. |
| `--dry-run` | Print what would happen without executing. |

### Local development (Docker Desktop / OrbStack)

```bash
./release.sh
```

Builds only changed images and updates `helm/charts/sbom-graph/values.yaml` with
the correct tags. Locally built images are available to Kubernetes
automatically on Docker Desktop and OrbStack.

### Local development (minikube)

```bash
./release.sh --load-minikube
```

Builds changed images, loads them into minikube, and sets `pullPolicy: Never`
so Kubernetes uses the preloaded images.

### Force a clean rebuild

```bash
./release.sh --force-build
```

Passes `--no-cache` to Docker, rebuilding all images from scratch regardless
of whether their tags already exist locally.

### Test cluster with a registry

```bash
./release.sh --registry registry.example.com/test --push
```

Builds changed images with the registry prefix, pushes them, and updates Helm
values with the correct `image.repository` and `image.tag` for each service.
Use a test registry: workstation-built images are unsigned. Production
installs a published release (see above).

### Preview changes

```bash
./release.sh --registry registry.example.com/test --push --dry-run
```

Prints all commands that would be executed without making any changes.

---

## TLS Certificates

The Helm chart supports TLS encryption between all components and FalkorDB.
By default it generates a self-signed CA, a server certificate for FalkorDB,
and a client certificate for all services. This provides full **mutual TLS
(mTLS)** out of the box — no manual certificate management required.

**Production uses cert-manager.** The production profile
(`helm/charts/sbom-graph/values-production.yaml`, applied by
`./deploy.sh --production` or `-f`) switches to [Option D](#option-d-cert-manager),
so certificates renew without depending on a `helm upgrade`. The chart's own
defaults stay on Option A so a local cluster needs nothing extra installed.

### TLS Modes

| Mode | `requireClientAuth` | Encryption | Client Certs | Description |
|------|---------------------|------------|--------------|-------------|
| **mTLS (default)** | `true` | Yes | Required | Full mutual TLS. FalkorDB verifies client identity. |
| **Server-side TLS** | `false` | Yes | Not required | Encrypted transport only. Clients trust the server CA but don't present their own cert. |
| **No TLS** | N/A (`tls.enabled: false`) | No | No | Plaintext. Not recommended for production. |

### Option A: Auto-Generated Self-Signed Certificates (Default for Local Clusters)

When `falkordb.tls.enabled` is `true` (the default) and no certificates are
provided, Helm automatically generates:

1. A **self-signed CA**
2. A **server certificate** for FalkorDB (signed by the CA, with service DNS SANs)
3. A **client certificate** for all services to use when connecting to FalkorDB
4. An **HTTPS certificate for the SBOM Graph API**, named for the API Service,
   which the ingress verifies ([Ingress backend TLS](#ingress-backend-tls))

All of them are valid for `falkordb.tls.selfSigned.validityDays` (default 365)
and are stored in a single Kubernetes Secret, which records their expiry in
the annotation `sbom-graph.io/tls-not-after`.

**No action is required to deploy** — mutual TLS works out of the box.

#### Renewal

Helm can only renew certificates when it runs. On every `helm install` or
`helm upgrade` the chart:

- **reuses** the existing certificates while more than
  `falkordb.tls.selfSigned.renewBeforeDays` (default 30) remain;
- otherwise **regenerates** the CA, server and client certificates together
  and rolls every Deployment that mounts them (pods carry a
  `checksum/falkordb-tls` annotation that changes with the certificates).
  FalkorDB restarts, so expect a brief interruption.

A Secret created by a chart version without the expiry annotation is
regenerated once on the first upgrade.

> **If no `helm upgrade` runs inside the renewal window, the certificates
> expire and every component loses its FalkorDB connection at once.** Run an
> upgrade (a pipeline deploy is enough) at least once every
> `validityDays − renewBeforeDays` days. The expiry date is printed in the
> install/upgrade notes and can be read at any time with:
>
> ```bash
> kubectl get secret <release>-sbom-graph-tls -n <namespace> \
>   -o jsonpath='{.metadata.annotations.sbom-graph\.io/tls-not-after}' \
>   | xargs -I{} date -u -r {}   # GNU date: date -u -d @{}
> ```
>
> Where nothing deploys regularly, use [Option D](#option-d-cert-manager)
> (cert-manager renews without Helm), or alert on the annotation above.

### Option B: Disable Client Certificate Requirement

If you want encrypted connections without requiring client certificates
(e.g. for simpler debugging or when connecting external tools):

```bash
helm install sbom-graph ./helm/charts/sbom-graph \
  --set falkordb.tls.requireClientAuth=false
```

Traffic is still encrypted (server-side TLS), but FalkorDB does not verify
client identity via certificates. Client certs are still generated and
mounted — they are simply not required by the server.

### Option C: User-Provided Certificates

Generate a CA, server certificate, and client certificate manually. The
server certificate must include the Kubernetes service DNS name as a SAN.

#### Generate with OpenSSL

```bash
# Create a directory for the certificates
mkdir -p certs && cd certs

# 1. Generate a CA key and certificate
openssl req -x509 -newkey rsa:4096 -nodes \
  -keyout ca.key -out ca.crt \
  -days 365 \
  -subj "/CN=sbom-graph-ca"

# 2. Generate a server key and certificate
#    Replace <RELEASE_NAME> and <NAMESPACE> with your Helm release name and namespace.
#    The default release name is "sbom-graph" and namespace is "default".
openssl genrsa -out tls.key 4096

cat > san.cnf <<EOF
[req]
distinguished_name = req_dn
req_extensions = v3_req
prompt = no

[req_dn]
CN = sbom-graph-falkordb

[v3_req]
subjectAltName = @alt_names

[alt_names]
DNS.1 = sbom-graph-falkordb
DNS.2 = sbom-graph-falkordb.default.svc
DNS.3 = sbom-graph-falkordb.default.svc.cluster.local
EOF

openssl req -new -key tls.key -out tls.csr -config san.cnf
openssl x509 -req -in tls.csr \
  -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out tls.crt -days 365 \
  -extensions v3_req -extfile san.cnf

# 3. Generate a client key and certificate (signed by the same CA)
openssl genrsa -out client.key 4096
openssl req -new -key client.key -out client.csr \
  -subj "/CN=sbom-graph-client"
openssl x509 -req -in client.csr \
  -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out client.crt -days 365

cd ..
```

> **Important:** If you use a custom release name or namespace, update the
> DNS names in `san.cnf` to match `<RELEASE_NAME>-falkordb.<NAMESPACE>.svc`.

If the ingress is enabled, also issue the API its own HTTPS certificate from
the same CA. The ingress verifies it against the API Service name, so the
render fails without it ([Ingress backend TLS](#ingress-backend-tls)):

```bash
cd certs
openssl genrsa -out api.key 4096
openssl req -new -key api.key -out api.csr -subj "/CN=sbom-graph-sbom-graph-api"
printf 'subjectAltName=DNS:sbom-graph-sbom-graph-api,DNS:sbom-graph-sbom-graph-api.default.svc,DNS:sbom-graph-sbom-graph-api.default.svc.cluster.local\nextendedKeyUsage=serverAuth\n' > api.cnf
openssl x509 -req -in api.csr \
  -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out api.crt -days 365 -extfile api.cnf
cd ..
```

Replace `sbom-graph` and `default` with `<RELEASE_NAME>` and `<NAMESPACE>`.
Without an ingress the API certificate is optional; the API then serves the
FalkorDB server certificate, as before.

Pass all certificates to Helm:

```bash
helm install sbom-graph ./helm/charts/sbom-graph \
  --set-file falkordb.tls.key=certs/tls.key \
  --set-file falkordb.tls.cert=certs/tls.crt \
  --set-file falkordb.tls.caCert=certs/ca.crt \
  --set-file falkordb.tls.clientKey=certs/client.key \
  --set-file falkordb.tls.clientCert=certs/client.crt \
  --set-file falkordb.tls.apiKey=certs/api.key \
  --set-file falkordb.tls.apiCert=certs/api.crt
```

To use user-provided certs **without** client auth:

```bash
helm install sbom-graph ./helm/charts/sbom-graph \
  --set falkordb.tls.requireClientAuth=false \
  --set-file falkordb.tls.key=certs/tls.key \
  --set-file falkordb.tls.cert=certs/tls.crt \
  --set-file falkordb.tls.caCert=certs/ca.crt
```

---

### Option D: cert-manager

With [cert-manager](https://cert-manager.io) installed, the chart can have
it issue and renew the FalkorDB certificates instead of generating them
itself. Renewal then needs no `helm upgrade` and no pod restart.

**This is the production default.** The production profile turns it on:

```bash
./deploy.sh --production --namespace production
# or, with plain Helm
helm upgrade --install sbom-graph ./helm/charts/sbom-graph \
  -f ./helm/charts/sbom-graph/values-production.yaml -f my-values.yaml
```

To enable it without the profile:

```bash
# Chart creates its own namespaced CA (self-signed root -> CA -> leaf certs)
helm upgrade --install sbom-graph ./helm/charts/sbom-graph \
  --set falkordb.tls.certManager.enabled=true

# Or sign with an existing CA-type issuer (CA, Vault, Venafi, ...)
helm upgrade --install sbom-graph ./helm/charts/sbom-graph \
  --set falkordb.tls.certManager.enabled=true \
  --set falkordb.tls.certManager.issuerRef.name=internal-ca \
  --set falkordb.tls.certManager.issuerRef.kind=ClusterIssuer
```

What the chart creates:

| Resource | Secret | Purpose |
|----------|--------|---------|
| `Certificate <release>-sbom-graph-falkordb-server` | `<release>-sbom-graph-tls` | FalkorDB server cert (service DNS SANs) |
| `Certificate <release>-sbom-graph-falkordb-client` | `<release>-sbom-graph-tls-client` | client cert used by every component |
| `Issuer …-selfsigned`, `Certificate …-ca`, `Issuer …-ca` | `<release>-sbom-graph-ca` | only when `issuerRef.name` is empty |

Pods mount both Secrets through a projected volume with the same file names
as the other modes (`/tls/ca.crt`, `tls.crt`, `tls.key`, `client.crt`,
`client.key`), so nothing else changes.

How renewal reaches running processes:

- **FalkorDB** loads its certificates once at start. A `tls-reloader`
  sidecar in the FalkorDB pod checks every
  `falkordb.tls.certManager.reloader.intervalSeconds` (default 60) whether
  the kubelet has updated the files and, if so, runs
  `CONFIG SET tls-cert-file … tls-key-file … tls-ca-cert-file …`. Redis 7+
  re-reads the files on that command even when the paths are unchanged, and
  uses them for new connections. Its log line `tls-reloader: applied
  certificates` confirms each reload. The sidecar sends the command over a
  Unix socket shared only with the FalkorDB container (`/run/falkordb`, mode
  700), not over TLS, so it still works when a renewal changes the CA. It
  logs in as its own Redis ACL user, `tls-reloader`, which may run
  `CONFIG SET` and nothing else: it cannot read or write graph data, and it
  never holds the main FalkorDB password. The chart generates that user's
  password into the FalkorDB Secret (key `reloader-password`) and reuses it
  on upgrade; FalkorDB itself is given only its SHA-256. If the new files are unusable (for example a key
  that does not match its certificate), FalkorDB keeps serving the previous
  certificate and the sidecar logs `reload failed` and retries each interval.
- **API, workers, listener** read the client certificate and CA file each
  time they open a new FalkorDB/Redis connection, so they pick up renewals
  without a restart. Established connections keep working.
- The chart-created CA keeps its private key on renewal
  (`rotationPolicy: Never`), so certificates issued before and after a CA
  renewal stay valid together.
- **An external issuer that changes its CA** breaks this overlap. Each pod's
  files update on the kubelet's own schedule (up to about two minutes apart),
  and in that window a client holding only the old CA rejects FalkorDB's new
  certificate, and vice versa, so expect connection errors for a minute or
  two. To avoid them, have the issuer publish a `ca.crt` that holds both the
  old and the new CA for the length of the rotation.

Notes:

- The issuer must be CA-based and populate `ca.crt`. ACME issuers (Let's
  Encrypt) cannot issue these internal certificates.
- `certManager.enabled` cannot be combined with `falkordb.tls.key`/`cert`.
- `helm template` needs `--api-versions cert-manager.io/v1`; an install
  fails with a clear message when cert-manager is missing.
- On first install, pods wait in `ContainerCreating` for a few seconds
  until cert-manager has written the Secrets.
- A third Certificate, `<release>-sbom-graph-sbom-graph-api`, issues the
  API's HTTPS certificate into `<release>-sbom-graph-tls-api`. Gunicorn's
  `gthread` worker (the chart default) loads the certificate files for every
  new connection, so renewals are served without a restart. Other worker
  classes (`gevent`, `tornado`) load them once per worker and would need one.
- Switching an existing release from Option A to Option D replaces the
  chart-generated Secret with cert-manager's. All pods restart once during
  that upgrade.

### Ingress Backend TLS

With `ingress.enabled` and FalkorDB TLS on, the API serves HTTPS and Traefik
connects to it over TLS. The chart's `ServersTransport` has Traefik verify
that connection:

- `serverName` is the API Service name, `<release>-sbom-graph-sbom-graph-api.<namespace>.svc`.
  Traefik sends it as SNI and rejects a certificate not issued for it.
- `rootCAs` points at a Secret holding only the chart CA (`<release>-sbom-graph-tls-ca`,
  or the cert-manager API Secret, whose `ca.crt` the issuer keeps current).
  Traefik rejects certificates from any other CA.
- The API serves its own certificate (`/tls/api.crt`), not FalkorDB's, and no
  longer mounts FalkorDB's server key.

Requirements and checks:

- Traefik must support `rootCAs` in `ServersTransport` (tested with Traefik
  3.8). For older Traefik set `ingress.backendTLS.legacyRootCAsSecrets=true`.
  The Secret must be in the release namespace, and Traefik must be able to
  read Secrets there (the Traefik Helm chart's default RBAC allows it).
- If Traefik cannot load the CA it logs `Error while loading CA Secret` and
  returns errors rather than connecting unverified. Check with
  `kubectl logs -n <traefik-namespace> deploy/traefik | grep -i "CA Secret\|x509"`.
- `ingress.backendTLS.verify=false` restores the previous unverified
  transport. Do not use it outside testing.

## Helm Values Reference

The umbrella chart is located at `helm/charts/sbom-graph/`. Below are the key
configuration values and their defaults.

### Global Settings

| Value | Default | Description |
|-------|---------|-------------|
| `global.internalPrefixes` | `"group:com.acme,name:acme-"` | Comma-separated prefixes to identify internal dependencies |
| `graphName` | `"acme-corp"` | FalkorDB graph name |
| `initData.enabled` | `false` | Load demo data (acme-corp) after install. Only loads into an empty graph |
| `initData.reset` | `false` | With `initData.enabled`, wipe a graph that already holds data and reload the demo. Destroys data |

### FalkorDB

| Value | Default | Description |
|-------|---------|-------------|
| `falkordb.image.repository` | `falkordb/falkordb-server` | FalkorDB container image |
| `falkordb.image.tag` | `v4.24.1` | Image tag (Redis 8.10.2). Releases from CI pin it by digest |
| `falkordb.password` | `""` (auto-generated) | FalkorDB password. Leave empty to auto-generate a 32-char random password |
| `falkordb.persistence.enabled` | `true` | Persist FalkorDB data to a PVC |
| `falkordb.persistence.size` | `5Gi` | PVC size |
| `falkordb.persistence.storageClass` | `""` (cluster default) | Storage class name |
| `falkordb.server.module.resultsetSize` | `"10000"` | Rows per query result (a safety net; the code pages at 5,000 and errors at the cap). Must be above 5000. Also given to every graph client as `FALKORDB_RESULTSET_CAP` |
| `falkordb.server.module.timeoutDefault` / `timeoutMax` | `"30000"` / `"120000"` | Query timeout in ms for queries that set none, and the largest a client may ask for. A timed-out write is rolled back. `timeoutDefault` must be below 60000, `timeoutMax` at least 60000. See `docs/design/falkordb-query-limits.md` |
| `falkordb.server.module.maxQueuedQueries` | `"50"` | Queries waiting for a FalkorDB thread before new ones are refused. Raise with replicas |
| `falkordb.server.clientOutputBufferLimitNormal` | `"256mb 0 0"` | Hard cap on one client's unsent reply; a client over it is disconnected |
| `falkordb.tls.enabled` | `true` | Enable TLS for FalkorDB connections |
| `falkordb.tls.requireClientAuth` | `true` | Require mutual TLS (client certificates). When `false`, traffic is encrypted but clients connect without presenting a cert |
| `falkordb.tls.key` | `""` | PEM-encoded server TLS private key (auto-generates self-signed if empty) |
| `falkordb.tls.cert` | `""` | PEM-encoded server TLS certificate |
| `falkordb.tls.caCert` | `""` | PEM-encoded CA certificate |
| `falkordb.tls.clientKey` | `""` | PEM-encoded client TLS private key (auto-generates if empty) |
| `falkordb.tls.clientCert` | `""` | PEM-encoded client TLS certificate |
| `falkordb.tls.apiKey` / `apiCert` | `""` | User-provided mode: the API's HTTPS key pair, for the API Service names and signed by `caCert`. Required with the ingress unless `ingress.backendTLS.verify=false` |
| `falkordb.tls.selfSigned.validityDays` | `365` | Lifetime of chart-generated CA, server, client and API certificates |
| `falkordb.tls.certManager.enabled` | `false` | Issue and renew the certificates with cert-manager ([Option D](#option-d-cert-manager)) |
| `falkordb.tls.certManager.issuerRef` | `{name: "", kind: Issuer, group: cert-manager.io}` | CA-type Issuer/ClusterIssuer to sign with; empty name = chart creates a namespaced CA |
| `falkordb.tls.certManager.duration` / `renewBefore` | `2160h` / `360h` | Lifetime and renewal lead time of the server, client and API certificates |
| `falkordb.tls.certManager.privateKey` | `{algorithm: RSA, size: 2048}` | Leaf (and chart CA) key type |
| `falkordb.tls.certManager.ca.duration` / `renewBefore` | `87600h` / `720h` | Chart-created CA only |
| `falkordb.tls.certManager.reloader.intervalSeconds` | `60` | How often FalkorDB's `tls-reloader` sidecar checks for renewed files |
| `ingress.backendTLS.verify` | `true` | Traefik verifies the API's certificate against the chart CA and the API Service name. `false` restores the old unverified hop |
| `ingress.backendTLS.legacyRootCAsSecrets` | `false` | Write the deprecated `rootCAsSecrets` field instead of `rootCAs`, for Traefik versions without `rootCAs` |
| `falkordb.tls.selfSigned.renewBeforeDays` | `30` | An install/upgrade regenerates chart-generated certificates once fewer than this many days remain (must be below `validityDays`) |

### SBOM Graph API

| Value | Default | Description |
|-------|---------|-------------|
| `sbomGraphApi.image.repository` | `sbom-graph-api` | Container image |
| `sbomGraphApi.image.tag` | `latest` | Image tag |
| `sbomGraphApi.replicas` | `1` | Number of replicas |
| `sbomGraphApi.service.port` | `80` | Kubernetes Service port |
| `sbomGraphApi.service.targetPort` | `8000` | Container port |
| `sbomGraphApi.secrets.flaskSecretKey` | `""` (auto-generated) | Flask session signing key |
| `sbomGraphApi.secrets.jwtSecretKey` | `""` (auto-generated) | JWT token signing key |
| `sbomGraphApi.secrets.tokenDbEncryptionKey` | `""` (auto-generated) | SQLite token database encryption key |
| `sbomGraphApi.tokenDb.persistence.enabled` | `true` | Persist the token database |
| `sbomGraphApi.tokenDb.persistence.size` | `1Gi` | PVC size for token database |

### Sonatype Lifecycle Release Listener

| Value | Default | Description |
|-------|---------|-------------|
| `releaseListener.image.repository` | `sonatype-lifecycle-release-listener` | Container image |
| `releaseListener.image.tag` | `latest` | Image tag |
| `releaseListener.replicas` | `1` | Number of replicas |
| `releaseListener.webhookSecret` | `""` (auto-generated) | HMAC shared secret for webhook signature verification |
| `releaseListener.service.port` | `80` | Kubernetes Service port |
| `releaseListener.service.targetPort` | `8000` | Container port |

### Enrichment & Trust Score

| Value | Default | Description |
|-------|---------|-------------|
| `enrichment.enabled` | `true` | Enable enrichment pipeline |
| `enrichment.sources` | (varies) | JSON string list of certifier names to enable (e.g. osv, clearlydefined, scorecard, ossindex, depsdev, eol, source_repo) |
| `enrichment.upstreamLatest.enabled` | `""` | deps.dev upstream-latest lookup for `/reports/dependency-freshness` (`UPSTREAM_LATEST_ENABLED`). Empty follows `enrichment.sources`: on when it includes `depsdev` (or is empty, meaning all), so off with the default sources. `"true"` / `"false"` override. It sends deps.dev the names of external packages that internal latest releases use directly |
| `enrichment.upstreamLatest.interval` | `"600"` | Seconds between `refresh_upstream_latest` runs (`UPSTREAM_LATEST_INTERVAL`) |
| `enrichment.upstreamLatest.ttl` | `"86400"` | Seconds before a package is asked again (`UPSTREAM_LATEST_TTL`) |
| `enrichment.upstreamLatest.batch` | `"200"` | deps.dev calls per run (`UPSTREAM_LATEST_BATCH`) |
| `enrichment.upstreamLatest.runSeconds` | `"240"` | Wall-time budget per run, capped at 250 (`UPSTREAM_LATEST_RUN_SECONDS`) |
| `enrichment.upstreamLatest.rate` | `"60"` | deps.dev calls per minute for this task (`UPSTREAM_LATEST_RATE`) |
| `enrichment.upstreamLatest.internalBatch` | `"500"` | Internal projects recomputed per run (`UPSTREAM_LATEST_INTERNAL_BATCH`) |
| `enrichment.freshnessRows.enabled` | `"true"` | Precompute the rows of `/reports/dependency-freshness` (`FRESHNESS_ROWS_ENABLED`); graph-only, no outbound calls |
| `enrichment.freshnessRows.interval` | `"600"` | Seconds between `refresh_freshness_rows` runs (`FRESHNESS_ROWS_INTERVAL`). Must be below `sbomGraphApi.freshnessPrecomputedMaxAge` (the chart refuses otherwise). Each run rewrites every row, so FalkorDB's save rules make an RDB save about every run: allow memory headroom of about the graph's size for its copy-on-write, or lengthen the interval |
| `enrichment.freshnessRows.runSeconds` | `"600"` | Wall-time budget per run, at most 780 (`FRESHNESS_ROWS_RUN_SECONDS`) |
| `enrichment.freshnessRows.batch` | `"100"` | Consumer project names per write batch (`FRESHNESS_ROWS_BATCH`). The chart refuses `interval`, `runSeconds` or `batch` that is not a whole number of 1 or more |
| `sbomGraphApi.freshnessPrecomputedMaxAge` | `"21600"` | The report uses precomputed rows at most this many seconds old, else runs the live query; `"0"` turns them off (`FRESHNESS_PRECOMPUTED_MAX_AGE`); the chart refuses anything but a whole number of 0 or more |
| `enrichment.trustScore.enabled` | `true` | Enable trust score computation |
| `enrichment.trustScore.interval` | `"7200"` | Trust score propagation interval (seconds) |
| `enrichment.trustScore.alertThreshold` | `"4.0"` | Effective score below which WARNING-level logs are emitted |
| `enrichment.trustScore.alpha` | `"0.4"` | Blend weight for own vs inherited score |
| `enrichment.trustScore.decay` | `"0.8"` | Depth attenuation factor for propagation |
| `enrichment.trustScore.maxDepth` | `"20"` | Maximum traversal depth for propagation |
| `enrichment.trustScore.weights.securityPractices` | `"0.3"` | Weight for Security Practices category |
| `enrichment.trustScore.weights.vulnerabilityProfile` | `"0.35"` | Weight for Vulnerability Profile category |
| `enrichment.trustScore.weights.maintenanceHealth` | `"0.2"` | Weight for Maintenance Health category |
| `enrichment.trustScore.weights.supplyChainHygiene` | `"0.15"` | Weight for Supply-Chain Hygiene category |
| `enrichment.trustScore.ossindex.user` | `""` | OSS Index API username (optional, for higher rate limits) |
| `enrichment.trustScore.ossindex.token` | `""` | OSS Index API token (optional) |

**OSS Index API key (optional):** For higher rate limits, create a [Sonatype OSS Index](https://ossindex.sonatype.org/) account and set `enrichment.trustScore.ossindex.user` and `enrichment.trustScore.ossindex.token` in your values or via `--set`. Without credentials, the enrichment pipeline uses anonymous access with stricter rate limits.

### Secrets Behaviour

All secrets (FalkorDB password, Flask/JWT/encryption keys, webhook secret) follow
the same pattern:

1. If an explicit value is provided in `values.yaml` or via `--set`, it is used.
2. On `helm upgrade`, existing Secret values are preserved via `lookup`.
3. On first `helm install` with no explicit value, a random value is generated.

This means you never need to set secrets manually unless you have specific
requirements (e.g., sharing the webhook secret with an external system).

---

## Deploy Locally (macOS)

### Quick Start (Minimal Configuration)

Build images and deploy with all defaults (self-signed TLS, auto-generated
secrets; `deploy.sh` turns on the demo data, which loads only into an empty graph):

```bash
# Build images and update Helm tags (recommended)
./release.sh

# Deploy
./deploy.sh

# Wait for pods to be ready
kubectl get pods -w
```

For minikube, use `./release.sh --load-minikube` instead so images are loaded
into the minikube VM and `pullPolicy` is set to `Never`.

Alternatively, build and deploy manually:

```bash
./build-images.sh
helm install sbom-graph ./helm/charts/sbom-graph
kubectl get pods -w
```

### Production-Like Local Deployment

Override values for a more production-like setup:

```bash
helm install sbom-graph ./helm/charts/sbom-graph \
  --set falkordb.password="$(openssl rand -base64 24)" \
  --set sbomGraphApi.secrets.jwtSecretKey="$(openssl rand -base64 36)" \
  --set sbomGraphApi.secrets.flaskSecretKey="$(openssl rand -base64 36)" \
  --set sbomGraphApi.secrets.tokenDbEncryptionKey="$(openssl rand -base64 36)" \
  --set initData.enabled=false
```

### Access the UI

```bash
kubectl port-forward svc/sbom-graph-sbom-graph-api 8080:80
```

Open [http://localhost:8080](http://localhost:8080) in your browser.

---

## Deploy Remotely (Linux)

### 1. Push Images to a Registry

```bash
REGISTRY="registry.example.com"

./build-images.sh \
  --adv-tag "$REGISTRY/sbom-graph-api:v1.0.0" \
  --rl-tag "$REGISTRY/sonatype-lifecycle-release-listener:v1.0.0"

docker push "$REGISTRY/sbom-graph-api:v1.0.0"
docker push "$REGISTRY/sonatype-lifecycle-release-listener:v1.0.0"
```

### 2. Create a Custom Values File

Create `my-values.yaml`:

```yaml
graphName: "my-org"

global:
  internalPrefixes: "group:com.myorg,name:myorg-"

falkordb:
  persistence:
    size: 20Gi
    storageClass: "gp3"  # AWS EBS example

sbomGraphApi:
  image:
    repository: registry.example.com/sbom-graph-api
    tag: v1.0.0
  replicas: 2
  resources:
    limits:
      cpu: "1"
      memory: 1Gi
    requests:
      cpu: 250m
      memory: 256Mi

releaseListener:
  image:
    repository: registry.example.com/sonatype-lifecycle-release-listener
    tag: v1.0.0

initData:
  enabled: false  # Disable demo data for production
```

### 3. Deploy

```bash
kubectl create namespace sbom-graph

helm install sbom-graph ./helm/charts/sbom-graph \
  -n sbom-graph \
  -f ./helm/charts/sbom-graph/values-production.yaml \
  -f my-values.yaml
```

The production profile has cert-manager issue the FalkorDB certificates
([Option D](#option-d-cert-manager)), so install cert-manager in the cluster
first. List `my-values.yaml` after the profile so your values win; to sign
with an existing CA issuer, set `falkordb.tls.certManager.issuerRef` there.

### 4. Expose the Service

Use an Ingress, LoadBalancer, or `kubectl port-forward` depending on your
cluster setup:

```bash
# Port forward for quick access
kubectl port-forward -n sbom-graph svc/sbom-graph-sbom-graph-api 8080:80
```

---

## Deploy with `deploy.sh`

The `deploy.sh` script wraps `helm upgrade --install` with sensible defaults
that preserve persistent volumes and auto-generated secrets across upgrades.

```
./deploy.sh [--namespace NS] [--release NAME] [--values FILE] [--dry-run]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--namespace NS` | `sbom-graph` | Kubernetes namespace (also `NAMESPACE` env var) |
| `--release NAME` | `sbom-graph` | Helm release name (also `RELEASE` env var) |
| `--production` | — | Apply the production profile (`values-production.yaml`): FalkorDB certificates from cert-manager, which must be installed. Checked before Helm runs. |
| `--values FILE` | — | Additional Helm values file for overrides (applied after `--production`) |
| `--dry-run` | — | Run `helm upgrade --dry-run` to preview changes |

### How it works

1. Validates that `helm`, `kubectl`, and cluster connectivity are available.
2. Creates the namespace if it doesn't exist.
3. Runs `helm upgrade --install` with `--reuse-values` (preserves existing
   secrets), `--wait`, and `--timeout 5m`.
4. Prints deployment status: Helm release info, rollout status for each
   deployment, and PVC status to confirm volumes are intact.

### Typical workflow

```bash
# 1. Build and tag images
./release.sh --load-minikube

# 2. Deploy (or upgrade) to Kubernetes
./deploy.sh

# 3. Preview an upgrade before applying
./deploy.sh --dry-run
```

### Remote cluster with custom values

```bash
./release.sh --registry ghcr.io/myorg --push
./deploy.sh --production --namespace production --values prod-overrides.yaml
```

Because `deploy.sh` uses `--reuse-values`, a release first deployed with
`--production` keeps cert-manager on later runs without the flag. Moving an
existing release from self-signed certificates to cert-manager restarts
every pod once.

### Volume preservation

Persistent volumes (FalkorDB data, API token database) are safe during
upgrades because they use PersistentVolumeClaims that survive Helm upgrades.
The `--reuse-values` flag preserves auto-generated secrets (FalkorDB password,
Flask keys, JWT key, webhook secret) so they are not regenerated. The script
never uses `--reset-values`.

---

## Verify the Deployment

### Check Pod Status

```bash
kubectl get pods
```

All pods should show `Running` with `1/1` ready containers:

```
NAME                                                           READY   STATUS
sbom-graph-falkordb-...                                        1/1     Running
sbom-graph-sbom-graph-api-...                                  1/1     Running
sbom-graph-sonatype-lifecycle-release-listener-...             1/1     Running
```

If `initData.enabled` is `true`, you will also see a completed Job:

```
sbom-graph-init-data-...                                       0/1     Completed
```

### Check Logs

```bash
# FalkorDB
kubectl logs -l app.kubernetes.io/component=falkordb

# SBOM Graph API
kubectl logs -l app.kubernetes.io/component=sbom-graph-api

# Release Listener
kubectl logs -l app.kubernetes.io/component=sonatype-lifecycle-release-listener
```

### Health Checks

```bash
# SBOM Graph API
kubectl port-forward svc/sbom-graph-sbom-graph-api 8080:80 &
curl http://localhost:8080/health
curl http://localhost:8080/ready
```

---

## Post-Install: Retrieve Auto-Generated Secrets

If you did not set secrets explicitly, Helm generated them automatically.
Retrieve them with:

```bash
NAMESPACE="default"  # Change if you deployed to a different namespace

# FalkorDB password
kubectl get secret sbom-graph-falkordb \
  -n "$NAMESPACE" \
  -o jsonpath='{.data.password}' | base64 -d; echo

# Webhook HMAC secret (needed for Sonatype configuration)
kubectl get secret sbom-graph-webhook \
  -n "$NAMESPACE" \
  -o jsonpath='{.data.webhook-secret}' | base64 -d; echo

# Flask secret key
kubectl get secret sbom-graph-sbom-graph-api \
  -n "$NAMESPACE" \
  -o jsonpath='{.data.flask-secret-key}' | base64 -d; echo

# JWT secret key
kubectl get secret sbom-graph-sbom-graph-api \
  -n "$NAMESPACE" \
  -o jsonpath='{.data.jwt-secret-key}' | base64 -d; echo

# Token DB encryption key
kubectl get secret sbom-graph-sbom-graph-api \
  -n "$NAMESPACE" \
  -o jsonpath='{.data.token-db-encryption-key}' | base64 -d; echo
```

### Trust Score Verification

With the API port-forwarded (e.g. `kubectl port-forward svc/sbom-graph-sbom-graph-api 8080:80`), verify trust score endpoints. When `AUTH_ENABLED=true`, include `Authorization: Bearer <token>` in requests.

**Trust score alerting:** When a package's effective trust score falls below `TRUST_SCORE_ALERT_THRESHOLD` (default 4.0), the enrichment pipeline emits WARNING-level logs. Configure this threshold via `enrichment.trustScore.alertThreshold` in Helm values.

```bash
# Package trust score (replace PURL with a known package, e.g. pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1)
curl "http://localhost:8080/api/v1/package/pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1/trust-score"

# Trust score distribution histogram
curl "http://localhost:8080/api/v1/analysis/trust-score-distribution"

# CI/CD gate: check if package meets minimum score (min_score defaults to 5.0)
curl "http://localhost:8080/api/v1/package/pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1/trust-check?min_score=5.0"

# Remediation priorities: packages ranked by remediation leverage
curl "http://localhost:8080/api/v1/analysis/remediation-priorities?limit=10"
```

---

## Configure Sonatype Lifecycle Webhook

The release listener receives webhook events from Sonatype Lifecycle when
SCA scans complete. To set this up:

1. **Retrieve the webhook secret** (see section above).

2. **In Sonatype Lifecycle**, configure a webhook pointing to:

   ```
   https://<your-release-listener-url>/webhook
   ```

3. **Set the signing secret** to the value retrieved in step 1.
   Sonatype sends the signature automatically when a secret key is configured.
   The listener verifies the `X-Nexus-Webhook-Signature` header (HMAC-SHA1 hex
   digest of the raw request body). See
   [Lifecycle Webhooks](https://help.sonatype.com/en/lifecycle-webhooks.html).

4. **If using a pre-shared secret**, pass it at install time:

   ```bash
   helm install sbom-graph ./helm/charts/sbom-graph \
     --set releaseListener.webhookSecret="your-pre-shared-secret"
   ```

---

## Upgrading

> **Breaking change (FalkorDB TLS host-name check, CWE-297):** with
> `falkordb.tls.enabled`, the API, workers and the init-data job now check
> that FalkorDB's certificate names the host they connect to. Before this
> release they accepted any certificate the CA had signed. The chart's
> default host (`<release>-falkordb.<namespace>.svc.cluster.local`) is in the
> chart-generated and cert-manager certificates, so default installs need
> nothing. If you set `falkordb.connectHost`, its name must be in the
> server certificate's SANs. A ClusterIP host still needs mutual TLS, as
> before.

> **Breaking change (session revocation, threat model S7):** with LDAP
> sign-in, every API token must be re-created after this upgrade. Tokens
> created before it carry no directory identity and are refused (`401`).
> Everyone also signs in again once. See `sbom-graph-api/README.md`,
> "Leaver detection".

> **Changed defaults:** `initData.enabled` is now `false` (the chart no
> longer loads demo data unless asked; `deploy.sh` still asks for it outside
> `--production`), and the demo loader never wipes a graph that already holds
> data unless `initData.reset=true`. Outside Helm, the API's default graph
> name is now `acme-corp`, the same as the workers; set
> `FALKORDB_GRAPH_NAME=acme_corp` if you relied on the old API default.

### Using `release.sh` and `deploy.sh` (Recommended)

The simplest upgrade path uses the release and deploy scripts together.
`release.sh` builds only images whose versions have changed and updates
Helm values automatically; `deploy.sh` applies the upgrade while preserving
volumes and secrets.

```bash
# Build changed images and update Helm values
./release.sh

# Apply the upgrade to Kubernetes
./deploy.sh
```

For minikube:

```bash
./release.sh --load-minikube
./deploy.sh
```

For a remote registry:

```bash
./release.sh --registry ghcr.io/myorg --push
./deploy.sh --production --namespace production
```

### Manual upgrade

If you prefer to manage the process manually:

```bash
helm upgrade sbom-graph ./helm/charts/sbom-graph
```

- Secrets are preserved automatically across upgrades (via `lookup`).
- Self-signed TLS certificates are reused until fewer than
  `falkordb.tls.selfSigned.renewBeforeDays` remain, then regenerated and all
  pods using them are rolled (see [Renewal](#renewal)).
- Upgrading to chart 0.1.16 regenerates the self-signed certificates once,
  to add the API's own HTTPS certificate, so every pod restarts once.
  With user-provided certificates and the ingress enabled, add
  `falkordb.tls.apiKey`/`apiCert` first ([Option C](#option-c-user-provided-certificates));
  the upgrade fails with a message naming them otherwise.
- If you pass new `--set` values, they take precedence.

#### Upgrading to server-side sign-in sessions (threat model S7)

Sign-out, disabling or deleting a user, and password changes now end every
copy of a browser session at once. This release changes sign-in behaviour:

- **Everyone signs in again** after the upgrade: sessions from before it are
  not recognised. API tokens keep working.
- **A sign-in lasts at most 12 hours** (`sbomGraphApi.auth.sessionMaxHours`,
  `SESSION_MAX_HOURS`), even while in use; the cookie still expires after 8
  idle hours.
- **Browser sign-in no longer sets a refresh-token cookie.**
- **`GET /auth/logout` returns `405`.** Sign out with the page's Logout button
  (a `POST` from the same site). Scripts must `POST` with an `Origin` header
  matching the site.
- **One API replica only.** Login sessions live in the per-pod SQLite token
  database, so the chart refuses `sbomGraphApi.replicas` above 1.
- **LDAP:** set `sbomGraphApi.auth.ldap.bindDn` if users removed from the
  directory or its groups should lose access within a minute; without it,
  they keep access until their session ends (at most 8 hours). During a
  directory outage, users last seen active keep access for
  `statusStaleSeconds` (default 300), then are signed out until it recovers.
  LDAP connections now time out after 3 seconds (`connectTimeoutSeconds`,
  `receiveTimeoutSeconds`).

The token database gains a `login_sessions` table and two columns on the
first start; nothing existing is changed.

#### Upgrading FalkorDB from v4.18.11 to v4.24.1

The chart's FalkorDB image moved to `falkordb/falkordb-server:v4.24.1` on
2026-12-30. It includes Redis 8.10.2 and with it the Redis 8.6.6 security fixes
(an ACL key-permission bypass, a TLS use-after-free and RDB-loading memory
corruption) that v4.18.11's Redis 8.6.3 lacked.

- **Forward:** v4.24.1 loads data saved by v4.18.11 (nodes, relationships and
  indexes; tested with a read-only root filesystem as UID 999).
- **No rollback by image alone:** v4.18.11 cannot load data saved by v4.24.1.
  It exits with `Fatal error loading the DB`. Take a backup first
  ([FalkorDB backup and restore](docs/falkordb-backup-and-restore.md)); to go
  back, restore that backup together with the old image.
- The per-component users below work on both versions.

#### Upgrading to per-component FalkorDB users

From this chart revision, with the bundled FalkorDB each component logs in
to FalkorDB as its own Redis ACL user (`sbom-api`, `sbom-enrichment`,
`sbom-ingest`, `sbom-beat`, `sbom-listener`, `sbom-init`, plus `probe` and
`admin`), and the Redis `default` user is turned off
([design](docs/design/e4-s2-falkordb-acl-users.md)). On `helm upgrade`:

- The chart generates a password for each new user and keeps it across later
  upgrades. The old shared `password` key is dropped from the
  `<release>-falkordb` Secret and is no longer accepted: every pod had it,
  including the internet-facing release listener, so it is not re-used.
- FalkorDB restarts (it uses the `Recreate` strategy) and every client
  Deployment rolls, because their environment changes. Expect a short
  outage of ingest and enrichment while that happens; queued Celery tasks
  and the graph are kept.
- With `falkordb.existingSecret`, add the new keys to your Secret first
  (listed in `values.yaml` under `existingSecret`), or FalkorDB refuses to
  start. For each component `c`:
  `printf %s "$PW" | sha256sum | cut -d' ' -f1` gives `c-password-sha256`.
- Operator commands inside the FalkorDB pod (backups, `INFO`, `BGSAVE`) now
  use the `admin` user:
  `kubectl exec deploy/sbom-graph-falkordb -c falkordb -- redis-cli --tls --cacert /tls/ca.crt --cert /tls/client.crt --key /tls/client.key --user admin INFO persistence`
  (the container's `REDISCLI_AUTH` holds the admin password, so none is
  typed or shown in process listings).
- FalkorDB and every client pod carry a `checksum/falkordb-credentials`
  annotation, so a credentials change rolls them all together.
- GitOps (`helm template | kubectl apply`, Argo CD, Flux): helm cannot read
  the previous Secret there, so the chart would generate new passwords on
  every render and restart every FalkorDB client. Create the Secret yourself
  (for example with External Secrets or Sealed Secrets) and set
  `falkordb.existingSecret`.
- To keep the old shared password instead, set `falkordb.acl.enabled=false`.
  The bundled FalkorDB is then given that password only as a SHA-256 hash
  (`--user default on "#<hash>"`, no longer `--requirepass`), so with
  `falkordb.existingSecret` your Secret must also hold `password-sha256`
  (`printf %s "$PW" | sha256sum | cut -d' ' -f1`), or FalkorDB refuses to
  start. An external FalkorDB (`falkordb.enabled=false`) is unaffected: the
  chart cannot configure its users, so components keep using `password`.
- The ingest worker now runs `celery -A sbom_graph_enrichment.ingest_app`,
  which runs only the ingest tasks and drops any other message on the
  `ingest` queue. Ingest jobs no longer report `STARTED`: their state goes
  from `PENDING` to `SUCCESS` or `FAILURE`.

To upgrade images after a rebuild:

```bash
./build-images.sh
helm upgrade sbom-graph ./helm/charts/sbom-graph \
  --set sbomGraphApi.image.tag=v1.1.0 \
  --set releaseListener.image.tag=v1.1.0
```

---

## Uninstalling

```bash
helm uninstall sbom-graph
```

PersistentVolumeClaims are **not** deleted by `helm uninstall`. To remove
all data:

```bash
kubectl delete pvc -l app.kubernetes.io/instance=sbom-graph
```

---

## Troubleshooting

### Pod stuck in CrashLoopBackOff

Check logs for the failing container:

```bash
kubectl logs <pod-name> --previous
```

Common causes:
- FalkorDB not ready yet -- the SBOM Graph API and release listener wait for
  FalkorDB, but if the FalkorDB PVC takes too long to provision, pods may
  restart a few times before stabilising.
- Incorrect image tag or missing image -- ensure images are available in the
  cluster (see [Build](#2-build-docker-images) section).

### Init data job fails

```bash
kubectl logs job/sbom-graph-init-data
```

The job has a `backoffLimit: 3` and `activeDeadlineSeconds: 300`. If FalkorDB
is slow to start, the init container waits, but if it exceeds 5 minutes
the job fails. Delete and re-run:

```bash
kubectl delete job sbom-graph-init-data
helm upgrade sbom-graph ./helm/charts/sbom-graph
```

### TLS connection errors

**`SSL: CERTIFICATE_VERIFY_FAILED`** — The client cannot verify the server's certificate:

- **Self-signed mode:** Ensure the CA certificate is being mounted correctly.
  Check `kubectl describe pod <api-pod>` and look for the `tls-ca` volume mount.
- **Every component failing at once:** the chart-generated certificates have
  probably expired. Check the `sbom-graph.io/tls-not-after` annotation (see
  [Renewal](#renewal)) and run `helm upgrade`, which regenerates them and
  rolls all pods.
- **User-provided certs:** Verify the SAN names match the FalkorDB service DNS
  name (`<release>-falkordb.<namespace>.svc`).

**`SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED`** — FalkorDB requires a client
certificate but the client is not presenting one:

- Verify `falkordb.tls.requireClientAuth` matches your intent. Set to `false`
  if you don't need mTLS.
- Ensure client cert files (`client.crt`, `client.key`) are present in the TLS
  secret: `kubectl get secret <release>-tls -o jsonpath='{.data}' | jq keys`
- Check that the pod's volume mount includes `client.crt` and `client.key`.

### Cannot connect to FalkorDB from outside the cluster

FalkorDB is deployed as a `ClusterIP` service (not exposed externally) by
design. To connect from your workstation:

```bash
kubectl port-forward svc/sbom-graph-falkordb 6379:6379
```

Then connect using `redis-cli` or a FalkorDB client. If client auth is
enabled (the default), you must present the client certificate:

```bash
# Extract client certs from the Kubernetes secret
kubectl get secret sbom-graph-tls -o jsonpath='{.data.ca\.crt}' | base64 -d > /tmp/ca.crt
kubectl get secret sbom-graph-tls -o jsonpath='{.data.client\.crt}' | base64 -d > /tmp/client.crt
kubectl get secret sbom-graph-tls -o jsonpath='{.data.client\.key}' | base64 -d > /tmp/client.key

# Connect with mTLS.  The password goes in REDISCLI_AUTH, not -a, so it is
# not visible in process listings.
export REDISCLI_AUTH="$(kubectl get secret sbom-graph-falkordb -o jsonpath='{.data.admin-password}' | base64 -d)"
redis-cli -h 127.0.0.1 -p 6379 --tls \
  --cacert /tmp/ca.crt \
  --cert /tmp/client.crt \
  --key /tmp/client.key \
  --user admin
```

With per-component ACL users (the default with the bundled FalkorDB), log in
as `admin` as above, or as a component's own user to see exactly what that
component may do (for example `--user sbom-listener` with
`{.data.listener-password}` in `REDISCLI_AUTH`). With
`falkordb.acl.enabled=false` or an external FalkorDB, drop `--user` and use
`{.data.password}`.

If `requireClientAuth` is `false`, omit `--cert` and `--key`:

```bash
redis-cli -h 127.0.0.1 -p 6379 --tls \
  --cacert /tmp/ca.crt \
  --user admin
```

### PVC pending (no storage provisioner)

If PVCs stay in `Pending` state, your cluster may not have a default
`StorageClass`. Check:

```bash
kubectl get storageclass
```

If none is marked `(default)`, either set one:

```bash
kubectl patch storageclass <name> -p '{"metadata": {"annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}'
```

Or specify the storage class in your values:

```bash
helm install sbom-graph ./helm/charts/sbom-graph \
  --set falkordb.persistence.storageClass="standard" \
  --set sbomGraphApi.tokenDb.persistence.storageClass="standard"
```
