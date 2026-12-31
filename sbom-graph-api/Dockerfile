# Multi-stage Dockerfile for the distroless sbom-graph-api image.
#
# Supply chain (threat model SF1, SF3, C1):
#   - every base image is pinned by digest (the tag is in the comment above
#     it; Dependabot's docker ecosystem keeps tag and digest current);
#   - third-party packages are exactly the set in uv.lock, installed with
#     --require-hashes and --no-deps, wheels only (no build scripts run);
#   - this repository's own wheels come from ./dist (built from the same commit
#     by build-images.sh or .github/workflows/release.yml) with --no-index, so
#     a missing wheel fails the build instead of resolving a same-named
#     package from PyPI.
#
# The runtime is distroless (no shell, no package manager). Distroless ships
# no Python 3.14 image (python3-debian13 is 3.13), so the builder's CPython
# 3.14 and the shared libraries it needs are copied onto distroless/cc.

# gcr.io/distroless/cc-debian13:nonroot
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS runtime-base

# Shared build scripts from the repository's scripts/docker/, passed in as a
# named build context: build-images.sh and release.yml add
# `--build-context docker-scripts=scripts/docker`. Without it this empty
# stage is used and the COPY below fails, rather than an image of that name
# being pulled from a registry.
FROM scratch AS docker-scripts

# ghcr.io/astral-sh/uv:0.9.18 (same uv version as CI)
FROM ghcr.io/astral-sh/uv:0.9.18@sha256:5713fa8217f92b80223bc83aac7db36ec80a84437dbc0d04bbc659cae030d8c9 AS uv

# ============================================================================
# Stage 1: Builder - install the locked dependency set
# ============================================================================
# python:3.14-slim (Debian 13, the same release as the runtime)
FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0 AS builder

USER root
WORKDIR /app

COPY --from=uv /uv /usr/local/bin/uv
COPY --from=runtime-base / /runtime-base/
COPY --from=docker-scripts stage-python-runtime.sh /usr/local/bin/stage-python-runtime.sh

ARG PYTHON_PACKAGE_VERSION
RUN test -n "${PYTHON_PACKAGE_VERSION}" \
  || (echo "PYTHON_PACKAGE_VERSION build-arg is required (e.g. from pyproject.toml)" >&2 && exit 1)

# Export the runtime dependencies from the committed lock. --frozen never
# re-resolves; --no-emit-local leaves out this project (installed from its
# wheel below). Hashes are included by default.
COPY ./pyproject.toml ./uv.lock ./
RUN uv export --frozen --no-dev --no-emit-project --no-emit-local \
      --format requirements-txt --output-file /tmp/requirements.txt \
  && uv pip install --python /usr/local/bin/python3.14 --target /app/dependencies \
      --native-tls --no-cache --require-hashes --no-deps --no-build \
      -r /tmp/requirements.txt

COPY ./dist/*.whl ./deps/
RUN set -eu; \
    for pkg in sbom_graph_api sbom_graph_model; do \
      n="$(find ./deps -name "${pkg}-*.whl" | wc -l)"; \
      [ "$n" -eq 1 ] || { echo "expected exactly one ${pkg} wheel in dist/, found $n" >&2; exit 1; }; \
    done; \
    uv pip install --python /usr/local/bin/python3.14 --target /app/dependencies \
      --no-cache --no-index --no-deps ./deps/*.whl; \
    PYTHONPATH=/app/dependencies python3 -m pip check

COPY ./scripts/ ./scripts/
COPY ./gunicorn.conf.py ./

# Python 3.14 plus every shared library it and the installed wheels need
# that the runtime image does not already provide, staged under /out.
RUN stage-python-runtime.sh /out /runtime-base /app/dependencies

# Writable mount points, owned by nonroot (65532), the chart's runAsUser.
RUN mkdir -p /data /certs && chown 65532:65532 /data /certs

# ============================================================================
# Stage 2: Runtime - distroless
# ============================================================================
FROM runtime-base

COPY --from=builder /out/ /
WORKDIR /app
COPY --from=builder /app/dependencies /app/dependencies
COPY --from=builder /app/scripts /app/scripts
COPY --from=builder /app/gunicorn.conf.py /app/gunicorn.conf.py
COPY --from=builder /data/ /data/
COPY --from=builder /certs/ /certs/

# Set Python path to include our dependencies and source
ENV PYTHONPATH=/app/dependencies:scripts:.
ENV PYTHONUNBUFFERED=1

# Environment variables with defaults (can be overridden)
# Flask configuration
ENV FLASK_HOST="0.0.0.0"
ENV FLASK_PORT="8080"
ENV FLASK_DEBUG="false"
ENV FLASK_SECRET_KEY=""

# FalkorDB configuration
ENV FALKORDB_HOST="localhost"
ENV FALKORDB_PORT="6379"
ENV FALKORDB_GRAPH_NAME="acme_corp"
ENV FALKORDB_SOCKET_TIMEOUT="30.0"
ENV FALKORDB_CONNECT_TIMEOUT="10.0"

# TLS configuration
ENV TLS_ENABLED="false"
ENV TLS_CERT_FILE=""
ENV TLS_KEY_FILE=""
ENV TLS_CA_FILE=""

# Authentication configuration
ENV AUTH_ENABLED="true"
ENV JWT_SECRET_KEY=""
ENV JWT_ACCESS_TOKEN_EXPIRES_HOURS="1"
ENV JWT_REFRESH_TOKEN_EXPIRES_DAYS="30"

# LDAP configuration
ENV LDAP_ENABLED="false"
ENV LDAP_SERVER=""
ENV LDAP_PORT="389"
ENV LDAP_USE_SSL="false"
ENV LDAP_BASE_DN=""
ENV LDAP_USER_DN_TEMPLATE=""
ENV LDAP_SEARCH_FILTER="(uid={username})"

# Token storage configuration
ENV TOKEN_DB_PATH="/data/tokens.db"
ENV TOKEN_DB_ENCRYPTION_KEY=""

# Volume for persistent token storage
VOLUME ["/data"]

# Volume for TLS certificates (optional)
VOLUME ["/certs"]

# Expose the application port
EXPOSE 8080
EXPOSE 8443

# nonroot (65532), the UID the Helm chart runs every workload as.
USER 65532:65532

# Health check
# HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
#     CMD python3 -c "import urllib.request; urllib.request.urlopen('http://localhost:8080/health')"

# Run with gunicorn
#
# Memory considerations for graph visualizations with FalkorDB:
# - Each worker needs ~100MB base (Python + Flask)
# - Large visualization requests can use 100-200MB (up to 50K nodes)
# - With 4 workers: peak ~1.2GB, recommended container limit: 2Gi
# - Adjust --workers based on available memory: ~300MB per worker for heavy loads
#
# Worker calculation: (Available Memory - 200MB overhead) / 300MB per worker
# Example: 2GB container = (2048 - 200) / 300 ≈ 6 workers max, use 4 for safety
#
# TLS is automatically enabled when TLS_ENABLED=true and cert/key files are set
# The gunicorn_config.py reads environment variables for TLS configuration
ENTRYPOINT ["/usr/local/bin/python3", "-m", "gunicorn", "-c", "/app/gunicorn.conf.py", "sbom_graph_api.wsgi:app"]
