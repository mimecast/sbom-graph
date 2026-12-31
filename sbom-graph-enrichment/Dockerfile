# Multi-stage Dockerfile for the sbom-graph-enrichment Celery workers
# (enrichment, ingest and beat), on a distroless runtime.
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
    for pkg in sbom_graph_enrichment sbom_graph_model; do \
      n="$(find ./deps -name "${pkg}-*.whl" | wc -l)"; \
      [ "$n" -eq 1 ] || { echo "expected exactly one ${pkg} wheel in dist/, found $n" >&2; exit 1; }; \
    done; \
    uv pip install --python /usr/local/bin/python3.14 --target /app/dependencies \
      --no-cache --no-index --no-deps ./deps/*.whl; \
    PYTHONPATH=/app/dependencies python3 -m pip check

# Python 3.14 plus every shared library it and the installed wheels need
# that the runtime image does not already provide, staged under /out.
RUN stage-python-runtime.sh /out /runtime-base /app/dependencies

# ============================================================================
# Stage 2: Runtime - distroless
# ============================================================================
FROM runtime-base

COPY --from=builder /out/ /
WORKDIR /app
COPY --from=builder /app/dependencies /app/dependencies

ENV PYTHONPATH=/app/dependencies:.
ENV PYTHONUNBUFFERED=1

ENV FALKORDB_HOST="localhost"
ENV FALKORDB_PORT="6379"
ENV FALKORDB_GRAPH_NAME="acme-corp"
ENV FALKORDB_PASSWORD=""
ENV CELERY_BROKER_DB="1"
ENV CELERY_RESULT_DB="2"
ENV ENRICHMENT_INTERVAL="3600"
ENV INTERNAL_PREFIXES=""

# nonroot (65532), the UID the Helm chart runs every workload as.
USER 65532:65532

ENTRYPOINT ["/usr/local/bin/python3", "-m", "celery"]
CMD ["-A", "sbom_graph_enrichment.celery_app", "worker", "--loglevel=info", "--concurrency=2", "-Q", "enrichment"]
# To run beat instead: override CMD with:
#   ["-A", "sbom_graph_enrichment.celery_app", "beat", "--loglevel=info"]
