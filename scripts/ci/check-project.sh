#!/usr/bin/env bash
# Run one sub-project's quality gates exactly as CI does.
#
# Usage: scripts/ci/check-project.sh <sub-project-directory>
#   e.g. scripts/ci/check-project.sh sbom-graph-api
#
# The same script runs locally and in .github/workflows/ci.yml, so a gate
# that passes here passes in CI. It builds a throwaway virtual environment
# in <sub-project>/.venv-ci (override with CHECK_VENV_DIR), so it never
# touches your own environment.
#
# The environment is installed from the sub-project's committed uv.lock with
# `uv sync --locked`: exactly the locked versions, hash-checked, and the run
# stops at once if uv.lock no longer matches pyproject.toml (run `uv lock` in
# the sub-project and commit the result). Threat model SF1.
#
# Gates, in order. Every gate runs even if an earlier one fails, so one run
# reports everything; the script exits non-zero if any gate failed.
#   1. ruff check   - lint (rules come from the sub-project's pyproject.toml)
#   2. ruff format  - formatting (--check only; never rewrites files)
#   3. bandit       - Python SAST over src/
#   4. pytest       - the sub-project's tests, with coverage
# The SCA gate (OSV-Scanner) scans <sub-project>/uv.lock directly; see the
# AGENTS.md quality-gates table for the command.
#
# Tool versions are pinned here so that local and CI results agree.
set -euo pipefail

RUFF_VERSION="0.17.8"
BANDIT_VERSION="1.9.4"
PYTHON_VERSION="${PYTHON_VERSION:-3.14}"

project="${1:?usage: check-project.sh <sub-project-directory>}"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
project_dir="${repo_root}/${project}"
if [[ ! -f "${project_dir}/pyproject.toml" ]]; then
    echo "error: ${project} has no pyproject.toml" >&2
    exit 2
fi
cd "${project_dir}"

if [[ ! -f uv.lock ]]; then
    echo "error: ${project} has no uv.lock; run 'uv lock' in it and commit the file" >&2
    exit 2
fi

venv="${CHECK_VENV_DIR:-${project_dir}/.venv-ci}"
# --locked: fail if uv.lock is stale instead of silently re-resolving.
# --python: the sub-projects' .python-version files name a patch release
# that may not be installed; any 3.14 satisfies requires-python.
# sbom-graph-model comes from this repository (a path source in
# [tool.uv.sources]), never from an index: it is not published to PyPI.
if ! UV_PROJECT_ENVIRONMENT="${venv}" uv sync --quiet --locked --all-groups \
    --python "${PYTHON_VERSION}"; then
    echo "::error::uv.lock in ${project} is missing packages or out of date; run 'uv lock' in ${project} and commit it"
    exit 2
fi
export VIRTUAL_ENV="${venv}"

failed=()
run_gate() {
    local name="$1"
    shift
    echo "::group::${name} (${project})"
    if ! "$@"; then
        failed+=("${name}")
        echo "::error::${name} failed in ${project}"
    fi
    echo "::endgroup::"
}

bandit_args=(-q -r src)
if grep -q '^\[tool.bandit' pyproject.toml; then
    bandit_args+=(-c pyproject.toml)
fi
mkdir -p .ci

run_gate "ruff check" uv tool run "ruff@${RUFF_VERSION}" check src tests
run_gate "ruff format" uv tool run "ruff@${RUFF_VERSION}" format --check src tests
run_gate "bandit" uv tool run "bandit[toml]@${BANDIT_VERSION}" "${bandit_args[@]}"
run_gate "pytest" "${venv}/bin/python" -m pytest tests -q -p no:cacheprovider \
    --cov=src --cov-report=term --cov-report=xml:.ci/coverage.xml

if ((${#failed[@]})); then
    echo "Gates failed in ${project}: ${failed[*]}" >&2
    exit 1
fi
echo "All gates passed in ${project}"
