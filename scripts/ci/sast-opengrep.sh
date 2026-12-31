#!/usr/bin/env bash
# Run the Opengrep SAST gate exactly as CI does.
#
# Usage: scripts/ci/sast-opengrep.sh <opengrep-binary> <opengrep-rules-dir> [sarif-out]
#
# Opengrep (https://github.com/opengrep/opengrep, LGPL-2.1) is the open-source
# fork of Semgrep CE. Rules come from https://github.com/opengrep/opengrep-rules,
# pinned to a commit in .github/workflows/ci.yml.
#
# Only the security rule sets that match this stack are run. Style and
# maintainability are ruff's job, and framework rule sets for frameworks the
# repo does not use (Django, FastAPI, ...) only produce false positives (the
# Django CSRF rule, for example, does not recognise Flask-WTF's csrf_token()).
#
# Targets: every sub-project's src/ and the Dockerfiles. The Helm chart is
# not scanned here: opengrep-rules' Kubernetes set is low-confidence pattern
# matching that misreads rendered manifests (it reported containers that have
# a securityContext as missing one). A dedicated manifest linter is planned
# (todo.md section 17).
#
# Suppress a proven false positive on the line it fires on:
#     code  # nosemgrep: <rule-id> -- one-line reason
# Never exclude a whole rule or path to get the build green (AGENTS.md rule 13).
#
# Exit status: 0 no findings, 1 findings, 2 scanner error.
set -euo pipefail

opengrep="${1:?usage: sast-opengrep.sh <opengrep-binary> <rules-dir> [sarif-out]}"
rules="${2:?usage: sast-opengrep.sh <opengrep-binary> <rules-dir> [sarif-out]}"
sarif_out="${3:-}"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${repo_root}"

# Two passes, because --no-rewrite-rule-ids (below) makes rule IDs global:
# the requests and cryptography sets reuse IDs from python/lang
# (disabled-cert-validation, insecure-hash-algorithm-sha1/-md5) for different
# rules, and opengrep silently drops the second rule with a given ID in one
# run. Running them separately keeps every rule.
pass_1=(
    python/lang/security
    python/flask/security
    python/jinja2/security
    python/sqlalchemy/security
    python/jwt/security
    dockerfile/security
)
pass_2=(
    python/requests/security
    python/cryptography/security
)

config_args_for() {
    local set
    config_args=()
    for set in "$@"; do
        if [[ ! -d "${rules}/${set}" ]]; then
            echo "error: rule set ${set} not found under ${rules}" >&2
            exit 2
        fi
        config_args+=(--config "${rules}/${set}")
    done
}

targets=(
    sbom-graph-model/src
    sbom-graph-api/src
    sbom-graph-enrichment/src
    sbom-graph-cli/src
    sonatype-lifecycle-release-listener/src
    sbom-graph-api/Dockerfile
    sbom-graph-enrichment/Dockerfile
    sonatype-lifecycle-release-listener/Dockerfile
)

# --no-git-ignore: scan the named targets even when git does not track them
#   yet (new files before their first commit).
# --no-rewrite-rule-ids: keep rule IDs as the rules declare them, so a
#   "# nosemgrep: <rule-id>" comment works wherever the rules are checked out.
status=0
run_pass() {
    local name="$1"
    shift
    config_args_for "$@"
    local scan_args=(scan --error --no-git-ignore --no-rewrite-rule-ids "${config_args[@]}")
    if [[ -n "${sarif_out}" ]]; then
        scan_args+=("--sarif-output=${sarif_out%.sarif}-${name}.sarif")
    fi
    local rc=0
    "${opengrep}" "${scan_args[@]}" "${targets[@]}" || rc=$?
    if ((rc > status)); then
        status=${rc}
    fi
}

run_pass core "${pass_1[@]}"
run_pass libraries "${pass_2[@]}"
exit "${status}"
