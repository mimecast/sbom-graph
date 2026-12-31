#!/usr/bin/env bash
# Download a release binary and refuse it unless its SHA-256 matches the pin.
#
# Usage: scripts/ci/fetch-tool.sh <url> <sha256> <destination>
#
# Used by .github/workflows/ci.yml for scanners that are not GitHub Actions
# (Opengrep, OSV-Scanner, gitleaks). The digest is the one the project
# publishes for that release (checksums file) or, where it publishes none,
# the digest of the reviewed download. Change version and digest together.
set -euo pipefail

url="${1:?usage: fetch-tool.sh <url> <sha256> <destination>}"
expected="${2:?usage: fetch-tool.sh <url> <sha256> <destination>}"
dest="${3:?usage: fetch-tool.sh <url> <sha256> <destination>}"

if [[ ! "${expected}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "error: ${expected} is not a SHA-256 digest" >&2
    exit 2
fi

mkdir -p "$(dirname "${dest}")"
tmp="$(mktemp "${dest}.XXXXXX")"
trap 'rm -f "${tmp}"' EXIT
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    --retry 3 --output "${tmp}" "${url}"
# shasum ships with Perl on both Linux runners and macOS; sha256sum's flags
# differ between GNU and BSD, so compare the digest as a string instead.
actual="$(shasum -a 256 "${tmp}" | awk '{print $1}')"
if [[ "${actual}" != "${expected}" ]]; then
    echo "error: ${url} has sha256 ${actual}, expected ${expected}; refusing it" >&2
    exit 1
fi
mv "${tmp}" "${dest}"
trap - EXIT
echo "Fetched ${url} (sha256 ${expected})"
