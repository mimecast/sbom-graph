#!/usr/bin/env python3
"""Check that settings two components must agree on are rendered identically.

``UPSTREAM_LATEST_TTL`` sets both how often the enrichment worker refreshes
upstream data and when the API's dependency-freshness report calls it stale.
Before 2026-12-30 only the enrichment pods received it, so the API always used
its 24-hour default and mislabelled rows whenever an operator changed the TTL.

Usage: scripts/ci/check-shared-env.py [chart-dir]

Renders the chart (``helm template``) with a non-default TTL, then fails unless
each named Deployment receives each variable with the same value.
Standard library only.
"""

from __future__ import annotations

import subprocess  # nosec B404 -- runs helm with a fixed argument list, no shell
import sys

#: Variable -> (Helm value to set for the check, workload names that must get it).
SHARED = {
    "UPSTREAM_LATEST_TTL": (
        "enrichment.upstreamLatest.ttl=604800",
        ("sbom-graph-sbom-graph-api", "sbom-graph-enrichment"),
    ),
}


def render(chart: str, value: str) -> str:
    """Return the chart rendered with ``value`` set."""
    return subprocess.run(  # nosec B603 B607 -- fixed argv; helm from PATH as in CI
        ["helm", "template", "sbom-graph", chart, "--set", value],
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def env_values(rendered: str, variable: str) -> dict[str, str]:
    """Map each Deployment name in ``rendered`` to the value it gives ``variable``."""
    found: dict[str, str] = {}
    for doc in rendered.split("\n---"):
        if "kind: Deployment" not in doc:
            continue
        name = ""
        lines = doc.splitlines()
        for i, line in enumerate(lines):
            stripped = line.strip()
            if not name and stripped.startswith("name:") and line.startswith("  name:"):
                name = stripped.split(":", 1)[1].strip()
            if stripped == f"- name: {variable}" and i + 1 < len(lines):
                found[name] = lines[i + 1].split("value:", 1)[-1].strip().strip('"')
    return found


def main() -> int:
    """Return 0 when every shared variable agrees, 1 otherwise."""
    chart = sys.argv[1] if len(sys.argv) > 1 else "helm/charts/sbom-graph"
    failed = False
    for variable, (value, workloads) in SHARED.items():
        rendered = render(chart, value)
        expected = value.split("=", 1)[1]
        got = env_values(rendered, variable)
        for workload in workloads:
            matches = [v for n, v in got.items() if n == workload]
            if not matches or any(v != expected for v in matches):
                print(f"FAIL {variable}: {workload} gets {matches or 'nothing'}, want {expected}")
                failed = True
    if not failed:
        print("shared settings agree across components")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
