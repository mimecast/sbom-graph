#!/usr/bin/env python3
"""Check that the chart's open egress rules exclude non-public address ranges.

The enrichment worker may reach the internet on port 443 (its certifiers call
external APIs), through an ``ipBlock`` of ``0.0.0.0/0`` with exceptions. That
rule must not also reach the cluster's private networks, link-local addresses
(``169.254.0.0/16``, which holds the cloud instance-metadata service at
169.254.169.254, an SSRF target for credentials), carrier-grade NAT, loopback
or other reserved ranges. Before 2026-12-30 only the three RFC 1918 ranges
were excluded.

Usage: scripts/ci/check-egress-policy.py [chart-dir]

Renders the chart with every NetworkPolicy enabled (``helm template``), finds
every ``cidr: 0.0.0.0/0`` ipBlock and fails if its ``except`` list lacks any
range in REQUIRED_EXCEPT. Standard library only, so it runs wherever helm does.
"""

from __future__ import annotations

import subprocess  # nosec B404 -- runs helm with a fixed argument list, no shell
import sys

#: Address ranges an internet-egress rule must never reach.
REQUIRED_EXCEPT = (
    "0.0.0.0/8",  # "this network"
    "10.0.0.0/8",  # RFC 1918
    "100.64.0.0/10",  # carrier-grade NAT (RFC 6598); some clusters use it for pods
    "127.0.0.0/8",  # loopback
    "169.254.0.0/16",  # link-local, including cloud instance metadata
    "172.16.0.0/12",  # RFC 1918
    "192.0.0.0/24",  # IETF protocol assignments
    "192.168.0.0/16",  # RFC 1918
    "198.18.0.0/15",  # benchmarking
    "224.0.0.0/4",  # multicast
    "240.0.0.0/4",  # reserved, and broadcast
)


def render(chart: str) -> str:
    """Return the chart rendered with every NetworkPolicy enabled."""
    return subprocess.run(  # nosec B603 B607 -- fixed argv; helm from PATH as in CI
        [
            "helm",
            "template",
            "sbom-graph",
            chart,
            "--set",
            "enrichment.networkPolicy.enabled=true",
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def open_blocks(rendered: str) -> list[list[str]]:
    """Return the ``except`` entries of each ``cidr: 0.0.0.0/0`` ipBlock."""
    blocks: list[list[str]] = []
    lines = rendered.splitlines()
    for i, line in enumerate(lines):
        if line.strip() != "cidr: 0.0.0.0/0":
            continue
        entries: list[str] = []
        in_except = False
        for follow in lines[i + 1 :]:
            text = follow.strip()
            if text == "except:":
                in_except = True
            elif in_except and text.startswith("- "):
                entries.append(text[2:].strip().strip("'\""))
            else:
                break
        blocks.append(entries)
    return blocks


def main() -> int:
    """Check every open egress block; print what is missing; return the exit code."""
    chart = sys.argv[1] if len(sys.argv) > 1 else "helm/charts/sbom-graph"
    blocks = open_blocks(render(chart))
    if not blocks:
        print("no 0.0.0.0/0 egress rule rendered; nothing to check")
        return 0
    failed = False
    for n, entries in enumerate(blocks, start=1):
        missing = [cidr for cidr in REQUIRED_EXCEPT if cidr not in entries]
        if missing:
            failed = True
            print(f"egress rule {n}: 0.0.0.0/0 does not exclude {', '.join(missing)}")
    if not failed:
        print(f"{len(blocks)} open egress rule(s) exclude every required range")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
