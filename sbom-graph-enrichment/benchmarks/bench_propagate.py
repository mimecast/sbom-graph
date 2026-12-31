"""Benchmark ``_propagate`` on synthetic dependency graphs at production scale.

Run from ``sbom-graph-enrichment/``::

    uv run python benchmarks/bench_propagate.py

Two graphs, both ~80k scored packages:

* ``realistic`` -- ten tiers of libraries, each depending on 0-8 libraries in
  lower tiers with preferential attachment to popular ones, plus 2,000
  applications depending on 20-200 libraries. Median ``dep_count`` is small
  and a few applications reach thousands of packages, as in real SBOMs.
* ``pathological`` -- a random DAG in which every package depends on up to 15
  of the next 2,000, so most packages reach tens of thousands of others and
  many chains are deeper than ``TRUST_SCORE_MAX_DEPTH``. An upper bound, not
  an expected workload.

Reports wall time, peak traced Python memory and the ``dep_count`` spread.
Results on an Apple M-series laptop (2026-12-29) are recorded in AGENTS.md.
"""

from __future__ import annotations

import random
import time
import tracemalloc

from sbom_graph_enrichment.tasks import _propagate

Graph = tuple[dict[str, float], dict[str, list[str]]]


def realistic(seed: int = 7) -> Graph:
    """Tiered library ecosystem plus applications (see module docstring)."""
    # Synthetic benchmark data, not a security use of randomness.
    rng = random.Random(seed)  # nosec B311
    tiers, per_tier = 10, 7800
    libs = [[f"t{t}_{i}" for i in range(per_tier)] for t in range(tiers)]
    weights = [1 / (i + 1) ** 0.8 for i in range(per_tier)]
    direct: dict[str, float] = {}
    children: dict[str, list[str]] = {}
    for tier in range(tiers):
        for lib in libs[tier]:
            direct[lib] = rng.uniform(0, 10)
            if tier == 0:
                children[lib] = []
                continue
            k = rng.choice([0, 1, 1, 2, 3, 4, 6, 8])
            children[lib] = list(
                {
                    rng.choices(libs[lower], weights=weights)[0]
                    for lower in rng.choices(range(tier), k=k)
                }
            )
    for a in range(2000):
        app = f"app{a}"
        direct[app] = rng.uniform(0, 10)
        children[app] = list(
            {
                rng.choices(libs[rng.randint(5, tiers - 1)], weights=weights)[0]
                for _ in range(rng.randint(20, 200))
            }
        )
    return direct, children


def pathological(seed: int = 1, n: int = 80_000) -> Graph:
    """Dense, deep random DAG (see module docstring)."""
    # Synthetic benchmark data, not a security use of randomness.
    rng = random.Random(seed)  # nosec B311
    direct = {f"p{i}": rng.uniform(0, 10) for i in range(n)}
    children = {
        f"p{i}": [
            f"p{j}"
            for j in rng.sample(
                range(i + 1, min(n, i + 2000)), min(n - i - 1, rng.randint(0, 15))
            )
        ]
        for i in range(n)
    }
    return direct, children


def run(name: str, graph: Graph) -> None:
    """Time one propagation with the production defaults and print a summary."""
    direct, children = graph
    tracemalloc.start()
    start = time.perf_counter()
    _, _, _, dep_counts = _propagate(direct, children, 0.4, 0.8, 20)
    elapsed = time.perf_counter() - start
    peak_mib = tracemalloc.get_traced_memory()[1] / 2**20
    tracemalloc.stop()
    counts = sorted(dep_counts.values())
    edges = sum(map(len, children.values()))
    print(
        f"{name}: {len(direct)} packages, {edges} edges, {elapsed:.1f}s, "
        f"peak {peak_mib:.0f} MiB, dep_count median {counts[len(counts) // 2]} "
        f"max {counts[-1]}"
    )


if __name__ == "__main__":
    run("realistic", realistic())
    run("pathological", pathological())
