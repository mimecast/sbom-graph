"""``SEMVER_PATTERN`` must run in linear time on attacker-controlled versions.

Version strings come from uploaded SBOMs, so a pattern with catastrophic
backtracking would let one upload stall a worker. Opengrep's generic
``regex_dos`` rule flags the pattern; these inputs, built to make each
optional and repeated group backtrack, show it does not (the suppression in
``falkordb_service.py`` points here).
"""

from __future__ import annotations

import time

import pytest

from sbom_graph_api.services.falkordb_service import SEMVER_PATTERN

_N = 20_000


@pytest.mark.parametrize(
    "version",
    [
        "1.0.0-" + "1" * _N + "!",
        "1.0.0-" + "-" * _N + "!",
        "1.0.0-" + "1." * _N + "!",
        "1.0.0-" + "a." * _N + "!",
        "1.0.0+" + "a." * _N + "!",
        "1.0.0-" + "1a" * _N + "!",
        "1.0.0-" + "11-" * _N + "!",
        "v" + "1" * _N + ".0!",
        "1.0." + "RELEASE" * _N,
    ],
    ids=lambda v: v[:12],
)
def test_no_catastrophic_backtracking(version: str) -> None:
    start = time.perf_counter()
    SEMVER_PATTERN.match(version)
    # About 1 ms on a laptop; exponential backtracking would take hours.
    assert time.perf_counter() - start < 0.5


def test_pattern_still_matches_semver() -> None:
    for good in ("1.2.3", "v1.2.3", "1.2", "1.2.3-alpha.1+build.5", "1.0.0.RELEASE"):
        assert SEMVER_PATTERN.match(good), good
    for bad in ("1", "01.2.3", "1.2.3-", "latest"):
        assert not SEMVER_PATTERN.match(bad), bad
