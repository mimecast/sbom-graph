"""The version parsers in ``upstream/versions.py`` run in linear time.

Version strings come from uploaded SBOMs and from deps.dev responses, so
catastrophic backtracking would let one input stall a worker. Opengrep's
generic ``regex_dos`` rule flags ``_SEMVER_RE``, ``_NUGET_RE`` and
``_PEP440_RE``; these inputs, built to make each optional and repeated group
backtrack, show that they do not (the suppressions point here). Measured on
a laptop: at most 7 ms at 20,000 characters, ten times the 2,000-character
time, so the growth is linear.
"""

from __future__ import annotations

import time

import pytest

from sbom_graph_enrichment.upstream import versions

_N = 20_000

_INPUTS = [
    "1" * _N + "!",
    "1." * _N + "!",
    "1" + ".0" * _N + "!",
    "1.0.0-" + "1a" * _N + "!",
    "1.0.0-" + "a." * _N + "!",
    "1.0.0-" + "0" * _N + "a!",
    "1.0.0-" + "11-" * _N + "!",
    "1.0.0+" + "a." * _N + "!",
    "1.2.3.4-" + "a-" * _N + ".!",
    "1.0+" + "a." * _N + "!",
    "1.0+" + "a-_" * _N + "!",
    " " * _N + "1" + " " * _N + "x",
    "1.0" + "-a" * _N,
]


@pytest.mark.parametrize(
    "name", ["_SEMVER_RE", "_NUGET_RE", "_PEP440_RE", "_GO_PSEUDO_RE"]
)
@pytest.mark.parametrize("version", _INPUTS, ids=lambda v: repr(v[:10]))
def test_no_catastrophic_backtracking(name: str, version: str) -> None:
    pattern = getattr(versions, name)
    start = time.perf_counter()
    pattern.match(version)
    # A few milliseconds; exponential backtracking would take hours.
    assert time.perf_counter() - start < 0.5
