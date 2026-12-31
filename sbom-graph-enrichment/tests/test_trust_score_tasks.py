"""Unit tests for trust score Celery tasks and the propagation algorithm."""

from __future__ import annotations

import pytest

from sbom_graph_enrichment.certifiers.base import Finding, FindingKind
from sbom_graph_enrichment.tasks import (
    _deserialise_findings,
    _propagate,
    _serialise_findings,
)

# A -> B -> C, shared by the max_depth tests.
_CHAIN: dict[str, float] = {"A": 9.0, "B": 8.0, "C": 1.0}
_CHAIN_CHILDREN: dict[str, list[str]] = {"A": ["B"], "B": ["C"]}


class TestPropagate:
    """Tests for the _propagate algorithm."""

    def test_leaf_node_effective_equals_direct(self) -> None:
        """A node with no deps has effective == direct."""
        direct = {"A": 8.0}
        children: dict[str, list[str]] = {}

        eff, inh, mp, dc = _propagate(
            direct, children, alpha=0.4, decay=0.8, max_depth=20
        )

        assert eff["A"] == 8.0
        assert inh["A"] == 0.0
        assert mp["A"] == 8.0
        assert dc["A"] == 0

    def test_simple_chain(self) -> None:
        """A -> B -> C  (linear chain)."""
        direct = {"A": 8.0, "B": 6.0, "C": 4.0}
        children = {"A": ["B"], "B": ["C"]}

        eff, _, mp, dc = _propagate(
            direct, children, alpha=0.4, decay=0.8, max_depth=20
        )

        assert eff["C"] == 4.0
        assert mp["A"] <= 4.0
        assert dc["A"] == 2

    def test_diamond_dependency(self) -> None:
        """A -> B, A -> C, B -> D, C -> D  (diamond)."""
        direct = {"A": 8.0, "B": 7.0, "C": 6.0, "D": 3.0}
        children = {"A": ["B", "C"], "B": ["D"], "C": ["D"]}

        eff, _, mp, dc = _propagate(
            direct, children, alpha=0.4, decay=0.8, max_depth=20
        )

        assert eff["D"] == 3.0
        assert mp["A"] <= 3.0
        assert dc["A"] == 3

    def test_no_scored_deps_treated_as_leaf(self) -> None:
        """A -> B where B has no TrustScore."""
        direct = {"A": 7.0}
        children = {"A": ["B"]}

        eff, _, _, dc = _propagate(direct, children, alpha=0.4, decay=0.8, max_depth=20)

        assert eff["A"] == 7.0
        assert dc["A"] == 0

    def test_alpha_zero_pure_inheritance(self) -> None:
        """With alpha=0, effective is pure inherited score."""
        direct = {"A": 10.0, "B": 2.0}
        children = {"A": ["B"]}

        eff, _, _, _ = _propagate(direct, children, alpha=0.0, decay=0.8, max_depth=20)

        assert eff["B"] == 2.0
        assert abs(eff["A"] - 2.0) < 0.01

    def test_alpha_one_ignores_inheritance(self) -> None:
        """With alpha=1, effective equals direct even with bad deps."""
        direct = {"A": 10.0, "B": 0.0}
        children = {"A": ["B"]}

        eff, _, _, _ = _propagate(direct, children, alpha=1.0, decay=0.8, max_depth=20)

        assert eff["A"] == 10.0

    def test_cycle_handled_gracefully(self) -> None:
        """A -> B -> A (cycle) should not hang."""
        direct = {"A": 7.0, "B": 5.0}
        children = {"A": ["B"], "B": ["A"]}

        eff, _, _, _ = _propagate(direct, children, alpha=0.4, decay=0.8, max_depth=20)

        assert "A" in eff
        assert "B" in eff

    def test_decay_changes_result(self) -> None:
        """Regression: decay must affect scores (it previously cancelled out)."""
        direct = {"A": 9.0, "B": 8.0, "C": 1.0}
        children = {"A": ["B"], "B": ["C"]}

        results = {
            d: _propagate(direct, children, alpha=0.4, decay=d, max_depth=20)[0]
            for d in (0.0, 0.5, 0.8, 1.0)
        }

        assert len({r["A"] for r in results.values()}) == 4
        # Less attenuation lets the weak transitive dep drag A down further.
        assert results[1.0]["A"] < results[0.8]["A"] < results[0.0]["A"]

    def test_decay_exact_values(self) -> None:
        """A -> B -> C: only C's influence via B is attenuated."""
        direct = {"A": 9.0, "B": 8.0, "C": 1.0}
        children = {"A": ["B"], "B": ["C"]}

        eff, inh, _, _ = _propagate(
            direct, children, alpha=0.4, decay=0.5, max_depth=20
        )

        # B: 0.4*8 + 0.6*1 = 3.8 (decay never affects a node's own score)
        assert eff["B"] == 3.8
        # upstream(B) = 8 + 0.5*(3.8 - 8) = 5.9
        assert inh["A"] == 5.9
        # A: 0.4*9 + 0.6*5.9 = 7.14
        assert eff["A"] == 7.14

    def test_decay_one_is_unattenuated_mean(self) -> None:
        """decay=1 passes each dependency's full effective score upward."""
        direct = {"A": 9.0, "B": 8.0, "C": 1.0}
        children = {"A": ["B"], "B": ["C"]}

        eff, inh, _, _ = _propagate(
            direct, children, alpha=0.4, decay=1.0, max_depth=20
        )

        assert inh["A"] == eff["B"]

    def test_decay_zero_uses_only_direct_dep_scores(self) -> None:
        """decay=0 ignores everything below the direct dependencies."""
        direct = {"A": 9.0, "B": 8.0, "C": 1.0}
        children = {"A": ["B"], "B": ["C"]}

        _, inh, _, _ = _propagate(direct, children, alpha=0.4, decay=0.0, max_depth=20)

        assert inh["A"] == 8.0

    def test_invalid_decay_rejected(self) -> None:
        """Decay outside [0, 1] raises ValueError."""
        for bad in (-0.1, 1.5):
            with pytest.raises(ValueError, match="TRUST_SCORE_DECAY"):
                _propagate({"A": 5.0}, {}, alpha=0.4, decay=bad, max_depth=20)

    def test_invalid_alpha_rejected(self) -> None:
        """Alpha outside [0, 1] raises ValueError."""
        with pytest.raises(ValueError, match="TRUST_SCORE_ALPHA"):
            _propagate({"A": 5.0}, {}, alpha=2.0, decay=0.8, max_depth=20)

    def test_invalid_max_depth_rejected(self) -> None:
        """max_depth below 1 raises ValueError."""
        for bad in (0, -3):
            with pytest.raises(ValueError, match="TRUST_SCORE_MAX_DEPTH"):
                _propagate({"A": 5.0}, {}, alpha=0.4, decay=0.8, max_depth=bad)


class TestMaxDepth:
    """TRUST_SCORE_MAX_DEPTH bounds how far down influence reaches."""

    def test_depth_one_ignores_grandchildren(self) -> None:
        """max_depth=1: A sees only B's own score, not C through B."""
        eff, inh, mp, dc = _propagate(
            _CHAIN, _CHAIN_CHILDREN, alpha=0.4, decay=1.0, max_depth=1
        )

        assert inh["A"] == 8.0
        assert eff["A"] == 8.4  # 0.4 * 9 + 0.6 * 8
        assert mp["A"] == 8.0
        assert dc["A"] == 1
        # B is one level above C, so it is unaffected by the bound.
        assert eff["B"] == 3.8

    def test_depth_two_matches_unbounded_on_short_chain(self) -> None:
        """A bound at or beyond the graph height changes nothing."""
        bounded = _propagate(_CHAIN, _CHAIN_CHILDREN, alpha=0.4, decay=0.8, max_depth=2)
        unbounded = _propagate(
            _CHAIN, _CHAIN_CHILDREN, alpha=0.4, decay=0.8, max_depth=20
        )

        assert bounded == unbounded
        assert bounded[2]["A"] == 1.0

    def test_max_depth_changes_result_on_long_chain(self) -> None:
        """Regression: max_depth was accepted but ignored."""
        direct = {f"N{i}": 9.0 for i in range(6)}
        direct["N6"] = 0.0
        children = {f"N{i}": [f"N{i + 1}"] for i in range(6)}

        scores = {
            d: _propagate(direct, children, alpha=0.4, decay=1.0, max_depth=d)
            for d in (1, 3, 5, 6, 20)
        }

        # The bad leaf is 6 levels below N0: invisible until max_depth >= 6.
        for d in (1, 3, 5):
            assert scores[d][2]["N0"] == 9.0
            assert scores[d][0]["N0"] == 9.0
        assert scores[6][2]["N0"] == 0.0
        assert scores[6][0]["N0"] < 9.0
        assert scores[6] == scores[20]
        assert scores[5][3]["N0"] == 5
        assert scores[6][3]["N0"] == 6

    def test_dep_count_is_distinct_not_paths(self) -> None:
        """A diamond counts its shared bottom once."""
        direct = {"A": 8.0, "B": 7.0, "C": 6.0, "D": 3.0}
        children = {"A": ["B", "C"], "B": ["D"], "C": ["D"]}

        _, _, _, dc = _propagate(direct, children, alpha=0.4, decay=0.8, max_depth=20)

        # Path counting gave A = 4 (B, C, and D twice).
        assert dc == {"A": 3, "B": 1, "C": 1, "D": 0}

    def test_dep_count_stays_small_on_layered_lattice(self) -> None:
        """Regression: path counting grew as width ** depth (overflow risk)."""
        width, depth = 4, 12
        layers = [[f"L{d}_{i}" for i in range(width)] for d in range(depth)]
        direct = {p: 5.0 for layer in layers for p in layer}
        children = {p: list(layers[d + 1]) for d in range(depth - 1) for p in layers[d]}

        _, _, _, dc = _propagate(direct, children, alpha=0.4, decay=0.8, max_depth=20)

        # Each top node reaches every node in the 11 layers below it,
        # not 4 ** 11 paths.
        assert dc["L0_0"] == width * (depth - 1)

    def test_dep_count_respects_max_depth(self) -> None:
        """Only packages within max_depth levels are counted."""
        _, _, _, dc = _propagate(_CHAIN, _CHAIN_CHILDREN, 0.4, 0.8, max_depth=1)

        assert dc["A"] == 1

    def test_cycle_is_bounded_and_deterministic(self) -> None:
        """A cycle is unrolled max_depth levels, independent of dict order."""
        children = {"A": ["B"], "B": ["A"]}
        one = _propagate(
            {"A": 7.0, "B": 5.0}, children, alpha=0.4, decay=0.8, max_depth=4
        )
        two = _propagate(
            {"B": 5.0, "A": 7.0}, children, alpha=0.4, decay=0.8, max_depth=4
        )

        assert one == two
        # A reaches only B; the cycle back to A itself is not a dependency.
        assert one[3] == {"A": 1, "B": 1}
        assert one[2]["A"] == 5.0


class TestSerialiseFindingsRoundTrip:
    """Tests for serialise/deserialise roundtrip."""

    def test_roundtrip(self) -> None:
        findings = [
            Finding(
                kind=FindingKind.SCORECARD,
                source="scorecard",
                package_url="pkg:npm/test@1.0",
                data={"overall_score": 7.5},
            ),
            Finding(
                kind=FindingKind.VULNERABILITY,
                source="osv",
                package_url="pkg:npm/test@1.0",
                data={"id": "CVE-1"},
            ),
        ]

        serialised = _serialise_findings(findings)
        assert len(serialised) == 2
        assert serialised[0]["kind"] == "scorecard"

        roundtripped = _deserialise_findings(serialised)
        assert len(roundtripped) == 2
        assert roundtripped[0].kind == FindingKind.SCORECARD
        assert roundtripped[1].data["id"] == "CVE-1"

    def test_deserialise_skips_invalid(self) -> None:
        data = [
            {"kind": "scorecard", "source": "scorecard", "data": {}},
            {"kind": "INVALID", "source": "x", "data": {}},
            {"source": "y", "data": {}},
        ]
        result = _deserialise_findings(data)
        assert len(result) == 1

    def test_deserialise_skips_missing_kind(self) -> None:
        data = [{"source": "x", "package_url": "pkg:npm/x@1", "data": {}}]
        result = _deserialise_findings(data)
        assert len(result) == 0
