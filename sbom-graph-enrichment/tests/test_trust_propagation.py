"""Trust propagation: decay with several dependencies, dilution, real graph.

Three gaps in the earlier tests:

* The decay regression tests used chains with one dependency per level. The
  original bug was decay cancelling out of a *normalised mean*, which only
  shows up when a node has several dependencies, so it is tested here.
* ``effective_score`` averages dependencies, so one very weak dependency
  among healthy ones is diluted. That is by design; ``min_path_score`` keeps
  the weakest link, and the trust-check gate now checks it (maintainer
  decision, Brett Crawley, 2026-12-30). These tests pin both halves.
* Propagation was tested only as a pure function and with mocks; the
  FalkorDB test below runs ``propagate_effective_scores`` on a real graph.
"""

from __future__ import annotations

import os
import uuid

import pytest
from sbom_graph_model import Persistence

from sbom_graph_enrichment import tasks
from sbom_graph_enrichment.tasks import _propagate

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")

# A has two dependencies: a healthy leaf C, and B, whose own dependency D is
# weak. Only D's influence through B is attenuated by decay.
MULTI = {"A": 9.0, "B": 8.0, "C": 8.0, "D": 1.0}
MULTI_CHILDREN = {"A": ["B", "C"], "B": ["D"]}


class TestDecayWithSeveralDependencies:
    def test_decay_changes_a_node_with_several_dependencies(self) -> None:
        """Regression: decay must not cancel out of the mean over B and C."""
        eff = {
            d: _propagate(MULTI, MULTI_CHILDREN, alpha=0.4, decay=d, max_depth=20)[0]
            for d in (0.0, 0.5, 0.8, 1.0)
        }
        assert len({e["A"] for e in eff.values()}) == 4
        assert eff[1.0]["A"] < eff[0.8]["A"] < eff[0.5]["A"] < eff[0.0]["A"]

    def test_exact_values(self) -> None:
        eff, inh, mp, dc = _propagate(
            MULTI, MULTI_CHILDREN, alpha=0.4, decay=0.5, max_depth=20
        )
        # B: 0.4*8 + 0.6*1 = 3.8
        assert eff["B"] == 3.8
        # upstream(B) = 8 + 0.5*(3.8 - 8) = 5.9; upstream(C) = 8 (a leaf)
        # inherited(A) = (5.9 + 8) / 2 = 6.95
        assert inh["A"] == 6.95
        # A: 0.4*9 + 0.6*6.95 = 7.77
        assert eff["A"] == 7.77
        assert mp["A"] == 1.0
        assert dc["A"] == 3

    def test_healthy_sibling_does_not_absorb_decay(self) -> None:
        """Changing the healthy sibling's score must not change D's share."""
        base = _propagate(MULTI, MULTI_CHILDREN, 0.4, 0.5, 20)[1]["A"]
        other = _propagate(dict(MULTI, C=4.0), MULTI_CHILDREN, 0.4, 0.5, 20)[1]["A"]
        # C enters the mean with weight 1/2 and in full: (8 - 4) / 2 = 2.
        assert round(base - other, 2) == 2.0


class TestDilution:
    """One dependency scored 0 is diluted in the mean but kept in min_path."""

    @pytest.mark.parametrize("healthy", [1, 4, 9, 99])
    def test_mean_dilutes_and_min_path_keeps_the_weak_link(self, healthy: int) -> None:
        direct = {"APP": 9.0, "BAD": 0.0} | {f"G{i}": 9.0 for i in range(healthy)}
        children = {"APP": ["BAD"] + [f"G{i}" for i in range(healthy)]}
        eff, _, mp, dc = _propagate(
            direct, children, alpha=0.4, decay=0.8, max_depth=20
        )
        # The average stays above the default gate of 5.0 ...
        assert eff["APP"] >= 5.0
        # ... so only the weakest path shows the dependency scored 0.
        assert mp["APP"] == 0.0
        assert dc["APP"] == healthy + 1

    def test_weak_link_deep_in_the_tree_reaches_the_top(self) -> None:
        direct = {f"N{i}": 9.0 for i in range(5)} | {"N5": 0.0}
        children = {f"N{i}": [f"N{i + 1}"] for i in range(5)}
        children["N0"].extend(f"H{i}" for i in range(20))
        direct |= {f"H{i}": 9.0 for i in range(20)}
        _, _, mp, _ = _propagate(direct, children, alpha=0.4, decay=0.8, max_depth=20)
        assert mp["N0"] == 0.0


@pytest.mark.skipif(not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set")
def test_propagation_on_a_real_graph(monkeypatch) -> None:
    """propagate_effective_scores reads the graph, propagates and writes back."""
    p = Persistence(
        host=HOST or "localhost",
        port=PORT,
        graph_name=f"test_trust_prop_{uuid.uuid4().hex[:12]}",
        password=PASSWORD,
        ssl=False,
    )
    try:
        p.create_indexes()
        healthy = [f"pkg:npm/good-{i}@1.0.0" for i in range(9)]
        app, bad, mid, deep = (
            "pkg:npm/app@1.0.0",
            "pkg:npm/bad@1.0.0",
            "pkg:npm/mid@1.0.0",
            "pkg:npm/deep-bad@1.0.0",
        )
        scores = {app: 9.0, bad: 0.0, mid: 9.0, deep: 0.0} | dict.fromkeys(healthy, 9.0)
        for purl in scores:
            name = purl.split("/", 1)[1].split("@")[0]
            p.run_query(
                "CREATE (:Version:Library {name: '1.0.0', project_name: $n,"
                " project_group: 'npm-test', package_url: $u})",
                {"n": name, "u": purl},
            )
        edges = [(app, bad), (app, mid), (mid, deep)] + [(app, h) for h in healthy]
        for parent, child in edges:
            p.run_query(
                "MATCH (a:Version {package_url: $a}), (b:Version {package_url: $b})"
                " CREATE (a)-[:DEPENDENCY_VERSION]->(b)",
                {"a": parent, "b": child},
            )
        for purl, score in scores.items():
            p.create_trust_score(
                purl=purl,
                direct_score=score,
                confidence=0.8,
                security_practices_score=score,
                vulnerability_profile_score=score,
                maintenance_health_score=score,
                supply_chain_hygiene_score=score,
                sources_used=["test"],
                scored_at="2026-12-30T00:00:00Z",
            )
        monkeypatch.setattr(tasks, "_TRUST_SCORE_ENABLED", True)
        monkeypatch.setattr(tasks, "get_persistence", lambda: p)
        for var in ("TRUST_SCORE_ALPHA", "TRUST_SCORE_DECAY", "TRUST_SCORE_MAX_DEPTH"):
            monkeypatch.delenv(var, raising=False)

        result = tasks.propagate_effective_scores()

        assert result["updated"] == len(scores)
        stored = {row["purl"]: row for row in p.get_all_trust_scores()}
        expected = _propagate(
            scores,
            {app: [bad, mid, *healthy], mid: [deep]},
            alpha=0.4,
            decay=0.8,
            max_depth=20,
        )
        top = stored[app]
        assert top["effective_score"] == expected[0][app]
        assert top["effective_score"] >= 5.0  # diluted by nine healthy siblings
        assert top["min_path_score"] == 0.0  # the weak links are not lost
        assert top["dep_count"] == len(scores) - 1
        assert stored[mid]["min_path_score"] == 0.0
        assert stored[healthy[0]]["effective_score"] == 9.0
    finally:
        p.graph.delete()


class TestWeakestPathAlert:
    """The low-score alert also fires on the weakest path (maintainer decision,
    Brett Crawley, 2026-12-30): an average diluted by healthy dependencies
    no longer hides a dependency below ``TRUST_SCORE_ALERT_THRESHOLD``."""

    @staticmethod
    def _run(monkeypatch, healthy: int) -> tuple[dict, list[tuple]]:
        scores = [{"purl": "pkg:npm/app@1", "direct_score": 9.0}]
        scores.append({"purl": "pkg:npm/bad@1", "direct_score": 0.0})
        scores += [
            {"purl": f"pkg:npm/g{i}@1", "direct_score": 9.0} for i in range(healthy)
        ]
        edges = [
            {"parent_purl": "pkg:npm/app@1", "child_purl": s["purl"]}
            for s in scores[1:]
        ]

        class FakePersistence:
            def get_all_trust_scores(self):
                return scores

            def get_dependency_graph_for_propagation(self):
                return edges

            def update_trust_score_propagation(self, **_kwargs):
                return None

        warnings: list[tuple] = []

        class FakeLogger:
            def warning(self, *args, **_kwargs):
                warnings.append(args)

            def info(self, *_args, **_kwargs):
                return None

        monkeypatch.setattr(tasks, "_TRUST_SCORE_ENABLED", True)
        monkeypatch.setattr(tasks, "get_persistence", FakePersistence)
        monkeypatch.setattr(tasks, "logger", FakeLogger())
        monkeypatch.setenv("TRUST_SCORE_ALERT_THRESHOLD", "4.0")
        return tasks.propagate_effective_scores(), warnings

    def test_diluted_weak_dependency_raises_an_alert(self, monkeypatch) -> None:
        result, warnings = self._run(monkeypatch, healthy=9)
        # bad@1 itself (0.0) and app@1, whose average (8.46) hides it.
        assert result["alerts"] == 2
        assert result["alerts_weakest_path"] == 1
        message = warnings[0][0] % warnings[0][1:]
        assert "pkg:npm/app@1" in message
        assert "weakest path 0.0" in message

    def test_no_alert_when_every_path_is_healthy(self, monkeypatch) -> None:
        result, _warnings = self._run(monkeypatch, healthy=0)
        # Only bad@1 and app@1 (whose average is now low too).
        assert result["alerts_weakest_path"] == 0
        assert result["alerts"] == 2
