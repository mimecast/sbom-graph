"""Consumer flags: which latest applications consume each Version node.

Maintainer decision 2026-12-30 (todo.md section 18, review finding 2): the
vulnerability views filter by the applications that consume a vulnerable
version. These tests use an in-memory graph that answers the module's
constant queries; tests/test_version_scope_integration.py in the API runs the
same code against a real FalkorDB.
"""

from __future__ import annotations

from typing import Any

import pytest

from sbom_graph_model import consumer_flags as cf


class FakeGraph:
    """Answers consumer_flags' constant queries from Python dicts."""

    def __init__(self) -> None:
        self.nodes: dict[int, dict[str, Any]] = {}
        self.edges: list[tuple[int, int]] = []
        self.meta: dict[str, Any] = {}
        self.calls: list[str] = []

    def add(
        self, nid, name, version, *, app=False, internal=True, latest=True, minor=None
    ):
        self.nodes[nid] = {
            "name": name,
            "version": version,
            "app": app,
            "internal": internal,
            "is_latest": latest,
            "is_latest_minor": latest if minor is None else minor,
            "group": "",
        }

    def edge(self, a, b):
        self.edges.append((a, b))

    def run(self, query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        self.calls.append(query)
        if query is cf.VERSION_IDS_QUERY:
            ids = sorted(i for i in self.nodes if i > params["after"])
            return [{"id": i} for i in ids[: params["limit"]]]
        if query is cf.APPS_QUERY:
            ids = sorted(
                i for i, n in self.nodes.items() if n["app"] and i > params["after"]
            )
            return [self._app_row(i) for i in ids[: params["limit"]]]
        if query is cf.EDGES_FROM_QUERY:
            ids = set(params["ids"])
            # Requirement change (review finding HIGH 1, 2026-12-30): the
            # edges query returns one row per source with a list of targets,
            # so a batch never reaches FalkorDB's result-set cap.
            grouped: dict[int, list[int]] = {}
            for a, b in self.edges:
                if a in ids:
                    grouped.setdefault(a, []).append(b)
            return [{"src": a, "dsts": d} for a, d in grouped.items()]
        if query is cf.PROJECT_VERSIONS_QUERY:
            names = {k["name"] for k in params["keys"]}
            return [
                {**self._app_row(i), "is_app": n["app"]}
                for i, n in self.nodes.items()
                if n["name"] in names
            ]
        if query is cf.START_APPS_QUERY:
            return [
                {**self._app_row(i), "is_app": True}
                for i in params["ids"]
                if self.nodes[i]["app"]
            ]
        if query is cf.VERSION_KEYS_QUERY:
            keys = {(k["name"], k["version"]) for k in params["keys"]}
            return [
                {"id": i}
                for i, n in self.nodes.items()
                if (n["name"], n["version"]) in keys
            ]
        if query is cf.STAMP_QUERY:
            for i in params["ids"]:
                self.nodes[i]["consumers_read_at"] = params["read_at"]
            return []
        if query is cf.INDEGREE_QUERY:
            return [
                {"id": i, "n": sum(1 for _, b in self.edges if b == i)}
                for i in params["ids"]
            ]
        if query is cf.READ_FLAGS_QUERY:
            out = []
            for i in params["ids"]:
                n = self.nodes[i]
                row = {"id": i}
                for v in cf.VARIANTS:
                    row[v] = n.get(cf.COUNT_PROPS[v])
                for v in cf.SAMPLED_VARIANTS:
                    row[f"s_{v}"] = n.get(cf.SAMPLE_PROPS[v])
                out.append(row)
            return out
        if query in (cf.BACKFILL_WRITE_QUERY, cf.ROOT_WRITE_QUERY):
            for r in params["rows"]:
                n = self.nodes[r["id"]]
                if (
                    query is cf.BACKFILL_WRITE_QUERY
                    and (n.get("consumers_read_at") or "") >= (params["read_at"])
                ):
                    continue
                if query is cf.ROOT_WRITE_QUERY and any(
                    b == r["id"] for _, b in self.edges
                ):
                    continue
                for v in cf.VARIANTS:
                    n[cf.COUNT_PROPS[v]] = r[v]
                for v in cf.SAMPLED_VARIANTS:
                    n[cf.SAMPLE_PROPS[v]] = r[f"s_{v}"]
                n["consumers_approximate"] = r["approximate"]
                n["consumers_read_at"] = params["read_at"]
            return []
        if query is cf.INCREMENTAL_WRITE_QUERY:
            # Mirrors the server-side merge in cf._merge_set.
            for r in params["rows"]:
                n = self.nodes[r["id"]]
                for v in cf.VARIANTS:
                    prop, op = cf.COUNT_PROPS[v], r[f"op_{v}"]
                    if op == "null":
                        n[prop] = None
                    elif op == "max":
                        cur = n.get(prop)
                        n[prop] = r[v] if cur is None or r[v] > cur else cur
                    if v in cf.SAMPLE_PROPS and op != "keep":
                        n[cf.SAMPLE_PROPS[v]] = None if op == "null" else r[f"s_{v}"]
                n["consumers_approximate"] = True
                n["consumers_read_at"] = params["read_at"]
            return []
        if query is cf.MARK_STALE_QUERY:
            self.meta["consumers_stale"] = True
            return []
        raise AssertionError(f"unexpected query: {query[:60]}")

    def _app_row(self, i):
        n = self.nodes[i]
        return {
            "id": i,
            "grp": n["group"],
            "name": n["name"],
            "version": n["version"],
            "is_latest": n["is_latest"],
            "is_latest_minor": n["is_latest_minor"],
            "internal": n["internal"],
        }

    def count(self, nid, variant):
        return self.nodes[nid].get(cf.COUNT_PROPS[variant])


@pytest.fixture
def graph():
    """app-x 1.0 (old) and 2.0 (latest), internal; ext-app (external, latest).

    lib 1.0 is used by app-x 1.0 only; lib 2.0 by app-x 2.0; old-lib 1.0 (an
    OLD version) is still used by the LATEST app-x 2.0 through lib 2.0;
    shared 1.0 by every app; ext-only 1.0 by the external app only.
    """
    g = FakeGraph()
    g.add(1, "app-x", "1.0", app=True, latest=False)
    g.add(2, "app-x", "2.0", app=True, latest=True)
    g.add(3, "ext-app", "1.0", app=True, internal=False, latest=True)
    g.add(10, "lib", "1.0", latest=False)
    g.add(11, "lib", "2.0", latest=True)
    g.add(20, "old-lib", "1.0", latest=False)
    g.add(30, "shared", "1.0")
    g.add(40, "ext-only", "1.0", internal=False)
    g.edge(1, 10)
    g.edge(2, 11)
    g.edge(11, 20)
    for app in (1, 2, 3):
        g.edge(app, 30)
    g.edge(3, 40)
    return g


class TestAppVariants:
    def test_variants(self):
        assert cf.AppInfo("a@1", True, True, True).variants() == cf.VARIANTS
        assert cf.AppInfo("a@1", False, True, True).variants() == (
            "latest_minor_internal",
            "latest_minor",
            "internal",
        )
        assert cf.AppInfo("a@1", True, True, False).variants() == (
            "latest",
            "latest_minor",
        )
        assert cf.AppInfo("a@1", False, False, False).variants() == ()

    def test_unflagged_app_counts_as_latest(self):
        assert "latest_internal" in cf.AppInfo("a@1", None, None, True).variants()


class TestBackfill:
    def test_exact_counts_and_samples(self, graph):
        written = cf.refresh_all_consumer_flags(graph.run)
        assert written == len(graph.nodes)
        # old-lib 1.0 is an OLD version, but the latest app-x consumes it.
        assert graph.count(20, "latest_internal") == 1
        assert graph.nodes[20]["latest_internal_app_sample"] == ["app-x@2.0"]
        # lib 1.0 is only used by the old app-x 1.0.
        assert graph.count(10, "latest_internal") == 0
        # Requirement change (maintainer decision 2026-12-30, R1): "latest"
        # is the project's own is_latest / is_latest_minor, nothing else.
        # The interim rule (top Application release also counts, review 2
        # finding 4) is removed, so app-x 1.0 (flagged not latest-minor here)
        # does not count.
        assert graph.count(10, "latest_minor_internal") == 0
        assert graph.count(10, "internal") == 1
        # shared: both internal versions count for "internal"; the external
        # app counts for "latest" but not for the internal variants.
        assert graph.count(30, "latest_internal") == 1
        assert graph.count(30, "latest") == 2
        assert graph.count(30, "internal") == 2
        # ext-only is consumed by an external app only.
        assert graph.count(40, "latest_internal") == 0
        assert graph.count(40, "latest") == 1
        # An application consumes itself.
        assert graph.count(2, "latest_internal") == 1
        assert graph.nodes[20]["consumers_approximate"] is False

    def test_sample_is_capped(self):
        g = FakeGraph()
        g.add(100, "lib", "1.0")
        for i in range(8):
            g.add(i, f"app-{i}", "1.0", app=True)
            g.edge(i, 100)
        cf.refresh_all_consumer_flags(g.run)
        assert g.count(100, "latest_internal") == 8
        assert len(g.nodes[100]["latest_internal_app_sample"]) == cf.SAMPLE_SIZE

    def test_backfill_skips_nodes_refreshed_after_it_started(self, graph):
        graph.nodes[20]["consumers_read_at"] = "9999-01-01T00:00:00+00:00"
        graph.nodes[20][cf.COUNT_PROPS["latest_internal"]] = 7
        cf.refresh_all_consumer_flags(graph.run)
        assert graph.count(20, "latest_internal") == 7

    def test_cycles_terminate(self):
        g = FakeGraph()
        g.add(1, "app", "1.0", app=True)
        g.add(2, "a", "1")
        g.add(3, "b", "1")
        g.edge(1, 2)
        g.edge(2, 3)
        g.edge(3, 2)
        cf.refresh_all_consumer_flags(g.run)
        assert g.count(3, "latest_internal") == 1


class TestIncremental:
    def test_new_latest_app_on_old_library_is_never_hidden(self, graph):
        """A new latest release that depends on lib 1.0 (count 0) must list it."""
        cf.refresh_all_consumer_flags(graph.run)
        assert graph.count(10, "latest_internal") == 0
        graph.nodes[2]["is_latest"] = False  # version flags already moved
        graph.add(4, "app-x", "3.0", app=True, latest=True)
        graph.edge(4, 10)
        written = cf.refresh_consumer_flags(graph.run, [("", "app-x")])
        assert written > 0
        assert graph.count(10, "latest_internal") == 1
        assert "app-x@3.0" in graph.nodes[10]["latest_internal_app_sample"]
        assert graph.nodes[10]["consumers_approximate"] is True
        # Never lowered: lib 2.0 is now only used by the old app-x 2.0, but
        # the incremental refresh leaves it (stale true shows MORE rows).
        assert graph.count(11, "latest_internal") == 1
        # The exact backfill then corrects it (it runs later than the
        # incremental read, so reset the read stamps the fake compares).
        for n in graph.nodes.values():
            n["consumers_read_at"] = ""
        cf.refresh_all_consumer_flags(graph.run)
        assert graph.count(11, "latest_internal") == 0
        assert graph.count(10, "latest_internal") == 1

    def test_new_edge_from_other_tree_clears_zero_to_unknown(self, graph):
        """A library SBOM adds lib 1.0 -> ext-only; ext-only's internal zero may be wrong."""
        cf.refresh_all_consumer_flags(graph.run)
        # app-x 1.0 (internal, not latest) reaches lib 1.0; make lib 1.0 reached
        # by an internal latest app via an edge added by another app's SBOM.
        graph.edge(2, 10)  # pretend an earlier SBOM added it, flags not refreshed
        graph.nodes[10][cf.COUNT_PROPS["latest_internal"]] = 1
        graph.edge(10, 40)  # new edge in this ingest (lib's own SBOM)
        cf.refresh_consumer_flags(graph.run, [("", "lib")])
        # ext-only had latest_internal = 0; now it may be consumed: unknown.
        assert graph.count(40, "latest_internal") is None

    def test_unrelated_zero_counts_are_kept(self, graph):
        cf.refresh_all_consumer_flags(graph.run)
        cf.refresh_consumer_flags(graph.run, [("", "ext-app")])
        # ext-only is downstream only of ext-app (latest_internal 0 everywhere
        # on the path), so its zero stays a zero.
        assert graph.count(40, "latest_internal") == 0

    def test_reach_cap_marks_stale(self, graph, monkeypatch):
        monkeypatch.setattr(cf, "MAX_INCREMENTAL_NODES", 1)
        assert cf.refresh_consumer_flags(graph.run, [("", "app-x")]) == -1
        assert graph.meta["consumers_stale"] is True

    def test_no_keys_is_a_no_op(self, graph):
        assert cf.refresh_consumer_flags(graph.run, []) == 0
        assert graph.calls == []


class TestPersistenceWiring:
    def test_safely_marks_stale_on_consumer_failure(self, caplog):
        from unittest.mock import MagicMock

        from sbom_graph_model.persistence import Persistence

        p = Persistence.__new__(Persistence)
        p.refresh_version_flags = MagicMock(return_value=0)
        p.refresh_consumer_flags = MagicMock(side_effect=RuntimeError("boom"))
        # Requirement change 2026-12-30 (design §9, R3): the safe refresh also
        # runs the direct-dependant refresh; it succeeds here.
        p.refresh_direct_flags = MagicMock(return_value=0)
        calls = []
        p._flag_rows = lambda q, params: calls.append(q) or []
        p.refresh_version_flags_safely([("", "app")])
        assert calls == [cf.MARK_STALE_QUERY]
        assert any("marking stale" in r.getMessage() for r in caplog.records)


def _chain_graph() -> FakeGraph:
    """Q@1 (internal, latest app) -> lib@1; util@1 unused; R@1 external app."""
    g = FakeGraph()
    g.add(1, "Q", "1", app=True, internal=True, latest=True)
    g.add(2, "lib", "1", internal=False)
    g.add(3, "util", "1", internal=False)
    g.add(4, "R", "1", app=True, internal=False, latest=True)
    g.edge(1, 2)
    return g


class TestReviewFindings:
    """Independent review of the consumer flags, 2026-12-30 (findings 1-6)."""

    def test_concurrent_refreshes_never_store_a_stale_zero(self):
        """Finding 1: B's write must not overwrite A's 'unknown' with B's stale 0."""
        g = _chain_graph()
        cf.refresh_all_consumer_flags(g.run)
        assert g.count(3, "latest_internal") == 0
        g.add(5, "P", "1", app=True, internal=False, latest=False)
        g.edge(5, 2)
        g.edge(2, 3)  # ingest A: lib -> util is new; Q now reaches util
        g.edge(4, 3)  # ingest B: R@1 re-ingested, now depends on util
        fired = []

        def run_b(query, params):
            rows = g.run(query, params)
            if query is cf.READ_FLAGS_QUERY and not fired:
                fired.append(True)
                cf.refresh_consumer_flags(g.run, [("", "P"), ("", "lib"), ("", "util")])
            return rows

        cf.refresh_consumer_flags(run_b, [("", "R"), ("", "util")])
        assert g.count(3, "latest_internal") != 0
        assert g.count(3, "latest") >= 1

    def test_backfill_racing_an_ingest_never_stores_a_stale_zero(self):
        """Finding 2: an edge persisted after the backfill read its batch."""
        g = _chain_graph()
        cf.refresh_all_consumer_flags(g.run)
        for v in cf.VARIANTS:
            g.nodes[3][cf.COUNT_PROPS[v]] = None
        done = []

        def run_bf(query, params):
            if query is cf.BACKFILL_WRITE_QUERY and not done:
                done.append(True)
                g.add(5, "P", "0.1", app=True, internal=False, latest=False)
                g.edge(5, 2)
                g.edge(2, 3)
                cf.refresh_consumer_flags(
                    g.run,
                    [("", "P"), ("", "lib"), ("", "util")],
                    version_keys=[
                        ("", "P", "0.1"),
                        ("", "lib", "1"),
                        ("", "util", "1"),
                    ],
                )
            return g.run(query, params)

        cf.refresh_all_consumer_flags(run_bf)
        assert g.count(3, "latest_internal") != 0

    def test_refresh_stamps_reached_nodes_before_reading(self):
        g = _chain_graph()
        cf.refresh_consumer_flags(g.run, [("", "Q")], version_keys=[("", "Q", "1")])
        assert g.calls.index(cf.STAMP_QUERY) < g.calls.index(cf.READ_FLAGS_QUERY)
        assert g.nodes[2]["consumers_read_at"]

    def test_project_latest_is_over_all_versions(self):
        """R1 (maintainer decision 2026-12-30, replaces review 2 finding 4).

        A higher version ingested under the project's name is its latest,
        whether or not it is an Application: the older application release
        no longer counts as latest.
        """
        g = FakeGraph()
        g.add(1, "common", "1.2", app=True, internal=True, latest=False)
        g.add(2, "common", "5.0.0", app=False, internal=True, latest=True)
        g.add(3, "log4j", "2.14", internal=False)
        g.edge(1, 3)
        cf.refresh_all_consumer_flags(g.run)
        assert g.count(3, "latest_internal") == 0
        assert g.count(3, "internal") == 1

    def test_ingesting_an_unrelated_root_keeps_exact_zeros(self):
        """Finding 5: a new external, non-latest root must not blank its tree."""
        g = FakeGraph()
        g.add(1, "Q", "2", app=True, internal=True, latest=True)
        g.add(2, "lib", "1", internal=False)
        g.add(3, "old", "1", internal=False)
        g.edge(1, 2)
        cf.refresh_all_consumer_flags(g.run)
        g.add(4, "Ext", "0.1", app=True, internal=False, latest=False)
        g.edge(4, 3)
        cf.refresh_consumer_flags(
            g.run, [("", "Ext"), ("", "old")], version_keys=[("", "Ext", "0.1")]
        )
        assert g.count(3, "latest_internal") == 0
        # The new root itself is written exactly.
        assert g.count(4, "latest_internal") == 0
        assert g.nodes[4]["consumers_approximate"] is False

    def test_new_latest_internal_root_lists_its_tree(self):
        g = _chain_graph()
        cf.refresh_all_consumer_flags(g.run)
        g.add(6, "Z", "1", app=True, internal=True, latest=True)
        g.edge(6, 3)
        cf.refresh_consumer_flags(g.run, [("", "Z")], version_keys=[("", "Z", "1")])
        assert g.count(3, "latest_internal") == 1
        assert g.nodes[3]["latest_internal_app_sample"] == ["Z@1"]
        assert g.count(6, "latest_internal") == 1

    def test_version_keys_start_only_from_ingested_nodes(self):
        """Finding 5: other versions of the ingested projects are not walked."""
        g = FakeGraph()
        for i in range(10, 20):
            g.add(i, "jackson", f"2.{i}", internal=False)
        g.add(1, "app", "1", app=True)
        g.edge(1, 10)
        walked = []

        def run(query, params):
            if query is cf.EDGES_FROM_QUERY:
                walked.extend(params["ids"])
            return g.run(query, params)

        cf.refresh_consumer_flags(
            run,
            [("", "app"), ("", "jackson")],
            version_keys=[("", "app", "1"), ("", "jackson", "2.10")],
        )
        assert set(walked) == {1, 10}

    def test_root_write_is_skipped_when_an_edge_arrived_meanwhile(self):
        g = _chain_graph()
        g.add(7, "Y", "1", app=True, internal=False, latest=False)

        def run(query, params):
            if query is cf.ROOT_WRITE_QUERY:
                g.edge(1, 7)  # another ingest made Q depend on Y meanwhile
            return g.run(query, params)

        cf.refresh_consumer_flags(run, [("", "Y")], version_keys=[("", "Y", "1")])
        assert g.count(7, "latest_internal") is None

    def test_compact_consumers_memory(self):
        """Finding 6: loose upper bound on the backfill's per-node structures."""
        import random
        import tracemalloc

        n = 50_000
        rng = random.Random(1)
        adj = {i: [rng.randrange(n) for _ in range(3)] for i in range(n)}
        apps = {i: cf.AppInfo(f"a@{i}", True, True, True) for i in range(0, n, 2000)}
        tracemalloc.start()
        try:
            result = cf.compute_consumers(apps, adj)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert result
        # Measured 2026-12-30: about 780 bytes per reached node with full
        # samples (157 MB at 200,000 nodes; about 1.7 KB per node before,
        # with the dict-based records and the full row list). The bound is
        # loose so only a regression fails it.
        assert peak / n < 1200


class TestPersistenceFindings:
    def test_labelling_marks_consumers_stale(self):
        """Finding 3: newly internal applications are not in the counts yet."""
        from unittest.mock import MagicMock

        from sbom_graph_model.persistence import Persistence

        p = Persistence.__new__(Persistence)
        res = MagicMock()
        # Requirement change 2026-12-30 (certifier review, item 3): the
        # back-fill now reads node identities and matches them in Python
        # (canonical spellings), instead of a Cypher count, so the graph
        # answers with a node that the rule names. Still: labelling marks
        # the consumer flags stale.
        res.result_set = [
            {"id": 1, "grp": None, "name": "billing-api", "purl": None, "cnt": 1}
        ]
        p.run_query = MagicMock(return_value=res)
        calls = []
        p._flag_rows = lambda q, params: calls.append(q) or []
        p.apply_internal_label_for_prefix_rules("INTERNAL", [("name", "billing")])
        assert calls == [cf.MARK_STALE_QUERY]

    def test_labelling_nothing_does_not_mark_stale(self):
        from unittest.mock import MagicMock

        from sbom_graph_model.persistence import Persistence

        p = Persistence.__new__(Persistence)
        res = MagicMock()
        res.result_set = [{"cnt": 0}]
        p.run_query = MagicMock(return_value=res)
        calls = []
        p._flag_rows = lambda q, params: calls.append(q) or []
        p.apply_internal_label_for_prefix_rules("INTERNAL", [("name", "billing")])
        assert calls == []

    def test_version_keys_from_processed(self):
        from types import SimpleNamespace

        from sbom_graph_model.persistence import Persistence

        projects = {
            "a": (
                SimpleNamespace(name="app", group="g"),
                SimpleNamespace(version="1.0"),
            ),
            "b": (
                SimpleNamespace(name="lib", group=None),
                SimpleNamespace(version="2"),
            ),
            "c": (SimpleNamespace(name=None, group=None), SimpleNamespace(version="1")),
            "d": (SimpleNamespace(name="x", group=None), SimpleNamespace(version=None)),
        }
        assert Persistence.version_keys_from_processed(projects) == [
            ("", "lib", "2"),
            ("g", "app", "1.0"),
        ]

    def test_safely_passes_version_keys(self):
        from unittest.mock import MagicMock

        from sbom_graph_model.persistence import Persistence

        p = Persistence.__new__(Persistence)
        p.refresh_version_flags = MagicMock(return_value=0)
        p.refresh_consumer_flags = MagicMock(return_value=0)
        p.refresh_version_flags_safely([("", "app")], [("", "app", "1")])
        p.refresh_consumer_flags.assert_called_once_with(
            [("", "app")], [("", "app", "1")]
        )
