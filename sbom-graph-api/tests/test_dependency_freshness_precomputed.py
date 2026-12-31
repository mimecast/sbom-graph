"""Precomputed freshness rows against the live query, on a real FalkorDB (design §15).

The enrichment worker writes ``FreshnessRow`` / ``FreshnessSummary`` nodes
(``sbom_graph_model.freshness_rows.rebuild``); the report reads them through
``PrecomputedFreshnessReader``. These tests build both from the same graph and
check that every reader method returns exactly what the live
``FreshnessReader`` returns, for every filter combination, before and after
rows turn stale at request time; that a reader never sees a mix of two
generations; and that the live query serves when no generation is usable.

The fixture is the one of ``tests/test_dependency_freshness_integration.py``
plus the cases the precomputed path must also get right: the review-L3
ecosystem split, a consumer release split over two nodes that the variants
see differently, a consumer without a project name, consumers whose project
name is empty or not a string (review 2, L4), and a row that turns stale
between the build and the request.

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set, e.g.:

    docker run -d --rm --name fresh-precompute -p 127.0.0.1:16632:6379 \\
        falkordb/falkordb-server:v4.24.1
    docker exec fresh-precompute redis-cli GRAPH.CONFIG SET TIMEOUT_DEFAULT 30000
    docker exec fresh-precompute redis-cli GRAPH.CONFIG SET TIMEOUT_MAX 120000
    SBOM_GRAPH_TEST_FALKORDB_HOST=127.0.0.1 SBOM_GRAPH_TEST_FALKORDB_PORT=16632 \\
        .venv-ci/bin/python -m pytest tests/test_dependency_freshness_precomputed.py -s

The scaled benchmark also needs SBOM_GRAPH_TEST_FRESHNESS_SCALED=1.
"""

from __future__ import annotations

import os
import threading
import time
import uuid
from datetime import datetime, timedelta
from typing import Any

import pytest
from sbom_graph_model import Persistence
from sbom_graph_model import freshness_rows as fr

from sbom_graph_api.services.dependency_freshness import (
    FreshnessQuery,
    FreshnessRowsChanged,
    PrecomputedFreshnessReader,
)
from sbom_graph_api.services.falkordb_service import FalkorDBService
from tests.test_dependency_freshness_integration import (
    EDGES,
    FRESH,
    NOW,
    VERSIONS,
    _purl,
    _service,
    _set_bench_upstream,
    build_scaled_graph,
)
from tests.test_version_scope_benchmark import _median_ms, bench  # noqa: F401

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
SCALED = os.environ.get("SBOM_GRAPH_TEST_FRESHNESS_SCALED") == "1"
pytestmark = pytest.mark.skipif(not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set")

TTL = 86400
#: Fresh at the build (NOW), stale two hours later (3 x TTL is the cut-off).
NEARLY_STALE = (NOW - timedelta(seconds=3 * TTL) + timedelta(hours=1)).isoformat()
LATER = NOW + timedelta(hours=2)

STATUSES = [None, "on_latest", "behind", "ahead", "deprecated", "unknown"]
GAPS = [None, "major", "minor", "patch"]
GLOBS = ["log4j*", "*o*e*", "*e*t*", "utils", "util", "*-thing", "foo", "g*a"]
VARIANTS = [("latest", False), ("latest", True), ("latest_minor", False), ("latest_minor", True)]


def _run(p: Persistence):
    def run_query(query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        return p.run_query(query, params).result_set  # type: ignore[arg-type]

    return run_query


def _extra_cases(p: Persistence) -> None:
    """The cases beyond the integration fixture (module docstring)."""
    up = {"upstream_status": "ok", "upstream_checked_at": FRESH, "upstream_source": "deps.dev"}
    # Review L3: same group, name and version in two ecosystems.
    p.run_query(
        "MATCH (a:Version {package_url: $app})"
        " CREATE (n:Version:Library {project_group: '', project_name: 'foo', name: '1.0.0',"
        " package_url: 'pkg:npm/foo@1.0.0', upstream_key: 'NPM:foo'}) SET n += $up,"
        " n.upstream_relation = 'behind', n.upstream_gap = 'major',"
        " n.upstream_releases_behind = 3"
        " CREATE (y:Version:Library {project_group: '', project_name: 'foo', name: '1.0.0',"
        " package_url: 'pkg:pypi/foo@1.0.0', upstream_key: 'PYPI:foo'}) SET y += $up,"
        " y.upstream_relation = 'equal', y.upstream_gap = 'none'"
        " CREATE (a)-[:DEPENDENCY_VERSION]->(n) CREATE (a)-[:DEPENDENCY_VERSION]->(y)",
        {"app": _purl("app-a@2"), "up": up},
    )
    # One consumer release split over two nodes: an Application node and a
    # Library node with the same group, name and version. consumer_type=
    # application sees only the first, so its representative id and its
    # dependencies differ by variant. The Library node is also outside the
    # latest-minor view (flag set by hand after the backfill, below).
    p.run_query(
        # The Library node is created first, so it has the lower id: the
        # any-consumer variants pick it as representative, the application
        # variants the Application node.
        "CREATE (b:Version:Library:INTERNAL {project_group: 'com.acme',"
        " project_name: 'app-c', name: '1.0.0',"
        " package_url: 'pkg:maven/com.acme/app-c@1.0.0?type=lib'})"
        " CREATE (a:Version:Application:INTERNAL {project_group: 'com.acme',"
        " project_name: 'app-c', name: '1.0.0', package_url: 'pkg:maven/com.acme/app-c@1.0.0'})"
        " WITH a, b"
        " MATCH (l17:Version {package_url: $l17}), (l24:Version {package_url: $l24}),"
        "       (g:Version {package_url: $guava}), (old:Version {package_url: $old})"
        " CREATE (a)-[:DEPENDENCY_VERSION]->(l17), (b)-[:DEPENDENCY_VERSION]->(g),"
        "        (b)-[:DEPENDENCY_VERSION]->(l24), (b)-[:DEPENDENCY_VERSION]->(old),"
        "        (a)-[:DEPENDENCY_VERSION]->(old)",
        {
            "l17": _purl("log4j@2.17"),
            "l24": _purl("log4j@2.24"),
            "guava": _purl("guava@20"),
            "old": _purl("old@1"),
        },
    )
    # A consumer without a project name (the live query keeps its rows).
    p.run_query(
        "CREATE (a:Version:Application:INTERNAL {project_group: 'com.acme', name: '9.9.9',"
        " package_url: 'pkg:maven/com.acme/nameless@9.9.9'})"
        " WITH a MATCH (u:Version {package_url: $u}) CREATE (a)-[:DEPENDENCY_VERSION]->(u)",
        {"u": _purl("utils-x@1")},
    )
    # Review 2, L4: a consumer whose project name is '' and one whose name is
    # not a string. The live query keeps both.
    p.run_query(
        "CREATE (e:Version:Application:INTERNAL {project_group: 'com.acme', project_name: '',"
        " name: '1.0.0', package_url: 'pkg:maven/com.acme/empty-name@1.0.0'})"
        " CREATE (i:Version:Application:INTERNAL {project_group: 'com.acme', project_name: 42,"
        " name: '1.0.0', package_url: 'pkg:maven/com.acme/int-name@1.0.0'})"
        " WITH e, i MATCH (g:Version {package_url: $g}), (u:Version {package_url: $u})"
        " CREATE (e)-[:DEPENDENCY_VERSION]->(g), (i)-[:DEPENDENCY_VERSION]->(g),"
        "        (i)-[:DEPENDENCY_VERSION]->(u)",
        {"g": _purl("guava@20"), "u": _purl("utils-x@1")},
    )
    # Fresh at the build, stale by LATER.
    p.run_query(
        "MATCH (a:Version {package_url: $app})"
        " CREATE (n:Version:Library {project_group: 'org.example', project_name: 'edge',"
        " name: '1.0.0', package_url: 'pkg:maven/org.example/edge@1.0.0',"
        " upstream_key: 'MAVEN:org.example:edge', upstream_status: 'ok',"
        " upstream_source: 'deps.dev', upstream_checked_at: $nearly,"
        " upstream_relation: 'behind', upstream_gap: 'patch', upstream_releases_behind: 2,"
        " upstream_latest_version: '1.0.2'})"
        " CREATE (a)-[:DEPENDENCY_VERSION]->(n)",
        {"app": _purl("app-b@1"), "nearly": NEARLY_STALE},
    )


def _build_graph(p: Persistence) -> None:
    for key, (labels, group, name, version, upstream) in VERSIONS.items():
        props = {
            "project_group": group,
            "project_name": name,
            "name": version,
            "package_url": _purl(key),
            **upstream,
        }
        # labels come from the constant table, not from input.
        p.run_query(
            f"CREATE (v:Version:{labels}) SET v = $props",  # type: ignore[arg-type]
            {"props": props},
        )
    for parent, child in EDGES:
        p.run_query(
            "MATCH (a:Version {package_url: $a}), (b:Version {package_url: $b})"
            " CREATE (a)-[:DEPENDENCY_VERSION]->(b)",
            {"a": _purl(parent), "b": _purl(child)},
        )
    records = [
        ("r-a", _purl("app-a@2"), True, ["app-a@2"]),
        ("r-other", "pkg:maven/com.acme/other@1.0.0", False, ["app-a@2"]),
        ("r-b", _purl("app-b@1"), False, ["app-b@1"]),
    ]
    for record_id, root, graph, members in records:
        p.run_query(
            "CREATE (:SBOMRecord {record_id: $r, root_purl: $root, has_dependency_graph: $g})",
            {"r": record_id, "root": root, "g": graph},
        )
        for member in members:
            p.run_query(
                "MATCH (v:Version {package_url: $p}), (s:SBOMRecord {record_id: $r})"
                " CREATE (v)-[:PRODUCED_BY_SBOM]->(s)",
                {"p": _purl(member), "r": record_id},
            )
    _extra_cases(p)
    p.create_indexes()
    p.refresh_all_version_flags()
    p.run_query(
        "MATCH (b:Version {package_url: 'pkg:maven/com.acme/app-c@1.0.0?type=lib'})"
        " SET b.is_latest_minor = false"
    )


def _rebuild(p: Persistence, at: datetime = NOW, **kwargs: Any) -> dict[str, Any]:
    kwargs.setdefault("ttl_seconds", TTL)
    kwargs.setdefault("run_seconds", 600)
    return fr.rebuild(_run(p), "INTERNAL", now=lambda: at, **kwargs)


@pytest.fixture(scope="module")
def graph_name() -> str:
    return f"test_freshness_pre_{uuid.uuid4().hex}"


@pytest.fixture(scope="module")
def persistence(graph_name: str):
    p = Persistence(host=HOST or "", port=PORT, graph_name=graph_name, password=PASSWORD, ssl=False)
    _build_graph(p)
    result = _rebuild(p)
    assert result["status"] == "ok", result
    yield p
    p.graph.delete()


@pytest.fixture(scope="module")
def service(graph_name: str, persistence: Persistence) -> FalkorDBService:
    return _service(graph_name)


def _pre(service: FalkorDBService, at: datetime = NOW, max_age: int = 86400):
    return PrecomputedFreshnessReader(service.execute_query, "INTERNAL", max_age, now=lambda: at)


def _q(at: datetime = NOW, **kwargs: Any) -> FreshnessQuery:
    kwargs.setdefault("version_scope", "latest")
    kwargs.setdefault("ttl_seconds", TTL)
    return FreshnessQuery(now=at, **kwargs)


def _everything(reader: Any, q: FreshnessQuery) -> dict[str, Any]:
    """Every reader output for one request, small pages included."""
    return {
        "rows": reader.rows(q, 0, 1000),
        "pages": [reader.rows(q, offset, 3) for offset in range(0, 30, 3)],
        "count": reader.count_rows(q),
        "totals": reader.totals(q),
        "summary": reader.summary(q, 0, 1000),
        "summary_pages": [reader.summary(q, offset, 2) for offset in range(0, 20, 2)],
        "export": [r for page in reader.iter_row_pages(q, chunk=4) for r in page],
        "summary_export": [r for page in reader.iter_summary_pages(q, chunk=3) for r in page],
    }


def _combinations() -> list[dict[str, Any]]:
    combos = []
    for scope, app in VARIANTS:
        base = {"version_scope": scope, "application_only": app}
        combos += [base | {"status": s, "gap": g} for s in STATUSES for g in GAPS]
        combos += [base | {"library_glob": glob} for glob in GLOBS]
    return combos


class TestParity:
    @pytest.mark.parametrize("filters", _combinations(), ids=repr)
    def test_identical_to_live(self, service, filters) -> None:
        q = _q(**filters)
        live = _everything(service.dependency_freshness_reader(), q)
        pre_reader = _pre(service)
        pre = _everything(pre_reader, q)
        assert pre_reader.source(q).source == "precomputed"
        assert pre == live

    @pytest.mark.parametrize("scope,app", VARIANTS)
    def test_identical_after_a_row_turned_stale(self, service, scope, app) -> None:
        # Built at NOW; at LATER the 'edge' row is stale, so the stored
        # statuses no longer hold and the reader recomputes them.
        q = _q(at=LATER, version_scope=scope, application_only=app)
        reader = _pre(service, at=LATER)
        source = reader.source(q)
        assert source.source == "precomputed" and source.stored_order is False
        live = _everything(service.dependency_freshness_reader(), q)
        assert _everything(reader, q) == live
        if not app:
            edge = [r for r in live["rows"] if r["library_name"] == "edge"]
            assert [r["unknown_reason"] for r in edge] == ["stale"]

    def test_identical_with_a_longer_ttl(self, service) -> None:
        # 30-day TTL: the 30-day-old 'old' row is fresh at read time.
        q = _q(ttl_seconds=30 * 86400)
        reader = _pre(service)
        assert reader.source(q).stored_order is False
        assert _everything(reader, q) == _everything(service.dependency_freshness_reader(), q)

    def test_unfiltered_request_uses_the_stored_order(self, service) -> None:
        assert _pre(service).source(_q()).stored_order is True
        assert _pre(service).source(_q(status="behind")).stored_order is False

    def test_fixture_exercises_the_hard_cases(self, service) -> None:
        live = service.dependency_freshness_reader()
        any_rows = live.rows(_q(), 0, 1000)
        app_rows = live.rows(_q(application_only=True), 0, 1000)
        minor_rows = live.rows(_q(version_scope="latest_minor"), 0, 1000)
        assert sorted(r["library_key"] for r in any_rows if r["library_name"] == "foo") == [
            "NPM:foo",
            "PYPI:foo",
        ]
        app_c = {r["consumer_id"] for r in any_rows if r["consumer_name"] == "app-c"}
        app_c_app = {r["consumer_id"] for r in app_rows if r["consumer_name"] == "app-c"}
        assert len(app_c) == len(app_c_app) == 1 and app_c != app_c_app
        assert len([r for r in any_rows if r["consumer_name"] == "app-c"]) == 4
        assert len([r for r in app_rows if r["consumer_name"] == "app-c"]) == 2
        assert len([r for r in minor_rows if r["consumer_name"] == "app-c"]) == 2
        assert any(r["consumer_name"] == "" for r in any_rows)
        purls = {r["consumer_purl"] for r in any_rows}
        assert {
            "pkg:maven/com.acme/empty-name@1.0.0",
            "pkg:maven/com.acme/int-name@1.0.0",
        } <= purls

    def test_consumers_with_empty_or_non_string_names_are_stored(self, service) -> None:
        # Review 2, L4: the writer selected names with `name > ''` and dropped
        # non-string names, so these consumers had no precomputed rows.
        q = _q()
        purls = (
            "pkg:maven/com.acme/empty-name@1.0.0",
            "pkg:maven/com.acme/int-name@1.0.0",
        )
        for reader in (service.dependency_freshness_reader(), _pre(service)):
            rows = reader.rows(q, 0, 1000)
            assert {r["consumer_purl"] for r in rows if r["consumer_purl"] in purls} == set(purls)


class TestStoredData:
    def test_not_listed_stores_no_upstream_version(self, persistence) -> None:
        rows = persistence.run_query(
            "MATCH (r:FreshnessRow) WHERE r.l_name = 'private-thing' RETURN properties(r) AS p"
        ).result_set
        assert rows and all("up_latest" not in r["p"] for r in rows)
        assert all("99.0.0" not in repr(r["p"]) for r in rows)
        summaries = persistence.run_query(
            "MATCH (s:FreshnessSummary) WHERE s.l_name = 'private-thing' RETURN properties(s) AS p"
        ).result_set
        assert summaries and all("99.0.0" not in repr(r["p"]) for r in summaries)

    def test_failed_lookup_stores_no_upstream_version(self, persistence) -> None:
        rows = persistence.run_query(
            "MATCH (r:FreshnessRow) WHERE r.up_status <> 'ok' AND r.up_latest IS NOT NULL"
            " RETURN count(r) AS n"
        ).result_set
        assert rows[0]["n"] == 0

    def test_marker_records_the_build(self, persistence) -> None:
        meta = persistence.run_query(
            "MATCH (m:GraphMeta {key: 'freshness_rows'}) RETURN properties(m) AS p"
        ).result_set[0]["p"]
        assert meta["slot"] in ("A", "B") and meta["generation"] >= 1
        assert meta["computed_at"] == NOW.isoformat()
        assert meta["internal_label"] == "INTERNAL"

    def test_computed_at_is_reported(self, service) -> None:
        source = _pre(service).source(_q())
        assert source.computed_at == NOW.isoformat()
        assert source.as_meta()["source"] == "precomputed"


def _snapshot(reader: Any, q: FreshnessQuery) -> tuple:
    rows = reader.rows(q, 0, 1000)
    return (
        tuple((r["consumer_id"], r["library_id"], r["status"], r["releases_behind"]) for r in rows),
        tuple(sorted(reader.totals(q).items())),
        tuple((s["library_key"], s["behind"]) for s in reader.summary(q, 0, 1000)),
    )


class TestGenerationSwap:
    """A swap graph per test: these tests change data and rebuild."""

    @pytest.fixture
    def swap(self):
        name = f"test_freshness_swap_{uuid.uuid4().hex}"
        p = Persistence(host=HOST or "", port=PORT, graph_name=name, password=PASSWORD, ssl=False)
        _build_graph(p)
        assert _rebuild(p)["status"] == "ok"
        yield p, _service(name)
        p.graph.delete()

    @staticmethod
    def _change(p: Persistence) -> None:
        # guava moves from behind (major) to on latest.
        p.run_query(
            "MATCH (v:Version {project_name: 'guava'})"
            " SET v.upstream_relation = 'equal', v.upstream_gap = 'none',"
            " v.upstream_releases_behind = null"
        )

    def test_reader_keeps_its_generation_across_a_flip(self, swap) -> None:
        p, service = swap
        old_reader = _pre(service, at=NOW + timedelta(seconds=400))
        q = _q(at=NOW + timedelta(seconds=400))
        before = _snapshot(old_reader, q)
        self._change(p)
        assert _rebuild(p, at=NOW + timedelta(seconds=400))["status"] == "ok"
        # The reader created before the flip still reads its own generation.
        assert _snapshot(old_reader, q) == before
        new = _snapshot(_pre(service, at=NOW + timedelta(seconds=400)), q)
        assert new != before
        assert new == _snapshot(service.dependency_freshness_reader(), q)

    def test_rebuild_within_the_grace_period_changes_nothing(self, swap) -> None:
        p, service = swap
        before = _snapshot(_pre(service), _q())
        self._change(p)
        assert _rebuild(p, at=NOW + timedelta(seconds=fr.GRACE_SECONDS - 1)) == {"status": "grace"}
        assert _snapshot(_pre(service), _q()) == before

    def test_current_slot_is_never_deleted(self, swap) -> None:
        p, _ = swap
        slot = p.run_query(
            "MATCH (m:GraphMeta {key: 'freshness_rows'}) RETURN m.slot AS s"
        ).result_set[0]["s"]
        deleted = p.run_query(
            fr.delete_slot_query(slot),
            {"key": fr.META_KEY, "slot": slot, "limit": 1000},
        ).result_set
        assert deleted[0]["deleted"] == 0

    def test_readers_during_a_rebuild_see_one_generation(self, swap) -> None:
        p, service = swap
        at = NOW + timedelta(seconds=400)
        q = _q(at=at)
        old = _snapshot(_pre(service, at=at), q)
        self._change(p)
        new_live = _snapshot(service.dependency_freshness_reader(), q)
        seen: list[tuple] = []
        errors: list[BaseException] = []
        done = threading.Event()

        def read() -> None:
            try:
                while not done.is_set():
                    seen.append(_snapshot(_pre(service, at=at), q))
            except BaseException as exc:  # noqa: BLE001 -- reported below
                errors.append(exc)

        thread = threading.Thread(target=read)
        thread.start()
        try:
            assert _rebuild(p, at=at)["status"] == "ok"
            time.sleep(0.2)
        finally:
            done.set()
            thread.join()
        assert not errors
        assert seen and set(seen) <= {old, new_live}
        assert seen[-1] == new_live

    @staticmethod
    def _flip_text(query: str) -> bool:
        return "SET m.slot = $slot" in query

    @pytest.mark.parametrize("victim", ["FreshnessRow", "FreshnessSummary"])
    def test_a_delete_between_the_count_and_the_flip_aborts_it(self, swap, victim) -> None:
        # Requirement moved (review 2, M1): the check that no row was lost is
        # now part of the flip itself, and it covers summaries too. Before,
        # this test deleted a row before a separate count query, which missed
        # a delete between that count and the flip. With the lock gone (D12)
        # a second run can clear the same slot at exactly that point.
        p, service = swap
        at = NOW + timedelta(seconds=400)
        before = _snapshot(_pre(service, at=at), _q(at=at))
        run = _run(p)
        state = {"done": False}

        def racing(query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
            if self._flip_text(query) and not state["done"]:
                state["done"] = True
                run(
                    f"MATCH (n:{victim}) WHERE n.gen = $gen WITH n LIMIT 1 DELETE n",
                    {"gen": params["gen"]},
                )
            return run(query, params)

        result = fr.rebuild(racing, "INTERNAL", ttl_seconds=TTL, run_seconds=600, now=lambda: at)
        assert state["done"]
        assert result == {"status": "aborted", "reason": "rows_lost"}
        reader = _pre(service, at=at)
        assert reader.source(_q(at=at)).generation == 1
        assert _snapshot(reader, _q(at=at)) == before

    def test_the_review_race_serves_no_partial_generation(self, swap) -> None:
        # Review 2, M1 probe: a second run (which read the marker before this
        # run's flip) clears the same target slot between the count and the
        # flip.
        p, service = swap
        at = NOW + timedelta(seconds=400)
        run = _run(p)
        state = {"done": False}

        def racing(query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
            if self._flip_text(query) and not state["done"]:
                state["done"] = True
                run(
                    fr.delete_slot_query(params["slot"]),
                    {
                        "key": fr.META_KEY,
                        "slot": params["slot"],
                        "gen": params["gen"] + 1,
                        "limit": 10000,
                    },
                )
            return run(query, params)

        result = fr.rebuild(racing, "INTERNAL", ttl_seconds=TTL, run_seconds=600, now=lambda: at)
        assert result["status"] == "aborted"
        reader = _pre(service, at=at)
        q = _q(at=at)
        assert reader.source(q).generation == 1
        assert _everything(reader, q) == _everything(service.dependency_freshness_reader(), q)

    def test_a_run_never_deletes_a_newer_runs_rows(self, swap) -> None:
        # Review 2, M1: the generation is allocated before the delete, and a
        # run deletes only rows of older generations, so a run whose lock
        # expired cannot clear the rows of a newer run writing the same slot.
        p, _ = swap
        p.run_query(
            "MATCH (m:GraphMeta {key: 'freshness_rows'})"
            " CREATE (:FreshnessRow:FreshnessSlotB {gen: m.generation + 50})"
        )
        assert _rebuild(p, at=NOW + timedelta(seconds=400))["status"] == "ok"
        left = p.run_query(
            "MATCH (r:FreshnessSlotB) WHERE r.gen > 40 RETURN count(r) AS n"
        ).result_set[0]["n"]
        assert left == 1

    @pytest.mark.parametrize(
        "kind,filters",
        [("rows", {}), ("summary", {}), ("summary", {"status": "behind"})],
    )
    def test_a_slow_export_whose_slot_is_cleared_fails_loudly(self, swap, kind, filters) -> None:
        # Review 2, M2: gunicorn's gthread worker does not bound a streaming
        # request by its timeout, so an export can outlive the grace period.
        # Its slot is then cleared under it; it must fail, never end early.
        p, service = swap
        at = NOW + timedelta(seconds=1000)
        reader = _pre(service, at=at)
        q = _q(at=at, **filters)
        pages = (
            reader.iter_row_pages(q, chunk=4)
            if kind == "rows"
            else (reader.iter_summary_pages(q, chunk=3))
        )
        first = next(pages)
        assert first
        assert _rebuild(p, at=NOW + timedelta(seconds=400))["status"] == "ok"
        assert _rebuild(p, at=NOW + timedelta(seconds=800))["status"] == "ok"
        with pytest.raises(FreshnessRowsChanged):
            for _ in pages:
                pass

    def test_a_complete_export_does_not_fail(self, swap) -> None:
        p, service = swap
        reader = _pre(service)
        rows = [r for page in reader.iter_row_pages(_q(), chunk=4) for r in page]
        assert len(rows) == reader.count_rows(_q())

    def test_summary_display_survives_node_id_reuse(self, swap) -> None:
        # Review 2, L3: the summary's display fields were read from the live
        # node by id; merge_duplicate_versions deletes nodes and FalkorDB reuses
        # their ids, so another library's name and version could appear.
        p, service = swap
        filtered = _q(status="behind")
        before = {s["library_key"]: s for s in _pre(service).summary(filtered, 0, 100)}
        before_all = {s["library_key"]: s for s in _pre(service).summary(_q(), 0, 100)}
        key = next(iter(before))
        rep = p.run_query(
            "MATCH (s:FreshnessSummary {lib_key: $k}) RETURN s.rep AS r LIMIT 1", {"k": key}
        ).result_set[0]["r"]
        p.run_query("MATCH (d) WHERE id(d) = $r DETACH DELETE d", {"r": rep})
        p.run_query(
            "CREATE (:Version:Library {project_group: 'evil', project_name: 'unrelated-lib',"
            " name: '0.1', upstream_status: 'ok', upstream_relation: 'behind',"
            " upstream_latest_version: '666.0', upstream_source: 'deps.dev'})"
        )
        after = {s["library_key"]: s for s in _pre(service).summary(filtered, 0, 100)}
        after_all = {s["library_key"]: s for s in _pre(service).summary(_q(), 0, 100)}
        assert after[key] == before[key]
        assert after_all[key] == before_all[key]
        assert "666.0" not in repr(after) and "unrelated-lib" not in repr(after)

    def test_budget_abort_keeps_the_current_generation(self, swap) -> None:
        p, service = swap
        before = _snapshot(_pre(service), _q())
        self._change(p)
        result = _rebuild(p, at=NOW + timedelta(seconds=400), run_seconds=0)
        assert result == {"status": "aborted", "reason": "budget"}
        assert _snapshot(_pre(service), _q()) == before

    def test_next_run_clears_the_previous_generation(self, swap) -> None:
        p, _ = swap
        assert _rebuild(p, at=NOW + timedelta(seconds=400))["status"] == "ok"
        third = _rebuild(p, at=NOW + timedelta(seconds=800))
        assert third["status"] == "ok" and third["cleared"] > 0
        gens = p.run_query("MATCH (r:FreshnessRow) RETURN collect(DISTINCT r.gen) AS g").result_set[
            0
        ]["g"]
        assert len(gens) == 2  # the current generation and the one before it


class TestSummaryRepresentative:
    """Review 3: the representative's display row must not depend on read order.

    Two stored rows of the same library id can differ when the library node
    changed during a build (an upstream refresh in the ~45 s run). The carried
    list was ``[lid, ...]``, so ``min()`` broke the tie on later, nullable
    elements, which FalkorDB does not order consistently with nulls: the
    shown latest version depended on which row was read first.
    """

    @pytest.mark.parametrize("first", ["with_latest", "without_latest"])
    def test_same_library_id_rows_pick_one_row_whatever_the_order(self, first) -> None:
        name = f"test_freshness_rep_{uuid.uuid4().hex}"
        p = Persistence(host=HOST or "", port=PORT, graph_name=name, password=PASSWORD, ssl=False)
        base = {
            "gen": 1,
            "lid": 10,
            "lib_key": "MAVEN:x:lib",
            "l_group": "x",
            "l_name": "lib",
            "l_version": "1.0",
            "c_group": "g",
            "c_version": "1",
            "up_status": "ok",
            "up_checked_at": FRESH,
            "up_relation": "behind",
            "up_gap": "major",
            "up_source": "deps.dev",
            "status_w": "behind",
        }
        # cid 1 has the lower consumer id, so it must win in both orders.
        rows = {
            "with_latest": base | {"cid": 1, "c_name": "a", "up_latest": "2.0"},
            "without_latest": base | {"cid": 2, "c_name": "b"},
        }
        order = [rows[first], rows[next(k for k in rows if k != first)]]
        try:
            for props in order:
                p.run_query(
                    "CREATE (r:FreshnessRow:FreshnessSlotA:FreshnessRowAL) SET r = $p", {"p": props}
                )
            p.run_query(
                "CREATE (:GraphMeta {key: 'freshness_rows', slot: 'A', generation: 1,"
                " computed_at: $at, internal_label: 'INTERNAL'})",
                {"at": NOW.isoformat()},
            )
            # The writer's summary build.
            p.run_query(fr.summary_build_query("A", "L"), {"gen": 1})
            built = p.run_query(
                "MATCH (s:FreshnessSummaryAL) RETURN s.latest AS latest, s.rep AS rep"
            ).result_set
            assert built == [{"latest": "2.0", "rep": 10}]
            # The reader's recomputed summary (a status filter).
            shown = _pre(_service(name)).summary(_q(status="behind"), 0, 10)
            assert [s["upstream_latest_version"] for s in shown] == ["2.0"]
        finally:
            p.graph.delete()


class TestFallback:
    def test_live_when_no_generation(self) -> None:
        name = f"test_freshness_nogen_{uuid.uuid4().hex}"
        p = Persistence(host=HOST or "", port=PORT, graph_name=name, password=PASSWORD, ssl=False)
        try:
            _build_graph(p)
            service = _service(name)
            reader = _pre(service)
            assert reader.source(_q()).as_meta() == {
                "source": "live",
                "computed_at": None,
                "generation": None,
                "live_reason": "not_built",
            }
            assert _everything(reader, _q()) == _everything(
                service.dependency_freshness_reader(), _q()
            )
        finally:
            p.graph.delete()

    def test_live_when_the_generation_has_no_rows(self) -> None:
        # Review 2, L7: a marker whose slot holds no node of its generation
        # (cleared by hand, or a bug) must not serve an empty report.
        name = f"test_freshness_empty_{uuid.uuid4().hex}"
        p = Persistence(host=HOST or "", port=PORT, graph_name=name, password=PASSWORD, ssl=False)
        try:
            _build_graph(p)
            assert _rebuild(p)["status"] == "ok"
            p.run_query("MATCH (n:FreshnessRow) DELETE n")
            p.run_query("MATCH (n:FreshnessSummary) DELETE n")
            service = _service(name)
            reader = _pre(service)
            assert reader.source(_q()).reason == "empty"
            assert reader.rows(_q(), 0, 1000) == service.dependency_freshness_reader().rows(
                _q(), 0, 1000
            )
        finally:
            p.graph.delete()

    def test_live_when_too_old(self, service) -> None:
        reader = _pre(service, at=NOW + timedelta(hours=2), max_age=3600)
        assert reader.source(_q()).reason == "too_old"

    def test_live_when_disabled(self, service) -> None:
        assert _pre(service, max_age=0).source(_q()).reason == "disabled"

    def test_live_when_built_for_another_internal_label(self, service) -> None:
        reader = PrecomputedFreshnessReader(
            service.execute_query, "INTERNAL_OTHER", 3600, now=lambda: NOW
        )
        assert reader.source(_q()).reason == "label_mismatch"

    @pytest.mark.parametrize("slot", ["C", "A) MATCH (n) DETACH DELETE n //", "", 7])
    def test_a_slot_value_from_the_graph_never_reaches_query_text(self, slot) -> None:
        name = f"test_freshness_slot_{uuid.uuid4().hex}"
        p = Persistence(host=HOST or "", port=PORT, graph_name=name, password=PASSWORD, ssl=False)
        try:
            _build_graph(p)
            assert _rebuild(p)["status"] == "ok"
            p.run_query("MATCH (m:GraphMeta {key: 'freshness_rows'}) SET m.slot = $s", {"s": slot})
            service = _service(name)
            reader = _pre(service)
            assert reader.source(_q()).source == "live"
            assert reader.rows(_q(), 0, 1000) == service.dependency_freshness_reader().rows(
                _q(), 0, 1000
            )
            assert p.run_query("MATCH (v:Version) RETURN count(v) AS n").result_set[0]["n"] > 0
        finally:
            p.graph.delete()


class TestFalkorDBRangeScans:
    """Design §15.10, defect 1, on an indexed string property (review 2, L5).

    The writer pages consumer names with a single-sided ``>`` on a projected
    value; these record what FalkorDB v4.24.1 does on the indexed property.
    """

    @pytest.fixture(scope="class")
    def indexed(self):
        name = f"test_freshness_rng_{uuid.uuid4().hex}"
        p = Persistence(host=HOST or "", port=PORT, graph_name=name, password=PASSWORD, ssl=False)
        p.run_query("UNWIND range(0, 1999) AS i CREATE (:S {v: 'app-' + toString(i)})")
        p.run_query("CREATE INDEX FOR (n:S) ON (n.v)")
        yield p, [f"app-{i}" for i in range(2000)]
        p.graph.delete()

    @pytest.mark.parametrize("lo", ["app-0", "app-1087", "app-1500"])
    def test_single_sided_greater_than_is_exact(self, indexed, lo) -> None:
        p, values = indexed
        got = [
            r["v"]
            for r in p.run_query(
                "MATCH (n:S) WHERE n.v > $lo RETURN n.v AS v", {"lo": lo}
            ).result_set
        ]
        assert sorted(got) == sorted(v for v in values if v > lo)

    @pytest.mark.xfail(
        reason="FalkorDB v4.24.1: an upper bound on an indexed string"
        " returns values above it (design §15.10)",
        strict=False,
    )
    def test_upper_bound_on_an_indexed_string(self, indexed) -> None:
        p, values = indexed
        got = [
            r["v"]
            for r in p.run_query(
                "MATCH (n:S) WHERE n.v >= $lo AND n.v <= $hi RETURN n.v AS v",
                {"lo": "app-0", "hi": "app-1087"},
            ).result_set
        ]
        assert sorted(got) == sorted(v for v in values if "app-0" <= v <= "app-1087")

    def test_consumer_name_pages_are_exact_with_an_index(self) -> None:
        name = f"test_freshness_names_{uuid.uuid4().hex}"
        p = Persistence(host=HOST or "", port=PORT, graph_name=name, password=PASSWORD, ssl=False)
        try:
            p.run_query(
                "UNWIND range(0, 1999) AS i"
                " CREATE (:Version:INTERNAL {project_name: 'app-' + toString(i), name: '1'})"
            )
            p.run_query("CREATE (:Version:INTERNAL {project_name: '', name: '1'})")
            p.create_indexes()
            run = _run(p)
            names: list[Any] = []
            after = None
            while True:
                page = [
                    r["name"]
                    for r in run(
                        fr.consumer_names_query("INTERNAL"), {"after": after, "limit": 300}
                    )
                ]
                names += page
                if len(page) < 300:
                    break
                after = page[-1]
            # The empty name is not paged: it is built by the "other" batch
            # (defect 3: the index finds no node for '').
            assert names == sorted(f"app-{i}" for i in range(2000))
        finally:
            p.graph.delete()


# ---------------------------------------------------------------------------
# Performance (design §15.7)
# ---------------------------------------------------------------------------

#: Loose bounds in milliseconds on the scaled graph, about 10x the measured
#: precomputed numbers; ``rebuild_s`` in seconds.
PRECOMPUTED_BOUNDS_MS = {
    "page_first": 500,
    "page_last": 500,
    "count": 200,
    "summary_page": 500,
    "totals": 200,
    "export_page": 3000,
    "filtered_page": 2000,
    "filtered_totals": 6000,
    "minor_page": 1000,
    "filtered_summary": 6000,
    "export_end_check": 500,
}
REBUILD_BOUND_S = 400


def _end_check(service: FalkorDBService, q: FreshnessQuery) -> int:
    reader = _pre(service)
    gen, _ = reader._resolve(q)
    return reader._count(gen, fr.row_label(gen.slot, "L"))


def _time_precomputed(service: FalkorDBService) -> dict[str, float]:
    reader = _pre(service)
    q = _q()
    total = reader.count_rows(q)
    last = max(0, (total - 1) // 100 * 100)
    behind = _q(status="behind")
    minor = _q(version_scope="latest_minor")
    timings = {
        "page_first": _median_ms(lambda: _pre(service).rows(q, 0, 100)),
        "page_last": _median_ms(lambda: _pre(service).rows(q, last, 100)),
        "count": _median_ms(lambda: _pre(service).count_rows(q)),
        "summary_page": _median_ms(lambda: _pre(service).summary(q, 0, 100)),
        "totals": _median_ms(lambda: _pre(service).totals(q)),
        "export_page": _median_ms(lambda: next(_pre(service).iter_row_pages(q))),
        "filtered_page": _median_ms(lambda: _pre(service).rows(behind, 0, 100)),
        "filtered_totals": _median_ms(lambda: _pre(service).totals(behind)),
        "minor_page": _median_ms(lambda: _pre(service).rows(minor, 0, 100)),
        # Summary display fields carried from the stored rows (review 2, L3).
        "filtered_summary": _median_ms(lambda: _pre(service).summary(behind, 0, 100)),
        # The end-of-export size check (review 2, M2).
        "export_end_check": _median_ms(lambda: _end_check(service, q)),
    }
    timings["rows"] = float(total)
    return timings


#: Loose bounds on the 12,000-version benchmark graph (milliseconds).
BENCH_BOUNDS_MS = {"page_first": 300, "summary_page": 300, "totals": 100, "filtered_page": 500}


def test_precomputed_benchmark(bench) -> None:  # noqa: F811
    """12,000 versions / 33,200 edges (the version-scope benchmark graph)."""
    _service_, _refresh_ms, _affected, _edges, p = bench
    _set_bench_upstream(p)
    started = time.perf_counter()
    result = _rebuild(p)
    rebuild_s = time.perf_counter() - started
    assert result["status"] == "ok"
    service = _service(p.graph.name)
    timings = _time_precomputed(service)
    print("rebuild:", result, f"{rebuild_s:.2f} s")
    print("benchmark precomputed timings (ms):", {k: round(v, 1) for k, v in timings.items()})
    for name, bound in BENCH_BOUNDS_MS.items():
        assert timings[name] < bound, (name, timings[name])
    assert rebuild_s < 60


@pytest.mark.skipif(not SCALED, reason="SBOM_GRAPH_TEST_FRESHNESS_SCALED not set")
def test_precomputed_scaled_benchmark() -> None:
    """100,000 versions and 500,000 edges, with the chart's query limits.

    Measured 2026-12-30 (FalkorDB v4.24.1 in Docker, Apple-silicon laptop,
    medians of 5, page size 100): rebuild 45 s (499,930 rows); first page 25
    ms (live 501), last page 18, summary page 6 (live 1,211), totals 0.5
    (live 953), export page 375, ``status=behind`` page 156 / totals 358,
    ``latest_minor`` page 84. After review 2: rebuild 40.5 s; first page 26,
    ``status=behind`` summary page 569, end-of-export check 11; live first
    page 434, totals 849, summary page 1,064. The live numbers are measured in
    the same test.
    """
    graph_name = f"bench_fresh_pre_{uuid.uuid4().hex}"
    p = Persistence(host=HOST or "", port=PORT, graph_name=graph_name, password=PASSWORD, ssl=False)
    try:
        build_scaled_graph(p)
        started = time.perf_counter()
        result = _rebuild(p)
        rebuild_s = time.perf_counter() - started
        print("rebuild:", result, f"{rebuild_s:.1f} s")
        assert result["status"] == "ok"
        service = _service(graph_name)
        q = _q()
        live = service.dependency_freshness_reader()
        assert _pre(service).rows(q, 0, 100) == live.rows(q, 0, 100)
        assert _pre(service).totals(q) == live.totals(q)
        timings = _time_precomputed(service)
        timings["live_page_first"] = _median_ms(lambda: live.rows(q, 0, 100))
        timings["live_totals"] = _median_ms(lambda: live.totals(q))
        timings["live_summary_page"] = _median_ms(lambda: live.summary(q, 0, 100))
        print("precomputed timings (ms):", {k: round(v, 1) for k, v in timings.items()})
        assert timings["rows"] > 100000
        for name, bound in PRECOMPUTED_BOUNDS_MS.items():
            assert timings[name] < bound, (name, timings[name])
        assert rebuild_s < REBUILD_BOUND_S
    finally:
        p.graph.delete()
