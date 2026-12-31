"""``refresh_upstream_latest`` against a real FalkorDB (design §4.3, §7 items 5, 9).

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set, e.g.:

    docker run -d --rm -p 127.0.0.1:16621:6379 falkordb/falkordb-server:v4.24.1
    SBOM_GRAPH_TEST_FALKORDB_HOST=127.0.0.1 SBOM_GRAPH_TEST_FALKORDB_PORT=16621 \\
        .venv-ci/bin/python -m pytest tests/test_upstream_refresh_falkordb.py

deps.dev is replaced by ``httpx.MockTransport`` serving the hand-made fixtures
in ``tests/fixtures/upstream`` (not network captures). The lock tests use the
same server's database 1, as the broker does.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import redis
from sbom_graph_model import Persistence

from sbom_graph_enrichment.upstream import refresh
from sbom_graph_enrichment.upstream.fields import FIELDS
from sbom_graph_enrichment.upstream.refresh import RateBucket, Settings, run_refresh

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
pytestmark = pytest.mark.skipif(
    not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set"
)

FIXTURES = Path(__file__).parent / "fixtures" / "upstream"
NOW = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)

_CREATE = """
    UNWIND $rows AS r
    CREATE (v:Version)
    SET v.name = r.name, v.project_name = r.project, v.project_group = r.grp,
        v.package_url = r.purl, v.upstream_key = r.key,
        v.latest_internal_direct_count = r.lic,
        v.latest_minor_internal_direct_count = r.lmic,
        v.upstream_checked_at = r.checked, v.latest_version = r.latest,
        v.latest_approximate = r.approx
"""
_CREATE_INTERNAL = _CREATE.replace("CREATE (v:Version)", "CREATE (v:Version:INTERNAL)")


@pytest.fixture
def persistence():
    p = Persistence(
        host=HOST or "localhost",
        port=PORT,
        graph_name=f"test_upstream_{uuid.uuid4().hex}",
        password=PASSWORD,
        ssl=False,
    )
    p.create_indexes()
    yield p
    try:
        p.graph.delete()
    finally:
        p.close()


def _rq(p: Persistence):
    def run_query(query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        return p.run_query(query, params).result_set  # type: ignore[arg-type]

    return run_query


def _row(
    project: str,
    version: str,
    *,
    system: str = "npm",
    grp: str | None = None,
    key: str | None = "auto",
    lic: int | None = 1,
    lmic: int | None = None,
    checked: str | None = None,
    latest: str | None = None,
    approx: bool | None = None,
) -> dict[str, Any]:
    purl = f"pkg:{system}/{(grp + '/') if grp else ''}{project}@{version}"
    if key == "auto":
        key = f"{system.upper()}:{(grp + '/') if grp else ''}{project}"
    return {
        "name": version,
        "project": project,
        "grp": grp,
        "purl": purl,
        "key": key,
        "lic": lic,
        "lmic": lmic,
        "checked": checked,
        "latest": latest,
        "approx": approx,
    }


def _add(p: Persistence, rows: list[dict], internal: bool = False) -> None:
    p.run_query(_CREATE_INTERNAL if internal else _CREATE, {"rows": rows})


def _props(p: Persistence, key: str) -> list[dict[str, Any]]:
    rows = p.run_query(
        "MATCH (v:Version {upstream_key: $key}) RETURN v.name AS name, "
        "properties(v) AS props ORDER BY name",
        {"key": key},
    ).result_set
    return [r["props"] for r in rows]


def _fixture_handler(seen: list[str], missing: int = 404):
    by_name = {}
    for path in FIXTURES.glob("*.json"):
        body = json.loads(path.read_text())
        by_name[body["packageKey"]["name"]] = body

    def handler(request: httpx.Request) -> httpx.Response:
        raw = request.url.raw_path.decode()
        name = httpx.URL("https://x" + raw).path.rsplit("/", 1)[-1]
        seen.append(name)
        body = by_name.get(name)
        if body is None:
            # Squatted name: published publicly at 99.0.0 only.
            if name.startswith("corp-"):
                return httpx.Response(
                    200,
                    json={
                        "packageKey": {"system": "NPM", "name": name},
                        "versions": [
                            {
                                "versionKey": {
                                    "system": "NPM",
                                    "name": name,
                                    "version": "99.0.0",
                                },
                                "isDefault": True,
                            }
                        ],
                    },
                )
            return httpx.Response(missing)
        return httpx.Response(200, json=body)

    return handler


def _run(p: Persistence, seen: list[str] | None = None, **kw) -> dict:
    seen = [] if seen is None else seen
    kw.setdefault("settings", Settings())
    kw.setdefault("enabled", True)
    kw.setdefault("now", NOW)
    with httpx.Client(transport=httpx.MockTransport(_fixture_handler(seen))) as client:
        return run_refresh(
            _rq(p),
            client,
            internal_label="INTERNAL",
            bucket=RateBucket(6_000_000, sleep=lambda s: None),
            **kw,
        )


def _iso(delta: timedelta) -> str:
    return (NOW - delta).isoformat()


class TestSelection:
    def test_only_direct_dependencies_of_internal_latest_releases(
        self, persistence
    ) -> None:
        _add(
            persistence,
            [
                _row("lodash", "4.17.20", lic=1),
                _row("request", "2.88.0", lic=0, lmic=2),
                _row("left-pad", "1.0.0", lic=0, lmic=0),
                _row("unused", "1.0.0", lic=None, lmic=None),  # missing = not eligible
            ],
        )
        rows = _rq(persistence)(
            refresh.SELECT_KEYS_QUERY,
            {
                "cutoff": _iso(timedelta(days=1)),
                "limit": 200,
                "internal_label": "INTERNAL",
            },
        )
        assert sorted(r["key"] for r in rows) == ["NPM:lodash", "NPM:request"]

    def test_ttl_and_never_checked_first(self, persistence) -> None:
        _add(
            persistence,
            [
                _row("old", "1.0.0", checked=_iso(timedelta(days=2))),
                _row("fresh", "1.0.0", checked=_iso(timedelta(hours=1))),
                _row("never", "1.0.0"),
                _row("partial", "1.0.0", checked=_iso(timedelta(hours=1))),
                _row("partial", "1.1.0"),  # a new version of a checked key
            ],
        )
        rows = _rq(persistence)(
            refresh.SELECT_KEYS_QUERY,
            {
                "cutoff": _iso(timedelta(days=1)),
                "limit": 200,
                "internal_label": "INTERNAL",
            },
        )
        keys = [r["key"] for r in rows]
        assert set(keys[:2]) == {"NPM:never", "NPM:partial"}
        assert keys[2:] == ["NPM:old"]

    def test_new_node_of_checked_key_picked_up_next_run(self, persistence) -> None:
        _add(persistence, [_row("lodash", "4.17.20")])
        seen: list[str] = []
        _run(persistence, seen)
        assert seen == ["lodash"]
        _run(persistence, seen)
        assert seen == ["lodash"]  # within the TTL: not asked again
        _add(persistence, [_row("lodash", "4.17.21")])
        _run(persistence, seen)
        assert seen == ["lodash", "lodash"]
        names = {p["name"]: p for p in _props(persistence, "NPM:lodash")}
        assert names["4.17.21"]["upstream_relation"] == "equal"

    def test_ttl_expiry_rechecks(self, persistence) -> None:
        _add(persistence, [_row("lodash", "4.17.20")])
        seen: list[str] = []
        _run(persistence, seen)
        _run(persistence, seen, now=NOW + timedelta(days=1, minutes=1))
        assert seen == ["lodash", "lodash"]


class TestNeverSent:
    def test_internal_node_or_project_twin(self, persistence) -> None:
        _add(persistence, [_row("corp-a", "1.0.0"), _row("corp-b", "1.0.0")])
        # corp-a: one node of the key carries the label (applied after
        # INTERNAL_PREFIXES grew). corp-b: an internal node of the same
        # project has no key at all.
        persistence.run_query(
            "MATCH (v:Version {upstream_key: 'NPM:corp-a'}) SET v:INTERNAL"
        )
        _add(persistence, [_row("corp-a", "0.9.0")])
        _add(persistence, [_row("corp-b", "2.0.0", key=None)], internal=True)
        seen: list[str] = []
        stats = _run(persistence, seen)
        assert seen == []
        assert stats["skipped_internal"] == 2
        for key in ("NPM:corp-a", "NPM:corp-b"):
            external = [p for p in _props(persistence, key) if p.get("upstream_status")]
            assert external and all(
                p["upstream_status"] == "unsupported" for p in external
            )
            assert all("upstream_latest_version" not in p for p in external)

    def test_custom_internal_label_also_blocks(self, persistence) -> None:
        _add(persistence, [_row("corp-c", "1.0.0")])
        persistence.run_query(
            "MATCH (v:Version {upstream_key: 'NPM:corp-c'}) SET v:CORP"
        )
        seen: list[str] = []
        with httpx.Client(transport=httpx.MockTransport(_fixture_handler(seen))) as c:
            run_refresh(
                _rq(persistence),
                c,
                settings=Settings(),
                internal_label="CORP",
                enabled=True,
                now=NOW,
                bucket=RateBucket(6_000_000, sleep=lambda s: None),
            )
        assert seen == []

    def test_backfill_and_private_registry(self, persistence) -> None:
        _add(
            persistence,
            [
                _row("lodash", "4.17.20", key=None),
                _row("curl", "7.0", system="deb", key=None),
            ],
        )
        persistence.run_query(
            "CREATE (:Version {name: '1.0', project_name: 'priv', "
            "package_url: 'pkg:npm/priv@1.0?repository_url=https://npm.corp.example', "
            "latest_internal_direct_count: 1})"
        )
        _add(persistence, [_row("corp-lib", "1.0.0", key=None)], internal=True)
        seen: list[str] = []
        stats = _run(persistence, seen)
        assert (stats["backfilled"], stats["backfill_unsupported"]) == (1, 2)
        assert seen == ["lodash"]
        rows = persistence.run_query(
            "MATCH (v:Version) RETURN v.project_name AS p, v.upstream_key AS k, "
            "v.upstream_status AS s ORDER BY p"
        ).result_set
        by = {r["p"]: (r["k"], r["s"]) for r in rows}
        assert by["lodash"] == ("NPM:lodash", "ok")
        assert by["curl"] == (None, "unsupported")
        assert by["priv"] == (None, "unsupported")
        assert by["corp-lib"][0] is None  # internal nodes never get a key


class TestWrites:
    def test_property_names_and_types(self, persistence) -> None:
        _add(persistence, [_row("lodash", "4.17.19"), _row("lodash", "4.17.21")])
        _run(persistence)
        props = {p["name"]: p for p in _props(persistence, "NPM:lodash")}
        behind = props["4.17.19"]
        assert behind["upstream_latest_version"] == "4.17.21"
        assert behind["upstream_latest_published_at"] == "2021-02-20T10:00:00+00:00"
        assert behind["upstream_relation"] == "behind"
        assert behind["upstream_releases_behind"] == 2
        assert behind["upstream_gap"] == "patch"
        assert behind["upstream_variant"] is False
        assert behind["upstream_outdated_since"] == "2020-08-13T10:00:00+00:00"
        assert behind["upstream_deprecated"] is False
        assert behind["upstream_package_deprecated"] is False
        assert behind["upstream_source"] == "deps.dev"
        assert behind["upstream_status"] == "ok"
        assert behind["upstream_checked_at"] == NOW.isoformat()
        assert "upstream_order_approximate" not in behind  # null: not stored
        assert props["4.17.21"]["upstream_gap"] == "none"
        assert "upstream_releases_behind" not in props["4.17.21"]

    def test_not_found_cached(self, persistence) -> None:
        _add(persistence, [_row("nonexistent-pkg", "1.0.0")])
        seen: list[str] = []
        _run(persistence, seen)
        _run(persistence, seen)
        assert seen == ["nonexistent-pkg"]
        (props,) = _props(persistence, "NPM:nonexistent-pkg")
        assert props["upstream_status"] == "not_found"

    def test_squatted_not_listed_stores_no_upstream_version(self, persistence) -> None:
        _add(persistence, [_row("corp-tool", "1.4.2")])
        _run(persistence)
        (props,) = _props(persistence, "NPM:corp-tool")
        assert props["upstream_relation"] == "not_listed"
        stored = {k: v for k, v in props.items() if k.startswith("upstream_")}
        assert "99.0.0" not in json.dumps(stored)
        assert "upstream_latest_version" not in props

    def test_later_answer_clears_stale_fields(self, persistence) -> None:
        _add(persistence, [_row("lodash", "4.17.19")])
        _run(persistence)
        persistence.run_query(
            "MATCH (v:Version {upstream_key: 'NPM:lodash'}) "
            "SET v.package_url = 'pkg:npm/lodash@9.9.9', v.upstream_checked_at = null"
        )
        _run(persistence)
        (props,) = _props(persistence, "NPM:lodash")
        assert props["upstream_relation"] == "not_listed"
        assert "upstream_latest_version" not in props
        assert "upstream_releases_behind" not in props


class TestInternalLibraries:
    def test_fields_from_graph_paged_by_project(self, persistence) -> None:
        for name in ("lib-a", "lib-b"):
            _add(
                persistence,
                [
                    _row(
                        name,
                        "1.0.0",
                        grp="com.corp",
                        key=None,
                        latest="2.0.0",
                        approx=False,
                    ),
                    _row(
                        name,
                        "2.0.0",
                        grp="com.corp",
                        key=None,
                        latest="2.0.0",
                        approx=False,
                    ),
                ],
                internal=True,
            )
        seen: list[str] = []
        stats = _run(
            persistence, seen, settings=Settings(internal_batch=1), enabled=False
        )
        assert stats["internal_projects"] == 1
        stats = _run(
            persistence, seen, settings=Settings(internal_batch=1), enabled=False
        )
        assert stats["internal_projects"] == 1
        stats = _run(
            persistence, seen, settings=Settings(internal_batch=1), enabled=False
        )
        assert stats["internal_projects"] == 0  # both current until the TTL
        assert seen == []
        rows = persistence.run_query(
            "MATCH (v:Version:INTERNAL) RETURN v.project_name AS p, v.name AS n, "
            "v.upstream_relation AS rel, v.upstream_source AS src, "
            "v.upstream_releases_behind AS behind, v.upstream_order_approximate AS ap "
            "ORDER BY p, n"
        ).result_set
        assert [(r["p"], r["n"], r["rel"], r["behind"]) for r in rows] == [
            ("lib-a", "1.0.0", "behind", 1),
            ("lib-a", "2.0.0", "equal", None),
            ("lib-b", "1.0.0", "behind", 1),
            ("lib-b", "2.0.0", "equal", None),
        ]
        assert {r["src"] for r in rows} == {"ingested"}
        assert {r["ap"] for r in rows} == {False}

    def test_changed_latest_is_recomputed(self, persistence) -> None:
        _add(
            persistence,
            [_row("lib", "1.0.0", key=None, latest="1.0.0", approx=False)],
            internal=True,
        )
        _run(persistence, enabled=False)
        _add(
            persistence,
            [_row("lib", "1.1.0", key=None, latest="1.1.0", approx=False)],
            internal=True,
        )
        persistence.run_query(
            "MATCH (v:Version {project_name: 'lib'}) SET v.latest_version = '1.1.0'"
        )
        assert _run(persistence, enabled=False)["internal_projects"] == 1
        rows = persistence.run_query(
            "MATCH (v:Version {project_name: 'lib', name: '1.0.0'}) "
            "RETURN v.upstream_relation AS rel"
        ).result_set
        assert rows[0]["rel"] == "behind"


class TestLock:
    @pytest.fixture
    def broker(self):
        client = redis.Redis(host=HOST, port=PORT, db=1, password=PASSWORD or None)
        client.delete(refresh.LOCK_KEY)
        yield client
        client.delete(refresh.LOCK_KEY)
        client.close()

    def test_second_run_exits_and_release_is_compare_and_delete(self, broker) -> None:
        assert refresh.acquire_lock(broker, "run-1")
        assert not refresh.acquire_lock(broker, "run-2")
        assert 290 < broker.ttl(refresh.LOCK_KEY) <= 300
        assert not refresh.release_lock(broker, "run-2")  # not ours: kept
        assert broker.get(refresh.LOCK_KEY) == b"run-1"
        assert refresh.release_lock(broker, "run-1")
        assert broker.get(refresh.LOCK_KEY) is None

    def test_run_locked_releases(self, broker, persistence) -> None:
        with httpx.Client(transport=httpx.MockTransport(_fixture_handler([]))) as c:
            result = refresh.run_locked(_rq(persistence), c, broker, environ={})
        assert result["status"] == "ok"
        assert broker.get(refresh.LOCK_KEY) is None
        broker.set(refresh.LOCK_KEY, "someone-else", ex=300)
        with httpx.Client(transport=httpx.MockTransport(_fixture_handler([]))) as c:
            assert refresh.run_locked(_rq(persistence), c, broker, environ={}) == {
                "status": "locked"
            }
        assert broker.get(refresh.LOCK_KEY) == b"someone-else"


class TestBenchmark:
    """Selection aggregate and per-package write on a generated graph (§8).

    20,000 external versions in 4,000 keys (5 versions each, all eligible,
    never checked) and 2,000 internal versions in 200 projects. Numbers are
    recorded in ``upstream/refresh.py``'s docstring; the bounds here are
    loose (about 10x) so only a regression fails.
    """

    def test_selection_and_write(self, persistence) -> None:
        rows = []
        for k in range(4_000):
            for v in range(5):
                rows.append(_row(f"pkg{k}", f"1.{v}.0", lic=1 if v == 4 else 0))
        for start in range(0, len(rows), 5_000):
            _add(persistence, rows[start : start + 5_000])
        internal = [
            _row(f"lib{p}", f"1.{v}.0", key=None, latest="1.9.0", approx=False)
            for p in range(200)
            for v in range(10)
        ]
        _add(persistence, internal, internal=True)
        run_query = _rq(persistence)
        params = {
            "cutoff": _iso(timedelta(days=1)),
            "limit": 200,
            "internal_label": "INTERNAL",
        }
        run_query(refresh.SELECT_KEYS_QUERY, params)  # warm up
        start = time.perf_counter()
        selected = run_query(refresh.SELECT_KEYS_QUERY, params)
        select_s = time.perf_counter() - start
        assert len(selected) == 200

        start = time.perf_counter()
        internal_sel = run_query(
            refresh.SELECT_INTERNAL_QUERY, {**params, "limit": 500}
        )
        internal_s = time.perf_counter() - start
        assert len(internal_sel) == 200  # every project is used directly

        nodes = run_query(
            refresh.KEY_NODES_QUERY,
            {
                "key": "NPM:pkg7",
                "after": -1,
                "limit": 1000,
                "internal_label": "INTERNAL",
            },
        )
        write_rows = [{"id": n["id"], **dict.fromkeys(FIELDS, "x")} for n in nodes]
        start = time.perf_counter()
        written = run_query(
            refresh.WRITE_EXTERNAL_QUERY,
            {"key": "NPM:pkg7", "rows": write_rows, "internal_label": "INTERNAL"},
        )
        write_s = time.perf_counter() - start
        assert written[0]["n"] == 5
        print(
            f"\nselect {select_s * 1000:.1f} ms, internal select "
            f"{internal_s * 1000:.1f} ms, write {write_s * 1000:.2f} ms"
        )
        assert select_s < 2.0
        assert internal_s < 1.0
        assert write_s < 0.1

    def test_field_computation_on_50000_versions(self) -> None:
        from sbom_graph_enrichment.upstream.fields import (
            PackageIndex,
            UpstreamPackage,
            UpstreamVersion,
        )

        for system, fmt in (("NPM", "{a}.{b}.{c}"), ("MAVEN", "{a}.{b}.{c}-jre")):
            versions = tuple(
                UpstreamVersion(
                    fmt.format(a=i // 2500, b=(i // 50) % 50, c=i % 50),
                    NOW - timedelta(minutes=50_000 - i),
                    i == 49_999,
                    False,
                )
                for i in range(50_000)
            )
            start = time.perf_counter()
            index = PackageIndex(UpstreamPackage(system, "x", versions))
            for i in range(0, 50_000, 2_500):
                index.fields_for(versions[i].version, NOW.isoformat())
            elapsed = time.perf_counter() - start
            print(f"\n{system} 50,000 versions: {elapsed:.2f} s")
            assert elapsed < 20.0
