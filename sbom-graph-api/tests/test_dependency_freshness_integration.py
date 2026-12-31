"""Dependency freshness against upstream latest, on a real FalkorDB (design §7 items 7, 9).

Design: docs/design/dependency-freshness-upstream.md §4.4, §4.5 and §8. The
fixture graph sets the stored ``upstream_*`` fields and the ``SBOMRecord``
fields directly, exactly as §4.4/§4.5 name them, because the enrichment task
and the ingest change that write them are separate work.

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set, e.g.:

    docker run -d --rm --name fresh-report -p 127.0.0.1:16623:6379 \\
        falkordb/falkordb-server:v4.24.1
    SBOM_GRAPH_TEST_FALKORDB_HOST=127.0.0.1 SBOM_GRAPH_TEST_FALKORDB_PORT=16623 \\
        .venv-ci/bin/python -m pytest tests/test_dependency_freshness_integration.py -s

The scaled benchmark (100,000 versions, 500,000 edges) also needs
SBOM_GRAPH_TEST_FRESHNESS_SCALED=1; it takes a few minutes to build.
"""

from __future__ import annotations

import os
import random
import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from jsonschema import Draft7Validator
from sbom_graph_model import Persistence

from sbom_graph_api.config import FalkorDBConfig
from sbom_graph_api.schemas.definitions import (
    DEPENDENCY_FRESHNESS_SCHEMA,
    DEPENDENCY_FRESHNESS_V2_SCHEMA,
)
from sbom_graph_api.services.dependency_freshness import FreshnessQuery, row_page_query
from sbom_graph_api.services.falkordb_service import FalkorDBService

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
SCALED = os.environ.get("SBOM_GRAPH_TEST_FRESHNESS_SCALED") == "1"
pytestmark = pytest.mark.skipif(not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set")

NOW = datetime.now(UTC)
FRESH = (NOW - timedelta(hours=1)).isoformat()
STALE = (NOW - timedelta(days=30)).isoformat()


def _up(relation: str, **extra: object) -> dict:
    """Stored upstream fields of a checked, fresh deps.dev answer."""
    fields: dict = {
        "upstream_status": "ok",
        "upstream_relation": relation,
        "upstream_source": "deps.dev",
        "upstream_checked_at": FRESH,
    }
    fields.update(extra)
    return fields


# key: (labels, group, name, version, upstream fields)
VERSIONS: dict[str, tuple[str, str, str, str, dict]] = {
    "app-a@1": ("Application:INTERNAL", "com.acme", "app-a", "1.0.0", {}),
    "app-a@2": ("Application:INTERNAL", "com.acme", "app-a", "2.0.0", {}),
    "app-b@1": ("Application:INTERNAL", "com.acme", "app-b", "1.0.0", {}),
    "lib-int@1": (
        "Library:INTERNAL",
        "com.acme",
        "lib-int",
        "1.0.0",
        _up(
            "behind",
            upstream_source="ingested",
            upstream_latest_version="3.0.0",
            upstream_gap="major",
            upstream_releases_behind=1,
            upstream_order_approximate=True,
        ),
    ),
    "lib-int@3": (
        "Library:INTERNAL",
        "com.acme",
        "lib-int",
        "3.0.0",
        _up("equal", upstream_source="ingested", upstream_latest_version="3.0.0"),
    ),
    "log4j@2.17": (
        "Library",
        "org.apache.logging.log4j",
        "log4j-core",
        "2.17.0",
        _up(
            "behind",
            upstream_key="MAVEN:org.apache.logging.log4j:log4j-core",
            upstream_latest_version="2.24.0",
            upstream_gap="minor",
            upstream_releases_behind=12,
            upstream_outdated_since="2022-01-10T00:00:00Z",
        ),
    ),
    "log4j@2.24": (
        "Library",
        "org.apache.logging.log4j",
        "log4j-core",
        "2.24.0",
        _up(
            "equal",
            upstream_key="MAVEN:org.apache.logging.log4j:log4j-core",
            upstream_latest_version="2.24.0",
            upstream_gap="none",
        ),
    ),
    "guava@20": (
        "Library",
        "com.google.guava",
        "guava",
        "20.0-jre",
        _up(
            "behind",
            upstream_key="MAVEN:com.google.guava:guava",
            upstream_latest_version="33.3.1-jre",
            upstream_gap="major",
            upstream_releases_behind=40,
            upstream_outdated_since="2017-05-01T00:00:00Z",
        ),
    ),
    # Same group, name and version as guava@20, split by purl: one row.
    "guava@20-split": (
        "Library",
        "com.google.guava",
        "guava",
        "20.0-jre",
        _up(
            "behind",
            upstream_key="MAVEN:com.google.guava:guava",
            upstream_latest_version="33.3.1-jre",
            upstream_gap="major",
            upstream_releases_behind=40,
            upstream_outdated_since="2017-05-01T00:00:00Z",
        ),
    ),
    # A squatted private name: not listed upstream. The design stores no
    # upstream version for it; one is planted here to prove the report never
    # shows it (design §4.5, §6).
    "squat@1": (
        "Library",
        "com.private",
        "private-thing",
        "1.0.0",
        _up(
            "not_listed",
            upstream_key="MAVEN:com.private:private-thing",
            upstream_latest_version="99.0.0",
        ),
    ),
    "nodata@1": ("Library", "org.example", "nodata", "1.0.0", {}),
    "old@1": (
        "Library",
        "org.example",
        "old",
        "1.0.0",
        _up(
            "equal",
            upstream_key="MAVEN:org.example:old",
            upstream_latest_version="1.0.0",
            upstream_checked_at=STALE,
        ),
    ),
    "dep@1": (
        "Library",
        "org.example",
        "dep",
        "1.0.0",
        _up(
            "equal",
            upstream_key="MAVEN:org.example:dep",
            upstream_latest_version="1.0.0",
            upstream_package_deprecated=True,
        ),
    ),
    "next@2b": (
        "Library",
        "org.example",
        "next",
        "2.0.0-beta.1",
        _up("ahead", upstream_key="MAVEN:org.example:next", upstream_latest_version="1.9.0"),
    ),
    # Releases behind 0 with a relation that is not "equal": never on latest.
    "zero@1": (
        "Library",
        "org.example",
        "zero",
        "1.0.0",
        _up("unknown", upstream_key="MAVEN:org.example:zero", upstream_releases_behind=0),
    ),
    "nf@1": (
        "Library",
        "org.example",
        "nf",
        "1.0.0",
        {"upstream_status": "not_found", "upstream_checked_at": FRESH},
    ),
    "utils-x@1": ("Library", "com.x", "utils", "1.0.0", {}),
    "utils-y@1": ("Library", "com.y", "utils", "1.0.0", {}),
}

EDGES = [
    ("app-a@1", "log4j@2.17"),  # an older release: never in the latest view
    ("app-a@1", "utils-y@1"),
    ("app-a@2", "log4j@2.17"),
    ("app-a@2", "log4j@2.24"),  # two versions of one library
    ("app-a@2", "guava@20"),
    ("app-a@2", "guava@20"),  # duplicate edge from a re-ingest
    ("app-a@2", "guava@20-split"),
    ("app-a@2", "squat@1"),
    ("app-a@2", "nodata@1"),
    ("app-a@2", "old@1"),
    ("app-a@2", "dep@1"),
    ("app-a@2", "next@2b"),
    ("app-a@2", "zero@1"),
    ("app-a@2", "nf@1"),
    ("app-a@2", "lib-int@1"),
    ("lib-int@3", "log4j@2.24"),
    ("lib-int@3", "utils-x@1"),
    ("app-b@1", "log4j@2.17"),
]


def _purl(key: str) -> str:
    _, group, name, version, _ = VERSIONS[key]
    suffix = "?type=split" if key.endswith("-split") else ""
    return f"pkg:maven/{group}/{name}@{version}{suffix}"


@pytest.fixture(scope="module")
def graph_name() -> str:
    return f"test_freshness_{uuid.uuid4().hex}"


@pytest.fixture(scope="module")
def persistence(graph_name: str):
    p = Persistence(host=HOST or "", port=PORT, graph_name=graph_name, password=PASSWORD, ssl=False)
    for key, (labels, group, name, version, upstream) in VERSIONS.items():
        props = {
            "project_group": group,
            "project_name": name,
            "name": version,
            "package_url": _purl(key),
            **upstream,
        }
        # labels come from the constant table above, not from input.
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
    # Not a dependency: must not count in scope=all.
    p.run_query(
        "MATCH (a:Version {package_url: $a}), (b:Version {package_url: $b})"
        " CREATE (a)-[:HAS_SOURCE]->(b)",
        {"a": _purl("app-b@1"), "b": _purl("utils-x@1")},
    )
    # SBOM records (design §4.5): app-a 2.0.0 has a full graph in its own
    # record; it is also only a dependency in another record without one,
    # which must not count. app-b's own record has no graph. lib-int has none.
    records = [
        ("r-a", _purl("app-a@2"), True, ["app-a@2"]),
        ("r-other", "pkg:maven/com.acme/other@1.0.0", False, ["app-a@2"]),
        ("r-b", _purl("app-b@1"), False, ["app-b@1"]),
    ]
    for record_id, root, graph, members in records:
        p.run_query(
            "CREATE (:SBOMRecord {record_id: $r, root_purl: $root, has_dependency_graph: $g,"
            " unlinked_count: $u})",
            {"r": record_id, "root": root, "g": graph, "u": 0 if graph else 3},
        )
        for member in members:
            p.run_query(
                "MATCH (v:Version {package_url: $p}), (s:SBOMRecord {record_id: $r})"
                " CREATE (v)-[:PRODUCED_BY_SBOM]->(s)",
                {"p": _purl(member), "r": record_id},
            )
    p.create_indexes()
    p.refresh_all_version_flags()
    yield p
    p.graph.delete()


def _service(graph_name: str) -> FalkorDBService:
    return FalkorDBService(
        FalkorDBConfig(
            host=HOST or "",
            port=PORT,
            password=PASSWORD,
            graph_name=graph_name,
            socket_timeout=60.0,
            socket_connect_timeout=5.0,
            internal_label="INTERNAL",
            ssl=False,
            ssl_ca_certs=None,
        )
    )


@pytest.fixture(scope="module")
def service(graph_name: str, persistence: Persistence) -> FalkorDBService:
    return _service(graph_name)


def _q(**kwargs: object) -> FreshnessQuery:
    kwargs.setdefault("version_scope", "latest")
    return FreshnessQuery(now=NOW, **kwargs)  # type: ignore[arg-type]


def _rows(service: FalkorDBService, **kwargs: object) -> list[dict]:
    return service.dependency_freshness_reader().rows(_q(**kwargs), 0, 1000)


def _pairs(rows: list[dict]) -> set[tuple[str, str, str, str]]:
    return {
        (r["consumer_name"], r["consumer_version"], r["library_name"], r["library_version"])
        for r in rows
    }


def _row(rows: list[dict], consumer: str, library: str, version: str | None = None) -> dict:
    found = [
        r
        for r in rows
        if r["consumer_name"] == consumer
        and r["library_name"] == library
        and (version is None or r["library_version"] == version)
    ]
    assert len(found) == 1, found
    return found[0]


class TestConsumers:
    def test_default_is_every_internal_projects_latest_release(self, service) -> None:
        rows = _rows(service)
        consumers = {(r["consumer_name"], r["consumer_version"]) for r in rows}
        # Applications and internal libraries, latest release only.
        assert consumers == {("app-a", "2.0.0"), ("lib-int", "3.0.0"), ("app-b", "1.0.0")}
        assert ("app-a", "1.0.0", "utils", "1.0.0") not in _pairs(rows)
        assert len(rows) == 14

    def test_application_filter(self, service) -> None:
        rows = _rows(service, application_only=True)
        assert {r["consumer_name"] for r in rows} == {"app-a", "app-b"}
        assert len(rows) == 12

    def test_external_consumers_never_listed(self, service) -> None:
        rows = _rows(service)
        assert all(r["consumer_group"] == "com.acme" for r in rows)

    def test_duplicates_removed(self, service) -> None:
        rows = _rows(service)
        guava = [r for r in rows if r["library_name"] == "guava"]
        assert len(guava) == 1  # duplicate edge and split node: one row
        assert guava[0]["multiple_versions"] is False

    def test_count_matches_rows(self, service) -> None:
        reader = service.dependency_freshness_reader()
        assert reader.count_rows(_q()) == len(_rows(service))
        assert reader.count_rows(_q(application_only=True)) == 12


class TestStatus:
    def test_precedence(self, service) -> None:
        rows = _rows(service)
        expect = {
            ("log4j-core", "2.17.0"): "behind",
            ("log4j-core", "2.24.0"): "on_latest",
            ("guava", "20.0-jre"): "behind",
            ("private-thing", "1.0.0"): "unknown",
            ("nodata", "1.0.0"): "unknown",
            ("old", "1.0.0"): "unknown",
            ("dep", "1.0.0"): "deprecated",
            ("next", "2.0.0-beta.1"): "ahead",
            ("zero", "1.0.0"): "unknown",
            ("nf", "1.0.0"): "unknown",
            ("lib-int", "1.0.0"): "behind",
        }
        for (lib, version), status in expect.items():
            assert _row(rows, "app-a", lib, version)["status"] == status, lib

    def test_unknown_reasons(self, service) -> None:
        rows = _rows(service)
        assert _row(rows, "app-a", "private-thing")["unknown_reason"] == "not_listed"
        assert _row(rows, "app-a", "nodata")["unknown_reason"] == "not_checked"
        assert _row(rows, "app-a", "old")["unknown_reason"] == "stale"
        assert _row(rows, "app-a", "zero")["unknown_reason"] == "unknown"
        assert _row(rows, "app-a", "nf")["unknown_reason"] == "not_found"

    def test_only_equality_is_on_latest(self, service) -> None:
        rows = _rows(service)
        on_latest = {
            (r["library_name"], r["library_version"]) for r in rows if r["status"] == "on_latest"
        }
        assert on_latest == {("log4j-core", "2.24.0")}
        zero = _row(rows, "app-a", "zero")
        assert zero["status"] == "unknown" and zero["releases_behind"] is None

    def test_stale_follows_the_ttl(self, service) -> None:
        # 30 days old: stale at a 24 h TTL, fresh at a 30-day TTL.
        rows = service.dependency_freshness_reader().rows(_q(ttl_seconds=30 * 86400), 0, 1000)
        assert _row(rows, "app-a", "old")["status"] == "on_latest"

    def test_not_listed_never_shows_an_upstream_version(self, service) -> None:
        row = _row(_rows(service), "app-a", "private-thing")
        assert row["upstream_latest_version"] is None
        assert "99.0.0" not in repr(row)

    def test_days_behind_from_outdated_since(self, service) -> None:
        row = _row(_rows(service), "app-a", "log4j-core", "2.17.0")
        expected = (NOW - datetime(2022, 1, 10, tzinfo=UTC)).days
        assert row["days_behind"] == expected
        assert row["gap"] == "minor" and row["releases_behind"] == 12

    def test_internal_library_identified_by_group_and_name(self, service) -> None:
        row = _row(_rows(service), "app-a", "lib-int")
        assert row["library_key"] == "internal:com.acme:lib-int"
        assert row["upstream_source"] == "ingested"
        assert row["order_approximate"] is True


class TestFlags:
    def test_multiple_versions(self, service) -> None:
        rows = _rows(service)
        both = [
            r for r in rows if r["consumer_name"] == "app-a" and r["library_name"] == "log4j-core"
        ]
        assert len(both) == 2 and all(r["multiple_versions"] for r in both)
        assert _row(rows, "app-b", "log4j-core")["multiple_versions"] is False

    def test_direct_approximate(self, service) -> None:
        rows = _rows(service)
        # Own record with a graph; the record where it is only a dependency
        # does not count.
        assert _row(rows, "app-a", "guava")["direct_approximate"] is False
        assert _row(rows, "app-b", "log4j-core")["direct_approximate"] is True
        # No record at all: approximate.
        assert _row(rows, "lib-int", "utils")["direct_approximate"] is True


class TestFiltersAndOrder:
    def test_status_filter_before_paging(self, service) -> None:
        reader = service.dependency_freshness_reader()
        page = reader.rows(_q(status="behind"), 0, 2)
        assert len(page) == 2 and all(r["status"] == "behind" for r in page)
        assert reader.count_rows(_q(status="behind")) == 4

    def test_gap_filter(self, service) -> None:
        rows = _rows(service, gap="major")
        assert {(r["library_name"]) for r in rows} == {"guava", "lib-int"}

    def test_library_glob(self, service) -> None:
        assert {r["library_name"] for r in _rows(service, library_glob="log4j*")} == {"log4j-core"}
        assert {r["library_name"] for r in _rows(service, library_glob="*o*e*")} == {"log4j-core"}
        assert {r["library_name"] for r in _rows(service, library_glob="*e*t*")} == {
            "private-thing",
            "next",
        }
        assert {r["library_name"] for r in _rows(service, library_glob="utils")} == {"utils"}
        assert _rows(service, library_glob="util") == []
        assert {r["library_name"] for r in _rows(service, library_glob="*-thing")} == {
            "private-thing"
        }

    def test_furthest_behind_first(self, service) -> None:
        rows = _rows(service)
        statuses = [r["status"] for r in rows]
        rank = ["behind", "deprecated", "unknown", "on_latest", "ahead"]
        assert statuses == sorted(statuses, key=rank.index)
        assert rows[0]["library_name"] == "guava"  # major gap, most releases behind

    def test_offset_pages_cover_every_row_once(self, service) -> None:
        reader = service.dependency_freshness_reader()
        pages = [reader.rows(_q(), offset, 4) for offset in range(0, 20, 4)]
        flat = [(r["consumer_id"], r["library_id"]) for page in pages for r in page]
        assert len(flat) == len(set(flat)) == 14

    def test_export_iterator_streams_every_row_in_keyset_pages(self, service) -> None:
        reader = service.dependency_freshness_reader()
        pages = list(reader.iter_row_pages(_q(), chunk=4))
        assert [len(p) for p in pages] == [4, 4, 4, 2]
        keys = [(r["consumer_id"], r["library_id"]) for p in pages for r in p]
        assert keys == sorted(keys) and len(set(keys)) == 14
        assert _pairs([r for p in pages for r in p]) == _pairs(_rows(service))


class TestSummary:
    def _summary(self, service, **kwargs) -> dict[str, dict]:
        rows = service.dependency_freshness_reader().summary(_q(**kwargs), 0, 1000)
        return {r["library_key"]: r for r in rows}

    def test_pair_counted_once_at_lowest_version(self, service) -> None:
        log4j = self._summary(service)["MAVEN:org.apache.logging.log4j:log4j-core"]
        assert log4j["consumers"] == 3
        assert log4j["behind"] == 2 and log4j["behind_minor"] == 2
        assert log4j["on_latest"] == 1  # lib-int only; app-a counts at 2.17.0

    def test_internal_library_key(self, service) -> None:
        lib = self._summary(service)["internal:com.acme:lib-int"]
        assert lib["library_internal"] is True and lib["behind_major"] == 1

    def test_ordered_by_most_behind(self, service) -> None:
        rows = service.dependency_freshness_reader().summary(_q(), 0, 1000)
        assert rows[0]["library_key"] == "MAVEN:org.apache.logging.log4j:log4j-core"
        behind = [r["behind"] for r in rows]
        assert behind == sorted(behind, reverse=True)

    def test_paged_and_agrees_with_rows_and_totals(self, service) -> None:
        reader = service.dependency_freshness_reader()
        totals = reader.totals(_q())
        paged = reader.summary(_q(), 0, 3) + reader.summary(_q(), 3, 100)
        assert len(paged) == totals["libraries"] == len({r["library_key"] for r in paged})
        exported = [r for p in reader.iter_summary_pages(_q(), chunk=3) for r in p]
        assert sorted(r["library_key"] for r in exported) == sorted(r["library_key"] for r in paged)
        assert totals["rows"] == 14
        assert sum(r["consumers"] for r in paged) == totals["pairs"] == 13
        for key in ("on_latest", "behind_major", "behind_minor", "ahead", "deprecated", "unknown"):
            assert sum(r[key] for r in paged) == totals[key], key
        assert totals["consumers"] == 3

    def test_summary_never_shows_not_listed_version(self, service) -> None:
        squat = self._summary(service)["MAVEN:com.private:private-thing"]
        assert squat["upstream_latest_version"] is None


class TestScopeAll:
    def test_groups_kept_apart_and_only_dependency_edges(self, service) -> None:
        rows = service.get_dependency_freshness()
        utils = sorted(
            (r["project_group"], r["consumers"]) for r in rows if r["target_project"] == "utils"
        )
        # com.x: lib-int 3.0.0 only (the HAS_SOURCE edge from app-b is not a
        # dependency); com.y: app-a 1.0.0.
        assert utils == [("com.x", 1), ("com.y", 1)]

    def test_internal_only_keeps_both_ends_internal(self, service) -> None:
        rows = service.get_dependency_freshness(internal_only=True)
        assert {r["target_project"] for r in rows} == {"lib-int"}
        assert service.count_dependency_freshness(internal_only=True) == 1

    def test_paged_and_counted(self, service) -> None:
        everything = service.get_dependency_freshness()
        pages = service.get_dependency_freshness(limit=3) + service.get_dependency_freshness(
            limit=100, offset=3
        )
        assert pages == everything
        assert service.count_dependency_freshness() == len(everything)
        log4j = next(r for r in everything if r["target_project"] == "log4j-core")
        assert log4j["latest"] == "2.24.0" and log4j["consumers"] == 5

    def test_v1_schema_validates(self, service) -> None:
        doc = {
            "report_type": "dependency-freshness",
            "generated_at": NOW.isoformat(),
            "stats": {"libraries": 1},
            "data": service.get_dependency_freshness(),
        }
        Draft7Validator(DEPENDENCY_FRESHNESS_SCHEMA).validate(doc)


def test_v2_schema_validates_real_rows(service) -> None:
    reader = service.dependency_freshness_reader()
    doc = {
        "report_type": "dependency-freshness-v2",
        "generated_at": NOW.isoformat(),
        "scope": "latest",
        "consumer_type": "any",
        "filters": {"library": None, "status": None, "gap": None},
        "row_order": "x",
        "upstream_ttl_seconds": 86400,
        "totals": reader.totals(_q()),
        "stats": {"rows": 14},
        "data": _rows(service),
        "summary": reader.summary(_q(), 0, 100),
    }
    Draft7Validator(DEPENDENCY_FRESHNESS_V2_SCHEMA).validate(doc)


# ---------------------------------------------------------------------------
# Performance (design §8)
# ---------------------------------------------------------------------------

from tests.test_version_scope_benchmark import _median_ms, bench  # noqa: E402,F401

#: Loose bounds in milliseconds, about 10x the measured numbers (design §8
#: budget: report page < 100 ms, summary page < 200 ms on the 12,000-version
#: graph). Measured numbers are in FRESHNESS_MEASURED below.
FRESHNESS_BOUNDS_MS = {
    "page_first": 1000,
    "page_last": 1000,
    "count": 1000,
    "summary_page": 2000,
    "totals": 2000,
    "export_page": 2000,
}

#: Measured 2026-12-30, FalkorDB v4.24.1 in Docker, Apple-silicon laptop,
#: medians of 5, ``scope=latest``, ``consumer_type=any``, page size 100.
#:
#: * Benchmark graph (12,000 versions, 33,200 edges, 8,292 rows): page_first
#:   36.9, page_last 40.7, count 22.1, summary_page 53.5, totals 43.9,
#:   export_page (5,000 keyset rows) 348.6. Within the design §8 budget
#:   (page < 100, summary < 200).
#: * Scaled graph (100,000 versions, 500,000 edges, 124,979 rows):
#:   page_first 376.6, page_last (offset 124,900) 522.4, count 347.9,
#:   summary_page 993.6, totals 795.9, export_page 902.6. FalkorDB anchors on
#:   ``Node By Label Scan (c:INTERNAL)``; anchoring on the ``is_latest`` index
#:   measured the same (380 / 545 ms), so the label anchor is kept. Most of
#:   the cost is the per-request aggregate over every consumer edge, not the
#:   offset: the last page costs about 1.4x the first, so a cursor would not
#:   bring the page under budget at this size.
FRESHNESS_MEASURED = {
    "page_first": 36.9,
    "page_last": 40.7,
    "count": 22.1,
    "summary_page": 53.5,
    "totals": 43.9,
    "export_page": 348.6,
}

#: Loose bounds for the scaled graph (about 10x the measured numbers).
SCALED_BOUNDS_MS = {
    "page_first": 5000,
    "page_last": 6000,
    "summary_page": 10000,
    "totals": 8000,
    "export_page": 10000,
}


def _set_bench_upstream(persistence: Persistence) -> None:
    """Give every library version of the benchmark graph upstream fields.

    Libraries carry the internal label there, so this stands in for the
    task's internal-library pass: 2.0.0 is the latest, the rest are behind.
    """
    persistence.run_query(
        "MATCH (v:Version:Library) SET v.upstream_status = 'ok', v.upstream_source = 'ingested',"
        " v.upstream_checked_at = $fresh, v.upstream_latest_version = '2.0.0',"
        " v.upstream_relation = CASE WHEN v.name = '2.0.0' THEN 'equal' ELSE 'behind' END,"
        " v.upstream_gap = CASE WHEN v.name = '2.0.0' THEN 'none' ELSE 'major' END,"
        " v.upstream_releases_behind = CASE v.name WHEN '1.0.0' THEN 3 WHEN '1.1.0' THEN 2"
        " WHEN '1.2.0' THEN 1 ELSE null END,"
        " v.upstream_outdated_since = CASE WHEN v.name = '2.0.0' THEN null"
        " ELSE '2025-01-01T00:00:00Z' END",
        {"fresh": FRESH},
    )


def _time_report(service: FalkorDBService) -> dict[str, float]:
    reader = service.dependency_freshness_reader()
    q = _q()
    total = reader.count_rows(q)
    last = max(0, (total - 1) // 100 * 100)
    timings = {
        "page_first": _median_ms(lambda: reader.rows(q, 0, 100)),
        "page_last": _median_ms(lambda: reader.rows(q, last, 100)),
        "count": _median_ms(lambda: reader.count_rows(q)),
        "summary_page": _median_ms(lambda: reader.summary(q, 0, 100)),
        "totals": _median_ms(lambda: reader.totals(q)),
        "export_page": _median_ms(lambda: next(reader.iter_row_pages(q))),
    }
    timings["rows"] = float(total)
    return timings


def test_freshness_benchmark(bench) -> None:  # noqa: F811
    service, _refresh_ms, _affected, _edges, persistence = bench
    _set_bench_upstream(persistence)
    timings = _time_report(service)
    print("dependency freshness timings (ms):", {k: round(v, 1) for k, v in timings.items()})
    assert timings["rows"] > 8000
    for name, bound in FRESHNESS_BOUNDS_MS.items():
        assert timings[name] < bound, (name, timings[name])
    plan = str(
        service.graph.explain(
            row_page_query("INTERNAL"), _q().params("INTERNAL") | {"offset": 0, "limit": 100}
        )
    )
    print("plan:", plan)
    # Anchored on a label scan of the consumers, never a scan of every node.
    assert "Node By Label Scan | (c:" in plan and "All Node Scan" not in plan


def build_scaled_graph(p: Persistence) -> None:
    """100,000 versions and 500,000 edges (design §8).

    5,000 internal applications and 20,000 external libraries, 4 versions
    each; every application version depends on 25 random library versions.
    Nodes are created in a fresh graph, so library ids are contiguous and
    edges are made by id (``package_url`` has no index).
    """
    internal_apps, external_libs, edges_per = 5000, 20000, 25
    for start in range(0, internal_apps, 1000):
        p.run_query(
            "UNWIND range($a, $b) AS j UNWIND $vs AS v"
            " CREATE (:Version:Application:INTERNAL {project_group: 'com.acme',"
            " project_name: 'app-' + toString(j), name: v,"
            " package_url: 'pkg:maven/com.acme/app-' + toString(j) + '@' + v})",
            {"a": start, "b": min(start + 999, internal_apps - 1), "vs": BENCH_VERSIONS},
        )
    for start in range(0, external_libs, 5000):
        p.run_query(
            "UNWIND range($a, $b) AS i UNWIND $vs AS v"
            " CREATE (:Version:Library {project_group: 'org.ext',"
            " project_name: 'lib-' + toString(i), name: v,"
            " package_url: 'pkg:maven/org.ext/lib-' + toString(i) + '@' + v,"
            " upstream_key: 'MAVEN:org.ext:lib-' + toString(i), upstream_status: 'ok',"
            " upstream_source: 'deps.dev', upstream_checked_at: $fresh,"
            " upstream_latest_version: '2.0.0',"
            " upstream_relation: CASE WHEN v = '2.0.0' THEN 'equal' ELSE 'behind' END,"
            " upstream_gap: CASE WHEN v = '2.0.0' THEN 'none' ELSE 'major' END,"
            " upstream_releases_behind: CASE v WHEN '1.0.0' THEN 3 WHEN '1.1.0' THEN 2"
            " WHEN '1.2.0' THEN 1 ELSE null END})",
            {
                "a": start,
                "b": min(start + 4999, external_libs - 1),
                "vs": BENCH_VERSIONS,
                "fresh": FRESH,
            },
        )
    p.create_indexes()
    first_app = p.run_query("MATCH (a:Application) RETURN min(id(a)) AS m").result_set[0]["m"]
    first_lib = p.run_query("MATCH (b:Library) RETURN min(id(b)) AS m").result_set[0]["m"]
    lib_versions = external_libs * len(BENCH_VERSIONS)
    rng = random.Random(99)
    app_versions = internal_apps * len(BENCH_VERSIONS)
    for start in range(0, app_versions, 2000):
        rows = [
            {"a": first_app + a, "b": first_lib + rng.randrange(lib_versions)}
            for a in range(start, min(start + 2000, app_versions))
            for _ in range(edges_per)
        ]
        p.run_query(
            "UNWIND $rows AS r MATCH (a) WHERE id(a) = r.a MATCH (b) WHERE id(b) = r.b"
            " CREATE (a)-[:DEPENDENCY_VERSION]->(b)",
            {"rows": rows},
        )
    p.refresh_all_version_flags()


BENCH_VERSIONS = ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]


@pytest.mark.skipif(not SCALED, reason="SBOM_GRAPH_TEST_FRESHNESS_SCALED not set")
def test_freshness_scaled_benchmark() -> None:
    """100,000 versions and 500,000 edges (design §8): anchor and last offset page.

    Run it on FalkorDB with the chart's query limits: a 5,000-row export page
    takes about 1 s at this size, which a bare container's 1 s default timeout
    cuts off (``GRAPH.CONFIG SET TIMEOUT_DEFAULT 30000`` and ``TIMEOUT_MAX
    120000``, as ``values.yaml`` sets them). 2026-12-30, after the review-M2
    keyset anchor: page 487 ms, last page 670, count 476, summary page 1,184,
    totals 976, export page 1,022 ms; an export page that starts mid-graph
    fell from 982 to 746 ms."""
    graph_name = f"bench_fresh_scaled_{uuid.uuid4().hex}"
    p = Persistence(host=HOST or "", port=PORT, graph_name=graph_name, password=PASSWORD, ssl=False)
    try:
        t0 = time.perf_counter()
        build_scaled_graph(p)
        print(f"scaled graph built in {time.perf_counter() - t0:.0f} s")
        service = _service(graph_name)
        timings = _time_report(service)
        print("scaled freshness timings (ms):", {k: round(v, 1) for k, v in timings.items()})
        plan = service.graph.explain(
            row_page_query("INTERNAL"), _q().params("INTERNAL") | {"offset": 0, "limit": 100}
        )
        print("scaled plan:", plan)
        assert "Node By Label Scan | (c:INTERNAL)" in str(plan)
        for name, bound in SCALED_BOUNDS_MS.items():
            assert timings[name] < bound, (name, timings[name])
    finally:
        p.graph.delete()


def test_enrichment_status_contract() -> None:
    """Statuses as the enrichment task writes them (sbom_graph_enrichment.upstream).

    No ``upstream_checked_at`` means "not checked", never "lookup disabled"
    (the task never writes ``disabled``); an unexpected status is ``other``;
    ``unsupported`` and ``invalid`` are reported by name. Every one is
    ``unknown``, never on latest.
    """
    graph_name = f"test_freshness_status_{uuid.uuid4().hex}"
    p = Persistence(host=HOST or "", port=PORT, graph_name=graph_name, password=PASSWORD, ssl=False)
    try:
        p.run_query(
            "CREATE (a:Version:Application:INTERNAL {project_group: 'g', project_name: 'app',"
            " name: '1.0.0', is_latest: true})"
            " CREATE (a)-[:DEPENDENCY_VERSION]->(:Version {project_name: 'nochk', name: '1',"
            "   upstream_status: 'ok', upstream_relation: 'equal'})"
            " CREATE (a)-[:DEPENDENCY_VERSION]->(:Version {project_name: 'odd', name: '1',"
            "   upstream_status: 'disabled', upstream_checked_at: $fresh})"
            " CREATE (a)-[:DEPENDENCY_VERSION]->(:Version {project_name: 'uns', name: '1',"
            "   upstream_status: 'unsupported', upstream_checked_at: $fresh})"
            " CREATE (a)-[:DEPENDENCY_VERSION]->(:Version {project_name: 'inv', name: '1',"
            "   upstream_status: 'invalid', upstream_checked_at: $fresh})",
            {"fresh": FRESH},
        )
        rows = _service(graph_name).dependency_freshness_reader().rows(_q(), 0, 100)
        reasons = {r["library_name"]: (r["status"], r["unknown_reason"]) for r in rows}
        assert reasons == {
            "nochk": ("unknown", "not_checked"),
            "odd": ("unknown", "other"),
            "uns": ("unknown", "unsupported"),
            "inv": ("unknown", "invalid"),
        }
    finally:
        p.graph.delete()
