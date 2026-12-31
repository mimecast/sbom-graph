"""Field computation for the upstream freshness fields (design §4.4, §7 item 3).

Uses the hand-made fixtures in ``tests/fixtures/upstream`` (not network
captures; see its README).
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import ClassVar

from sbom_graph_enrichment.upstream.fields import (
    FIELDS,
    PackageIndex,
    UpstreamPackage,
    UpstreamVersion,
    internal_fields,
)

FIXTURES = Path(__file__).parent / "fixtures" / "upstream"
NOW = "2026-12-30T00:00:00+00:00"


def _load(fixture: str) -> UpstreamPackage:
    body = json.loads((FIXTURES / fixture).read_text())
    return UpstreamPackage(
        system=body["packageKey"]["system"],
        name=body["packageKey"]["name"],
        versions=tuple(
            UpstreamVersion(
                version=v["versionKey"]["version"],
                published_at=datetime.fromisoformat(v["publishedAt"]),
                is_default=v["isDefault"],
                is_deprecated=v["isDeprecated"],
            )
            for v in body["versions"]
        ),
    )


def _pkg(system: str, rows: list[tuple], default: str | None) -> UpstreamPackage:
    return UpstreamPackage(
        system=system,
        name="x",
        versions=tuple(
            UpstreamVersion(
                version=v,
                published_at=datetime.fromisoformat(d) if d else None,
                is_default=v == default,
                is_deprecated=bool(dep[0]) if dep else False,
            )
            for v, d, *dep in rows
        ),
    )


def _fields(package: UpstreamPackage, version: str) -> dict:
    row = PackageIndex(package).fields_for(version, NOW)
    assert set(row) == set(FIELDS)
    return row


class TestRelation:
    def test_on_latest(self) -> None:
        row = _fields(_load("lodash.json"), "4.17.21")
        assert row["upstream_relation"] == "equal"
        assert row["upstream_gap"] == "none"
        assert row["upstream_releases_behind"] is None
        assert row["upstream_status"] == "ok"
        assert row["upstream_source"] == "deps.dev"
        assert row["upstream_latest_version"] == "4.17.21"
        assert row["upstream_latest_published_at"] == "2021-02-20T10:00:00+00:00"
        assert row["upstream_checked_at"] == NOW

    def test_releases_behind_includes_latest(self) -> None:
        row = _fields(_load("lodash.json"), "4.17.19")
        assert row["upstream_relation"] == "behind"
        assert row["upstream_releases_behind"] == 2  # 4.17.20 and 4.17.21
        assert row["upstream_gap"] == "patch"

    def test_backport_is_behind_with_major_gap(self) -> None:
        # Django 4.2.17 was published (2024-12-04) after 5.0 and 5.1.
        row = _fields(_load("django.json"), "4.2.17")
        assert row["upstream_relation"] == "behind"
        assert row["upstream_gap"] == "major"
        # 5.0, 5.0.9, 5.1, 5.1.1 .. 5.1.4: pre-releases are not counted.
        assert row["upstream_releases_behind"] == 7
        # Earliest newer release is 5.0 (2023-12-04), not the backport's date.
        assert row["upstream_outdated_since"] == "2023-12-04T14:00:00+00:00"

    def test_later_backport_does_not_move_outdated_since(self) -> None:
        # 4.2.16 stopped being the latest when 5.0 came out (2023-12-04),
        # although 4.2.17, also newer, was published later.
        row = _fields(_load("django.json"), "4.2.16")
        assert row["upstream_outdated_since"] == "2023-12-04T14:00:00+00:00"
        checked = datetime.fromisoformat(NOW)
        assert datetime.fromisoformat(row["upstream_outdated_since"]) <= checked

    def test_guava_old_jre_is_behind_not_on_latest(self) -> None:
        package = _pkg(
            "MAVEN",
            [
                ("20.0-jre", "2016-10-28T00:00:00+00:00"),
                ("33.3.0-jre", "2024-08-15T00:00:00+00:00"),
                ("33.3.1-jre", "2024-09-20T00:00:00+00:00"),
            ],
            "33.3.1-jre",
        )
        row = _fields(package, "20.0-jre")
        assert row["upstream_relation"] == "behind"
        assert row["upstream_gap"] == "major"
        assert row["upstream_releases_behind"] == 2

    def test_guava_android_against_jre_default_is_equal_variant(self) -> None:
        row = _fields(_load("guava.json"), "33.3.1-android")
        assert row["upstream_relation"] == "equal"
        assert row["upstream_variant"] is True
        assert row["upstream_gap"] == "none"

    def test_guava_flavours_count_once(self) -> None:
        row = _fields(_load("guava.json"), "33.2.1-jre")
        # 33.3.0 and 33.3.1, each in jre and android; the rc is a pre-release.
        assert row["upstream_releases_behind"] == 2
        assert row["upstream_variant"] is False

    def test_guava_old_android_compared_with_counterpart(self) -> None:
        row = _fields(_load("guava.json"), "31.1-android")
        assert row["upstream_relation"] == "behind"
        assert row["upstream_variant"] is False  # 33.3.1-android exists

    def test_flavour_without_counterpart_is_variant(self) -> None:
        package = _pkg(
            "MAVEN",
            [("1.0-android", None), ("1.0-jre", None), ("2.0-jre", None)],
            "2.0-jre",
        )
        row = _fields(package, "1.0-android")
        assert row["upstream_relation"] == "behind"
        assert row["upstream_variant"] is True

    def test_ahead_of_default(self) -> None:
        row = _fields(_load("guava.json"), "33.4.0-rc1-jre")
        assert row["upstream_relation"] == "ahead"
        assert row["upstream_gap"] == "unknown"
        assert row["upstream_releases_behind"] is None

    def test_npm_next_tag_is_ahead(self) -> None:
        package = _pkg(
            "NPM", [("1.0.0", None), ("2.0.0", None), ("3.0.0-next.1", None)], "2.0.0"
        )
        assert _fields(package, "3.0.0-next.1")["upstream_relation"] == "ahead"

    def test_prerelease_gap(self) -> None:
        row = _fields(_load("spring-core.json"), "6.2.0-RC1")
        assert row["upstream_relation"] == "behind"
        assert row["upstream_gap"] == "patch"  # 6.2.0 vs 6.2.1
        package = _pkg("NPM", [("1.0.0-rc.1", None), ("1.0.0", None)], "1.0.0")
        row = _fields(package, "1.0.0-rc.1")
        assert row["upstream_gap"] == "prerelease"
        assert row["upstream_releases_behind"] == 1

    def test_go_pseudo_version_gap(self) -> None:
        package = _pkg(
            "GO",
            [
                ("v1.5.0", "2024-01-01T00:00:00+00:00"),
                ("v1.5.1-0.20240201120000-abcdefabcdef", "2024-02-01T00:00:00+00:00"),
                ("v1.5.1", "2024-03-01T00:00:00+00:00"),
            ],
            "v1.5.1",
        )
        row = _fields(package, "v1.5.1-0.20240201120000-abcdefabcdef")
        assert row["upstream_relation"] == "behind"
        assert row["upstream_gap"] == "prerelease"
        assert row["upstream_releases_behind"] == 1
        assert row["upstream_outdated_since"] == "2024-03-01T00:00:00+00:00"

    def test_pypi_local_version_is_variant(self) -> None:
        package = _pkg("PYPI", [("2.1.0", None), ("2.1.1", None)], "2.1.1")
        row = _fields(package, "2.1.1+cu118")
        assert row["upstream_relation"] == "equal"
        assert row["upstream_variant"] is True

    def test_pypi_normalised_match(self) -> None:
        package = _pkg("PYPI", [("1.0.0rc1", None), ("1.0.0", None)], "1.0.0")
        row = _fields(package, "1.0.0-rc1")
        assert row["upstream_relation"] == "behind"

    def test_nuget_normalised_match(self) -> None:
        row = _fields(_load("newtonsoft-json.json"), "13.0.3.0")
        assert row["upstream_relation"] == "equal"
        row = _fields(_load("newtonsoft-json.json"), "012.0.3")
        assert row["upstream_relation"] == "behind"
        assert row["upstream_gap"] == "major"
        assert row["upstream_releases_behind"] == 3

    def test_unparseable_unknown_unless_string_equal(self) -> None:
        package = _pkg("NPM", [("weird", None), ("1.0.0", None)], "1.0.0")
        assert _fields(package, "weird")["upstream_relation"] == "unknown"
        package = _pkg("NPM", [("weird", None)], "weird")
        assert _fields(package, "weird")["upstream_relation"] == "equal"

    def test_deprecated_counted_in_releases_behind(self) -> None:
        package = _pkg(
            "NPM",
            [("1.0.0", None), ("1.1.0", None, True), ("1.2.0", None)],
            "1.2.0",
        )
        row = _fields(package, "1.0.0")
        assert row["upstream_releases_behind"] == 2
        assert row["upstream_deprecated"] is False
        assert _fields(package, "1.1.0")["upstream_deprecated"] is True


class TestStatuses:
    def test_wholly_deprecated_package(self) -> None:
        row = _fields(_load("request.json"), "2.88.2")
        assert row["upstream_package_deprecated"] is True
        assert row["upstream_relation"] == "equal"

    def test_default_deprecated_is_package_deprecated(self) -> None:
        package = _pkg("NPM", [("1.0.0", None), ("2.0.0", None, True)], "2.0.0")
        assert _fields(package, "1.0.0")["upstream_package_deprecated"] is True

    def test_no_default(self) -> None:
        package = _pkg("NPM", [("1.0.0", None), ("2.0.0", None)], None)
        row = _fields(package, "1.0.0")
        assert row["upstream_status"] == "no_default"
        assert row["upstream_latest_version"] is None
        assert row["upstream_relation"] == "unknown"

    def test_squatted_not_listed_stores_no_upstream_version(self) -> None:
        # A private package name published publicly at 99.0.0 by someone else.
        package = _pkg("NPM", [("99.0.0", "2026-01-01T00:00:00+00:00")], "99.0.0")
        row = _fields(package, "1.4.2")
        assert row["upstream_relation"] == "not_listed"
        assert row["upstream_status"] == "ok"
        for field in (
            "upstream_latest_version",
            "upstream_latest_published_at",
            "upstream_releases_behind",
            "upstream_outdated_since",
            "upstream_deprecated",
            "upstream_package_deprecated",
        ):
            assert row[field] is None, field
        assert "99.0.0" not in json.dumps(row)


class TestInternalFields:
    VERSIONS: ClassVar[dict[str, str]] = {
        "1.0.0": "2026-01-01T00:00:00+00:00",
        "1.1.0": "2026-02-01T00:00:00+00:00",
        "2.0.0-rc.1": "2026-02-15T00:00:00+00:00",
        "2.0.0": "2026-03-01T00:00:00+00:00",
        "2.1.0-beta": "2026-04-01T00:00:00+00:00",
    }

    def test_semver_project(self) -> None:
        rows = internal_fields(self.VERSIONS, "2.0.0", False, NOW)
        assert rows["2.0.0"]["upstream_relation"] == "equal"
        assert rows["1.0.0"]["upstream_relation"] == "behind"
        assert rows["1.0.0"]["upstream_releases_behind"] == 2
        assert rows["1.0.0"]["upstream_gap"] == "major"
        assert rows["1.1.0"]["upstream_outdated_since"] == "2026-03-01T00:00:00+00:00"
        assert rows["2.0.0-rc.1"]["upstream_gap"] == "prerelease"
        assert rows["2.1.0-beta"]["upstream_relation"] == "ahead"
        for row in rows.values():
            assert row["upstream_source"] == "ingested"
            assert row["upstream_latest_version"] == "2.0.0"
            assert row["upstream_order_approximate"] is False
            assert set(row) == set(FIELDS)

    def test_approximate_project_orders_by_ingest_time(self) -> None:
        versions = {
            "2024.01": "2024-01-10T00:00:00+00:00",
            "2024.02-hotfix": "2024-02-10T00:00:00+00:00",
            "2024.03": "2024-03-10T00:00:00+00:00",
        }
        rows = internal_fields(versions, "2024.03", True, NOW)
        assert rows["2024.01"]["upstream_relation"] == "behind"
        assert rows["2024.01"]["upstream_releases_behind"] == 2
        assert rows["2024.01"]["upstream_gap"] == "unknown"
        assert rows["2024.03"]["upstream_order_approximate"] is True
