"""Per-ecosystem version normalisation, pre-release rule and order.

Design: docs/design/dependency-freshness-upstream.md §4.1 (normalisation),
§4.4 (pre-release and order tables), §7 item 2. The version lists come from
the hand-made fixtures in ``tests/fixtures/upstream`` (see its README: not
network captures).
"""

from __future__ import annotations

import itertools
import json
import random
from functools import cmp_to_key
from pathlib import Path

import pytest

from sbom_graph_enrichment.upstream.versions import (
    normalise_version,
    release_tuple,
    split_flavour,
    upstream_compare,
    upstream_prerelease,
)

FIXTURES = Path(__file__).parent / "fixtures" / "upstream"


def _versions(fixture: str) -> list[str]:
    body = json.loads((FIXTURES / fixture).read_text())
    return [v["versionKey"]["version"] for v in body["versions"]]


def _sorted(system: str, versions: list[str]) -> list[str]:
    return sorted(
        versions, key=cmp_to_key(lambda a, b: upstream_compare(system, a, b) or 0)
    )


class TestNormalisation:
    @pytest.mark.parametrize("v", ["1.0", "1.0.0", "1.0.0.0", "01.00.000"])
    def test_nuget_equivalent_forms(self, v: str) -> None:
        assert normalise_version("NUGET", v) == "1.0.0"

    def test_nuget_labels_lowercased_and_metadata_dropped(self) -> None:
        assert normalise_version("NUGET", "1.0.0-Beta.1+sha.5") == "1.0.0-beta.1"

    def test_nuget_fourth_non_zero_component_kept(self) -> None:
        assert normalise_version("NUGET", "4.0.0.1") == "4.0.0.1"

    @pytest.mark.parametrize(
        ("raw", "normal"),
        [
            ("1.0.0-rc1", "1.0.0rc1"),
            ("1.0.0.RC.1", "1.0.0rc1"),
            ("1.0-post1", "1.0.post1"),
            ("1.0-1", "1.0.post1"),
            ("1.0.0-alpha", "1.0.0a0"),
            ("1.0c1", "1.0rc1"),
            ("1.0-dev2", "1.0.dev2"),
            ("v1.0", "1.0"),
            ("1!2.0", "1!2.0"),
            ("0!2.0", "2.0"),
            ("2.0.1+CU118", "2.0.1+cu118"),
            ("01.002", "1.2"),
        ],
    )
    def test_pypi_pep440_normal_form(self, raw: str, normal: str) -> None:
        assert normalise_version("PYPI", raw) == normal

    def test_go_keeps_leading_v(self) -> None:
        assert normalise_version("GO", "v1.2.3") == "v1.2.3"

    @pytest.mark.parametrize("system", ["MAVEN", "NPM", "CARGO", "RUBYGEMS"])
    def test_others_unchanged(self, system: str) -> None:
        assert normalise_version(system, "1.0.0-Beta") == "1.0.0-Beta"

    def test_unparseable_pypi_is_none(self) -> None:
        assert normalise_version("PYPI", "not a version") is None


class TestPrerelease:
    @pytest.mark.parametrize(
        "v",
        [
            "1.0-alpha-1",
            "1.0a1",
            "1.0-beta",
            "1.0-b2",
            "6.0.0-M1",
            "1.0-milestone-2",
            "5.3.0-RC1",
            "2.0.CR1",
            "1.0-SNAPSHOT",
            "21-ea",
            "1.0-preview",
            "1.0-dev",
            "33.4.0-rc1-jre",
        ],
    )
    def test_maven_prereleases(self, v: str) -> None:
        assert upstream_prerelease("MAVEN", v) is True

    @pytest.mark.parametrize(
        "v",
        [
            "33.3.1-jre",
            "33.3.1-android",
            "1.0.Final",
            "1.0-GA",
            "5.2.9.RELEASE",
            "1.0-sp1",
            "6.2.1",
        ],
    )
    def test_maven_releases(self, v: str) -> None:
        assert upstream_prerelease("MAVEN", v) is False

    @pytest.mark.parametrize("v", ["4.0rc1", "4.0b1", "4.0a1", "1.0.dev0", "2.0c1"])
    def test_pypi_prereleases(self, v: str) -> None:
        assert upstream_prerelease("PYPI", v) is True

    @pytest.mark.parametrize("v", ["4.0", "1.0.post1", "2.0.1+cu118", "1!1.0"])
    def test_pypi_releases(self, v: str) -> None:
        assert upstream_prerelease("PYPI", v) is False

    @pytest.mark.parametrize("system", ["NPM", "CARGO", "NUGET"])
    def test_semver_systems(self, system: str) -> None:
        assert upstream_prerelease(system, "1.0.0-beta.1") is True
        assert upstream_prerelease(system, "1.0.0") is False
        assert upstream_prerelease(system, "1.0.0+build.5") is False

    def test_go_pseudo_version_is_prerelease(self) -> None:
        assert upstream_prerelease("GO", "v0.0.0-20190311183353-d8887717615a")
        assert upstream_prerelease("GO", "v1.5.1-0.20240101120000-abcdefabcdef")
        assert upstream_prerelease("GO", "v1.2.0-rc.1")
        assert not upstream_prerelease("GO", "v2.0.0+incompatible")
        assert not upstream_prerelease("GO", "v0.32.0")

    def test_rubygems_letter_segment(self) -> None:
        assert upstream_prerelease("RUBYGEMS", "7.1.0.beta1")
        assert upstream_prerelease("RUBYGEMS", "8.0.0.rc1")
        assert not upstream_prerelease("RUBYGEMS", "8.0.1")


class TestMavenOrder:
    def test_qualifier_order(self) -> None:
        chain = [
            "1.0-alpha-1",
            "1.0-beta-1",
            "1.0-milestone-1",
            "1.0-rc-1",
            "1.0-SNAPSHOT",
            "1.0",
            "1.0-sp-1",
        ]
        for low, high in itertools.pairwise(chain):
            assert upstream_compare("MAVEN", low, high) == -1, (low, high)
            assert upstream_compare("MAVEN", high, low) == 1, (low, high)

    def test_unknown_qualifier_ranks_above_release(self) -> None:
        assert upstream_compare("MAVEN", "1.0-foo", "1.0") == 1
        assert upstream_compare("MAVEN", "1.0-foo", "1.0-sp") == 1
        assert upstream_compare("MAVEN", "21-ea", "21") == 1

    def test_aliases(self) -> None:
        assert upstream_compare("MAVEN", "1.0.RELEASE", "1.0") == 0
        assert upstream_compare("MAVEN", "1.0.Final", "1.0.0") == 0
        assert upstream_compare("MAVEN", "1.0-ga", "1.0") == 0
        assert upstream_compare("MAVEN", "1.0-cr1", "1.0-rc1") == 0
        assert upstream_compare("MAVEN", "1.0a1", "1.0-alpha-1") == 0
        assert upstream_compare("MAVEN", "1.0m2", "1.0-milestone-2") == 0

    def test_numeric_and_digit_letter_transitions(self) -> None:
        assert upstream_compare("MAVEN", "2.0rc1", "2.0") == -1
        assert upstream_compare("MAVEN", "1.10", "1.9") == 1
        assert upstream_compare("MAVEN", "1.0.1", "1.0-alpha") == 1
        assert upstream_compare("MAVEN", "1-1", "1") == 1

    def test_flavours_compared_without_flavour(self) -> None:
        assert upstream_compare("MAVEN", "33.3.1-android", "33.3.1-jre") == 0
        assert upstream_compare("MAVEN", "20.0-jre", "33.3.1-jre") == -1
        assert upstream_compare("MAVEN", "33.4.0-rc1-jre", "33.3.1-jre") == 1
        assert split_flavour("MAVEN", "33.3.1-jre") == ("33.3.1", "jre")
        assert split_flavour("MAVEN", "33.4.0-rc1-android") == ("33.4.0-rc1", "android")
        assert split_flavour("MAVEN", "6.2.1") == ("6.2.1", "")

    def test_spring_recorded_list_sorts_as_released(self) -> None:
        expected = [
            "5.2.9.RELEASE",
            "5.2.10.RELEASE",
            "5.3.0-M1",
            "5.3.0-RC1",
            "5.3.0",
            "5.3.39",
            "6.0.0-M1",
            "6.0.0-RC1",
            "6.0.0",
            "6.0.23",
            "6.1.0-M1",
            "6.1.0",
            "6.1.15",
            "6.2.0-RC1",
            "6.2.0",
            "6.2.1",
        ]
        shuffled = _versions("spring-core.json")
        random.Random(7).shuffle(shuffled)
        assert _sorted("MAVEN", shuffled) == expected

    def test_guava_recorded_list_top(self) -> None:
        ordered = _sorted("MAVEN", _versions("guava.json"))
        assert ordered[0] == "10.0"
        assert set(ordered[-2:]) == {"33.4.0-rc1-jre", "33.4.0-rc1-android"}

    @pytest.mark.parametrize("bad", ["", "UNKNOWN", "latest", "1.0 beta", "x" * 257])
    def test_unparseable_is_none(self, bad: str) -> None:
        assert upstream_compare("MAVEN", bad, "1.0") is None


class TestPep440Order:
    def test_spec_example_order(self) -> None:
        # PEP 440, "Summary of permitted suffixes and relative ordering".
        chain = [
            "1.dev0",
            "1.0.dev456",
            "1.0a1",
            "1.0a2.dev456",
            "1.0a12.dev456",
            "1.0a12",
            "1.0b1.dev456",
            "1.0b2",
            "1.0b2.post345.dev456",
            "1.0b2.post345",
            "1.0rc1.dev456",
            "1.0rc1",
            "1.0",
            "1.0.post456.dev34",
            "1.0.post456",
            "1.0.15",
            "1.1.dev1",
        ]
        for low, high in itertools.pairwise(chain):
            assert upstream_compare("PYPI", low, high) == -1, (low, high)

    def test_epoch_wins(self) -> None:
        assert upstream_compare("PYPI", "1!1.0", "2024.1") == 1

    def test_equivalent_forms(self) -> None:
        assert upstream_compare("PYPI", "1.0.0-rc1", "1.0.0rc1") == 0
        assert upstream_compare("PYPI", "1.0", "1.0.0") == 0

    def test_local_version_compared_without_local(self) -> None:
        assert upstream_compare("PYPI", "2.0.1+cu118", "2.0.1") == 0
        assert split_flavour("PYPI", "2.0.1+cu118") == ("2.0.1", "cu118")

    def test_django_recorded_list(self) -> None:
        ordered = _sorted("PYPI", _versions("django.json"))
        assert ordered[:3] == ["1.11.29", "2.2.28", "3.2.25"]
        assert ordered.index("4.0a1") < ordered.index("4.0b1") < ordered.index("4.0rc1")
        assert ordered.index("4.0rc1") < ordered.index("4.0")
        assert ordered.index("4.2.17") < ordered.index("5.0a1")
        assert ordered[-1] == "5.1.4"

    def test_unparseable_is_none(self) -> None:
        assert upstream_compare("PYPI", "foo-bar", "1.0") is None


class TestSemverOrder:
    def test_semver_spec_precedence(self) -> None:
        # SemVer 2.0.0 §11 example.
        chain = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
        ]
        for system in ("NPM", "CARGO"):
            for low, high in itertools.pairwise(chain):
                assert upstream_compare(system, low, high) == -1, (system, low, high)

    def test_build_metadata_ignored(self) -> None:
        assert upstream_compare("NPM", "1.0.0+a", "1.0.0+b") == 0

    def test_lodash_recorded_list(self) -> None:
        shuffled = _versions("lodash.json")
        random.Random(3).shuffle(shuffled)
        assert _sorted("NPM", shuffled) == [
            "3.10.1",
            "4.0.0",
            "4.17.4",
            "4.17.15",
            "4.17.19",
            "4.17.20",
            "4.17.21",
        ]

    @pytest.mark.parametrize("bad", ["1.0", "v1.0.0", "01.0.0", "1.0.0-", "latest"])
    def test_npm_strict(self, bad: str) -> None:
        assert upstream_compare("NPM", bad, "1.0.0") is None


class TestGoOrder:
    def test_pseudo_version_between_base_and_next(self) -> None:
        pseudo = "v1.5.1-0.20240101120000-abcdefabcdef"
        assert upstream_compare("GO", "v1.5.0", pseudo) == -1
        assert upstream_compare("GO", pseudo, "v1.5.1") == -1

    def test_incompatible_is_build_metadata(self) -> None:
        assert upstream_compare("GO", "v2.0.0+incompatible", "v2.0.0") == 0

    def test_requires_v(self) -> None:
        assert upstream_compare("GO", "1.0.0", "v1.0.0") is None

    def test_x_net_recorded_list(self) -> None:
        ordered = _sorted("GO", _versions("golang-x-net.json"))
        assert ordered[0] == "v0.0.0-20190311183353-d8887717615a"
        assert ordered[1] == "v0.0.0-20220722155237-a158d28d115b"
        assert ordered[-1] == "v0.32.0"


class TestNugetOrder:
    def test_padding_and_case(self) -> None:
        assert upstream_compare("NUGET", "1.0", "1.0.0.0") == 0
        assert upstream_compare("NUGET", "1.0.0-BETA", "1.0.0-beta") == 0
        assert upstream_compare("NUGET", "1.0.0-beta", "1.0.0") == -1
        assert upstream_compare("NUGET", "1.0.0.1", "1.0.0") == 1

    def test_newtonsoft_recorded_list(self) -> None:
        ordered = _sorted("NUGET", _versions("newtonsoft-json.json"))
        assert ordered[:2] == ["11.0.1-beta1", "11.0.1"]
        assert ordered[-1] == "13.0.3"


class TestRubygemsOrder:
    def test_prerelease_below_release(self) -> None:
        assert upstream_compare("RUBYGEMS", "7.1.0.beta1", "7.1.0") == -1
        assert upstream_compare("RUBYGEMS", "7.1.0.beta1", "7.1.0.rc1") == -1
        assert upstream_compare("RUBYGEMS", "1.0", "1.0.0") == 0
        assert upstream_compare("RUBYGEMS", "1.0.a", "1.0") == -1

    def test_rails_recorded_list(self) -> None:
        ordered = _sorted("RUBYGEMS", _versions("rails.json"))
        assert ordered == [
            "7.0.0",
            "7.1.0.beta1",
            "7.1.0.rc1",
            "7.1.0",
            "7.2.0",
            "7.2.2",
            "8.0.0.beta1",
            "8.0.0",
            "8.0.1",
        ]


class TestReleaseTuple:
    @pytest.mark.parametrize(
        ("system", "v", "expected"),
        [
            ("MAVEN", "33.3.1-jre", (33, 3, 1)),
            ("MAVEN", "5.2.9.RELEASE", (5, 2, 9)),
            ("PYPI", "1!4.0rc1", (4, 0)),
            ("NPM", "1.2.3-beta", (1, 2, 3)),
            ("GO", "v0.32.0", (0, 32, 0)),
            ("NUGET", "13.0.3.1", (13, 0, 3, 1)),
            ("RUBYGEMS", "7.1.0.beta1", (7, 1, 0)),
        ],
    )
    def test_release_tuple(self, system: str, v: str, expected: tuple) -> None:
        assert release_tuple(system, v) == expected

    def test_unknown_system(self) -> None:
        assert upstream_compare("HEX", "1.0.0", "1.0.0") is None
        assert release_tuple("MAVEN", "UNKNOWN") is None
