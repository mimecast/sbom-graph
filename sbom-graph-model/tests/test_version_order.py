"""Tests for sbom_graph_model.version_order and Persistence version-flag upkeep.

Requirement: todo.md section 18.1 / docs/design/version-scope-filtering.md §2.
"""

from unittest.mock import MagicMock

from sbom_graph_model.version_order import (
    MAX_VERSION_LENGTH,
    compute_version_flags,
    is_prerelease,
    is_semver,
    semver_key,
)


def _flags(versions, times=None):
    times = times or {}
    return compute_version_flags({v: times.get(v) for v in versions})


def _latest(result):
    return sorted(v for v, f in result.items() if f.is_latest)


def _latest_minor(result):
    return sorted(v for v, f in result.items() if f.is_latest_minor)


class TestPredicates:
    def test_semver_and_maven_forms(self):
        for v in [
            "1.0.0",
            "v2.3",
            "1.2.3-rc.1",
            "1.2.3+build.5",
            "5.3.1.RELEASE",
            "1.0-SNAPSHOT",
        ]:
            assert is_semver(v), v
        for v in ["2024.01.15.1", "latest", "abc", "", "1"]:
            assert not is_semver(v), v

    def test_prerelease_semver(self):
        assert is_prerelease("1.2.0-rc.1")
        assert is_prerelease("1.2.0-SNAPSHOT")
        assert is_prerelease("1.2.0.SNAPSHOT")
        assert not is_prerelease("1.2.0")
        assert not is_prerelease("5.3.1.RELEASE")
        assert not is_prerelease("1.2.0+build")

    def test_prerelease_non_semver_words(self):
        assert is_prerelease("2024.01-beta")
        assert is_prerelease("nightly-dev")
        assert not is_prerelease("2024.01.15.1")
        assert not is_prerelease("prefix-release")

    def test_overlong_version_is_not_semver(self):
        assert not is_semver("1." * MAX_VERSION_LENGTH + "0")

    def test_semver_precedence(self):
        ordered = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-beta",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.10.0",
        ]
        assert sorted(ordered, key=semver_key) == ordered
        assert semver_key("1.0.0-SNAPSHOT") < semver_key("1.0.0")
        assert semver_key("v1.0") == semver_key("1.0.0")


class TestComputeVersionFlags:
    def test_highest_semver_is_latest_not_alphabetical(self):
        result = _flags(["1.9.0", "1.10.0", "1.2.0"])
        assert _latest(result) == ["1.10.0"]
        assert all(f.latest_version == "1.10.0" for f in result.values())
        assert not any(f.latest_approximate for f in result.values())

    def test_prereleases_excluded_from_latest(self):
        result = _flags(["1.0.0", "1.1.0-rc.1", "1.1.0-SNAPSHOT"])
        assert _latest(result) == ["1.0.0"]
        assert result["1.1.0-rc.1"].is_latest is False
        assert result["1.1.0-rc.1"].is_latest_minor is False

    def test_only_prereleases_takes_highest_prerelease(self):
        result = _flags(["2.0.0-alpha", "2.0.0-beta", "2.0.0-rc.1"])
        assert _latest(result) == ["2.0.0-rc.1"]

    def test_latest_minor_per_line(self):
        result = _flags(["2.3.1", "2.3.7", "2.4.0", "2.4.1", "1.0.0"])
        assert _latest(result) == ["2.4.1"]
        assert _latest_minor(result) == ["1.0.0", "2.3.7", "2.4.1"]

    def test_equal_precedence_strings_all_latest(self):
        result = _flags(["1.0", "1.0.0", "0.9.0"])
        assert _latest(result) == ["1.0", "1.0.0"]
        assert result["0.9.0"].latest_version == "1.0.0"

    def test_non_semver_orders_by_ingest_time(self):
        times = {
            "build-b": "2026-01-01T00:00:00+00:00",
            "build-a": "2026-03-01T00:00:00+00:00",
            "build-c": "2026-02-01T00:00:00+00:00",
        }
        result = _flags(list(times), times)
        assert _latest(result) == ["build-a"]
        assert _latest_minor(result) == ["build-a"]
        assert all(f.latest_approximate for f in result.values())

    def test_one_non_semver_version_makes_project_approximate(self):
        times = {
            "1.0.0": "2026-03-01T00:00:00+00:00",
            "2.0.0": "2026-01-01T00:00:00+00:00",
            "weird": "2026-02-01T00:00:00+00:00",
        }
        result = _flags(list(times), times)
        # Ordered by ingest time, not by SemVer: 1.0.0 was ingested last.
        assert _latest(result) == ["1.0.0"]
        assert result["2.0.0"].latest_approximate is True

    def test_non_semver_missing_times_fall_back_to_string_order(self):
        result = _flags(["build-a", "build-c", "build-b"])
        assert _latest(result) == ["build-c"]

    def test_non_semver_timestamped_beats_untimestamped(self):
        result = _flags(["zzz", "aaa"], {"aaa": "2026-01-01T00:00:00+00:00"})
        assert _latest(result) == ["aaa"]

    def test_non_semver_prerelease_excluded(self):
        times = {
            "2024.01": "2026-01-01T00:00:00+00:00",
            "2024.02-beta": "2026-02-01T00:00:00+00:00",
        }
        result = _flags(list(times), times)
        assert _latest(result) == ["2024.01"]

    def test_empty_and_overlong_ignored(self):
        assert compute_version_flags({}) == {}
        assert compute_version_flags({"": None}) == {}
        long_v = "x" * (MAX_VERSION_LENGTH + 1)
        result = compute_version_flags({long_v: None, "1.0.0": None})
        assert long_v not in result
        assert _latest(result) == ["1.0.0"]

    def test_single_version(self):
        result = _flags(["3.1.4"])
        assert result["3.1.4"].is_latest and result["3.1.4"].is_latest_minor


class TestPersistenceRefresh:
    """Persistence.refresh_version_flags / refresh_all_version_flags (mocked graph)."""

    @staticmethod
    def _rows(*rows):
        header = [[1, "grp"], [1, "name"], [1, "version"], [1, "ingested_at"]]
        return MagicMock(header=header, result_set=[list(r) for r in rows])

    def test_refresh_reads_then_writes_with_parameters(
        self, mock_persistence, mock_graph
    ):
        mock_graph.query.side_effect = [
            self._rows(("", "app", "1.0.0", None), ("", "app", "1.2.0", None)),
            MagicMock(header=[], result_set=[]),
        ]
        written = mock_persistence.refresh_version_flags([("", "app"), ("", "app")])
        assert written == 2
        read_call, write_call = mock_graph.query.call_args_list
        assert read_call.kwargs["params"] == {"keys": [{"grp": "", "name": "app"}]}
        rows = {r["version"]: r for r in write_call.kwargs["params"]["rows"]}
        assert rows["1.2.0"]["is_latest"] is True
        assert rows["1.0.0"]["is_latest"] is False
        assert rows["1.0.0"]["latest_version"] == "1.2.0"
        # Values are parameters, never part of the query text (rule 9).
        assert "1.2.0" not in write_call.kwargs["q"]

    def test_refresh_keeps_earliest_ingest_time_across_purl_split(
        self, mock_persistence, mock_graph
    ):
        mock_graph.query.side_effect = [
            self._rows(
                ("g", "lib", "b", "2026-05-01T00:00:00+00:00"),
                ("g", "lib", "b", "2026-01-01T00:00:00+00:00"),
                ("g", "lib", "a", "2026-03-01T00:00:00+00:00"),
            ),
            MagicMock(header=[], result_set=[]),
        ]
        mock_persistence.refresh_version_flags([("g", "lib")])
        rows = {
            r["version"]: r
            for r in mock_graph.query.call_args_list[1].kwargs["params"]["rows"]
        }
        # b first seen in January, a in March: a is the newest ingest.
        assert rows["a"]["is_latest"] is True
        assert rows["a"]["latest_approximate"] is True

    def test_refresh_batches(self, mock_persistence, mock_graph, monkeypatch):
        monkeypatch.setattr(type(mock_persistence), "VERSION_FLAG_BATCH", 2)
        mock_graph.query.return_value = MagicMock(header=[], result_set=[])
        mock_persistence.refresh_version_flags([("", "a"), ("", "b"), ("", "c")])
        # Two read batches, no writes (no versions returned).
        assert mock_graph.query.call_count == 2

    def test_refresh_no_keys_no_queries(self, mock_persistence, mock_graph):
        assert mock_persistence.refresh_version_flags([]) == 0
        mock_graph.query.assert_not_called()

    def test_safely_logs_and_swallows(self, mock_persistence, mock_graph, caplog):
        mock_graph.query.side_effect = RuntimeError("boom")
        mock_persistence.refresh_version_flags_safely([("", "app")])
        assert any(
            "Version flag refresh failed" in r.getMessage() for r in caplog.records
        )

    def test_refresh_all_pages_and_writes_marker(
        self, mock_persistence, mock_graph, monkeypatch
    ):
        monkeypatch.setattr(type(mock_persistence), "VERSION_FLAG_BATCH", 2)
        key_header = [[1, "grp"], [1, "name"]]
        empty = MagicMock(header=[], result_set=[])
        mock_graph.query.side_effect = [
            MagicMock(header=key_header, result_set=[["", "a"], ["", "b"]]),
            empty,  # read batch for a, b
            MagicMock(header=key_header, result_set=[["", "c"]]),
            empty,  # read batch for c
            # Requirement change 2026-12-30 (todo.md section 18, maintainer
            # decision on review finding 2): the backfill also computes the
            # consumer flags before the marker. Empty graph: no version ids,
            # no applications, nothing to load or write.
            empty,  # consumer flags: version ids
            empty,  # consumer flags: applications
            # Requirement change 2026-12-30 (design §9, R3): the backfill also
            # computes the direct-dependant counts. Empty graph: no ids.
            empty,  # direct flags: version ids
            empty,  # marker
        ]
        result = mock_persistence.refresh_all_version_flags()
        assert result == {"projects": 3, "versions": 0, "consumers": 0}
        marker = mock_graph.query.call_args_list[-1].kwargs
        assert "GraphMeta" in marker["q"]
        assert marker["params"]["projects"] == 3

    def test_project_keys_from_processed(self):
        p1 = MagicMock(group=None)
        p1.name = "app"
        p2 = MagicMock(group="org")
        p2.name = "lib"
        p3 = MagicMock(group="org")
        p3.name = None
        keys = type(self)._keys({"a": (p1, None), "b": (p2, None), "c": (p3, None)})
        assert keys == [("", "app"), ("org", "lib")]

    @staticmethod
    def _keys(projects):
        from sbom_graph_model.persistence import Persistence

        return Persistence.project_keys_from_processed(projects)
