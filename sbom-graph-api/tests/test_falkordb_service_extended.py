"""Extended tests for FalkorDB service.

Covers helper methods, semver pattern matching, version
categorisation, application listing, vulnerability queries,
centrality, transitive traversal, multi-version sources,
and library-version usage.

Several test classes exercise *internal* (underscore-prefixed)
methods of ``FalkorDBService``; the protected-access warnings
are suppressed with ``noqa: SLF001`` because these tests
explicitly verify implementation-level behaviour.
"""

from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from sbom_graph_api.config import FalkorDBConfig
from sbom_graph_api.services.falkordb_service import (
    SEMVER_PATTERN,
    FalkorDBService,
)
from sbom_graph_api.utils.validation import defect_id_match_prefix_for_starts_with


@pytest.fixture
def falkordb_config() -> FalkorDBConfig:
    """Return a minimal FalkorDB configuration for testing."""
    return FalkorDBConfig(
        host="test",
        port=6379,
        password="",
        graph_name="test",
        socket_timeout=30.0,
        socket_connect_timeout=10.0,
        internal_label="INTERNAL",
        ssl=False,
        ssl_ca_certs=None,
    )


@pytest.fixture
def db_service(
    falkordb_config: FalkorDBConfig,
) -> FalkorDBService:
    """Return a ``FalkorDBService`` wired to test config."""
    return FalkorDBService(config=falkordb_config)


def _mock_node(
    project_name: str,
    version: str,
    labels: list[str] | None = None,
    properties: dict | None = None,
) -> MagicMock:
    """Build a mock graph node with the given attributes."""
    node = MagicMock()
    props: dict = {
        "project_name": project_name,
        "name": version,
    }
    if properties:
        props.update(properties)
    node.properties = props
    node.labels = labels or ["Version"]
    return node


class TestSemverPattern:
    """Tests for the SEMVER_PATTERN regex."""

    @pytest.mark.parametrize(
        "version",
        [
            "1.0.0",
            "0.1.0",
            "10.20.30",
            "1.0",
            "v1.0.0",
            "V2.1.0",
            "1.0.0-alpha",
            "1.0.0-beta.1",
            "1.0.0+build.123",
            "1.0.0-alpha+build",
            "2.0.0-SNAPSHOT",
            "1.0.0.RELEASE",
            "1.0.0.Final",
            "1.0.0.GA",
            "1.0.0-rc.1",
        ],
    )
    def test_valid_semver(self, version: str) -> None:
        """Verify that known-good semver strings match."""
        assert SEMVER_PATTERN.match(version) is not None

    @pytest.mark.parametrize(
        "version",
        [
            "abc",
            "1",
            "latest",
            "20230101",
            "feature-branch-123",
            "abcdef1234567",
            "main-1234",
        ],
    )
    def test_invalid_semver(self, version: str) -> None:
        """Verify that non-semver strings do not match."""
        assert SEMVER_PATTERN.match(version) is None


class TestHelperMethods:
    """Tests for FalkorDBService internal helper methods."""

    def test_get_node_label_default(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Default label should be 'Version'."""
        assert db_service.get_node_label(False) == "Version"

    def test_get_node_label_internal(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Internal label should be 'Version:INTERNAL'."""
        label = db_service.get_node_label(True)
        assert label == "Version:INTERNAL"

    def test_internal_label_property(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """The internal_label property returns 'INTERNAL'."""
        assert db_service.internal_label == "INTERNAL"

    def test_get_node_id(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Node ID is 'project_name:version'."""
        node = _mock_node("my-project", "1.0.0")
        node_id = db_service._get_node_id(node)  # noqa: SLF001
        assert node_id == "my-project:1.0.0"

    def test_node_to_dict(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Node dict contains id, project_name, version, labels."""
        node = _mock_node(
            "proj",
            "2.0.0",
            ["Version", "INTERNAL"],
        )
        result = db_service._node_to_dict(node)  # noqa: SLF001
        assert result["id"] == "proj:2.0.0"
        assert result["project_name"] == "proj"
        assert result["version"] == "2.0.0"
        assert result["labels"] == ["Version", "INTERNAL"]

    def test_parse_node_id_valid(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """A 'proj:ver' string parses into a two-tuple."""
        parsed = db_service._parse_node_id(  # noqa: SLF001
            "proj:1.0.0",
        )
        assert parsed == ("proj", "1.0.0")

    def test_parse_node_id_with_colon_in_name(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Colons inside the project name are preserved."""
        parsed = db_service._parse_node_id(  # noqa: SLF001
            "com.example:lib:1.0",
        )
        assert parsed == ("com.example:lib", "1.0")

    def test_parse_node_id_invalid(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """A string without a colon returns None."""
        parsed = db_service._parse_node_id(  # noqa: SLF001
            "no-colon",
        )
        assert parsed is None

    def test_add_edge_if_new(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """A new edge is appended and returns True."""
        edges: list[dict] = []
        seen: set = set()
        added = db_service._add_edge_if_new(  # noqa: SLF001
            "A",
            "B",
            "DEPENDS_ON",
            edges,
            seen,
        )
        assert added is True
        assert len(edges) == 1
        assert edges[0] == {
            "source": "A",
            "target": "B",
            "type": "DEPENDS_ON",
        }

    def test_add_edge_duplicate_ignored(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Duplicate edges are silently ignored."""
        edges: list[dict] = []
        seen: set = set()
        db_service._add_edge_if_new(  # noqa: SLF001
            "A",
            "B",
            "DEPENDS_ON",
            edges,
            seen,
        )
        duplicate = db_service._add_edge_if_new(  # noqa: SLF001
            "A",
            "B",
            "DEPENDS_ON",
            edges,
            seen,
        )
        assert duplicate is False
        assert len(edges) == 1

    def test_build_node_conditions(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Conditions and params are built for each node ID."""
        params: dict = {}
        conditions = db_service._build_node_conditions(  # noqa: SLF001
            ["proj:1.0", "lib:2.0"],
            params,
            "src",
            "s",
        )
        assert len(conditions) == 2
        assert params["s_proj_0"] == "proj"
        assert params["s_ver_0"] == "1.0"
        assert params["s_proj_1"] == "lib"
        assert params["s_ver_1"] == "2.0"

    def test_build_node_conditions_skips_invalid(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """IDs without a colon are silently skipped."""
        params: dict = {}
        conditions = db_service._build_node_conditions(  # noqa: SLF001
            ["valid:1.0", "nocolon"],
            params,
            "n",
            "p",
        )
        assert len(conditions) == 1

    def test_is_at_capacity(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Small node sets are not at capacity."""
        small: dict[str, Any] = {f"n{i}": {} for i in range(10)}
        at_cap = db_service._is_at_capacity(small)  # noqa: SLF001
        assert at_cap is False

    def test_get_remaining_capacity(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Remaining capacity equals limit minus current count."""
        nodes: dict[str, Any] = {f"n{i}": {} for i in range(100)}
        remaining = db_service._get_remaining_capacity(  # noqa: SLF001
            nodes,
        )
        assert remaining == 50000 - 100


class TestBuildDependantsQuery:
    """Tests for _build_dependants_query."""

    def test_single_filter_mode(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Single-scan filter uses '$scan_id IN src.scan_ids'."""
        query = db_service._build_dependants_query(  # noqa: SLF001
            ["cond1"],
            "single",
            False,
        )
        assert "$scan_id IN src.scan_ids" in query
        assert "Version" in query

    def test_any_filter_mode(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Any-scan filter uses ANY() predicate."""
        query = db_service._build_dependants_query(  # noqa: SLF001
            ["cond1"],
            "any",
            False,
        )
        expected = "ANY(sid IN $scan_ids WHERE sid IN src.scan_ids)"
        assert expected in query

    def test_none_filter_mode(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """No-filter mode omits scan_id predicates."""
        query = db_service._build_dependants_query(  # noqa: SLF001
            ["cond1"],
            "none",
            False,
        )
        assert "$scan_id" not in query

    def test_internal_only_label(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Internal-only mode uses 'Version:INTERNAL' label."""
        query = db_service._build_dependants_query(  # noqa: SLF001
            ["cond1"],
            "none",
            True,
        )
        assert "Version:INTERNAL" in query


class TestCategorizationAndSemver:
    """Tests for non-semver categorisation and semver helpers."""

    @pytest.mark.parametrize(
        "version,expected",
        [
            ("1.0.0-rc1", "Release candidate"),
            ("2.0-beta", "Beta version"),
            ("3.0-alpha", "Alpha version"),
            ("dev-123", "Development version"),
            ("20230101", "Date-based version (YYYYMMDD)"),
            ("230101", "Date-based version (YYMMDD)"),
            ("abcdef1234567", "Git commit hash"),
            ("feature-branch-123", "Branch-based version"),
            ("12345", "Single number version"),
            ("latest", "No numeric component"),
            ("weird!version2", "Non-standard format"),
        ],
    )
    def test_categorization(
        self,
        db_service: FalkorDBService,
        version: str,
        expected: str,
    ) -> None:
        """Each version string maps to its expected category."""
        category = db_service._categorize_non_semver_version(  # noqa: SLF001
            version,
        )
        assert category == expected

    def test_is_semver_compliant_all_valid(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """All-valid versions yield compliant=True."""
        with patch.object(
            db_service,
            "get_all_versions_of_project",
            return_value=["1.0.0", "2.0.0"],
        ):
            is_compliant, non_compliant = db_service.is_project_semver_compliant("proj")
            assert is_compliant is True
            assert non_compliant == []

    def test_is_semver_compliant_with_invalid(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """A non-semver version makes the project non-compliant."""
        with patch.object(
            db_service,
            "get_all_versions_of_project",
            return_value=["1.0.0", "latest"],
        ):
            is_compliant, non_compliant = db_service.is_project_semver_compliant("proj")
            assert is_compliant is False
            assert "latest" in non_compliant

    def test_get_latest_semver_version(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Latest semver version is the numerically highest."""
        with patch.object(
            db_service,
            "is_project_semver_compliant",
            return_value=(True, []),
        ):
            with patch.object(
                db_service,
                "get_all_versions_of_project",
                return_value=["1.0.0", "2.0.0", "1.10.0"],
            ):
                result = db_service.get_latest_semver_version(
                    "proj",
                )
                assert result == "2.0.0"

    def test_get_latest_semver_not_compliant(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Non-compliant project returns None for latest."""
        with patch.object(
            db_service,
            "is_project_semver_compliant",
            return_value=(False, ["bad"]),
        ):
            result = db_service.get_latest_semver_version(
                "proj",
            )
            assert result is None

    def test_get_latest_semver_no_versions(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """An empty version list returns None."""
        with patch.object(
            db_service,
            "is_project_semver_compliant",
            return_value=(True, []),
        ):
            with patch.object(
                db_service,
                "get_all_versions_of_project",
                return_value=[],
            ):
                result = db_service.get_latest_semver_version(
                    "proj",
                )
                assert result is None


class TestGetAllApplications:
    """Tests for get_all_applications method."""

    def test_returns_applications(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """A single row yields one application dict."""
        row = [
            "app-a",
            "1.0.0",
            "scan-1",
            "app-1",
            "pub-1",
            "https://git.example.com",
            ["Application", "INTERNAL"],
            ["MIT"],
            ["permissive"],
            None,
            None,
            None,
            "com.example",
            "pkg:maven/com.example/app-a@1.0.0",
        ]
        with patch.object(
            db_service,
            "execute_query",
            return_value=[row],
        ):
            result = db_service.get_all_applications(limit=100)
            assert len(result) == 1
            assert result[0]["project_name"] == "app-a"
            assert result[0]["is_internal"] is True
            assert result[0]["project_group"] == "com.example"
            assert result[0]["package_url"] == "pkg:maven/com.example/app-a@1.0.0"
            assert result[0]["language"] == "Java"

    # Requirement change 2026-12-30 (todo.md section 18.2): latest_only is
    # now an alias for version_scope="latest" and the filter runs inside the
    # Cypher query on the precomputed Version.is_latest flag, before
    # SKIP/LIMIT. The previous tests here covered the removed Python
    # post-filter (one get_latest_semver_version query per project, and an
    # alphabetical fallback for non-SemVer projects); they are replaced by
    # tests of the query predicate and parameter.
    def test_latest_only_maps_to_latest_scope_in_query(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """latest_only=True passes version_scope='latest' to the query."""
        with patch.object(db_service, "execute_query", return_value=[]) as ex:
            db_service.get_all_applications(latest_only=True)
        query, params = ex.call_args[0]
        assert params["version_scope"] == "latest"
        assert "coalesce(app.is_latest, true)" in query
        assert query.index("is_latest") < query.index("SKIP $offset")

    def test_explicit_scope_wins_and_no_per_project_queries(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """version_scope overrides latest_only; exactly one query runs."""
        rows = [
            [
                "app-a",
                "2.0.0",
                None,
                None,
                None,
                None,
                ["Application"],
                [],
                [],
                None,
                None,
                None,
                None,
                None,
                True,
                True,
                "2.0.0",
                False,
            ],
        ]
        with patch.object(db_service, "execute_query", return_value=rows) as ex:
            result = db_service.get_all_applications(latest_only=True, version_scope="latest_minor")
        assert ex.call_count == 1
        assert ex.call_args[0][1]["version_scope"] == "latest_minor"
        assert result[0]["is_latest"] is True
        assert result[0]["latest_version"] == "2.0.0"


class TestNameFilter:
    """Tests for the case-insensitive project_name filter (Phase 6)."""

    def test_projects_name_filter_in_query(self, db_service: FalkorDBService) -> None:
        with patch.object(db_service, "execute_query", return_value=[]) as ex:
            db_service.get_all_projects(name="foo")
        query, params = ex.call_args[0]
        assert "CONTAINS toLower($name)" in query
        assert params["name"] == "foo"

    def test_projects_no_name_no_clause(self, db_service: FalkorDBService) -> None:
        with patch.object(db_service, "execute_query", return_value=[]) as ex:
            db_service.get_all_projects()
        query, params = ex.call_args[0]
        assert "$name" not in query
        assert "name" not in params

    def test_count_projects_name_filter(self, db_service: FalkorDBService) -> None:
        with patch.object(db_service, "execute_query", return_value=[[0]]) as ex:
            db_service.count_all_projects(name="bar")
        query, params = ex.call_args[0]
        assert "CONTAINS toLower($name)" in query
        assert params["name"] == "bar"

    def test_applications_name_filter(self, db_service: FalkorDBService) -> None:
        with patch.object(db_service, "execute_query", return_value=[]) as ex:
            db_service.get_all_applications(name="baz")
        query, params = ex.call_args[0]
        assert "CONTAINS toLower($name)" in query
        assert params["name"] == "baz"

    def test_count_applications_latest_only_name_filter(self, db_service: FalkorDBService) -> None:
        with patch.object(db_service, "execute_query", return_value=[[0]]) as ex:
            db_service.count_all_applications(latest_only=True, name="q")
        query, params = ex.call_args[0]
        assert "CONTAINS toLower($name)" in query
        # Requirement change 2026-12-30 (todo.md section 18.2): the count
        # applies the same is_latest predicate as the page query (counting
        # rows, not distinct project names), so page totals agree.
        assert "coalesce(app.is_latest, true)" in query
        assert params["version_scope"] == "latest"
        assert params["name"] == "q"

    def test_trust_scores_name_filter_ands_into_existing_where(
        self, db_service: FalkorDBService
    ) -> None:
        """The name predicate is AND-ed onto the trust-score WHERE, not a bare WHERE."""
        with patch.object(db_service, "execute_query", return_value=[]) as ex:
            db_service.get_all_trust_scores_for_report(name="foo")
        query, params = ex.call_args[0]
        assert "AND toLower(v.project_name) CONTAINS toLower($name)" in query
        assert params["name"] == "foo"

    def test_trust_scores_no_name_no_clause(self, db_service: FalkorDBService) -> None:
        with patch.object(db_service, "execute_query", return_value=[]) as ex:
            db_service.get_all_trust_scores_for_report()
        query, params = ex.call_args[0]
        assert "$name" not in query
        assert "name" not in params

    def test_count_trust_scores_name_filter(self, db_service: FalkorDBService) -> None:
        with patch.object(db_service, "execute_query", return_value=[[0]]) as ex:
            db_service.count_all_trust_scores_for_report(name="bar")
        query, params = ex.call_args[0]
        assert "AND toLower(v.project_name) CONTAINS toLower($name)" in query
        assert params["name"] == "bar"

    def test_trust_scores_summary_name_filter(self, db_service: FalkorDBService) -> None:
        with patch.object(db_service, "execute_query", return_value=[]) as ex:
            db_service.get_trust_scores_summary(name="baz")
        query, params = ex.call_args[0]
        assert "AND toLower(v.project_name) CONTAINS toLower($name)" in query
        assert params["name"] == "baz"


class TestGetTargetVersionRecency:
    """Tests for get_target_version_recency."""

    def test_semver_ordering(self, db_service: FalkorDBService) -> None:
        with patch.object(
            db_service,
            "get_all_versions_of_project",
            return_value=["1.0.0", "2.0.0", "1.5.0"],
        ):
            assert db_service.get_target_version_recency("p") == ("2.0.0", "1.5.0")

    def test_single_version(self, db_service: FalkorDBService) -> None:
        with patch.object(db_service, "get_all_versions_of_project", return_value=["1.0.0"]):
            assert db_service.get_target_version_recency("p") == ("1.0.0", None)

    def test_empty(self, db_service: FalkorDBService) -> None:
        with patch.object(db_service, "get_all_versions_of_project", return_value=[]):
            assert db_service.get_target_version_recency("p") == (None, None)

    def test_non_semver_fallback(self, db_service: FalkorDBService) -> None:
        with patch.object(
            db_service,
            "get_all_versions_of_project",
            return_value=["build-a", "build-c", "build-b"],
        ):
            latest, prev = db_service.get_target_version_recency("p")
            assert latest == "build-c"
            assert prev == "build-b"


class TestFindDuplicateVersionNodes:
    """Tests for find_duplicate_version_nodes / count_duplicate_version_nodes."""

    def test_duplicate_and_split(self, db_service: FalkorDBService) -> None:
        """A group with a duplicate coordinate and multiple coordinates."""
        combos = [
            {
                "project_group": "org.other",
                "package_url": "pkg:maven/org.other/foo@1.0.0",
                "node_count": 2,
            },
            {
                "project_group": "com.example",
                "package_url": "pkg:maven/com.example/foo@1.0.0",
                "node_count": 1,
            },
        ]
        row = ["foo", "1.0.0", combos, 3, 2, 2]
        with patch.object(db_service, "execute_query", return_value=[row]):
            result = db_service.find_duplicate_version_nodes()
        assert len(result) == 1
        r = result[0]
        assert r["project_name"] == "foo"
        assert r["version"] == "1.0.0"
        assert r["distinct_coordinates"] == 2
        assert r["total_nodes"] == 3
        assert r["max_node_count"] == 2
        assert r["is_genuine_duplicate"] is True
        assert r["is_provenance_split"] is True
        assert r["classification"] == "Duplicate + provenance split"
        assert r["project_groups"] == ["com.example", "org.other"]

    def test_provenance_split_only(self, db_service: FalkorDBService) -> None:
        """Multiple coordinates, each with a single node."""
        combos = [
            {"project_group": "a", "package_url": "pkg:maven/a/foo@1.0.0", "node_count": 1},
            {"project_group": "b", "package_url": "pkg:maven/b/foo@1.0.0", "node_count": 1},
        ]
        row = ["foo", "1.0.0", combos, 2, 2, 1]
        with patch.object(db_service, "execute_query", return_value=[row]):
            result = db_service.find_duplicate_version_nodes()
        assert result[0]["is_genuine_duplicate"] is False
        assert result[0]["is_provenance_split"] is True
        assert result[0]["classification"] == "Provenance split"

    def test_genuine_duplicate_only(self, db_service: FalkorDBService) -> None:
        """A single coordinate backed by more than one node."""
        combos = [
            {"project_group": None, "package_url": None, "node_count": 3},
        ]
        row = ["foo", "1.0.0", combos, 3, 1, 3]
        with patch.object(db_service, "execute_query", return_value=[row]):
            result = db_service.find_duplicate_version_nodes()
        assert result[0]["is_genuine_duplicate"] is True
        assert result[0]["is_provenance_split"] is False
        assert result[0]["classification"] == "Genuine duplicate"
        # None coordinates collapse to empty strings.
        assert result[0]["project_groups"] == [""]

    def test_count_delegates_to_query(self, db_service: FalkorDBService) -> None:
        with patch.object(db_service, "execute_query", return_value=[[4]]):
            assert db_service.count_duplicate_version_nodes() == 4

    def test_count_empty(self, db_service: FalkorDBService) -> None:
        with patch.object(db_service, "execute_query", return_value=[]):
            assert db_service.count_duplicate_version_nodes() == 0


class TestFindNonSemverVersions:
    """Tests for find_non_semver_versions."""

    def test_returns_non_semver(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Only versions failing the semver regex are returned."""
        rows = [
            ["proj-a", "1.0.0", ["Version"]],
            ["proj-b", "latest", ["Version"]],
        ]
        with patch.object(
            db_service,
            "execute_query",
            return_value=rows,
        ):
            result = db_service.find_non_semver_versions()
            assert len(result) == 1
            assert result[0]["project_name"] == "proj-b"
            assert result[0]["reason"] == "No numeric component"
            assert result[0]["semver_compliant"] is False
            assert result[0]["released"] is False

    def test_clean_releases_excluded(self, db_service: FalkorDBService) -> None:
        """SemVer-compliant released versions are not suspect."""
        rows = [["proj-a", "1.0.0", ["Version"]], ["proj-a", "2.0.0", ["Version"]]]
        with patch.object(db_service, "execute_query", return_value=rows):
            assert db_service.find_non_semver_versions() == []

    def test_snapshot_flagged_unreleased(self, db_service: FalkorDBService) -> None:
        rows = [["proj-a", "1.0.0-SNAPSHOT", ["Version"]]]
        with patch.object(db_service, "execute_query", return_value=rows):
            result = db_service.find_non_semver_versions()
        assert len(result) == 1
        assert result[0]["semver_compliant"] is True
        assert result[0]["released"] is False
        assert result[0]["reason"] == "SNAPSHOT build (unreleased)"

    def test_prerelease_flagged_unreleased(self, db_service: FalkorDBService) -> None:
        rows = [["proj-a", "1.0.0-alpha", ["Version"]]]
        with patch.object(db_service, "execute_query", return_value=rows):
            result = db_service.find_non_semver_versions()
        assert len(result) == 1
        assert result[0]["released"] is False
        assert result[0]["reason"] == "Pre-release (unreleased)"

    def test_branch_name_versioning_detected(self, db_service: FalkorDBService) -> None:
        """Multiple pre-releases sharing a base flag branch-name versioning."""
        rows = [
            ["proj-a", "1.0.0-featureA", ["Version"]],
            ["proj-a", "1.0.0-featureB", ["Version"]],
        ]
        with patch.object(db_service, "execute_query", return_value=rows):
            result = db_service.find_non_semver_versions()
        assert len(result) == 2
        assert all(r["reason"] == "Suspected branch-name versioning" for r in result)


class TestFindCycles:
    """Tests for cycle-finding methods."""

    def test_find_cycles_returns_list(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Detected cycles produce a non-empty result."""
        cycle_row = [
            [
                {
                    "project_name": "a",
                    "version": "1.0",
                },
                {
                    "project_name": "b",
                    "version": "1.0",
                },
            ],
        ]
        with patch.object(
            db_service,
            "execute_query",
            return_value=[cycle_row],
        ):
            result = db_service.find_cycles(
                max_cycle_length=3,
            )
            assert len(result) > 0

    def test_find_cycles_timeout_continues(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """A timeout yields an empty list, not an exception."""
        with patch.object(
            db_service,
            "execute_query",
            side_effect=TimeoutError("timeout"),
        ):
            result = db_service.find_cycles(
                max_cycle_length=2,
            )
            assert result == []

    def test_find_direct_cycles(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Direct (A↔B) cycles are detected correctly."""
        rows = [
            [
                "proj-a",
                "1.0",
                "proj-b",
                "1.0",
                "DEPENDS_ON",
                "DEPENDS_ON",
            ],
        ]
        with patch.object(
            db_service,
            "execute_query",
            return_value=rows,
        ):
            result = db_service.find_direct_cycles()
            assert len(result) == 1
            assert result[0]["project_a"] == "proj-a"


class TestGetApplicationsByScanIds:
    """Tests for get_applications_by_scan_ids."""

    def test_empty_scan_ids(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """An empty scan-ID list returns an empty list."""
        assert db_service.get_applications_by_scan_ids([]) == []

    def test_returns_applications(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Matching scan IDs yield application records."""
        rows = [["app-a", "1.0.0", "scan-1"]]
        with patch.object(
            db_service,
            "execute_query",
            return_value=rows,
        ):
            result = db_service.get_applications_by_scan_ids(
                ["scan-1"],
            )
            assert len(result) == 1
            assert result[0]["scan_id"] == "scan-1"


class TestGetAllVulnerabilities:
    """Tests for vulnerability query methods."""

    def test_get_all_vulnerabilities(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """A full vulnerability row is mapped correctly."""
        affected = [
            {
                "project_name": "lib",
                "version": "1.0",
                "project_group": "com.example",
            },
        ]
        row = [
            "CVE-2024-001",
            "XSS Vuln",
            "desc",
            "HIGH",
            7.5,
            "CWE-79",
            "2024-01-01",
            "2024-06-01T00:00:00Z",
            ["CVE-2024-001"],
            "osv",
            affected,
            [{"status": "not_affected", "timestamp": "2024-06-15T00:00:00Z"}],
        ]
        with patch.object(
            db_service,
            "execute_query",
            return_value=[row],
        ):
            result = db_service.get_all_vulnerabilities()
            assert len(result) == 1
            assert result[0]["defect_id"] == "CVE-2024-001"
            assert result[0]["severity"] == "HIGH"
            enriched = result[0]["last_enriched_at"]
            assert enriched == "2024-06-01T00:00:00Z"
            assert result[0]["aliases"] == ["CVE-2024-001"]
            assert result[0]["vex_status"] == "not_affected"

    def test_get_all_vulnerabilities_defect_id_match_passes_prefix(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Non-glob defect_id_match uses STARTS WITH bound parameter."""
        mock_exec = MagicMock(return_value=[])
        with patch.object(db_service, "execute_query", mock_exec):
            db_service.get_all_vulnerabilities(
                False,
                "CVE-2024",
            )
        params = mock_exec.call_args[0][1]
        assert params["defect_id_prefix"] == defect_id_match_prefix_for_starts_with(
            "CVE-2024",
        )
        query = mock_exec.call_args[0][0]
        assert "STARTS WITH" in query
        assert "=~" not in query

    def test_get_all_vulnerabilities_defect_glob_omits_prefix_param(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Glob patterns cannot use STARTS WITH; filter runs in Python."""
        mock_exec = MagicMock(return_value=[])
        with patch.object(db_service, "execute_query", mock_exec):
            db_service.get_all_vulnerabilities(False, "GHSA-*-abc")
        params = mock_exec.call_args[0][1]
        # Requirement change 2026-12-30 (todo.md section 18): every
        # vulnerability query binds $version_scope and, since the maintainer
        # decision on review finding 2, $internal_only (internal_only selects
        # consuming applications); still no prefix parameter.
        # Requirement change (review finding HIGH 1, 2026-12-30): the full
        # list is paged below FalkorDB's 10,000-row result cap.
        assert params == {
            "version_scope": "all",
            "internal_only": False,
            "offset": 0,
            "limit": 5000,
        }
        query = mock_exec.call_args[0][0]
        assert "STARTS WITH" not in query

    def test_get_all_vulnerabilities_internal_selects_consuming_apps(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Internal-only listing filters by internal consuming applications.

        Requirement change 2026-12-30 (todo.md section 18, maintainer decision
        on review finding 2): internal_only no longer matches the vulnerable
        node's own Version:INTERNAL label. It is the bound $internal_only
        parameter of the consumer predicate, so the query text is the same for
        both values.
        """
        mock_exec = MagicMock(return_value=[])
        with patch.object(db_service, "execute_query", mock_exec):
            db_service.get_all_vulnerabilities(internal_only=True)
            db_service.get_all_vulnerabilities(internal_only=False)
        (q_true, p_true), (q_false, p_false) = (c[0] for c in mock_exec.call_args_list)
        assert q_true == q_false
        assert "Version:INTERNAL" not in q_true
        assert "latest_internal_app_count" in q_true
        assert (p_true["internal_only"], p_false["internal_only"]) == (True, False)

    def test_get_vulnerability_by_id(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """A single vulnerability is found by its ID."""
        affected = [
            {
                "project_name": "lib",
                "version": "1.0",
                "project_group": "g",
            },
        ]
        row = [
            "CVE-2024-001",
            "title",
            "desc",
            "HIGH",
            7.5,
            "CWE-79",
            "2024-01-01",
            affected,
        ]
        with patch.object(
            db_service,
            "execute_query",
            return_value=[row],
        ):
            result = db_service.get_vulnerability_by_id(
                "CVE-2024-001",
            )
            assert result is not None
            assert result["defect_id"] == "CVE-2024-001"

    def test_get_vulnerability_by_id_not_found(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """A missing vulnerability returns None."""
        with patch.object(
            db_service,
            "execute_query",
            return_value=[],
        ):
            result = db_service.get_vulnerability_by_id(
                "CVE-NOTEXIST",
            )
            assert result is None

    def test_get_vulnerability_by_id_cypher_matches_id_or_defect_id(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Lookup must match either Defect.defect_id or Defect.id (primary key)."""
        mock_exec = MagicMock(return_value=[])
        with patch.object(db_service, "execute_query", mock_exec):
            db_service.get_vulnerability_by_id("CVE-2024-1")
        query = mock_exec.call_args[0][0]
        assert "d.defect_id = $defect_id OR d.id = $defect_id" in query.replace(
            "\n",
            " ",
        )

    def test_get_vulnerability_by_id_filters_none(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Affected versions with None fields are filtered out."""
        affected = [
            {
                "project_name": None,
                "version": None,
                "project_group": None,
            },
            {
                "project_name": "lib",
                "version": "1.0",
                "project_group": "g",
            },
        ]
        row = [
            "CVE-1",
            "t",
            "d",
            "LOW",
            2.0,
            None,
            None,
            affected,
        ]
        with patch.object(
            db_service,
            "execute_query",
            return_value=[row],
        ):
            result = db_service.get_vulnerability_by_id("CVE-1")
            assert result is not None and len(result["affected_versions"]) == 1


class TestGetInternalCentrality:
    """Tests for centrality report."""

    def test_returns_centrality_data(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """A single centrality row maps to expected fields."""
        # Requirement changed 2026-12-30 (centrality modes): rows also carry
        # purl, versions and dependant_versions.
        row = ["com.example", "my-lib", "1.0.0", "pkg:maven/com.example/my-lib@1.0.0", 1, 10, 5, 12]
        with patch.object(
            db_service,
            "execute_query",
            return_value=[row],
        ):
            result = db_service.get_internal_centrality()
            assert len(result) == 1
            assert result[0]["inDegree"] == 10
            assert result[0]["outDegree"] == 5
            assert result[0]["dependant_versions"] == 12

    @pytest.mark.parametrize("mode", ["latest", "library"])
    def test_query_counts_only_dependency_edges(
        self,
        db_service: FalkorDBService,
        mode: str,
    ) -> None:
        """Degrees are computed live from DEPENDENCY_VERSION edges only.

        Requirement changed 2026-12-30: the earlier test asserted untyped
        ``size((v)<--())`` / ``size((v)-->())``, which counted SBOM, licence,
        trust-score, defect and source-repository links as dependencies. The
        behaviour is proven against a real FalkorDB in
        tests/test_centrality_integration.py.
        """
        mock_exec = MagicMock(return_value=[])
        with patch.object(db_service, "execute_query", mock_exec):
            db_service.get_internal_centrality(mode=mode)
        query = mock_exec.call_args[0][0]
        assert "[:DEPENDENCY_VERSION]" in query
        assert "<--()" not in query and "-->()" not in query

    def test_default_sort_by(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """An invalid sort_by falls back to the default."""
        with patch.object(
            db_service,
            "execute_query",
            return_value=[],
        ):
            db_service.get_internal_centrality(
                sort_by="invalid_field",
            )

    def test_handles_null_values(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Null database values are coerced to safe defaults."""
        # Requirement changed 2026-12-30 (centrality modes): eight columns.
        row = [None] * 8
        with patch.object(
            db_service,
            "execute_query",
            return_value=[row],
        ):
            result = db_service.get_internal_centrality()
            assert result[0]["project_group"] == ""
            assert result[0]["inDegree"] == 0


class TestTransitiveDependencies:
    """Tests for BFS traversal methods."""

    def test_get_transitive_deps_empty(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """No root version yields empty lists."""
        with patch.object(
            db_service,
            "find_version",
            return_value=None,
        ):
            with patch.object(
                db_service,
                "execute_query",
                return_value=[],
            ):
                nodes, edges = db_service.get_transitive_dependencies(
                    "proj",
                    "1.0",
                )
                assert nodes == []
                assert edges == []

    def test_get_transitive_deps_with_root(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """A found root version appears as the sole node."""
        root = {
            "properties": {
                "project_name": "proj",
                "name": "1.0",
            },
            "labels": ["Version"],
        }
        with patch.object(
            db_service,
            "find_version",
            return_value=root,
        ):
            with patch.object(
                db_service,
                "execute_query",
                return_value=[],
            ):
                nodes, _edges = db_service.get_transitive_dependencies(
                    "proj",
                    "1.0",
                )
                assert len(nodes) == 1
                assert nodes[0]["id"] == "proj:1.0"

    def test_get_transitive_dependants_empty(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """No root version yields empty dependants."""
        with patch.object(
            db_service,
            "find_version",
            return_value=None,
        ):
            with patch.object(
                db_service,
                "execute_query",
                return_value=[],
            ):
                nodes, edges = db_service.get_transitive_dependants(
                    "proj",
                    "1.0",
                )
                assert nodes == []
                assert edges == []

    def test_report_empty(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Empty graph data yields an empty report list."""
        with patch.object(
            db_service,
            "get_transitive_dependencies",
            return_value=([], []),
        ):
            result = db_service.get_transitive_dependencies_for_report(
                "proj",
                "1.0",
            )
            assert result == []

    def test_report_with_data(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """A one-hop dependency appears at depth 1."""
        nodes = [
            {
                "id": "proj:1.0",
                "project_name": "proj",
                "version": "1.0",
                "labels": ["Version"],
                "properties": {},
            },
            {
                "id": "lib:2.0",
                "project_name": "lib",
                "version": "2.0",
                "labels": ["Version"],
                "properties": {},
            },
        ]
        edges = [
            {
                "source": "proj:1.0",
                "target": "lib:2.0",
                "type": "DEPENDS_ON",
            },
        ]
        with patch.object(
            db_service,
            "get_transitive_dependencies",
            return_value=(nodes, edges),
        ):
            result = db_service.get_transitive_dependencies_for_report(
                "proj",
                "1.0",
            )
            assert len(result) == 1
            assert result[0]["dependency_project"] == "lib"
            assert result[0]["depth"] == 1


class TestFindMultiVersionSources:
    """Tests for find_multi_version_dependency_sources."""

    def test_not_found_returns_empty(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Unknown version yields a null target and empty list."""
        with patch.object(
            db_service,
            "find_version",
            return_value=None,
        ):
            result = db_service.find_multi_version_dependency_sources(
                "p",
                "1.0",
            )
            assert result["target"] is None
            assert result["multi_version_dependencies"] == []

    def test_no_multi_versions(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """All single-version deps produce an empty list."""
        root = {
            "properties": {
                "project_name": "p",
                "name": "1.0",
                "scan_ids": [],
            },
            "labels": ["Version"],
        }
        nodes = [
            {
                "id": "p:1.0",
                "project_name": "p",
                "version": "1.0",
                "labels": [],
                "properties": {},
            },
            {
                "id": "lib:1.0",
                "project_name": "lib",
                "version": "1.0",
                "labels": [],
                "properties": {},
            },
        ]
        with patch.object(
            db_service,
            "find_version",
            return_value=root,
        ):
            with patch.object(
                db_service,
                "get_transitive_dependencies",
                return_value=(nodes, []),
            ):
                result = db_service.find_multi_version_dependency_sources(
                    "p",
                    "1.0",
                )
                multi = result["multi_version_dependencies"]
                assert multi == []


class TestGetLibraryVersionUsage:
    """Tests for get_library_version_usage."""

    def _wire_mock_db(
        self,
        db_service: FalkorDBService,
        result_set: list,
    ) -> None:
        """Inject a mock database returning *result_set*."""
        mock_result = MagicMock()
        mock_result.result_set = result_set
        mock_graph = MagicMock()
        # Requirement change (review finding LOW 8, 2026-12-30): the usage
        # read goes through the read-only ro_query.
        mock_graph.ro_query.return_value = mock_result
        mock_db = MagicMock()
        mock_db.select_graph.return_value = mock_graph
        db_service._db = mock_db  # noqa: SLF001

    def test_returns_usage_data(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Two versions with dependants are reported."""
        dependants = [
            {
                "project_name": "app-a",
                "version": "1.0",
                "project_group": "g",
                "labels": ["Version"],
            },
            {
                "project_name": "app-b",
                "version": "2.0",
                "project_group": "g",
                "labels": ["Version"],
            },
        ]
        rows = [
            [
                "1.0.0",
                "com.example",
                ["Version", "INTERNAL"],
                2,
                dependants,
            ],
            [
                "2.0.0",
                "com.example",
                ["Version"],
                0,
                [],
            ],
        ]
        self._wire_mock_db(db_service, rows)

        result = db_service.get_library_version_usage("my-lib")
        lib = result["library"]
        assert lib["project_name"] == "my-lib"
        assert lib["total_versions"] == 2
        assert result["total_dependants"] == 2
        assert len(result["versions"]) == 2
        assert result["versions"][0]["dependant_count"] == 2

    def test_empty_result(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """A nonexistent library yields zero totals."""
        self._wire_mock_db(db_service, [])

        result = db_service.get_library_version_usage(
            "nonexistent",
        )
        assert result["library"]["total_versions"] == 0
        assert result["total_dependants"] == 0

    def test_name_filter_keeps_matching_dependants_and_recounts(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """A name filter keeps only matching dependants and recomputes counts."""
        dependants = [
            {
                "project_name": "app-a",
                "version": "1.0",
                "project_group": "g",
                "labels": ["Version"],
            },
            {
                "project_name": "app-b",
                "version": "2.0",
                "project_group": "g",
                "labels": ["Version"],
            },
        ]
        rows = [["1.0.0", "com.example", ["Version"], 2, dependants]]
        self._wire_mock_db(db_service, rows)

        result = db_service.get_library_version_usage("my-lib", name="app-a")

        assert len(result["versions"]) == 1
        assert [d["project_name"] for d in result["versions"][0]["dependants"]] == ["app-a"]
        assert result["versions"][0]["dependant_count"] == 1
        assert result["total_dependants"] == 1

    def test_name_filter_drops_versions_with_no_match(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """Versions whose dependants don't match the name are dropped entirely."""
        dependants = [
            {
                "project_name": "app-b",
                "version": "2.0",
                "project_group": "g",
                "labels": ["Version"],
            },
        ]
        rows = [["1.0.0", "com.example", ["Version"], 1, dependants]]
        self._wire_mock_db(db_service, rows)

        result = db_service.get_library_version_usage("my-lib", name="app-a")

        assert result["versions"] == []
        assert result["total_dependants"] == 0


class TestDependantsNameFilter:
    """In-memory name filter on get_dependants_with_partitions_and_paths."""

    def test_name_filter_limits_listed_dependants_and_stats(
        self, db_service: FalkorDBService
    ) -> None:
        """Only matching dependants are listed; stats reflect the filtered set."""
        nodes = [
            {"id": "p:1.0", "project_name": "p", "version": "1.0", "labels": ["Version"]},
            {"id": "app-a:1.0", "project_name": "app-a", "version": "1.0", "labels": ["Version"]},
            {"id": "app-b:1.0", "project_name": "app-b", "version": "1.0", "labels": ["Version"]},
        ]
        edges = [
            {"source": "app-a:1.0", "target": "p:1.0"},
            {"source": "app-b:1.0", "target": "p:1.0"},
        ]
        # Requirement change 2026-12-30 (todo.md section 18, review follow-up):
        # the dependants report must know whether the walk was cut short (a
        # depth cut-off gives "unknown", not "patched"), so it now calls
        # walk_transitive_dependants, which also returns `truncated`.
        with patch.object(
            db_service, "walk_transitive_dependants", return_value=(nodes, edges, False)
        ):
            result = db_service.get_dependants_with_partitions_and_paths("p", "1.0", name="app-a")

        assert [d["project_name"] for d in result["dependants"]] == ["app-a"]
        assert result["stats"]["total_dependants"] == 1
        assert result["stats"]["unique_projects"] == 1


class TestGetAllTrustScoresForReport:
    """Tests for get_all_trust_scores_for_report."""

    def test_returns_scores(self, db_service: FalkorDBService) -> None:
        """Returns list of trust score dicts."""
        rows = [
            [
                "pkg:maven/org/lib@1.0",
                "lib",
                "1.0",
                7.5,
                7.0,
                0.8,
                ["scorecard", "depsdev"],
            ],
        ]
        with patch.object(db_service, "execute_query", return_value=rows):
            result = db_service.get_all_trust_scores_for_report(
                internal_only=False,
                min_score=0.0,
                sort_by="effective_score",
            )
        assert len(result) == 1
        assert result[0]["purl"] == "pkg:maven/org/lib@1.0"
        assert result[0]["effective_score"] == 7.0
        assert result[0]["sources_used"] == ["scorecard", "depsdev"]

    def test_sources_used_none_becomes_empty_list(self, db_service: FalkorDBService) -> None:
        """None sources_used becomes empty list."""
        rows = [["purl", "proj", "1.0", 5.0, 5.0, 0.5, None]]
        with patch.object(db_service, "execute_query", return_value=rows):
            result = db_service.get_all_trust_scores_for_report()
        assert result[0]["sources_used"] == []


class TestGetSbomRecordById:
    """Tests for get_sbom_record_by_id."""

    def test_returns_record_with_purls(self, db_service: FalkorDBService) -> None:
        """Returns record dict with purls when found."""
        row = [
            "rec-001",
            "CycloneDX",
            "2024-06-01T00:00:00Z",
            "api",
            "trivy",
            "0.48",
            None,
            "sha256:abc",
            ["pkg:maven/org/lib@1.0"],
        ]
        with patch.object(db_service, "execute_query", return_value=[row]):
            result = db_service.get_sbom_record_by_id("rec-001")
        assert result is not None
        assert result["record_id"] == "rec-001"
        assert result["purls"] == ["pkg:maven/org/lib@1.0"]

    def test_returns_none_when_not_found(self, db_service: FalkorDBService) -> None:
        """Returns None when record_id not found."""
        with patch.object(db_service, "execute_query", return_value=[]):
            result = db_service.get_sbom_record_by_id("nonexistent")
        assert result is None


class TestGetSbomInventory:
    """Tests for get_sbom_inventory."""

    def test_returns_inventory(self, db_service: FalkorDBService) -> None:
        """Returns list of SBOM record dicts."""
        rows = [
            [
                "rec-001",
                "CycloneDX",
                "2024-06-01T12:00:00Z",
                "api_upload",
                "trivy",
                "0.48.0",
                None,
                "sha256:abc",
                5,
            ],
        ]
        with patch.object(db_service, "execute_query", return_value=rows):
            result = db_service.get_sbom_inventory()
        assert len(result) == 1
        assert result[0]["record_id"] == "rec-001"
        assert result[0]["version_count"] == 5

    def test_version_count_none_becomes_zero(self, db_service: FalkorDBService) -> None:
        """None version_count becomes 0."""
        rows = [["r1", "SPDX", None, None, None, None, None, None, None]]
        with patch.object(db_service, "execute_query", return_value=rows):
            result = db_service.get_sbom_inventory()
        assert result[0]["version_count"] == 0


class TestGetSbomCoverage:
    """Tests for get_sbom_coverage."""

    def test_returns_stats(self, db_service: FalkorDBService) -> None:
        """Returns total_projects, with_recent_sbom, etc."""
        with patch.object(db_service, "execute_query", side_effect=[[[10]], [[6]], [[8]]]):
            result = db_service.get_sbom_coverage(recent_days=30)
        assert result["total_projects"] == 10
        assert result["with_recent_sbom"] == 6
        assert result["with_stale_sbom"] == 2
        assert result["with_no_sbom"] == 2


class TestGetSbomCoverageForDashboard:
    """Tests for get_sbom_coverage_for_dashboard."""

    def test_returns_stats_and_projects(self, db_service: FalkorDBService) -> None:
        """Returns stats and projects with status."""
        rows = [
            ["proj-a", "1.0", None, "2024-06-01T00:00:00Z", "trivy"],
            ["proj-b", "2.0", None, None, None],
        ]
        with patch.object(db_service, "execute_query", return_value=rows):
            result = db_service.get_sbom_coverage_for_dashboard(
                internal_only=False,
                recent_days=30,
            )
        assert "stats" in result
        assert "projects" in result
        assert result["recent_days"] == 30
        assert len(result["projects"]) == 2


class TestSimulateRiskPropagation:
    """Tests for simulate_risk_propagation."""

    def test_returns_empty_when_no_trust_score(self, db_service: FalkorDBService) -> None:
        """Returns [] when package has no trust score."""
        with patch.object(db_service, "get_trust_score_for_purl", return_value=None):
            result = db_service.simulate_risk_propagation("pkg:maven/org/lib@1.0", 5.0)
        assert result == []

    def test_returns_impacts_sorted_by_impact(self, db_service: FalkorDBService) -> None:
        """Returns impacts sorted by impact descending."""
        with patch.object(
            db_service,
            "get_trust_score_for_purl",
            return_value={"effective_score": 8.0},
        ):
            rows = [
                ["pkg:maven/dep/a@1.0", 7.0, 7.0],
                ["pkg:maven/dep/b@1.0", 6.0, 6.0],
            ]
            with patch.object(db_service, "execute_query", return_value=rows):
                result = db_service.simulate_risk_propagation("pkg:maven/org/lib@1.0", 5.0)
        assert len(result) == 2
        assert result[0]["impact"] >= result[1]["impact"]


class TestEvaluatePatchPlan:
    """Tests for evaluate_patch_plan."""

    def test_returns_resolved_and_added(self, db_service: FalkorDBService) -> None:
        """Returns current_vulns, target_vulns, resolved, added."""
        with patch.object(
            db_service,
            "execute_query",
            # Requirement change 2026-12-30 (todo.md section 18.3): the
            # result also reports the project's latest release, read from the
            # target version's flags (third query, here answering 2.0.0).
            side_effect=[
                [[["CVE-1", "CVE-2"]]],
                [[["CVE-2"]]],
                [["lib", "org", "2.0.0", True, True, "2.0.0", False]],
            ],
        ):
            result = db_service.evaluate_patch_plan(
                purl="pkg:maven/org/lib@1.0.0",
                current_version="1.0.0",
                target_version="2.0.0",
            )
        assert "CVE-1" in result["resolved"]
        assert "CVE-2" in result["current_vulns"]
        assert "CVE-2" in result["target_vulns"]
        assert result["latest_version"] == "2.0.0"
        assert result["target_is_latest"] is True

    def test_target_not_latest_and_unknown_graph(self, db_service: FalkorDBService) -> None:
        """target_is_latest is False for an older target, None when unknown."""
        with patch.object(
            db_service,
            "execute_query",
            side_effect=[[[[]]], [[[]]], [["lib", "", "1.5.0", False, True, "3.0.0", False]]],
        ):
            result = db_service.evaluate_patch_plan("pkg:npm/lib@1.0.0", "1.0.0", "1.5.0")
        assert result["target_is_latest"] is False
        with patch.object(db_service, "execute_query", side_effect=[[], [], [], []]):
            result = db_service.evaluate_patch_plan("pkg:npm/lib@1.0.0", "1.0.0", "1.5.0")
        assert result["target_is_latest"] is None

    @pytest.mark.parametrize(
        ("purl", "base"),
        [
            # 2026-12-30: rsplit("@", 1) cut a versionless scoped npm purl at
            # its scope and queried "pkg:npm/@1.0.0".
            ("pkg:npm/@babel/core", "pkg:npm/@babel/core@"),
            ("pkg:npm/@babel/core@7.0.0", "pkg:npm/@babel/core@"),
            ("pkg:npm/%40babel/core", "pkg:npm/%40babel/core@"),
            ("pkg:maven/org/lib", "pkg:maven/org/lib@"),
            ("pkg:maven/org/lib/", "pkg:maven/org/lib@"),
            ("pkg:maven/org/lib@1.0?type=jar", "pkg:maven/org/lib@"),
        ],
    )
    def test_builds_both_purls_from_the_package(
        self, db_service: FalkorDBService, purl: str, base: str
    ) -> None:
        """Both purls are the package plus the requested version."""
        mock_exec = MagicMock(side_effect=[[[[]]], [[[]]], [], []])
        with patch.object(db_service, "execute_query", mock_exec):
            db_service.evaluate_patch_plan(purl, "1.0.0", "2.0.0")
        queried = [c.args[1]["purl"] for c in mock_exec.call_args_list[:2]]
        assert queried == [base + "1.0.0", base + "2.0.0"]


class TestGenerateVexAutoStubs:
    """Tests for generate_vex_auto_stubs."""

    def test_returns_empty_when_no_defects(self, db_service: FalkorDBService) -> None:
        """Returns [] when no vulns without VEX."""
        with patch.object(db_service, "execute_query", return_value=[]):
            result = db_service.generate_vex_auto_stubs("pkg:maven/org/lib@1.0")
        assert result == []

    def test_creates_stubs(self, db_service: FalkorDBService) -> None:
        """Creates VEX stubs and returns created list."""
        with patch.object(db_service, "execute_query", return_value=[["CVE-2024-1234"]]):
            with patch.object(db_service, "execute_write", return_value=[]):
                result = db_service.generate_vex_auto_stubs(
                    "pkg:maven/org/lib@1.0",
                    justification="Custom justification",
                )
        assert len(result) == 1
        assert result[0]["defect_id"] == "CVE-2024-1234"
        assert result[0]["status"] == "not_affected"


class TestGetEnrichmentCoverage:
    """Tests for get_enrichment_coverage."""

    def test_returns_coverage_stats(self, db_service: FalkorDBService) -> None:
        """Returns total, recent, stale, never counts."""
        rows = [
            ["g", "proj", "1.0", "purl", "2024-06-01T00:00:00Z"],
            ["g", "proj2", "2.0", "purl2", None],
        ]
        with patch.object(db_service, "execute_query", return_value=rows):
            result = db_service.get_enrichment_coverage(internal_only=False)
        assert "total" in result
        assert "recent" in result
        assert "stale" in result
        assert "never" in result
        assert len(result["packages"]) == 2


class TestLicenseRiskDashboard:
    """Tests for the split, streaming-friendly license-dashboard methods."""

    def test_stats_counts_and_pcts(self, db_service: FalkorDBService) -> None:
        """get_license_risk_stats returns per-category counts + percentages."""
        # Grouped (worst, count) rows straight from the aggregation query.
        agg = [["permissive", 3], ["strong_copyleft", 1]]
        with patch.object(db_service, "execute_query", return_value=agg):
            result = db_service.get_license_risk_stats(internal_only=False)
        assert result["total_packages"] == 4
        assert result["categories"]["permissive"] == {"count": 3, "pct": 75.0}
        assert result["categories"]["strong_copyleft"] == {"count": 1, "pct": 25.0}
        # Absent categories are still seeded to zero.
        assert result["categories"]["unknown"] == {"count": 0, "pct": 0.0}

    def test_stats_empty(self, db_service: FalkorDBService) -> None:
        """No packages yields zero counts, not a divide-by-zero."""
        with patch.object(db_service, "execute_query", return_value=[]):
            result = db_service.get_license_risk_stats()
        assert result["total_packages"] == 0
        assert all(c["pct"] == 0.0 for c in result["categories"].values())

    def test_stats_unmapped_category_folds_to_unknown(self, db_service: FalkorDBService) -> None:
        """A worst value outside the fixed set is counted as unknown."""
        with patch.object(db_service, "execute_query", return_value=[["weird", 2]]):
            result = db_service.get_license_risk_stats()
        assert result["categories"]["unknown"]["count"] == 2

    def test_rows_shape(self, db_service: FalkorDBService) -> None:
        """get_license_risk_rows returns flat, category-tagged package rows."""
        rows = [["proj", "1.0", "purl", ["MIT", "MIT"], ["MIT License"], "permissive"]]
        with patch.object(db_service, "execute_query", return_value=rows):
            result = db_service.get_license_risk_rows(limit=100, offset=0)
        assert result == [
            {
                "category": "permissive",
                "purl": "purl",
                "project_name": "proj",
                "version_name": "1.0",
                "spdx_id": "MIT",
                "license_name": "MIT License",
            }
        ]

    def test_rows_category_filter_param(self, db_service: FalkorDBService) -> None:
        """A category filter is threaded into the query params."""
        with patch.object(db_service, "execute_query", return_value=[]) as ex:
            db_service.get_license_risk_rows(limit=10, offset=0, category="strong_copyleft")
            _, params = ex.call_args[0]
            assert params.get("category") == "strong_copyleft"

    def test_count_rows(self, db_service: FalkorDBService) -> None:
        """count_license_risk_rows returns the distinct-combo total."""
        with patch.object(db_service, "execute_query", return_value=[[7]]):
            assert db_service.count_license_risk_rows() == 7

    def test_count_rows_empty(self, db_service: FalkorDBService) -> None:
        """Empty graph counts as zero."""
        with patch.object(db_service, "execute_query", return_value=[]):
            assert db_service.count_license_risk_rows() == 0


class TestGetBlastRadius:
    """Tests for get_blast_radius."""

    def test_returns_empty_when_vuln_not_found(self, db_service: FalkorDBService) -> None:
        """Returns empty structure when vulnerability not found."""
        with patch.object(db_service, "get_vulnerability_by_id", return_value=None):
            result = db_service.get_blast_radius("CVE-NOT-FOUND")
        assert result["affected_versions"] == []
        assert result["graph_nodes"] == []

    def test_returns_graph_data(self, db_service: FalkorDBService) -> None:
        """Returns graph_nodes and graph_edges when vuln exists."""
        vuln = {
            "affected_versions": [
                {"project_name": "lib", "version": "1.0"},
            ],
        }
        deps = [
            {
                "project_name": "app",
                "version": "1.0",
                "labels": ["Application"],
                "partition": 1,
            },
        ]
        with patch.object(db_service, "get_vulnerability_by_id", return_value=vuln):
            with patch.object(
                db_service,
                "get_vulnerability_dependants",
                return_value=deps,
            ):
                result = db_service.get_blast_radius("CVE-2024-1234")
        assert len(result["affected_versions"]) == 1
        assert len(result["graph_nodes"]) > 0
        assert "defect:CVE-2024-1234" in [n["id"] for n in result["graph_nodes"]]


class TestGetPatchPlan:
    """Tests for get_patch_plan."""

    def test_returns_items_from_frontiers(self, db_service: FalkorDBService) -> None:
        """Returns flattened patch plan items."""
        frontiers = [
            {"level": 0, "packages": [{"project_name": "lib", "version": "1.0", "purl": "p"}]},
            {"level": 1, "packages": [{"project_name": "app", "version": "1.0", "purl": "p2"}]},
        ]
        with patch.object(
            db_service,
            "compute_patch_plan",
            return_value={"frontiers": frontiers},
        ):
            result = db_service.get_patch_plan("CVE-2024-1234")
        assert len(result) == 2
        assert result[0]["priority"] == "high"
        assert result[1]["priority"] == "medium"


class TestGetPolicyAnnotations:
    """Tests for get_policy_annotations."""

    def test_returns_annotations(self, db_service: FalkorDBService) -> None:
        """Returns list of annotation dicts."""
        rows = [
            [
                "ann-1",
                "bad",
                "Known CVE",
                "admin",
                "2024-06-01T00:00:00",
                None,
                "purl",
                "proj",
                "1.0",
                "",
            ],
        ]
        with patch.object(db_service, "execute_query", return_value=rows):
            result = db_service.get_policy_annotations()
        assert len(result) == 1
        assert result[0]["type"] == "bad"
        assert result[0]["annotation_id"] == "ann-1"


class TestAddPolicyAnnotation:
    """Tests for add_policy_annotation."""

    def test_returns_none_when_version_not_found(self, db_service: FalkorDBService) -> None:
        """Returns None when package not in graph."""
        with patch.object(db_service, "execute_query", return_value=[]):
            result = db_service.add_policy_annotation(
                purl="pkg:maven/no/exist@0.0",
                annotation_type="bad",
                justification="reason",
                created_by="admin",
            )
        assert result is None

    def test_returns_annotation_when_success(self, db_service: FalkorDBService) -> None:
        """Returns annotation dict when version exists."""
        with patch.object(db_service, "execute_query", return_value=[[1]]):
            with patch.object(db_service, "execute_write", return_value=[]):
                result = db_service.add_policy_annotation(
                    purl="pkg:maven/org/lib@1.0",
                    annotation_type="good",
                    justification="Approved",
                    created_by="admin",
                )
        assert result is not None
        assert result["purl"] == "pkg:maven/org/lib@1.0"
        assert result["type"] == "good"


class TestRemovePolicyAnnotation:
    """Tests for remove_policy_annotation."""

    def test_returns_empty_when_none_removed(self, db_service: FalkorDBService) -> None:
        """Returns an empty list when no annotations to remove."""
        with patch.object(db_service, "execute_write", return_value=[]):
            result = db_service.remove_policy_annotation("pkg:maven/org/lib@1.0", "adm")
        assert result == []

    def test_tombstones_instead_of_deleting(self, db_service: FalkorDBService) -> None:
        """Returns one dict per tombstone; the query relabels, never DETACH DELETEs."""
        rows = [["a1", "bad", "sec", "pkg:maven/org/lib@1.0"]]
        with patch.object(db_service, "execute_write", return_value=rows) as write:
            result = db_service.remove_policy_annotation("pkg:maven/org/lib@1.0", "adm")
        assert result == [
            {
                "annotation_id": "a1",
                "type": "bad",
                "created_by": "sec",
                "purl": "pkg:maven/org/lib@1.0",
            }
        ]
        query, params = write.call_args.args
        assert "DETACH DELETE" not in query
        assert "SET a:DeletedPolicyAnnotation" in query
        assert params["actor"] == "adm"


class TestGetSourceRepoImpact:
    """Tests for get_source_repo_impact."""

    def test_returns_packages_and_graph_data(self, db_service: FalkorDBService) -> None:
        """Returns packages, graph_nodes, graph_edges."""
        # Requirement change 2026-12-30 (audit finding H5, threat model D4):
        # the impact is a keyset-paged reverse BFS, so the mock answers the
        # repository-versions page, then one dependants hop per level (rows:
        # id, name, group, version, purl, labels, four flags, vias).
        pkg_rows = [[1, "proj", "", "1.0", "purl", ["Version"], None, None, None, None, None]]
        hop_rows = [
            [2, "app", "", "1.0", None, ["Version", "Application"], None, None, None, None, [1]]
        ]
        with patch.object(
            db_service,
            "execute_query",
            side_effect=[pkg_rows, hop_rows, []],
        ):
            result = db_service.get_source_repo_impact(
                repo_url="https://github.com/org/repo",
                max_depth=50,
                internal_only=False,
            )
        assert "packages" in result
        assert "graph_nodes" in result
        assert "graph_edges" in result
        assert len(result["packages"]) == 1
        assert "stats" in result


class TestVersionInternalLabelFix:
    """Verify get_node_label is used instead of bare :INTERNAL label (Phase 1.5 Step 2)."""

    def test_get_vulnerability_freshness_uses_version_internal_label(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """When internal_only=True the query must use Version:INTERNAL, not bare :INTERNAL."""
        captured: list[str] = []

        def _capture(q: str, *a, **kw):
            captured.append(q)
            return []

        with patch.object(db_service, "execute_query", side_effect=_capture):
            db_service.get_vulnerability_freshness(internal_only=True)

        assert captured, "execute_query was not called"
        assert ":Version:INTERNAL" in captured[0], (
            f"Expected ':Version:INTERNAL' in query, got:\n{captured[0]}"
        )
        assert "MATCH (v:INTERNAL)" not in captured[0], "Bare :INTERNAL label must not appear"

    def test_count_vulnerability_freshness_uses_version_internal_label(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """count_vulnerability_freshness internal_only=True must use Version:INTERNAL."""
        captured: list[str] = []

        def _capture(q: str, *a, **kw):
            captured.append(q)
            return [[0]]

        with patch.object(db_service, "execute_query", side_effect=_capture):
            db_service.count_vulnerability_freshness(internal_only=True)

        assert captured, "execute_query was not called"
        assert ":Version:INTERNAL" in captured[0], (
            f"Expected ':Version:INTERNAL' in query, got:\n{captured[0]}"
        )

    def test_get_enrichment_coverage_uses_version_internal_label(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """get_enrichment_coverage internal_only=True must use Version:INTERNAL."""
        from datetime import UTC, datetime

        captured: list[str] = []

        now_str = datetime.now(UTC).isoformat()
        rows = [["g", "proj", "1.0", "purl:test", now_str]]

        def _capture(q: str, *a, **kw):
            captured.append(q)
            return rows

        with patch.object(db_service, "execute_query", side_effect=_capture):
            db_service.get_enrichment_coverage(internal_only=True)

        assert captured, "execute_query was not called"
        assert ":Version:INTERNAL" in captured[0], (
            f"Expected ':Version:INTERNAL' in query, got:\n{captured[0]}"
        )

    def test_get_policy_annotations_uses_version_internal_label(
        self,
        db_service: FalkorDBService,
    ) -> None:
        """get_policy_annotations internal_only=True must use Version:INTERNAL."""
        captured: list[str] = []

        def _capture(q: str, *a, **kw):
            captured.append(q)
            return []

        with patch.object(db_service, "execute_query", side_effect=_capture):
            db_service.get_policy_annotations(internal_only=True)

        assert captured, "execute_query was not called"
        assert ":Version:INTERNAL" in captured[0], (
            f"Expected ':Version:INTERNAL' in query, got:\n{captured[0]}"
        )
        assert "MATCH (v:INTERNAL)" not in captured[0], "Bare :INTERNAL label must not appear"


class TestPhase7GapReports:
    """Service tests for the Phase 7 reporting-gap methods."""

    def test_purl_coverage(self, db_service: FalkorDBService) -> None:
        """Coverage splits total into with_purl / without_purl."""
        with patch.object(db_service, "execute_query", return_value=[[10, 7]]):
            cov = db_service.get_purl_coverage()
            assert cov == {"total": 10, "with_purl": 7, "without_purl": 3}

    def test_purl_coverage_empty(self, db_service: FalkorDBService) -> None:
        """No nodes yields all-zero counters, not an error."""
        with patch.object(db_service, "execute_query", return_value=[]):
            assert db_service.get_purl_coverage() == {
                "total": 0,
                "with_purl": 0,
                "without_purl": 0,
            }

    def test_ecosystem_breakdown(self, db_service: FalkorDBService) -> None:
        """Raw purl types fold to language labels; '' becomes Unknown; pct sums."""
        rows = [["maven", 6, 3], ["npm", 2, 1], ["", 2, 2]]
        with patch.object(db_service, "execute_query", return_value=rows):
            result = db_service.get_ecosystem_breakdown()
        # Sorted by components desc: maven(6), then npm(2)/(none)(2) by language.
        assert result[0]["ecosystem"] == "maven"
        assert result[0]["language"] == "Java"
        assert result[0]["components"] == 6
        assert result[0]["pct"] == 60.0
        unknown = next(r for r in result if r["ecosystem"] == "(none)")
        assert unknown["language"] == "Unknown"

    def test_ecosystem_breakdown_pagination(self, db_service: FalkorDBService) -> None:
        """limit/offset slice the sorted result."""
        rows = [["maven", 6, 3], ["npm", 4, 2], ["pypi", 2, 1]]
        with patch.object(db_service, "execute_query", return_value=rows):
            page = db_service.get_ecosystem_breakdown(limit=1, offset=1)
            assert len(page) == 1
            assert page[0]["ecosystem"] == "npm"

    def test_unreleased_in_production(self, db_service: FalkorDBService) -> None:
        """Unreleased target versions are joined back to their dependants."""
        version_rows = [["libx", "1.0.0-SNAPSHOT", ["Version"]]]
        dependant_rows = [["appA", "1.0", "libx", "1.0.0-SNAPSHOT"]]
        with patch.object(db_service, "execute_query", side_effect=[version_rows, dependant_rows]):
            result = db_service.get_unreleased_in_production()
        assert len(result) == 1
        assert result[0]["application"] == "appA"
        assert result[0]["dependency"] == "libx"
        assert result[0]["dependency_version"] == "1.0.0-SNAPSHOT"
        assert "SNAPSHOT" in result[0]["reason"]

    def test_unreleased_in_production_none(self, db_service: FalkorDBService) -> None:
        """No suspect versions short-circuits without a dependant query."""
        version_rows = [["libx", "1.0.0", ["Version"]]]  # clean release
        with patch.object(db_service, "execute_query", return_value=version_rows):
            assert db_service.get_unreleased_in_production() == []

    def test_unreleased_filters_released_edges(self, db_service: FalkorDBService) -> None:
        """Edges pointing at a released version of the same lib are dropped."""
        version_rows = [
            ["libx", "1.0.0-SNAPSHOT", ["Version"]],
            ["libx", "1.0.0", ["Version"]],
        ]
        dependant_rows = [
            ["appA", "1.0", "libx", "1.0.0-SNAPSHOT"],
            ["appB", "2.0", "libx", "1.0.0"],  # released → excluded
        ]
        with patch.object(db_service, "execute_query", side_effect=[version_rows, dependant_rows]):
            result = db_service.get_unreleased_in_production()
        assert [r["application"] for r in result] == ["appA"]

    def test_dependency_freshness(self, db_service: FalkorDBService) -> None:
        """Consumers classify to latest / latest-1 / stale, ranked by fan-in.

        Rule-14 note: the requirement moved. The reads are paged now (design
        docs/design/dependency-freshness-upstream.md §4.5, ``scope=all``):
        one grouped consumer read per page, keyed by (group, name), then the
        versions of that page's libraries, so the mocked rows have the new
        shape. The classification asserted below is unchanged.
        """
        consumer_rows = [
            ["com.x", "libx", 10, [["3.0.0", 5], ["2.0.0", 3], ["1.0.0", 2]]],
        ]
        versions_rows = [["com.x", "libx", ["1.0.0", "2.0.0", "3.0.0"]]]
        with patch.object(db_service, "execute_query", side_effect=[consumer_rows, versions_rows]):
            result = db_service.get_dependency_freshness(limit=100)
        assert len(result) == 1
        row = result[0]
        assert row["target_project"] == "libx"
        assert row["project_group"] == "com.x"
        assert row["latest"] == "3.0.0"
        assert row["prev"] == "2.0.0"
        assert row["consumers"] == 10
        assert row["on_latest"] == 5
        assert row["on_latest_or_prev"] == 8
        assert row["stale"] == 2
        assert row["pct_stale"] == 20.0

    def test_dependency_freshness_ranked_by_fanin(self, db_service: FalkorDBService) -> None:
        """Libraries sort by consumer count descending.

        Rule-14 note: the requirement moved. The order is now applied in
        Cypher (so a page reads only its own libraries, design §4.5), so this
        checks the query's ORDER BY and that the rows keep the query's order;
        the real order is tested on FalkorDB in
        tests/test_dependency_freshness_integration.py.
        """
        consumer_rows = [["", "big", 9, [["1.0.0", 9]]], ["", "small", 1, [["1.0.0", 1]]]]
        versions_rows = [["", "small", ["1.0.0"]], ["", "big", ["1.0.0"]]]
        with patch.object(
            db_service, "execute_query", side_effect=[consumer_rows, versions_rows]
        ) as query:
            result = db_service.get_dependency_freshness(limit=100)
        assert [r["target_project"] for r in result] == ["big", "small"]
        assert "ORDER BY total DESC, lib ASC, grp ASC" in query.call_args_list[0].args[0]


class TestDuplicateNodeStats:
    """Service tests for the duplicate/provenance KPI counters (gap #2)."""

    def test_stats_breakdown(self, db_service: FalkorDBService) -> None:
        """affected_groups plus split/duplicate breakdown are returned."""
        with patch.object(db_service, "execute_query", return_value=[[5, 3, 4]]):
            stats = db_service.get_duplicate_node_stats()
            assert stats == {
                "affected_groups": 5,
                "provenance_splits": 3,
                "genuine_duplicates": 4,
            }

    def test_stats_empty(self, db_service: FalkorDBService) -> None:
        """Empty graph yields all-zero counters, not an error."""
        with patch.object(db_service, "execute_query", return_value=[]):
            assert db_service.get_duplicate_node_stats() == {
                "affected_groups": 0,
                "provenance_splits": 0,
                "genuine_duplicates": 0,
            }

    def test_stats_null_row(self, db_service: FalkorDBService) -> None:
        """A null aggregate row (no matches) is treated as zero."""
        with patch.object(db_service, "execute_query", return_value=[[None, None, None]]):
            assert db_service.get_duplicate_node_stats()["affected_groups"] == 0
