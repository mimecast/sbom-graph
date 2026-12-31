"""Tests for the persistence module.

Covers Persistence class methods including query building utilities,
node creation, edge creation, labeling, querying, centrality, and indexing.
All database calls are mocked via the mock_graph fixture.
"""

from typing import ClassVar
from unittest.mock import MagicMock, patch

import pytest

from sbom_graph_model.model import (
    Defect,
    Project,
    ProjectType,
    Version,
    VersionDefect,
)
from sbom_graph_model.persistence import (
    _SAFE_IDENTIFIER_RE,
    ALLOWED_PROJECT_TYPES,
    INTERNAL_PREFIX_FIELDS,
    Persistence,
)
from sbom_graph_model.result_cap import PAGE_ROWS


def _make_raw_result(
    columns: list[str],
    rows: list[list],
) -> MagicMock:
    """Build a mock matching the raw FalkorDB QueryResult wire format.

    ``_DictQueryResult`` reads ``header`` (list of ``(type, name)`` tuples)
    and ``result_set`` (list of positional lists) from the raw result and
    zips them into dicts.  This helper builds that shape so tests exercise
    the real conversion path.
    """
    header = [(1, col) for col in columns]
    return MagicMock(header=header, result_set=rows)


# ---------------------------------------------------------------------------
# Static / utility helpers
# ---------------------------------------------------------------------------


class TestCleanLicenseText:
    """Tests for Persistence._clean_license_text (CWE-117 / CWE-400)."""

    def test_strips_crlf_and_tabs(self):
        out = Persistence._clean_license_text("MIT\nERROR fake-log-line\r\tx")
        assert "\n" not in out and "\r" not in out and "\t" not in out
        assert out == "MIT ERROR fake-log-line  x"

    def test_truncates_to_255(self):
        assert len(Persistence._clean_license_text("A" * 5000)) == 255

    def test_preserves_normal_value(self):
        assert Persistence._clean_license_text("Apache-2.0") == "Apache-2.0"


class TestValidateLabel:
    """Tests for Persistence._validate_label."""

    def test_valid_label_application(self):
        result = Persistence._validate_label("Application", ALLOWED_PROJECT_TYPES)
        assert result == "Application"

    def test_valid_label_library(self):
        result = Persistence._validate_label("Library", ALLOWED_PROJECT_TYPES)
        assert result == "Library"

    @pytest.mark.parametrize("label", sorted(ALLOWED_PROJECT_TYPES))
    def test_all_allowed_types_accepted(self, label: str):
        assert Persistence._validate_label(label, ALLOWED_PROJECT_TYPES) == label

    def test_invalid_label_not_in_allowlist(self):
        with pytest.raises(ValueError, match="Invalid node label"):
            Persistence._validate_label("MaliciousLabel", ALLOWED_PROJECT_TYPES)

    def test_empty_string_rejected(self):
        with pytest.raises(ValueError, match="Invalid node label"):
            Persistence._validate_label("", ALLOWED_PROJECT_TYPES)

    def test_injection_attempt_rejected(self):
        with pytest.raises(ValueError, match="Invalid node label"):
            Persistence._validate_label("Library}) RETURN n //", ALLOWED_PROJECT_TYPES)


class TestSafeIdentifierRegex:
    """Tests for the _SAFE_IDENTIFIER_RE pattern."""

    @pytest.mark.parametrize(
        "value",
        ["Application", "Library", "Machine-Learning-Model", "_private", "A123"],
    )
    def test_valid_identifiers(self, value: str):
        assert _SAFE_IDENTIFIER_RE.match(value) is not None

    @pytest.mark.parametrize(
        "value",
        ["123start", "-dash", "has space", "semi;colon", "quote'", ""],
    )
    def test_invalid_identifiers(self, value: str):
        assert _SAFE_IDENTIFIER_RE.match(value) is None


class TestGetPurlPrefix:
    """Tests for Persistence._get_purl_prefix."""

    def test_standard_purl(self):
        purl = "pkg:maven/com.example/test-lib@1.0.0"
        assert Persistence._get_purl_prefix(purl) == "pkg:maven/com.example/test-lib@"

    def test_purl_with_qualifiers(self):
        purl = "pkg:maven/com.example/test@2.0?type=jar"
        assert Persistence._get_purl_prefix(purl) == "pkg:maven/com.example/test@"

    def test_purl_no_version_marker(self):
        # Requirement changed 2026-12-30: the old answer,
        # "pkg:maven/com.example/no-version@", never matched the versionless
        # node itself (its package_url has no "@"), so no edge or defect was
        # attached to it. The prefix of a versionless purl is the purl.
        purl = "pkg:maven/com.example/no-version"
        assert Persistence._get_purl_prefix(purl) == "pkg:maven/com.example/no-version"

    def test_unencoded_npm_scope_keeps_the_package(self):
        """``pkg:npm/@babel/core@7.0.0`` used to give ``pkg:npm/@``.

        That prefix matches every scoped npm package, so a group-less
        ``core@7.0.0`` could be linked to ``@angular/core`` (2026-12-30).
        """
        assert (
            Persistence._get_purl_prefix("pkg:npm/@babel/core@7.0.0")
            == "pkg:npm/@babel/core@"
        )

    def test_encoded_npm_scope(self):
        assert (
            Persistence._get_purl_prefix("pkg:npm/%40babel/core@7.0.0")
            == "pkg:npm/%40babel/core@"
        )

    def test_at_sign_in_a_qualifier_or_subpath(self):
        purl = "pkg:maven/g/a@1.0?repository_url=https://u@host/r#sub@x"
        assert Persistence._get_purl_prefix(purl) == "pkg:maven/g/a@"

    def test_versionless_purl_with_qualifiers(self):
        assert Persistence._get_purl_prefix("pkg:maven/g/a?type=jar") == "pkg:maven/g/a"

    def test_go_module_path(self):
        purl = "pkg:golang/github.com/foo/bar@v1.2.3"
        assert Persistence._get_purl_prefix(purl) == "pkg:golang/github.com/foo/bar@"


class TestAppendToMainFields:
    """Tests for Persistence._append_to_main_fields."""

    def test_adds_field_when_value_present(self):
        main_fields, params = Persistence._append_to_main_fields("name", "test", {}, "")
        assert "name: $name" in main_fields
        assert params["name"] == "test"

    def test_skips_field_when_value_is_none(self):
        main_fields, params = Persistence._append_to_main_fields("name", None, {}, "")
        assert main_fields == ""
        assert "name" not in params

    def test_appends_comma_when_existing_fields(self):
        main_fields, _params = Persistence._append_to_main_fields(
            "version", "1.0", {}, "name: $name"
        )
        assert main_fields.startswith("name: $name,")
        assert "version: $version" in main_fields

    def test_no_comma_for_first_field(self):
        main_fields, _ = Persistence._append_to_main_fields("x", "val", {}, "")
        assert not main_fields.startswith(",")


class TestAppendToAdditionalFields:
    """Tests for Persistence._append_to_additional_fields."""

    def test_adds_set_prefix_for_first_field(self):
        additional, params = Persistence._append_to_additional_fields(
            "severity", "high", {}, ""
        )
        assert additional.startswith("SET")
        assert "n.severity = $severity" in additional
        assert params["severity"] == "high"

    def test_appends_comma_for_subsequent_fields(self):
        existing = "SET\n\tn.severity = $severity"
        additional, _params = Persistence._append_to_additional_fields(
            "cvss", 7.5, {"severity": "high"}, existing
        )
        assert "n.cvss = $cvss" in additional
        assert ",\n\t" in additional

    def test_skips_none_values(self):
        additional, params = Persistence._append_to_additional_fields(
            "missing", None, {}, ""
        )
        assert additional == ""
        assert "missing" not in params


class TestCreateExtendedQuery:
    """Tests for Persistence._create_extended_query."""

    def test_generates_on_match_on_create(self):
        pairs = [("severity", "high"), ("cvss", 7.5)]
        query, params = Persistence._create_extended_query(pairs, {})
        assert "ON MATCH" in query
        assert "ON CREATE" in query
        assert params["severity"] == "high"
        assert params["cvss"] == 7.5

    def test_empty_when_all_none_values(self):
        pairs = [("a", None), ("b", None)]
        query, _params = Persistence._create_extended_query(pairs, {})
        assert query == ""

    def test_skips_none_values_in_mixed_list(self):
        pairs = [("keep", "yes"), ("drop", None), ("also_keep", 42)]
        query, params = Persistence._create_extended_query(pairs, {})
        assert "keep" in query
        assert "also_keep" in query
        assert "drop" not in params


# ---------------------------------------------------------------------------
# Persistence __init__
# ---------------------------------------------------------------------------


class TestPersistenceInit:
    """Tests for Persistence initialization."""

    def test_creates_connection(self, mock_persistence: Persistence):
        assert mock_persistence.graph is not None

    def test_connection_with_ssl(self, mock_graph: MagicMock):
        with patch("sbom_graph_model.persistence.FalkorDB") as mock_fdb:
            mock_fdb_instance = MagicMock()
            mock_fdb_instance.select_graph.return_value = mock_graph
            mock_fdb.return_value = mock_fdb_instance

            _ = Persistence(
                host="db.example.com",
                port=6380,
                graph_name="prod",
                password="secret",
                ssl=True,
                ssl_ca_certs="/path/to/ca.crt",
            )
            # Requirement change 2026-12-30 (CWE-297): TLS to a DNS host now
            # verifies the host name. The falkordb client defaults the flag to
            # False, so Persistence passes ssl_check_hostname=True explicitly.
            mock_fdb.assert_called_once_with(
                host="db.example.com",
                port=6380,
                password="secret",
                ssl=True,
                ssl_ca_certs="/path/to/ca.crt",
                ssl_check_hostname=True,
            )
            mock_fdb_instance.select_graph.assert_called_once_with("prod")

    def test_connection_ssl_ipv4_requires_mtls_sets_ssl_check_hostname_false(
        self, mock_graph: MagicMock
    ):
        """IPv4 + TLS disables hostname verification; with a client cert/key
        (mutual TLS) the connection is allowed and ssl_check_hostname=False."""
        with patch("sbom_graph_model.persistence.FalkorDB") as mock_fdb:
            mock_fdb_instance = MagicMock()
            mock_fdb_instance.select_graph.return_value = mock_graph
            mock_fdb.return_value = mock_fdb_instance

            _ = Persistence(
                host="10.100.141.68",
                port=6379,
                graph_name="g",
                password="secret",
                ssl=True,
                ssl_ca_certs="/ca.crt",
                ssl_certfile="/client.crt",
                ssl_keyfile="/client.key",
            )
            mock_fdb.assert_called_once_with(
                host="10.100.141.68",
                port=6379,
                password="secret",
                ssl=True,
                ssl_ca_certs="/ca.crt",
                ssl_certfile="/client.crt",
                ssl_keyfile="/client.key",
                ssl_check_hostname=False,
            )

    def test_connection_ssl_ipv4_without_client_cert_raises(
        self, mock_graph: MagicMock
    ):
        """SECURITY (CWE-297): IPv4 + TLS turns off hostname verification, so
        mutual TLS is mandatory. Without a client cert/key the connection is
        refused rather than silently accepting any CA-trusted certificate."""
        with patch("sbom_graph_model.persistence.FalkorDB") as mock_fdb:
            mock_fdb_instance = MagicMock()
            mock_fdb_instance.select_graph.return_value = mock_graph
            mock_fdb.return_value = mock_fdb_instance

            with pytest.raises(ValueError, match="mutual TLS is required"):
                Persistence(
                    host="10.100.141.68",
                    port=6379,
                    graph_name="g",
                    password="secret",
                    ssl=True,
                    ssl_ca_certs="/ca.crt",
                )
            mock_fdb.assert_not_called()

    def test_close_releases_connection(self, mock_persistence: Persistence):
        """close() must release the FalkorDB connection (avoids leaking the
        pool when a short-lived Persistence is used per request)."""
        mock_persistence.close()
        mock_persistence.db.close.assert_called_once()

    def test_context_manager_closes_connection(self, mock_graph: MagicMock):
        """Using Persistence as a context manager closes it on exit."""
        with patch("sbom_graph_model.persistence.FalkorDB") as mock_fdb:
            mock_fdb_instance = MagicMock()
            mock_fdb_instance.select_graph.return_value = mock_graph
            mock_fdb.return_value = mock_fdb_instance

            with Persistence(
                host="localhost", port=6379, graph_name="g", password="p", ssl=False
            ):
                pass
            mock_fdb_instance.close.assert_called_once()


# ---------------------------------------------------------------------------
# run_query
# ---------------------------------------------------------------------------


class TestRunQuery:
    """Tests for Persistence.run_query."""

    def test_delegates_to_graph_query(self, mock_persistence, mock_graph):
        mock_persistence.run_query("MATCH (n) RETURN n")
        mock_graph.query.assert_called_once_with(
            q="MATCH (n) RETURN n", params=None, timeout=60000
        )

    def test_passes_params(self, mock_persistence, mock_graph):
        mock_persistence.run_query("MATCH (n {id: $id})", {"id": "123"})
        mock_graph.query.assert_called_once_with(
            q="MATCH (n {id: $id})", params={"id": "123"}, timeout=60000
        )


# ---------------------------------------------------------------------------
# create_project_version
# ---------------------------------------------------------------------------


class TestCreateProjectVersion:
    """Tests for Persistence.create_project_version."""

    def test_creates_application_version(
        self, mock_persistence, mock_graph, sample_version
    ):
        mock_persistence.create_project_version(sample_version)
        assert mock_graph.query.call_count >= 1

    def test_creates_library_version(
        self, mock_persistence, mock_graph, sample_library_version
    ):
        mock_persistence.create_project_version(sample_library_version)
        assert mock_graph.query.called

    def test_none_version_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.create_project_version(None)
        mock_graph.query.assert_not_called()

    def test_none_project_returns_early(self, mock_persistence, mock_graph):
        v = Version()
        v.version = "1.0"
        mock_persistence.create_project_version(v)
        mock_graph.query.assert_not_called()

    def test_empty_purl_logs_debug(
        self, mock_persistence, mock_graph, sample_version, caplog
    ):
        sample_version.project.purl = ""
        import logging

        with caplog.at_level(logging.DEBUG):
            mock_persistence.create_project_version(sample_version)
        assert mock_graph.query.called

    def test_none_purl_logs_debug(
        self, mock_persistence, mock_graph, sample_version, caplog
    ):
        sample_version.project.purl = None
        import logging

        with caplog.at_level(logging.DEBUG):
            mock_persistence.create_project_version(sample_version)
        assert mock_graph.query.called

    def test_application_type_adds_scan_id(
        self, mock_persistence, mock_graph, sample_version
    ):
        sample_version.project.type = "application"
        mock_persistence.create_project_version(sample_version)
        queries = [str(c) for c in mock_graph.query.call_args_list]
        assert any("scan_id" in q for q in queries)

    def test_default_type_is_library(self, mock_persistence, mock_graph):
        v = Version()
        v.version = "1.0"
        p = Project()
        p.name = "test"
        p.group = "com.test"
        p.type = None
        v.project = p
        mock_persistence.create_project_version(v)
        first_call_query = str(mock_graph.query.call_args_list[0])
        assert "Library" in first_call_query

    def test_scan_ids_appended(self, mock_persistence, mock_graph, sample_version):
        mock_persistence.create_project_version(sample_version)
        assert mock_graph.query.call_count >= 2

    def test_purl_in_merge_key_when_present(
        self, mock_persistence, mock_graph, sample_version
    ):
        """A present purl becomes part of the Version MERGE identity."""
        mock_persistence.create_project_version(sample_version)
        merge_call = mock_graph.query.call_args_list[0]
        assert "package_url: $package_url" in merge_call.kwargs["q"]
        assert merge_call.kwargs["params"]["package_url"] == sample_version.project.purl

    def test_purl_absent_from_merge_key_when_none(
        self, mock_persistence, mock_graph, sample_version
    ):
        """A null purl falls back to the name/project_name/project_group bucket."""
        sample_version.project.purl = None
        mock_persistence.create_project_version(sample_version)
        merge_call = mock_graph.query.call_args_list[0]
        assert "package_url: $package_url" not in merge_call.kwargs["q"]
        assert "package_url" not in merge_call.kwargs["params"]

    def test_purl_absent_from_merge_key_when_empty(
        self, mock_persistence, mock_graph, sample_version
    ):
        """An empty-string purl is treated like null for the MERGE identity.

        The property may still be written via the ON CREATE/MATCH SET section
        (pre-existing behaviour); only the identity must fall back to the
        name/project_name/project_group triplet.
        """
        sample_version.project.purl = ""
        mock_persistence.create_project_version(sample_version)
        merge_call = mock_graph.query.call_args_list[0]
        assert "package_url: $package_url" not in merge_call.kwargs["q"]

    def test_scan_id_match_includes_purl(
        self, mock_persistence, mock_graph, sample_version
    ):
        """The scan_ids back-fill matches on package_url when present."""
        mock_persistence.create_project_version(sample_version)
        scan_call = mock_graph.query.call_args_list[1]
        assert "package_url: $package_url" in scan_call.kwargs["q"]
        assert scan_call.kwargs["params"]["package_url"] == sample_version.project.purl

    def test_scan_id_match_omits_purl_when_none(
        self, mock_persistence, mock_graph, sample_version
    ):
        """The scan_ids back-fill uses the triplet identity for a null purl."""
        sample_version.project.purl = None
        mock_persistence.create_project_version(sample_version)
        scan_call = mock_graph.query.call_args_list[1]
        assert "package_url: $package_url" not in scan_call.kwargs["q"]
        assert "package_url" not in scan_call.kwargs["params"]

    def test_no_scan_id_append_when_missing_name(self, mock_persistence, mock_graph):
        v = Version()
        v.version = None
        p = Project()
        p.name = "test"
        p.group = "com.test"
        p.type = "library"
        v.project = p
        mock_persistence.create_project_version(v)
        assert mock_graph.query.call_count == 1

    def test_invalid_project_type_raises(self, mock_persistence):
        v = Version()
        v.version = "1.0"
        p = Project()
        p.name = "test"
        p.group = "com.test"
        p.type = "MaliciousType"
        v.project = p
        with pytest.raises(ValueError, match="Invalid node label"):
            mock_persistence.create_project_version(v)

    def test_hyphenated_project_type_label_is_backtick_quoted(
        self, mock_persistence, mock_graph
    ):
        """L9 (CWE-20): an allowlisted but hyphenated type such as
        'Machine-Learning-Model' must be backtick-quoted as a Cypher label,
        otherwise the MERGE is a syntax error and ingestion fails at runtime."""
        v = Version()
        v.version = "1.0"
        p = Project()
        p.name = "ml-model"
        p.group = "com.test"
        p.type = "Machine-Learning-Model"
        v.project = p
        mock_persistence.create_project_version(v)
        merge_query = mock_graph.query.call_args_list[0].kwargs["q"]
        assert "`Machine-Learning-Model`" in merge_query
        assert "Version:Machine-Learning-Model" not in merge_query


# ---------------------------------------------------------------------------
# create_defect
# ---------------------------------------------------------------------------


class TestCreateDefect:
    """Tests for Persistence.create_defect."""

    def test_creates_defect_with_all_fields(
        self, mock_persistence, mock_graph, sample_defect
    ):
        mock_persistence.create_defect(sample_defect)
        mock_graph.query.assert_called_once()
        call_kwargs = mock_graph.query.call_args
        assert call_kwargs.kwargs["params"]["id"] == "CVE-2024-12345"

    def test_creates_defect_with_minimal_fields(self, mock_persistence, mock_graph):
        d = Defect()
        d.id = "CVE-2024-99999"
        mock_persistence.create_defect(d)
        mock_graph.query.assert_called_once()

    def test_none_defect_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.create_defect(None)
        mock_graph.query.assert_not_called()

    def test_none_defect_id_returns_early(self, mock_persistence, mock_graph):
        d = Defect()
        d.id = None
        mock_persistence.create_defect(d)
        mock_graph.query.assert_not_called()


# ---------------------------------------------------------------------------
# create_dependency
# ---------------------------------------------------------------------------


class TestCreateDependency:
    """Tests for Persistence.create_dependency."""

    def test_creates_dependency_with_groups(
        self, mock_persistence, mock_graph, sample_version, sample_library_version
    ):
        mock_persistence.create_dependency(
            parent=sample_version, child=sample_library_version
        )
        mock_graph.query.assert_called_once()
        call_kwargs = mock_graph.query.call_args
        assert "DEPENDENCY_VERSION" in call_kwargs.kwargs["q"]

    def test_none_parent_returns_early(
        self, mock_persistence, mock_graph, sample_library_version
    ):
        mock_persistence.create_dependency(parent=None, child=sample_library_version)
        mock_graph.query.assert_not_called()

    def test_none_child_returns_early(
        self, mock_persistence, mock_graph, sample_version
    ):
        mock_persistence.create_dependency(parent=sample_version, child=None)
        mock_graph.query.assert_not_called()

    def test_none_parent_project_returns_early(
        self, mock_persistence, mock_graph, sample_library_version
    ):
        parent = Version()
        parent.version = "1.0"
        parent.project = None
        mock_persistence.create_dependency(parent=parent, child=sample_library_version)
        mock_graph.query.assert_not_called()

    def test_none_child_project_returns_early(
        self, mock_persistence, mock_graph, sample_version
    ):
        child = Version()
        child.version = "1.0"
        child.project = None
        mock_persistence.create_dependency(parent=sample_version, child=child)
        mock_graph.query.assert_not_called()

    def test_parent_no_group_matches_exact_purl(
        self, mock_persistence, mock_graph, sample_library_version
    ):
        # Requirement moved (decision F1, 2026-12-31): an end is matched on its
        # whole identity, a missing group or purl only by a node without one.
        # Was: a parent without a group was found by a purl prefix
        # ("parent_purl_prefix", STARTS WITH).
        parent = Version()
        parent.version = "1.0"
        p = Project()
        p.name = "no-group-lib"
        p.group = None
        p.purl = "pkg:npm/no-group-lib@1.0"
        parent.project = p

        mock_persistence.create_dependency(parent=parent, child=sample_library_version)
        mock_graph.query.assert_called_once()
        call_kwargs = mock_graph.query.call_args
        params = call_kwargs.kwargs["params"]
        assert params["parent_package_url"] == "pkg:npm/no-group-lib@1.0"
        assert "pv.project_group IS NULL" in call_kwargs.kwargs["q"]
        assert "STARTS WITH" not in call_kwargs.kwargs["q"]

    def test_child_no_group_matches_exact_purl(
        self, mock_persistence, mock_graph, sample_version
    ):
        # Requirement moved (decision F1, 2026-12-31): an end is matched on its
        # whole identity, a missing group or purl only by a node without one.
        # Was: a child without a group was found by a purl prefix
        # ("child_purl_prefix", STARTS WITH).
        child = Version()
        child.version = "2.0"
        p = Project()
        p.name = "child-lib"
        p.group = None
        p.purl = "pkg:npm/child-lib@2.0"
        child.project = p

        mock_persistence.create_dependency(parent=sample_version, child=child)
        mock_graph.query.assert_called_once()
        call_kwargs = mock_graph.query.call_args
        params = call_kwargs.kwargs["params"]
        assert params["child_package_url"] == "pkg:npm/child-lib@2.0"
        assert "cv.project_group IS NULL" in call_kwargs.kwargs["q"]
        assert "STARTS WITH" not in call_kwargs.kwargs["q"]

    def test_parent_no_group_no_purl_is_linked_exactly(
        self, mock_persistence, mock_graph, sample_library_version
    ):
        # Requirement moved (decision F1, 2026-12-31): an end is matched on its
        # whole identity, a missing group or purl only by a node without one.
        # Was: refused as ambiguous (no query). The exact match makes it not
        # ambiguous, so it is linked to the node with neither.
        parent = Version()
        parent.version = "1.0"
        p = Project()
        p.name = "no-group"
        p.group = None
        p.purl = None
        parent.project = p

        mock_persistence.create_dependency(parent=parent, child=sample_library_version)
        mock_graph.query.assert_called_once()
        q = mock_graph.query.call_args.kwargs["q"]
        assert "WHERE pv.project_group IS NULL AND pv.package_url IS NULL" in q

    def test_child_no_group_no_purl_is_linked_exactly(
        self, mock_persistence, mock_graph, sample_version
    ):
        # Requirement moved (decision F1, 2026-12-31): an end is matched on its
        # whole identity, a missing group or purl only by a node without one.
        # Was: refused as ambiguous (no query).
        child = Version()
        child.version = "1.0"
        p = Project()
        p.name = "no-group"
        p.group = None
        p.purl = None
        child.project = p

        mock_persistence.create_dependency(parent=sample_version, child=child)
        mock_graph.query.assert_called_once()
        q = mock_graph.query.call_args.kwargs["q"]
        assert "WHERE cv.project_group IS NULL AND cv.package_url IS NULL" in q


# ---------------------------------------------------------------------------
# create_version_defect
# ---------------------------------------------------------------------------


class TestCreateVersionDefect:
    """Tests for Persistence.create_version_defect."""

    def test_creates_edge_with_group(
        self, mock_persistence, mock_graph, sample_version_defect
    ):
        mock_persistence.create_version_defect(sample_version_defect)
        mock_graph.query.assert_called_once()
        call_kwargs = mock_graph.query.call_args
        assert "VERSION_DEFECT" in call_kwargs.kwargs["q"]

    def test_none_version_defect_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.create_version_defect(None)
        mock_graph.query.assert_not_called()

    def test_none_project_version_returns_early(self, mock_persistence, mock_graph):
        vd = VersionDefect()
        vd.project_version = None
        vd.defect = Defect()
        vd.defect.id = "CVE-1"
        mock_persistence.create_version_defect(vd)
        mock_graph.query.assert_not_called()

    def test_none_project_on_version_returns_early(self, mock_persistence, mock_graph):
        vd = VersionDefect()
        vd.project_version = Version()
        vd.project_version.project = None
        vd.defect = Defect()
        vd.defect.id = "CVE-1"
        mock_persistence.create_version_defect(vd)
        mock_graph.query.assert_not_called()

    def test_none_defect_returns_early(self, mock_persistence, mock_graph):
        vd = VersionDefect()
        vd.project_version = Version()
        vd.project_version.project = Project()
        vd.defect = None
        mock_persistence.create_version_defect(vd)
        mock_graph.query.assert_not_called()

    def test_no_group_matches_exact_purl(self, mock_persistence, mock_graph):
        # Requirement moved (decision F1, 2026-12-31): an end is matched on its
        # whole identity, a missing group or purl only by a node without one.
        # Was: found by a purl prefix ("purl_prefix", STARTS WITH).
        vd = VersionDefect()
        v = Version()
        v.version = "1.0"
        p = Project()
        p.name = "test"
        p.group = None
        p.purl = "pkg:npm/test@1.0"
        v.project = p
        vd.project_version = v
        d = Defect()
        d.id = "CVE-1"
        vd.defect = d

        mock_persistence.create_version_defect(vd)
        mock_graph.query.assert_called_once()
        call_kwargs = mock_graph.query.call_args
        assert call_kwargs.kwargs["params"]["package_url"] == "pkg:npm/test@1.0"
        assert "WHERE pv.project_group IS NULL" in call_kwargs.kwargs["q"]
        assert "STARTS WITH" not in call_kwargs.kwargs["q"]

    def test_no_group_no_purl_is_linked_exactly(self, mock_persistence, mock_graph):
        # Requirement moved (decision F1, 2026-12-31): an end is matched on its
        # whole identity, a missing group or purl only by a node without one.
        # Was: refused as ambiguous (no query).
        vd = VersionDefect()
        v = Version()
        v.version = "1.0"
        p = Project()
        p.name = "test"
        p.group = None
        p.purl = None
        v.project = p
        vd.project_version = v
        d = Defect()
        d.id = "CVE-1"
        vd.defect = d

        mock_persistence.create_version_defect(vd)
        mock_graph.query.assert_called_once()
        q = mock_graph.query.call_args.kwargs["q"]
        assert "WHERE pv.project_group IS NULL AND pv.package_url IS NULL" in q


# ---------------------------------------------------------------------------
# Labeling methods
# ---------------------------------------------------------------------------


class TestLabelProjectsWithTypeInformation:
    """Tests for Persistence.label_projects_with_type_information."""

    def test_runs_two_labeling_queries(self, mock_persistence, mock_graph):
        mock_persistence.label_projects_with_type_information()
        assert mock_graph.query.call_count == 2
        queries = [c.kwargs["q"] for c in mock_graph.query.call_args_list]
        assert any("library" in q for q in queries)
        assert any("application" in q for q in queries)


class TestLabelProjectsWithRenovateUsage:
    """Tests for Persistence.label_projects_with_renovate_usage."""

    def test_labels_each_project(self, mock_persistence, mock_graph):
        projects = [
            {"project_name": "project-a", "name": "1.0.0"},
            {"project_name": "project-b", "name": "2.0.0"},
        ]
        mock_persistence.label_projects_with_renovate_usage(projects)
        assert mock_graph.query.call_count == 2

    def test_empty_project_list(self, mock_persistence, mock_graph):
        mock_persistence.label_projects_with_renovate_usage([])
        mock_graph.query.assert_not_called()


# ---------------------------------------------------------------------------
# Query methods
# ---------------------------------------------------------------------------


class TestRetrieveAllProjectNodesWithRepoUrl:
    """Tests for Persistence.retrieve_all_project_nodes_with_repo_url."""

    def test_returns_matching_nodes(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = _make_raw_result(
            ["n"],
            [[{"name": "proj-1"}], [{"name": "proj-2"}]],
        )
        result = mock_persistence.retrieve_all_project_nodes_with_repo_url(
            "https://gitlab.example.com/repo"
        )
        assert len(result) == 2
        assert result[0]["name"] == "proj-1"

    def test_returns_empty_for_no_matches(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = MagicMock(result_set=[])
        result = mock_persistence.retrieve_all_project_nodes_with_repo_url("no-match")
        assert result == []


class TestGetVersionsByPurl:
    """Tests for Persistence.get_versions_by_purl."""

    def test_returns_structured_rows(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = _make_raw_result(
            ["name", "project_name", "project_group"],
            [
                ["1.0.0", "my-lib", "com.example"],
                ["2.0.0", "my-lib", "com.example"],
            ],
        )
        result = mock_persistence.get_versions_by_purl(
            "pkg:maven/com.example/my-lib@1.0.0"
        )
        assert len(result) == 2
        assert result[0] == {
            "name": "1.0.0",
            "project_name": "my-lib",
            "project_group": "com.example",
        }
        assert result[1] == {
            "name": "2.0.0",
            "project_name": "my-lib",
            "project_group": "com.example",
        }

        query_str = mock_graph.query.call_args.kwargs["q"]
        assert "package_url" in query_str
        assert (
            mock_graph.query.call_args.kwargs["params"]["purl"]
            == "pkg:maven/com.example/my-lib@1.0.0"
        )

    def test_returns_empty_for_no_matches(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = MagicMock(result_set=[])
        result = mock_persistence.get_versions_by_purl("pkg:npm/-/nonexistent@0.0.0")
        assert result == []

    def test_handles_none_fields(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = _make_raw_result(
            ["name", "project_name", "project_group"],
            [["1.0.0", "my-lib", None]],
        )
        result = mock_persistence.get_versions_by_purl("pkg:npm/-/my-lib@1.0.0")
        assert result[0]["project_group"] is None


# ---------------------------------------------------------------------------
# update_defect_enrichment
# ---------------------------------------------------------------------------


class TestUpdateDefectEnrichment:
    """Tests for Persistence.update_defect_enrichment."""

    def test_updates_enrichment(self, mock_persistence, mock_graph):
        mock_persistence.update_defect_enrichment(
            defect_id="CVE-2024-1",
            source="osv",
            aliases=["GHSA-xxx"],
            timestamp="2024-06-01T00:00:00Z",
        )
        mock_graph.query.assert_called_once()
        params = mock_graph.query.call_args.kwargs["params"]
        assert params["defect_id"] == "CVE-2024-1"
        assert params["enrichment_source"] == "osv"
        assert params["aliases"] == ["GHSA-xxx"]

    def test_empty_id_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.update_defect_enrichment(defect_id="", source="osv")
        mock_graph.query.assert_not_called()

    def test_without_aliases(self, mock_persistence, mock_graph):
        mock_persistence.update_defect_enrichment(defect_id="CVE-2024-1", source="osv")
        mock_graph.query.assert_called_once()
        params = mock_graph.query.call_args.kwargs["params"]
        assert "aliases" not in params


# ---------------------------------------------------------------------------
# get_packages_needing_enrichment
# ---------------------------------------------------------------------------


class TestGetPackagesNeedingEnrichment:
    """Tests for Persistence.get_packages_needing_enrichment."""

    def test_returns_purls(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = _make_raw_result(
            ["purl"],
            [["pkg:maven/a/b@1.0"], ["pkg:npm/c/d@2.0"]],
        )
        result = mock_persistence.get_packages_needing_enrichment()
        assert result == ["pkg:maven/a/b@1.0", "pkg:npm/c/d@2.0"]

    def test_empty_graph(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = MagicMock(result_set=[])
        result = mock_persistence.get_packages_needing_enrichment()
        assert result == []


# ---------------------------------------------------------------------------
# create_policy_annotation
# ---------------------------------------------------------------------------


class TestCreatePolicyAnnotation:
    """Tests for Persistence.create_policy_annotation."""

    def test_creates_annotation(self, mock_persistence, mock_graph):
        mock_persistence.create_policy_annotation(
            annotation_id="uuid-1",
            policy_type="bad",
            justification="CVE",
            created_by="admin",
            created_at="2024-06-01",
        )
        mock_graph.query.assert_called_once()
        params = mock_graph.query.call_args.kwargs["params"]
        assert params["annotation_id"] == "uuid-1"
        assert params["policy_type"] == "bad"

    def test_empty_id_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.create_policy_annotation(
            annotation_id="",
            policy_type="bad",
            justification="x",
            created_by="admin",
            created_at="2024-06-01",
        )
        mock_graph.query.assert_not_called()

    def test_invalid_type_raises(self, mock_persistence):
        with pytest.raises(ValueError):
            mock_persistence.create_policy_annotation(
                annotation_id="uuid-1",
                policy_type="invalid",
                justification="x",
                created_by="admin",
                created_at="2024-06-01",
            )

    def test_with_expires_at(self, mock_persistence, mock_graph):
        mock_persistence.create_policy_annotation(
            annotation_id="uuid-1",
            policy_type="hold",
            justification="Under review",
            created_by="admin",
            created_at="2024-06-01",
            expires_at="2025-01-01",
        )
        mock_graph.query.assert_called_once()
        params = mock_graph.query.call_args.kwargs["params"]
        assert params["expires_at"] == "2025-01-01"


# ---------------------------------------------------------------------------
# link_policy_to_version
# ---------------------------------------------------------------------------


class TestLinkPolicyToVersion:
    """Tests for Persistence.link_policy_to_version."""

    def test_creates_edge(self, mock_persistence, mock_graph):
        mock_persistence.link_policy_to_version(
            purl="pkg:maven/a/b@1.0", annotation_id="uuid-1"
        )
        mock_graph.query.assert_called_once()
        q = mock_graph.query.call_args.kwargs["q"]
        assert "HAS_POLICY" in q

    def test_empty_purl_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.link_policy_to_version(purl="", annotation_id="uuid-1")
        mock_graph.query.assert_not_called()

    def test_empty_annotation_id_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.link_policy_to_version(purl="pkg:a/b@1", annotation_id="")
        mock_graph.query.assert_not_called()


# ---------------------------------------------------------------------------
# create_point_of_contact
# ---------------------------------------------------------------------------


class TestCreatePointOfContact:
    """Tests for Persistence.create_point_of_contact."""

    def test_creates_contact(self, mock_persistence, mock_graph):
        mock_persistence.create_point_of_contact(
            email="team@example.com",
            team="security",
            slack_channel="#patches",
        )
        mock_graph.query.assert_called_once()
        params = mock_graph.query.call_args.kwargs["params"]
        assert params["email"] == "team@example.com"
        assert params["team"] == "security"
        assert params["slack_channel"] == "#patches"

    def test_empty_email_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.create_point_of_contact(email="")
        mock_graph.query.assert_not_called()

    def test_email_only(self, mock_persistence, mock_graph):
        mock_persistence.create_point_of_contact(email="owner@example.com")
        mock_graph.query.assert_called_once()
        params = mock_graph.query.call_args.kwargs["params"]
        assert params["email"] == "owner@example.com"


# ---------------------------------------------------------------------------
# link_contact_to_version
# ---------------------------------------------------------------------------


class TestLinkContactToVersion:
    """Tests for Persistence.link_contact_to_version."""

    def test_creates_edge(self, mock_persistence, mock_graph):
        mock_persistence.link_contact_to_version(
            email="team@example.com",
            purl="pkg:maven/com.example/lib@1.0",
        )
        mock_graph.query.assert_called_once()
        q = mock_graph.query.call_args.kwargs["q"]
        assert "CONTACT_FOR" in q
        params = mock_graph.query.call_args.kwargs["params"]
        assert params["email"] == "team@example.com"
        assert params["purl"] == "pkg:maven/com.example/lib@1.0"

    def test_empty_email_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.link_contact_to_version(email="", purl="pkg:a@1")
        mock_graph.query.assert_not_called()

    def test_empty_purl_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.link_contact_to_version(email="a@b.com", purl="")
        mock_graph.query.assert_not_called()


# ---------------------------------------------------------------------------
# create_vex_statement
# ---------------------------------------------------------------------------


class TestCreateVexStatement:
    """Tests for Persistence.create_vex_statement."""

    def test_creates_statement(self, mock_persistence, mock_graph):
        mock_persistence.create_vex_statement(
            statement_id="vex-uuid-1",
            status="not_affected",
            justification="Component not in use",
        )
        mock_graph.query.assert_called_once()
        params = mock_graph.query.call_args.kwargs["params"]
        assert params["statement_id"] == "vex-uuid-1"
        assert params["status"] == "not_affected"

    def test_empty_statement_id_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.create_vex_statement(
            statement_id="",
            status="not_affected",
        )
        mock_graph.query.assert_not_called()

    def test_invalid_status_raises(self, mock_persistence):
        with pytest.raises(ValueError, match="Invalid VEX status"):
            mock_persistence.create_vex_statement(
                statement_id="vex-1",
                status="invalid_status",
            )


# ---------------------------------------------------------------------------
# link_vex_to_version
# ---------------------------------------------------------------------------


class TestLinkVexToVersion:
    """Tests for Persistence.link_vex_to_version."""

    def test_creates_edge(self, mock_persistence, mock_graph):
        mock_persistence.link_vex_to_version(
            statement_id="vex-uuid-1",
            purl="pkg:maven/com.example/lib@1.0",
        )
        mock_graph.query.assert_called_once()
        q = mock_graph.query.call_args.kwargs["q"]
        assert "HAS_VEX" in q

    def test_empty_statement_id_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.link_vex_to_version(
            statement_id="",
            purl="pkg:a@1",
        )
        mock_graph.query.assert_not_called()

    def test_empty_purl_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.link_vex_to_version(
            statement_id="vex-1",
            purl="",
        )
        mock_graph.query.assert_not_called()


# ---------------------------------------------------------------------------
# link_vex_to_defect
# ---------------------------------------------------------------------------


class TestLinkVexToDefect:
    """Tests for Persistence.link_vex_to_defect."""

    def test_creates_edge(self, mock_persistence, mock_graph):
        mock_persistence.link_vex_to_defect(
            statement_id="vex-uuid-1",
            defect_id="CVE-2024-12345",
        )
        mock_graph.query.assert_called_once()
        q = mock_graph.query.call_args.kwargs["q"]
        assert "REFERS_TO" in q
        params = mock_graph.query.call_args.kwargs["params"]
        assert params["statement_id"] == "vex-uuid-1"
        assert params["defect_id"] == "CVE-2024-12345"

    def test_empty_statement_id_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.link_vex_to_defect(
            statement_id="",
            defect_id="CVE-1",
        )
        mock_graph.query.assert_not_called()

    def test_empty_defect_id_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.link_vex_to_defect(
            statement_id="vex-1",
            defect_id="",
        )
        mock_graph.query.assert_not_called()


# ---------------------------------------------------------------------------
# delete_policy_annotation
# ---------------------------------------------------------------------------


class TestDeletePolicyAnnotation:
    """Tests for Persistence.delete_policy_annotation."""

    def test_deletes_existing(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = MagicMock(result_set=[[1]])
        result = mock_persistence.delete_policy_annotation("uuid-1")
        assert result is True

    def test_not_found(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = MagicMock(result_set=[])
        result = mock_persistence.delete_policy_annotation("nonexistent")
        assert result is False

    def test_empty_id(self, mock_persistence, mock_graph):
        result = mock_persistence.delete_policy_annotation("")
        assert result is False
        mock_graph.query.assert_not_called()


# ---------------------------------------------------------------------------
# Centrality methods
# ---------------------------------------------------------------------------


class TestCentralityScores:
    """Tests for centrality score methods."""

    def test_add_inward_centrality(self, mock_persistence, mock_graph):
        mock_persistence.add_inward_centrality_scores()
        mock_graph.query.assert_called_once()
        q = mock_graph.query.call_args.kwargs["q"]
        assert "inDegree" in q
        assert "Version:INTERNAL" in q

    def test_add_outward_centrality(self, mock_persistence, mock_graph):
        mock_persistence.add_outward_centrality_scores()
        mock_graph.query.assert_called_once()
        q = mock_graph.query.call_args.kwargs["q"]
        assert "outDegree" in q
        assert "Version:INTERNAL" in q

    def test_refresh_internal_degree_centrality_runs_both(
        self,
        mock_persistence,
        mock_graph,
    ) -> None:
        mock_persistence.refresh_internal_degree_centrality()
        assert mock_graph.query.call_count == 2


# ---------------------------------------------------------------------------
# Index management
# ---------------------------------------------------------------------------


# Requirement change 2026-12-30 (todo.md section 18, version-scope filtering):
# create_indexes() also indexes Version.is_latest, Version.is_latest_minor and
# GraphMeta.key, so the expected index count moved from 14 to 17.
# Requirement change 2026-12-30 (docs/design/dependency-freshness-upstream.md
# §4.1): create_indexes() also indexes Version.upstream_key, so 17 -> 18.
# Requirement change 2026-12-30 (contained fix, indexes in production):
# create_indexes() also indexes Version.package_url, the match key of most
# queries, so 18 -> 19.
EXPECTED_INDEX_COUNT = 19


class TestCreateIndexes:
    """Tests for Persistence.create_indexes."""

    def test_creates_all_indexes(self, mock_persistence, mock_graph):
        mock_persistence.create_indexes()
        assert mock_graph.query.call_count == EXPECTED_INDEX_COUNT

    def test_handles_already_exists_gracefully(self, mock_persistence, mock_graph):
        mock_graph.query.side_effect = Exception("Index already exists")
        mock_persistence.create_indexes()
        assert mock_graph.query.call_count == EXPECTED_INDEX_COUNT

    def test_handles_equivalent_index_gracefully(self, mock_persistence, mock_graph):
        mock_graph.query.side_effect = Exception("An equivalent index already exists")
        mock_persistence.create_indexes()
        assert mock_graph.query.call_count == EXPECTED_INDEX_COUNT

    # Requirement change 2026-12-30 (contained fix, indexes in production):
    # create_indexes() now runs at every API and worker start, so an
    # unexpected failure is no longer a debug line that reads like "already
    # exists": it is logged at ERROR with its traceback (AGENTS.md rule 10),
    # once, and counted. Was test_logs_debug_on_unexpected_error.
    def test_logs_error_on_unexpected_error(self, mock_persistence, mock_graph, caplog):
        mock_graph.query.side_effect = Exception("Connection refused")
        import logging

        with caplog.at_level(logging.DEBUG):
            summary = mock_persistence.create_indexes()
        errors = [r for r in caplog.records if r.levelno == logging.ERROR]
        assert len(errors) == 1 and (errors[0].exc_info or errors[0].exc_text)
        assert summary == {"created": 0, "existing": 0, "failed": EXPECTED_INDEX_COUNT}

    def test_already_indexed_is_not_an_error(
        self, mock_persistence, mock_graph, caplog
    ):
        # FalkorDB v4.24.1's reply to a second CREATE INDEX.
        mock_graph.query.side_effect = Exception("Attribute 'name' is already indexed")
        import logging

        with caplog.at_level(logging.DEBUG):
            summary = mock_persistence.create_indexes()
        assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
        assert summary == {"created": 0, "existing": EXPECTED_INDEX_COUNT, "failed": 0}

    def test_indexes_version_package_url(self, mock_persistence, mock_graph):
        summary = mock_persistence.create_indexes()
        queries = [c.kwargs["q"] for c in mock_graph.query.call_args_list]
        assert "CREATE INDEX FOR (n:Version) ON (n.package_url)" in queries
        assert summary == {"created": EXPECTED_INDEX_COUNT, "existing": 0, "failed": 0}

    def test_mixed_success_and_failure(self, mock_persistence, mock_graph):
        mock_graph.query.side_effect = [
            None,
            Exception("Index already exists"),
            None,
            Exception("Timeout"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        ]
        mock_persistence.create_indexes()
        assert mock_graph.query.call_count == EXPECTED_INDEX_COUNT


# ---------------------------------------------------------------------------
# Trust Score persistence
# ---------------------------------------------------------------------------


class TestCreateTrustScore:
    """Tests for Persistence.create_trust_score."""

    def test_creates_trust_score(self, mock_persistence, mock_graph):
        mock_persistence.create_trust_score(
            purl="pkg:maven/com.example/lib@1.0",
            direct_score=7.5,
            confidence=0.75,
            security_practices_score=8.0,
            vulnerability_profile_score=7.0,
            maintenance_health_score=6.5,
            supply_chain_hygiene_score=8.5,
            sources_used=["scorecard", "osv", "depsdev"],
            scored_at="2026-02-28T12:00:00Z",
        )
        mock_graph.query.assert_called_once()
        q = mock_graph.query.call_args.kwargs["q"]
        assert "MERGE" in q
        assert "TrustScore" in q
        params = mock_graph.query.call_args.kwargs["params"]
        assert params["purl"] == "pkg:maven/com.example/lib@1.0"
        assert params["direct_score"] == 7.5
        assert params["confidence"] == 0.75

    def test_with_optional_raw_data(self, mock_persistence, mock_graph):
        mock_persistence.create_trust_score(
            purl="pkg:npm/foo@2.0",
            direct_score=6.0,
            confidence=1.0,
            security_practices_score=6.0,
            vulnerability_profile_score=6.0,
            maintenance_health_score=6.0,
            supply_chain_hygiene_score=6.0,
            sources_used=["scorecard", "osv", "ossindex", "depsdev"],
            scored_at="2026-02-28T12:00:00Z",
            scorecard_raw='{"score":6}',
            depsdev_raw='{"advisories":0}',
        )
        params = mock_graph.query.call_args.kwargs["params"]
        assert params["scorecard_raw"] == '{"score":6}'
        assert params["depsdev_raw"] == '{"advisories":0}'

    def test_empty_purl_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.create_trust_score(
            purl="",
            direct_score=5.0,
            confidence=0.5,
            security_practices_score=5.0,
            vulnerability_profile_score=5.0,
            maintenance_health_score=5.0,
            supply_chain_hygiene_score=5.0,
            sources_used=[],
            scored_at="2026-02-28T12:00:00Z",
        )
        mock_graph.query.assert_not_called()


class TestLinkVersionToTrustScore:
    """Tests for Persistence.link_version_to_trust_score."""

    def test_creates_edge(self, mock_persistence, mock_graph):
        mock_persistence.link_version_to_trust_score("pkg:maven/a/b@1.0")
        mock_graph.query.assert_called_once()
        q = mock_graph.query.call_args.kwargs["q"]
        assert "HAS_TRUST_SCORE" in q
        params = mock_graph.query.call_args.kwargs["params"]
        assert params["purl"] == "pkg:maven/a/b@1.0"

    def test_empty_purl_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.link_version_to_trust_score("")
        mock_graph.query.assert_not_called()


class TestUpdateTrustScorePropagation:
    """Tests for Persistence.update_trust_score_propagation."""

    def test_updates_fields(self, mock_persistence, mock_graph):
        mock_persistence.update_trust_score_propagation(
            purl="pkg:maven/a/b@1.0",
            effective_score=6.5,
            inherited_score=5.8,
            min_path_score=3.2,
            dep_count=42,
        )
        mock_graph.query.assert_called_once()
        params = mock_graph.query.call_args.kwargs["params"]
        assert params["effective_score"] == 6.5
        assert params["inherited_score"] == 5.8
        assert params["min_path_score"] == 3.2
        assert params["dep_count"] == 42

    def test_empty_purl_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.update_trust_score_propagation(
            purl="",
            effective_score=0.0,
            inherited_score=0.0,
            min_path_score=0.0,
            dep_count=0,
        )
        mock_graph.query.assert_not_called()


class TestGetAllTrustScores:
    """Tests for Persistence.get_all_trust_scores."""

    def test_returns_rows(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = _make_raw_result(
            [
                "purl",
                "direct_score",
                "effective_score",
                "inherited_score",
                "min_path_score",
                "confidence",
                "dep_count",
            ],
            [["pkg:maven/a/b@1.0", 7.5, 6.5, 5.8, 3.2, 0.75, 42]],
        )
        result = mock_persistence.get_all_trust_scores()
        assert len(result) == 1
        assert result[0]["purl"] == "pkg:maven/a/b@1.0"
        assert result[0]["direct_score"] == 7.5

    def test_empty_graph(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = MagicMock(result_set=[])
        assert mock_persistence.get_all_trust_scores() == []


class TestGetDependencyGraphForPropagation:
    """Tests for Persistence.get_dependency_graph_for_propagation."""

    def test_returns_edges(self, mock_persistence, mock_graph):
        # Requirement change 2026-12-30 (audit finding H1, threat model D4):
        # the read must not be cut at FalkorDB's result-set cap, so it now
        # returns one row per parent version with its children collected,
        # keyset-paged by id. The returned pairs are unchanged.
        mock_graph.query.return_value = _make_raw_result(
            ["id", "parent_purl", "child_purls"],
            [[1, "pkg:maven/a/b@1.0", ["pkg:maven/c/d@2.0", "pkg:npm/e@3.0"]]],
        )
        result = mock_persistence.get_dependency_graph_for_propagation()
        assert len(result) == 2
        assert result[0]["parent_purl"] == "pkg:maven/a/b@1.0"
        assert result[1]["child_purl"] == "pkg:npm/e@3.0"

    def test_empty_graph(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = MagicMock(result_set=[])
        assert mock_persistence.get_dependency_graph_for_propagation() == []


# ---------------------------------------------------------------------------
# SBOM Record persistence
# ---------------------------------------------------------------------------


class TestCreateSbomRecord:
    """Tests for Persistence.create_sbom_record."""

    def test_creates_sbom_record_with_required_fields(
        self, mock_persistence, mock_graph
    ):
        mock_persistence.create_sbom_record(
            record_id="550e8400-e29b-41d4-a716-446655440000",
            sbom_format="cyclonedx",
            ingested_at="2026-03-11T12:00:00Z",
            source="webhook",
        )
        mock_graph.query.assert_called_once()
        q = mock_graph.query.call_args.kwargs["q"]
        assert "SBOMRecord" in q
        assert "MERGE" in q
        params = mock_graph.query.call_args.kwargs["params"]
        assert params["record_id"] == "550e8400-e29b-41d4-a716-446655440000"
        assert params["format"] == "cyclonedx"
        assert params["source"] == "webhook"

    def test_creates_sbom_record_with_all_optional_fields(
        self, mock_persistence, mock_graph
    ):
        mock_persistence.create_sbom_record(
            record_id="550e8400-e29b-41d4-a716-446655440001",
            sbom_format="spdx",
            ingested_at="2026-03-11T12:00:00Z",
            source="api_upload",
            tool_name="trivy",
            tool_version="0.50.0",
            serial_number="urn:uuid:abc-123",
            document_hash="a" * 64,
        )
        mock_graph.query.assert_called_once()
        params = mock_graph.query.call_args.kwargs["params"]
        assert params["tool_name"] == "trivy"
        assert params["tool_version"] == "0.50.0"
        assert params["serial_number"] == "urn:uuid:abc-123"
        assert params["document_hash"] == "a" * 64

    def test_empty_record_id_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.create_sbom_record(
            record_id="",
            sbom_format="cyclonedx",
            ingested_at="2026-03-11T12:00:00Z",
            source="webhook",
        )
        mock_graph.query.assert_not_called()


class TestLinkVersionToSbomRecord:
    """Tests for Persistence.link_version_to_sbom_record."""

    def test_creates_produced_by_sbom_edge(self, mock_persistence, mock_graph):
        mock_persistence.link_version_to_sbom_record(
            purl="pkg:maven/com.example/lib@1.0",
            record_id="550e8400-e29b-41d4-a716-446655440000",
        )
        mock_graph.query.assert_called_once()
        q = mock_graph.query.call_args.kwargs["q"]
        assert "PRODUCED_BY_SBOM" in q
        params = mock_graph.query.call_args.kwargs["params"]
        assert params["purl"] == "pkg:maven/com.example/lib@1.0"
        assert params["record_id"] == "550e8400-e29b-41d4-a716-446655440000"

    def test_empty_purl_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.link_version_to_sbom_record(
            purl="",
            record_id="550e8400-e29b-41d4-a716-446655440000",
        )
        mock_graph.query.assert_not_called()

    def test_empty_record_id_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.link_version_to_sbom_record(
            purl="pkg:maven/a@1",
            record_id="",
        )
        mock_graph.query.assert_not_called()


class TestLinkVersionToSbomRecordByName:
    """Tests for Persistence.link_version_to_sbom_record_by_name."""

    def test_creates_edge_with_project_group(self, mock_persistence, mock_graph):
        mock_persistence.link_version_to_sbom_record_by_name(
            project_name="my-lib",
            project_group="com.example",
            version_name="1.0.0",
            record_id="550e8400-e29b-41d4-a716-446655440000",
        )
        mock_graph.query.assert_called_once()
        q = mock_graph.query.call_args.kwargs["q"]
        assert "PRODUCED_BY_SBOM" in q
        params = mock_graph.query.call_args.kwargs["params"]
        assert params["project_name"] == "my-lib"
        assert params["project_group"] == "com.example"
        assert params["version_name"] == "1.0.0"
        assert params["record_id"] == "550e8400-e29b-41d4-a716-446655440000"

    def test_creates_edge_without_project_group(self, mock_persistence, mock_graph):
        mock_persistence.link_version_to_sbom_record_by_name(
            project_name="my-lib",
            project_group=None,
            version_name="1.0.0",
            record_id="550e8400-e29b-41d4-a716-446655440000",
        )
        mock_graph.query.assert_called_once()
        q = mock_graph.query.call_args.kwargs["q"]
        assert "PRODUCED_BY_SBOM" in q

    def test_empty_record_id_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.link_version_to_sbom_record_by_name(
            project_name="my-lib",
            project_group="com.example",
            version_name="1.0.0",
            record_id="",
        )
        mock_graph.query.assert_not_called()


class TestGetSbomInventory:
    """Tests for Persistence.get_sbom_inventory."""

    def test_returns_records_with_version_count(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = _make_raw_result(
            [
                "record_id",
                "format",
                "ingested_at",
                "source",
                "tool_name",
                "tool_version",
                "serial_number",
                "document_hash",
                "version_count",
            ],
            [
                [
                    "550e8400-e29b-41d4-a716-446655440000",
                    "cyclonedx",
                    "2026-03-11T12:00:00Z",
                    "webhook",
                    None,
                    None,
                    None,
                    None,
                    5,
                ]
            ],
        )
        result = mock_persistence.get_sbom_inventory()
        assert len(result) == 1
        assert result[0]["record_id"] == "550e8400-e29b-41d4-a716-446655440000"
        assert result[0]["version_count"] == 5

    def test_empty_graph(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = MagicMock(result_set=[])
        assert mock_persistence.get_sbom_inventory() == []


class TestGetSbomCoverage:
    """Tests for Persistence.get_sbom_coverage."""

    def test_returns_coverage_stats(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = MagicMock(
            result_set=[
                {
                    "total_projects": 100,
                    "with_recent_sbom": 60,
                    "with_stale_sbom": 20,
                    "with_no_sbom": 20,
                },
            ]
        )
        result = mock_persistence.get_sbom_coverage()
        assert "total_projects" in result
        assert "with_recent_sbom" in result
        assert "with_stale_sbom" in result
        assert "with_no_sbom" in result

    def test_empty_graph_returns_zeros(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = MagicMock(
            result_set=[
                {
                    "total_projects": 0,
                    "with_recent_sbom": 0,
                    "with_stale_sbom": 0,
                    "with_no_sbom": 0,
                },
            ]
        )
        result = mock_persistence.get_sbom_coverage()
        assert result["total_projects"] == 0


class TestGetSbomRecord:
    """Tests for Persistence.get_sbom_record."""

    def test_returns_record_with_linked_purls(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = _make_raw_result(
            [
                "record_id",
                "format",
                "ingested_at",
                "source",
                "tool_name",
                "tool_version",
                "serial_number",
                "document_hash",
                "purl_list",
            ],
            [
                [
                    "550e8400-e29b-41d4-a716-446655440000",
                    "cyclonedx",
                    "2026-03-11T12:00:00Z",
                    "webhook",
                    None,
                    None,
                    None,
                    None,
                    ["pkg:maven/a/b@1.0", "pkg:maven/c/d@2.0"],
                ]
            ],
        )
        result = mock_persistence.get_sbom_record(
            "550e8400-e29b-41d4-a716-446655440000"
        )
        assert result is not None
        assert result["record_id"] == "550e8400-e29b-41d4-a716-446655440000"
        assert "purls" in result

    def test_returns_none_when_not_found(self, mock_persistence, mock_graph):
        mock_graph.query.return_value = MagicMock(result_set=[])
        result = mock_persistence.get_sbom_record("nonexistent-id")
        assert result is None

    def test_empty_record_id_returns_none(self, mock_persistence, mock_graph):
        result = mock_persistence.get_sbom_record("")
        assert result is None
        mock_graph.query.assert_not_called()


class TestLinkSourceRepoToTrustScore:
    """Tests for Persistence.link_source_repo_to_trust_score."""

    def test_creates_has_trust_score_edge(self, mock_persistence, mock_graph):
        mock_persistence.link_source_repo_to_trust_score(
            repo_url="https://github.com/org/repo",
            purl="pkg:maven/org/repo@1.0",
        )
        mock_graph.query.assert_called_once()
        q = mock_graph.query.call_args.kwargs["q"]
        assert "HAS_TRUST_SCORE" in q
        params = mock_graph.query.call_args.kwargs["params"]
        assert params["repo_url"] == "https://github.com/org/repo"
        assert params["purl"] == "pkg:maven/org/repo@1.0"

    def test_empty_repo_url_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.link_source_repo_to_trust_score(
            repo_url="",
            purl="pkg:maven/a@1",
        )
        mock_graph.query.assert_not_called()

    def test_empty_purl_returns_early(self, mock_persistence, mock_graph):
        mock_persistence.link_source_repo_to_trust_score(
            repo_url="https://github.com/org/repo",
            purl="",
        )
        mock_graph.query.assert_not_called()


# ---------------------------------------------------------------------------
# Helper for tests needing custom internal_prefixes
# ---------------------------------------------------------------------------


def _make_persistence(
    mock_graph: MagicMock,
    internal_prefixes: list[tuple[str, str]] | None = None,
) -> Persistence:
    """Create a Persistence with mocked DB and optional internal_prefixes."""
    with patch("sbom_graph_model.persistence.FalkorDB") as mock_fdb:
        mock_fdb_instance = MagicMock()
        mock_fdb_instance.select_graph.return_value = mock_graph
        mock_fdb.return_value = mock_fdb_instance
        return Persistence(
            host="localhost",
            port=6379,
            graph_name="test_graph",
            password="test_password",
            ssl=False,
            internal_prefixes=internal_prefixes,
        )


# ---------------------------------------------------------------------------
# parse_internal_prefixes (static method)
# ---------------------------------------------------------------------------


class TestParseInternalPrefixes:
    """Tests for Persistence.parse_internal_prefixes."""

    def test_single_group_prefix(self):
        result = Persistence.parse_internal_prefixes("group:com.acme")
        assert result == [("group", "com.acme")]

    def test_single_name_prefix(self):
        result = Persistence.parse_internal_prefixes("name:acme-")
        assert result == [("name", "acme-")]

    def test_single_purl_prefix(self):
        result = Persistence.parse_internal_prefixes("purl:pkg:maven/com.acme/")
        assert result == [("purl", "pkg:maven/com.acme/")]

    def test_multiple_mixed_prefixes(self):
        result = Persistence.parse_internal_prefixes(
            "group:com.acme,name:acme-,purl:pkg:maven/com.acme/"
        )
        assert result == [
            ("group", "com.acme"),
            ("name", "acme-"),
            ("purl", "pkg:maven/com.acme/"),
        ]

    def test_empty_string_returns_empty(self):
        assert Persistence.parse_internal_prefixes("") == []

    def test_whitespace_only_returns_empty(self):
        assert Persistence.parse_internal_prefixes("   ") == []

    def test_invalid_field_raises_value_error(self):
        with pytest.raises(ValueError, match="Invalid internal prefix field"):
            Persistence.parse_internal_prefixes("invalid:something")

    def test_token_without_colon_raises_value_error(self):
        with pytest.raises(ValueError, match="Malformed INTERNAL_PREFIXES token"):
            Persistence.parse_internal_prefixes("badformat")

    def test_whitespace_around_tokens_trimmed(self):
        result = Persistence.parse_internal_prefixes(
            "  group:com.acme  ,  name:acme-  "
        )
        assert result == [("group", "com.acme"), ("name", "acme-")]

    def test_empty_tokens_from_trailing_comma_skipped(self):
        result = Persistence.parse_internal_prefixes("group:com.acme,")
        assert result == [("group", "com.acme")]

    def test_empty_tokens_from_double_comma_skipped(self):
        result = Persistence.parse_internal_prefixes("group:com.acme,,name:acme-")
        assert result == [("group", "com.acme"), ("name", "acme-")]

    @pytest.mark.parametrize("field", sorted(INTERNAL_PREFIX_FIELDS))
    def test_all_valid_fields_accepted(self, field: str):
        result = Persistence.parse_internal_prefixes(f"{field}:test-prefix")
        assert result == [(field, "test-prefix")]


class TestMergeInternalPrefixRules:
    """Tests for merge/format helpers used by overlays and APIs."""

    def test_merge_preserves_order_and_deduplicates(self) -> None:
        merged = Persistence.merge_internal_prefix_rule_lists(
            [("group", "a"), ("name", "x")],
            [("group", "b"), ("group", "a")],
        )
        assert merged == [("group", "a"), ("name", "x"), ("group", "b")]

    def test_format_csv_roundtrips_through_parse(self) -> None:
        rules = [("group", "c.d"), ("name", "p-")]
        csv = Persistence.format_internal_prefixes_csv(rules)
        assert Persistence.parse_internal_prefixes(csv) == rules


class TestValidateSecondaryInternalLabel:
    """Graph label fragment used in ``SET v:LABEL`` batches."""

    def test_accepts_typical_internal_marker(self) -> None:
        assert Persistence._validate_secondary_label_fragment("INTERNAL") == "INTERNAL"

    def test_rejects_injection(self) -> None:
        with pytest.raises(ValueError):
            Persistence._validate_secondary_label_fragment("INTERNAL; DROP n")

    def test_rejects_structural_labels(self) -> None:
        with pytest.raises(ValueError):
            Persistence._validate_secondary_label_fragment("Version")


class TestReloadInternalPrefixesOverlay:
    """Merging Helm/env rules with Falkor-stored overlay CSV."""

    def test_merges_env_then_overlay_without_duplicates(self, monkeypatch) -> None:
        stub = Persistence.__new__(Persistence)

        monkeypatch.setattr(
            stub,
            "get_internal_prefixes_overlay_raw",
            lambda: "group:fromdb,name:shared",
        )

        stub.reload_internal_prefixes_from_env_and_overlay(
            "group:fromenv,name:shared",
        )

        assert stub.internal_prefixes == [
            ("group", "fromenv"),
            ("name", "shared"),
            ("group", "fromdb"),
        ]


# ---------------------------------------------------------------------------
# is_internal
# ---------------------------------------------------------------------------


class TestIsInternal:
    """Tests for Persistence.is_internal."""

    def test_matches_group_prefix(self, mock_graph):
        p = _make_persistence(mock_graph, internal_prefixes=[("group", "com.example")])
        project = Project()
        project.group = "com.example.service"
        project.name = "my-service"
        assert p.is_internal(project) is True

    def test_exact_group_match(self, mock_graph):
        p = _make_persistence(mock_graph, internal_prefixes=[("group", "com.example")])
        project = Project()
        project.group = "com.example"
        project.name = "my-service"
        assert p.is_internal(project) is True

    def test_matches_name_prefix(self, mock_graph):
        p = _make_persistence(mock_graph, internal_prefixes=[("name", "acme-")])
        project = Project()
        project.name = "acme-service"
        project.group = "org.other"
        assert p.is_internal(project) is True

    def test_matches_purl_prefix(self, mock_graph):
        p = _make_persistence(
            mock_graph,
            internal_prefixes=[("purl", "pkg:maven/com.acme/")],
        )
        project = Project()
        project.purl = "pkg:maven/com.acme/core@1.0.0"
        project.name = "core"
        project.group = "com.acme"
        assert p.is_internal(project) is True

    def test_no_match_returns_false(self, mock_graph):
        p = _make_persistence(mock_graph, internal_prefixes=[("group", "com.acme")])
        project = Project()
        project.group = "org.other"
        project.name = "other-lib"
        assert p.is_internal(project) is False

    def test_empty_prefixes_returns_false(self, mock_graph):
        p = _make_persistence(mock_graph, internal_prefixes=[])
        project = Project()
        project.group = "com.example"
        project.name = "any-project"
        assert p.is_internal(project) is False

    def test_none_group_handled_gracefully(self, mock_graph):
        p = _make_persistence(mock_graph, internal_prefixes=[("group", "com.acme")])
        project = Project()
        project.group = None
        project.name = "test"
        assert p.is_internal(project) is False

    def test_none_name_handled_gracefully(self, mock_graph):
        p = _make_persistence(mock_graph, internal_prefixes=[("name", "acme-")])
        project = Project()
        project.name = None
        project.group = "com.example"
        assert p.is_internal(project) is False

    def test_none_purl_handled_gracefully(self, mock_graph):
        p = _make_persistence(mock_graph, internal_prefixes=[("purl", "pkg:maven/")])
        project = Project()
        project.purl = None
        project.name = "test"
        project.group = "com.test"
        assert p.is_internal(project) is False

    def test_first_matching_prefix_wins(self, mock_graph):
        p = _make_persistence(
            mock_graph,
            internal_prefixes=[("group", "org.nomatch"), ("name", "acme-")],
        )
        project = Project()
        project.group = "com.other"
        project.name = "acme-lib"
        assert p.is_internal(project) is True


# ---------------------------------------------------------------------------
# Persistence __init__ with internal_prefixes
# ---------------------------------------------------------------------------


class TestPersistenceInitInternalPrefixes:
    """Tests for internal_prefixes in Persistence initialization."""

    def test_valid_prefixes_stored(self, mock_graph):
        prefixes = [("group", "com.acme"), ("name", "acme-")]
        p = _make_persistence(mock_graph, internal_prefixes=prefixes)
        assert p.internal_prefixes == prefixes

    def test_defaults_to_empty_list(self, mock_graph):
        p = _make_persistence(mock_graph)
        assert p.internal_prefixes == []

    def test_invalid_field_raises_value_error(self, mock_graph):
        with pytest.raises(ValueError, match="Invalid internal prefix field"):
            _make_persistence(mock_graph, internal_prefixes=[("invalid_field", "test")])


# ---------------------------------------------------------------------------
# create_project_version with INTERNAL label
# ---------------------------------------------------------------------------


# Requirement change 2026-12-30 (lead L8, one Version node per identity): the
# internal label is no longer part of the MERGE pattern (":INTERNAL" in the
# query); it is SET on the merged node afterwards, as the configured label,
# backtick-quoted (lead L7). These tests now look for that SET clause.
_INTERNAL_SET = "SET n:`INTERNAL`"


class TestCreateProjectVersionInternalLabel:
    """Tests for INTERNAL label in create_project_version."""

    def test_internal_label_when_prefixes_match(self, mock_graph, sample_version):
        p = _make_persistence(
            mock_graph,
            internal_prefixes=[("group", "com.example")],
        )
        p.create_project_version(sample_version)
        first_query = str(mock_graph.query.call_args_list[0])
        assert _INTERNAL_SET in first_query

    def test_no_internal_label_when_prefixes_dont_match(
        self, mock_graph, sample_version
    ):
        p = _make_persistence(
            mock_graph,
            internal_prefixes=[("group", "org.nomatch")],
        )
        p.create_project_version(sample_version)
        first_query = str(mock_graph.query.call_args_list[0])
        assert _INTERNAL_SET not in first_query

    def test_no_internal_label_when_no_prefixes(self, mock_graph, sample_version):
        p = _make_persistence(mock_graph, internal_prefixes=[])
        p.create_project_version(sample_version)
        first_query = str(mock_graph.query.call_args_list[0])
        assert _INTERNAL_SET not in first_query

    def test_internal_label_via_name_prefix(self, mock_graph, sample_version):
        p = _make_persistence(
            mock_graph,
            internal_prefixes=[("name", "test-")],
        )
        p.create_project_version(sample_version)
        first_query = str(mock_graph.query.call_args_list[0])
        assert _INTERNAL_SET in first_query

    def test_internal_label_via_purl_prefix(self, mock_graph, sample_version):
        p = _make_persistence(
            mock_graph,
            internal_prefixes=[("purl", "pkg:maven/com.example/")],
        )
        p.create_project_version(sample_version)
        first_query = str(mock_graph.query.call_args_list[0])
        assert _INTERNAL_SET in first_query


class TestCreateProjectVersionIdentity:
    """Lead L8: the MERGE is on identity properties; labels follow it.

    Behaviour on a real FalkorDB is in ``tests/test_ingest_identity_falkordb.py``.
    """

    def _merge_query(self, mock_graph):
        return mock_graph.query.call_args_list[0].kwargs["q"]

    def test_merge_pattern_has_no_type_or_internal_label(
        self, mock_graph, sample_version
    ):
        p = _make_persistence(mock_graph, internal_prefixes=[("group", "com.example")])
        p.create_project_version(sample_version)
        # Requirement moved (decision F1, 2026-12-31): the identity write is a
        # guarded lookup and a conditional CREATE, not a MERGE, so the
        # identity part is everything before the first SET (was: before
        # "ON MATCH"). The requirement itself, no label in it, is unchanged.
        merge = self._merge_query(mock_graph).split("SET")[0]
        assert "n:Version {" in merge
        assert "Application" not in merge and "INTERNAL" not in merge

    def test_configured_internal_label_is_set(
        self, mock_graph, sample_version, monkeypatch
    ):
        monkeypatch.setenv("FALKORDB_INTERNAL_LABEL", "ACME_INTERNAL")
        p = _make_persistence(mock_graph, internal_prefixes=[("group", "com.example")])
        p.create_project_version(sample_version)
        q = self._merge_query(mock_graph)
        assert "SET n:`ACME_INTERNAL`" in q
        assert "SET n:`INTERNAL`" not in q

    def test_unsafe_configured_label_is_refused(
        self, mock_graph, sample_version, monkeypatch
    ):
        monkeypatch.setenv("FALKORDB_INTERNAL_LABEL", "X` SET n.p = 1 //")
        p = _make_persistence(mock_graph, internal_prefixes=[("group", "com.example")])
        with pytest.raises(ValueError):
            p.create_project_version(sample_version)
        mock_graph.query.assert_not_called()

    def test_application_replaces_other_type_labels(
        self, mock_persistence, mock_graph, sample_version
    ):
        mock_persistence.create_project_version(sample_version)
        q = self._merge_query(mock_graph)
        assert "n:`Library`" in q.split("SET n:`Application`")[0]
        # Requirement moved (decision F1, 2026-12-31): the query now has a
        # FOREACH for the conditional CREATE of the node; the requirement,
        # no conditional relabel for an application, is unchanged.
        assert "CASE WHEN n:`Application`" not in q
        assert mock_graph.query.call_args_list[0].kwargs["params"]["type"] == 0

    def test_library_never_demotes_application(
        self, mock_persistence, mock_graph, sample_version
    ):
        sample_version.project.type = ProjectType.Library
        mock_persistence.create_project_version(sample_version)
        q = self._merge_query(mock_graph)
        assert "CASE WHEN n:`Application` THEN [] ELSE [1] END" in q
        assert "SET n:`Library`, n.type = $type" in q
        # Requirement moved (decision F1, 2026-12-31): split at the relabel
        # FOREACH, not the first FOREACH, which now creates the node.
        assert "n.type = $type" not in q.split("FOREACH (_ IN CASE WHEN n:")[0]

    def test_type_label_clause_rejects_unknown_type(self):
        with pytest.raises(ValueError):
            Persistence._type_label_clause("Bogus", set_type_property=False)

    def test_type_label_clause_without_type_property(self):
        clause = Persistence._type_label_clause("Library", set_type_property=False)
        assert "$type" not in clause


class TestCreateLicenseKeepsClassification:
    """Lead L4: ingest (``unknown``) never downgrades a classified licence."""

    def _query(self, mock_graph):
        call = mock_graph.query.call_args
        return call.kwargs["q"], call.kwargs["params"]

    def test_unknown_is_set_on_create_only(self, mock_persistence, mock_graph):
        mock_persistence.create_license(spdx_id="MIT")
        q, params = self._query(mock_graph)
        on_create, on_match = q.split("ON MATCH SET")
        assert "n.risk_category = $risk_category" in on_create
        assert "risk_category" not in on_match
        assert params["risk_category"] == "unknown"

    def test_classification_is_set_on_match(self, mock_persistence, mock_graph):
        mock_persistence.create_license(spdx_id="MIT", risk_category="permissive")
        q, _ = self._query(mock_graph)
        assert "n.risk_category = $risk_category" in q.split("ON MATCH SET")[1]

    def test_unrecognised_category_counts_as_unknown(
        self, mock_persistence, mock_graph
    ):
        mock_persistence.create_license(spdx_id="MIT", risk_category="evil")
        q, params = self._query(mock_graph)
        assert "risk_category" not in q.split("ON MATCH SET")[1]
        assert params["risk_category"] == "unknown"

    def test_url_is_set_when_given(self, mock_persistence, mock_graph):
        mock_persistence.create_license(spdx_id="MIT", url="https://example.org/mit")
        q, params = self._query(mock_graph)
        assert q.count("n.url = $url") == 2
        assert params["url"] == "https://example.org/mit"


class TestMergeDuplicateVersionsUnit:
    """Unit checks of the duplicate merge; behaviour is in the FalkorDB tests."""

    _IDENTITY_COLUMNS: ClassVar[list[str]] = [
        "id",
        "name",
        "project_name",
        "project_group",
        "package_url",
    ]

    def test_dry_run_only_counts(self, mock_graph):
        # Requirement moved (review D3, 2026-12-30): the dry run counts after
        # normalising identity text, so it reads the identities (one page
        # here) and groups them itself instead of one count(...) query; the
        # summary adds "normalised". Was {"groups": 3, "removed": 4} from a
        # count query.
        mock_graph.query.return_value = _make_raw_result(
            self._IDENTITY_COLUMNS,
            [
                [1, "1", "a", "", "pkg:npm/a@1"],
                [2, "1", "a", None, "pkg:npm/a@1"],
                [3, "1", "a", " ", "pkg:npm/a@1"],
                [4, "2", "b", "g", None],
                [5, "2", "b", "g ", None],
                [6, "3", "c", None, None],
            ],
        )
        p = _make_persistence(mock_graph)
        assert p.merge_duplicate_versions(dry_run=True) == {
            "groups": 2,
            "removed": 3,
            "normalised": 3,
            # Requirement moved (review M2, 2026-12-31): "invalid" is counted too.
            "invalid": 0,
        }
        assert mock_graph.query.call_count == 1
        assert "SET" not in mock_graph.query.call_args.kwargs["q"]

    def test_identities_are_read_in_pages(self, mock_graph):
        page = [[i, "1", f"p{i}", None, None] for i in range(PAGE_ROWS)]
        mock_graph.query.side_effect = [
            _make_raw_result(self._IDENTITY_COLUMNS, page),
            _make_raw_result(self._IDENTITY_COLUMNS, [[PAGE_ROWS, "1", "x", "", None]]),
        ]
        p = _make_persistence(mock_graph)
        summary = p.merge_duplicate_versions(dry_run=True)
        assert summary == {
            "groups": 0,
            "removed": 0,
            "normalised": 1,
            "invalid": 0,
        }  # Requirement moved (review M2): "invalid" added.
        second = mock_graph.query.call_args_list[1].kwargs["params"]
        assert second["after"] == PAGE_ROWS - 1

    def test_unsafe_label_from_graph_is_refused(self, mock_graph):
        # Requirement moved (review D3, 2026-12-30): the groups come from the
        # identity read (one page here), not a collect(id) query.
        mock_graph.query.side_effect = [
            _make_raw_result(
                self._IDENTITY_COLUMNS,
                [[1, "1", "a", "g", None], [2, "1", "a", "g", None]],
            ),
            _make_raw_result(
                ["id", "labels", "props"],
                [
                    [1, ["Version", "Library"], {}],
                    [2, ["Version", "Bad` DETACH DELETE k //"], {}],
                ],
            ),
        ]
        p = _make_persistence(mock_graph)
        with pytest.raises(ValueError, match="unsafe graph label"):
            p.merge_duplicate_versions()
        assert mock_graph.query.call_count == 2  # nothing written

    def test_group_of_one_is_skipped(self, mock_graph):
        p = _make_persistence(mock_graph)
        assert p._merge_version_group([5, 5]) == 0
        mock_graph.query.assert_not_called()


class TestSocketTimeouts:
    """Optional socket timeouts reach the FalkorDB client; absent by default."""

    def _kwargs(self, **extra):
        with patch("sbom_graph_model.persistence.FalkorDB") as mock_fdb:
            Persistence(
                host="localhost", port=6379, graph_name="g", password="", **extra
            )
        return mock_fdb.call_args.kwargs

    def test_absent_by_default(self):
        kwargs = self._kwargs()
        assert "socket_timeout" not in kwargs
        assert "socket_connect_timeout" not in kwargs

    def test_passed_through(self):
        kwargs = self._kwargs(socket_timeout=7.5, socket_connect_timeout=2.0)
        assert kwargs["socket_timeout"] == 7.5
        assert kwargs["socket_connect_timeout"] == 2.0


class TestIdentityMatchUnit:
    """Decision F1 (2026-12-31): the exact Version identity match.

    Behaviour on a real FalkorDB is in ``tests/test_identity_missing_falkordb.py``.
    """

    def test_missing_fields_become_is_null_guards(self):
        identity = {
            "name": "1.3.0",
            "project_name": "left-pad",
            "project_group": None,
            "package_url": None,
        }
        props, where, params = Persistence._identity_match("v", identity, "x_")
        assert props == "name: $x_name, project_name: $x_project_name"
        assert where == "WHERE v.project_group IS NULL AND v.package_url IS NULL"
        assert params == {"x_name": "1.3.0", "x_project_name": "left-pad"}

    def test_all_present_has_no_guard(self):
        identity = {
            "name": "1",
            "project_name": "a",
            "project_group": "g",
            "package_url": "pkg:npm/a@1",
        }
        props, where, params = Persistence._identity_match(
            "v", identity, param_names={"name": "version_name"}
        )
        assert where == ""
        assert "name: $version_name" in props
        assert set(params) == {
            "version_name",
            "project_name",
            "project_group",
            "package_url",
        }

    def test_values_are_never_query_text(self):
        evil = "x'}) DETACH DELETE v //"
        identity = {
            "name": evil,
            "project_name": evil,
            "project_group": evil,
            "package_url": evil,
        }
        props, where, params = Persistence._identity_match("v", identity)
        assert evil not in props and evil not in where
        assert set(params.values()) == {evil}

    def test_missing_project_name_is_refused(self):
        with pytest.raises(ValueError, match="project name"):
            Persistence._identity_match(
                "v",
                {
                    "name": "1",
                    "project_name": None,
                    "project_group": None,
                    "package_url": None,
                },
            )


class TestMergeDuplicateKeyedNodesUnit:
    """Decision F2 (2026-12-31): unit checks of the keyed-node repair.

    Behaviour on a real FalkorDB is in ``tests/test_keyed_identity_falkordb.py``.
    """

    def test_dry_run_reads_every_label_and_writes_nothing(self, mock_graph):
        rows = {
            "Defect": [[1, "CVE-1"], [2, " CVE-1"], [3, " "], [4, 7], [8, ["x"]]],
            "License": [[5, " MIT\t"], [6, "MIT"]],
        }

        def answer(q, params=None, timeout=None):
            for label, data in rows.items():
                if f"(n:`{label}`)" in q:
                    return _make_raw_result(["id", "key"], data)
            return _make_raw_result(["id", "key"], [])

        mock_graph.query.side_effect = answer
        p = _make_persistence(mock_graph)
        summary = p.merge_duplicate_keyed_nodes(dry_run=True)
        assert set(summary) == {f"{lb}.{pr}" for lb, pr in p.KEYED_NODE_KEYS}
        # Requirement moved (review M2, 2026-12-31): a number key (7) becomes
        # its text, so it is normalised (was: kept as it is, normalised 1);
        # a list key is counted as "invalid" and skipped.
        assert summary["Defect.id"] == {
            "groups": 1,
            "removed": 1,
            "normalised": 2,
            "blank": 1,
            "invalid": 1,
        }
        assert summary["License.spdx_id"]["groups"] == 1
        assert summary["TrustScore.purl"] == {
            "groups": 0,
            "removed": 0,
            "normalised": 0,
            "blank": 0,
            # Requirement moved (review M2, 2026-12-31): "invalid" is counted too.
            "invalid": 0,
        }
        queries = [c.kwargs["q"] for c in mock_graph.query.call_args_list]
        assert all("SET" not in q and "DELETE" not in q for q in queries)

    def test_blank_warning_does_not_log_the_key(self, mock_graph, caplog):
        email = " \t "
        mock_graph.query.side_effect = lambda q, params=None, timeout=None: (
            _make_raw_result(["id", "key"], [[1, email]])
            if "PointOfContact" in q
            else _make_raw_result(["id", "key"], [])
        )
        p = _make_persistence(mock_graph)
        with caplog.at_level("WARNING"):
            p.merge_duplicate_keyed_nodes(dry_run=True)
        assert "1 PointOfContact nodes have a blank email" in caplog.text

    def test_vanished_kept_node_is_skipped(self, mock_graph):
        mock_graph.query.return_value = _make_raw_result(
            ["id", "labels", "props"], [[9, ["Defect"], {"id": "x"}]]
        )
        p = _make_persistence(mock_graph)
        assert p._merge_keyed_group("Defect", [1, 9]) == 0
        assert mock_graph.query.call_count == 1  # the read only


class TestContactEmailNotLogged:
    """Review L5 (2026-12-31, AGENTS.md rule 10): an email address is
    personal data with no purpose in these logs, at any level."""

    EMAIL = "jane.doe-4b2c@example.org"

    def test_create_point_of_contact(self, mock_persistence, caplog):
        with caplog.at_level("DEBUG"):
            mock_persistence.create_point_of_contact(self.EMAIL, team="t")
        assert self.EMAIL not in caplog.text
        assert "PointOfContact" in caplog.text

    def test_link_contact_to_version(self, mock_persistence, caplog):
        with caplog.at_level("DEBUG"):
            mock_persistence.link_contact_to_version(self.EMAIL, "pkg:npm/a@1")
            mock_persistence.link_contact_to_version(self.EMAIL, " ")
        assert self.EMAIL not in caplog.text
        assert "CONTACT_FOR" in caplog.text
