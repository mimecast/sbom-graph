"""``/api/v1/source/packages`` version scope against a real FalkorDB (2026-12-30).

Requirements (maintainer decision 2026-12-30, "add latest-only option to
source packages"):

* ``version_scope=all`` (the default, today's behaviour) lists every version
  built from the repository.
* ``version_scope=latest`` lists only each project's latest release, and
  ``latest_minor`` the latest of each minor line. "Latest" is per project
  (group and name), over all of its versions (version-scope design R1).
* Each row says whether it is the project's latest release.
* The read is keyset-paged, so a repository with more versions than
  FalkorDB's result-set cap is listed in full rather than failing or being cut
  (query-limits design).

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set, e.g.:

    docker run -d --rm -p 127.0.0.1:6390:6379 falkordb/falkordb-server:v4.24.1
    SBOM_GRAPH_TEST_FALKORDB_HOST=127.0.0.1 SBOM_GRAPH_TEST_FALKORDB_PORT=6390 \\
        .venv-ci/bin/python -m pytest tests/test_source_packages_integration.py
"""

from __future__ import annotations

import os
import uuid
from unittest.mock import patch

import pytest
from sbom_graph_model import Persistence

from sbom_graph_api.config import FalkorDBConfig
from sbom_graph_api.services.falkordb_service import FalkorDBService

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")

pytestmark = pytest.mark.skipif(not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set")

REPO = "https://github.com/acme/mono"
OTHER_REPO = "https://github.com/acme/other"

# (group, name, version, repo)
VERSIONS = [
    ("com.acme", "core", "1.0.0", REPO),
    ("com.acme", "core", "1.1.0", REPO),
    ("com.acme", "core", "1.1.1", REPO),
    ("com.acme", "core", "2.0.0", REPO),
    ("com.acme", "web", "3.4.0", REPO),
    ("com.acme", "web", "3.5.0", REPO),
    # Same name, another group: a separate project with its own latest.
    ("com.other", "core", "0.9.0", REPO),
    # A newer core release built from another repository: still the
    # project's latest, so core 2.0.0 above is not.
    ("com.acme", "core", "2.1.0", OTHER_REPO),
]


@pytest.fixture
def graph_name() -> str:
    return f"test_srcpkg_{uuid.uuid4().hex}"


@pytest.fixture
def persistence(graph_name: str):
    p = Persistence(host=HOST or "", port=PORT, graph_name=graph_name, password=PASSWORD, ssl=False)
    for group, name, version, repo in VERSIONS:
        p.run_query(
            "MERGE (r:SourceRepository {url: $repo})"
            " CREATE (v:Version:Library:INTERNAL {project_group: $g, project_name: $n,"
            " name: $v, package_url: $purl, sbom_format: 'CycloneDX'})-[:HAS_SOURCE]->(r)",
            {
                "repo": repo,
                "g": group,
                "n": name,
                "v": version,
                "purl": f"pkg:maven/{group}/{name}@{version}",
            },
        )
    p.create_indexes()
    p.refresh_all_version_flags()
    yield p
    p.graph.delete()


@pytest.fixture
def service(graph_name: str, persistence: Persistence) -> FalkorDBService:
    return FalkorDBService(
        FalkorDBConfig(
            host=HOST or "",
            port=PORT,
            password=PASSWORD,
            graph_name=graph_name,
            socket_timeout=10.0,
            socket_connect_timeout=5.0,
            internal_label="INTERNAL",
            ssl=False,
            ssl_ca_certs=None,
        )
    )


def _keys(rows: list[dict]) -> list[tuple[str, str, str]]:
    return [(r["project_group"], r["project_name"], r["version"]) for r in rows]


def test_default_lists_every_version(service: FalkorDBService) -> None:
    rows = service.get_packages_by_source_repo(REPO)
    assert sorted(_keys(rows)) == sorted((g, n, v) for g, n, v, r in VERSIONS if r == REPO)
    assert _keys(rows) == _keys(service.get_packages_by_source_repo(REPO, version_scope="all"))


def test_latest_lists_each_projects_latest_release(service: FalkorDBService) -> None:
    rows = service.get_packages_by_source_repo(REPO, version_scope="latest")
    # core's latest is 2.1.0, built from another repository, so no com.acme
    # core row comes from this one.
    assert sorted(_keys(rows)) == [
        ("com.acme", "web", "3.5.0"),
        ("com.other", "core", "0.9.0"),
    ]
    assert all(r["is_latest"] is True for r in rows)


def test_latest_minor_lists_the_latest_of_each_minor_line(service: FalkorDBService) -> None:
    """A minor line is ``major.minor``: 1.1.1 replaces 1.1.0, 1.0.0 stays."""
    rows = service.get_packages_by_source_repo(REPO, version_scope="latest_minor")
    assert sorted(_keys(rows)) == [
        ("com.acme", "core", "1.0.0"),
        ("com.acme", "core", "1.1.1"),
        ("com.acme", "core", "2.0.0"),
        ("com.acme", "web", "3.4.0"),
        ("com.acme", "web", "3.5.0"),
        ("com.other", "core", "0.9.0"),
    ]


def test_rows_say_which_version_is_latest(service: FalkorDBService) -> None:
    rows = {
        (r["project_group"], r["project_name"], r["version"]): r
        for r in service.get_packages_by_source_repo(REPO)
    }
    assert rows[("com.acme", "web", "3.5.0")]["is_latest"] is True
    assert rows[("com.acme", "web", "3.4.0")]["is_latest"] is False
    assert rows[("com.acme", "core", "2.0.0")]["is_latest"] is False


def test_small_pages_give_the_same_answer(service: FalkorDBService) -> None:
    """Keyset paging: pages of 2 rows return every row once, in the same order."""
    expected = service.get_packages_by_source_repo(REPO)
    with patch("sbom_graph_api.services.falkordb_service.PAGE_ROWS", 2):
        assert service.get_packages_by_source_repo(REPO) == expected


def test_unknown_scope_is_refused(service: FalkorDBService) -> None:
    with pytest.raises(ValueError):
        service.get_packages_by_source_repo(REPO, version_scope="newest")
