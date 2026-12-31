"""The one-off ``python -m sbom_graph_model.merge_duplicate_versions`` script.

Requirement (2026-12-30, lead L8): an explicit, idempotent repair that is
never run automatically; the dry run changes nothing; a failure exits
non-zero without printing exception text; the version flags are recomputed
after a merge that removed nodes.
"""

import json
import os
import uuid
from unittest.mock import MagicMock, patch

import pytest

from sbom_graph_model import merge_duplicate_versions as script

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379")


def _run(argv, persistence, capsys):
    with patch.object(script, "_persistence_from_env", return_value=persistence):
        code = script.main(argv)
    return code, json.loads(capsys.readouterr().out.strip().splitlines()[-1])


class TestMain:
    def test_dry_run_counts_only(self, capsys):
        p = MagicMock()
        p.merge_duplicate_versions.return_value = {"groups": 2, "removed": 3}
        code, out = _run(["--dry-run"], p, capsys)
        assert code == 0
        assert out == {"groups": 2, "removed": 3, "dry_run": True}
        p.merge_duplicate_versions.assert_called_once_with(dry_run=True)
        p.refresh_all_version_flags.assert_not_called()
        p.close.assert_called_once()

    def test_merge_then_refresh_flags(self, capsys):
        p = MagicMock()
        p.merge_duplicate_versions.return_value = {"groups": 1, "removed": 1}
        p.refresh_all_version_flags.return_value = {"projects": 1}
        code, out = _run([], p, capsys)
        assert code == 0
        assert out["flags"] == {"projects": 1}
        p.merge_duplicate_versions.assert_called_once_with(dry_run=False)

    def test_nothing_removed_skips_flags(self, capsys):
        p = MagicMock()
        p.merge_duplicate_versions.return_value = {"groups": 0, "removed": 0}
        code, _ = _run([], p, capsys)
        assert code == 0
        p.refresh_all_version_flags.assert_not_called()

    def test_normalised_identities_refresh_flags(self, capsys):
        # Review D3 (2026-12-30): a stripped group changes a flag key, so the
        # flags are stale even when no node was removed.
        p = MagicMock()
        p.merge_duplicate_versions.return_value = {
            "groups": 0,
            "removed": 0,
            "normalised": 2,
        }
        p.refresh_all_version_flags.return_value = {"projects": 1}
        code, out = _run([], p, capsys)
        assert code == 0
        assert out["normalised"] == 2
        p.refresh_all_version_flags.assert_called_once()

    def test_skip_flags(self, capsys):
        p = MagicMock()
        p.merge_duplicate_versions.return_value = {"groups": 1, "removed": 1}
        _run(["--skip-flags"], p, capsys)
        p.refresh_all_version_flags.assert_not_called()

    def test_failure_exits_non_zero_without_detail(self, capsys, caplog):
        secret = "pw-" + uuid.uuid4().hex
        p = MagicMock()
        p.merge_duplicate_versions.side_effect = RuntimeError(
            f"redis://default:{secret}@falkordb:6379 refused"
        )
        code, out = _run([], p, capsys)
        assert code == 1
        assert out == {"error": "merge failed; see the log"}
        assert secret not in caplog.text  # redaction installed by main()
        p.close.assert_called_once()

    def test_keyed_entities_flag_repairs_them_too(self, capsys):
        # Decision F2 (2026-12-31): one tool, with a dry run, also repairs the
        # other keyed nodes when asked.
        p = MagicMock()
        p.merge_duplicate_versions.return_value = {"groups": 0, "removed": 0}
        keyed = {"License.spdx_id": {"groups": 1, "removed": 1}}
        p.merge_duplicate_keyed_nodes.return_value = keyed
        code, out = _run(["--keyed-entities", "--dry-run"], p, capsys)
        assert code == 0
        assert out["keyed"] == keyed
        p.merge_duplicate_keyed_nodes.assert_called_once_with(dry_run=True)
        p.refresh_all_version_flags.assert_not_called()

    def test_keyed_entities_not_repaired_without_the_flag(self, capsys):
        p = MagicMock()
        p.merge_duplicate_versions.return_value = {"groups": 0, "removed": 0}
        code, out = _run([], p, capsys)
        assert code == 0
        assert "keyed" not in out
        p.merge_duplicate_keyed_nodes.assert_not_called()

    def test_keyed_failure_exits_non_zero(self, capsys):
        p = MagicMock()
        p.merge_duplicate_versions.return_value = {"groups": 0, "removed": 0}
        p.merge_duplicate_keyed_nodes.side_effect = RuntimeError("boom")
        code, out = _run(["--keyed-entities"], p, capsys)
        assert code == 1
        assert out == {"error": "merge failed; see the log"}

    def test_env_connection(self, monkeypatch):
        monkeypatch.setenv("FALKORDB_HOST", "db.example")
        monkeypatch.setenv("FALKORDB_PORT", "6390")
        monkeypatch.setenv("FALKORDB_GRAPH_NAME", "g1")
        monkeypatch.setenv("FALKORDB_SSL", "true")
        with patch.object(script, "Persistence") as cls:
            script._persistence_from_env()
        kwargs = cls.call_args.kwargs
        assert kwargs["host"] == "db.example" and kwargs["port"] == 6390
        assert kwargs["graph_name"] == "g1" and kwargs["ssl"] is True


@pytest.mark.skipif(not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set")
def test_script_on_falkordb(monkeypatch, capsys):
    graph = f"test_merge_script_{uuid.uuid4().hex[:12]}"
    monkeypatch.setenv("FALKORDB_HOST", HOST or "")
    monkeypatch.setenv("FALKORDB_PORT", PORT)
    monkeypatch.setenv("FALKORDB_GRAPH_NAME", graph)
    monkeypatch.setenv(
        "FALKORDB_PASSWORD", os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
    )
    p = script._persistence_from_env()
    try:
        for label in ("Application", "Library"):
            p.run_query(
                f"CREATE (:Version:{label} {{name: '1', project_name: 'x', "
                "package_url: 'pkg:npm/x@1'})"
            )
        assert script.main(["--dry-run"]) == 0
        assert json.loads(capsys.readouterr().out)["removed"] == 1
        assert script.main([]) == 0
        out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
        assert out["removed"] == 1 and "flags" in out
        assert script.main([]) == 0
        assert json.loads(capsys.readouterr().out)["removed"] == 0
    finally:
        p.graph.delete()
        p.close()
