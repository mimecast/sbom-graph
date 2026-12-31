"""Version-flag upkeep in the enrichment worker (todo.md section 18.2).

Design: docs/design/version-scope-filtering.md §3.1 and §3.2.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from sbom_graph_model import Persistence

from sbom_graph_enrichment.celery_app import app
from sbom_graph_enrichment.ingest_tasks import process_cyclonedx, process_spdx
from sbom_graph_enrichment.tasks import refresh_version_flags


def _project(name: str, group: str | None, purl: str | None) -> MagicMock:
    proj = MagicMock()
    proj.name = name
    proj.group = group
    proj.purl = purl
    return proj


def _cdx() -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.4", "components": []}


class TestIngestRefreshesFlags:
    def test_cyclonedx_refreshes_flags_after_linking(self) -> None:
        persistence = MagicMock()
        # The real static helper, so the keys are what production computes.
        persistence.project_keys_from_processed = (
            Persistence.project_keys_from_processed
        )
        projects = {
            "a": (
                _project("app", "com.example", "pkg:maven/com.example/app@2.0.0"),
                MagicMock(),
            ),
            "b": (_project("lib", None, None), MagicMock(version="1.0")),
        }
        with patch("sbom_graph_enrichment.ingest_tasks.CycloneDXProcessor") as proc_cls:
            proc_cls.return_value.process_cyclone_dx_json.return_value = (
                projects,
                {},
                {},
            )
            process_cyclonedx(persistence, "rec", _cdx(), "aid", "app", None)

        # Requirement change (2026-12-30, review finding 5): the ingested
        # version keys are passed too, so the consumer-flag refresh walks from
        # the ingested nodes only. "app" has no string version (MagicMock), so
        # only lib 1.0 is a version key.
        persistence.refresh_version_flags_safely.assert_called_once_with(
            [("", "lib"), ("com.example", "app")], [("", "lib", "1.0")]
        )
        names = [c[0] for c in persistence.method_calls]
        # Flags are computed after the SBOM record is linked (ingest time).
        # Requirement moved (review M1, 2026-12-31): every occurrence is
        # linked by its whole identity, through the _by_name method.
        assert names.index("refresh_version_flags_safely") > names.index(
            "link_version_to_sbom_record_by_name"
        )

    def test_spdx_refreshes_flags(self) -> None:
        persistence = MagicMock()
        packages = {"p": (_project("foo", None, "pkg:pypi/foo@1.0"), MagicMock())}
        with patch("sbom_graph_enrichment.ingest_tasks.SPDXProcessor") as proc_cls:
            proc_cls.return_value.process_spdx_json.return_value = (packages, {}, [])
            process_spdx(
                persistence, "rec", {"spdxVersion": "SPDX-2.3"}, "a", "foo", None
            )
        persistence.refresh_version_flags_safely.assert_called_once()

    def test_refresh_failure_does_not_fail_ingest(self) -> None:
        """refresh_version_flags_safely swallows and logs (real method)."""
        persistence = MagicMock(spec=Persistence)
        persistence.refresh_version_flags.side_effect = RuntimeError("graph down")
        # Bind the real method to the spec'd mock.
        Persistence.refresh_version_flags_safely(persistence, [("", "app")])
        persistence.refresh_version_flags.assert_called_once()


class TestBackfillTask:
    @patch("sbom_graph_enrichment.tasks.get_persistence")
    def test_runs_full_refresh(self, mock_get: MagicMock) -> None:
        mock_get.return_value.refresh_all_version_flags.return_value = {
            "projects": 3,
            "versions": 9,
        }
        result = refresh_version_flags.apply(args=[]).get()
        assert result == {"status": "ok", "projects": 3, "versions": 9}

    def test_beat_schedule_entry(self) -> None:
        entry = app.conf.beat_schedule["refresh-version-flags"]
        assert entry["task"] == "sbom_graph_enrichment.tasks.refresh_version_flags"
        assert entry["schedule"] == 86400
