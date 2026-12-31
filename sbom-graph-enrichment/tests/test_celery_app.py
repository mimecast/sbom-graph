"""Unit tests for the Celery application configuration."""

from __future__ import annotations

import logging
import os

import pytest

from sbom_graph_enrichment.celery_app import _RedactSecretsFilter


class TestRedactSecretsFilter:
    """Tests for the log redaction filter."""

    def _make_record(
        self, msg: str, args: tuple | dict | None = None
    ) -> logging.LogRecord:
        record = logging.LogRecord(
            name="celery",
            level=logging.INFO,
            pathname="",
            lineno=0,
            msg=msg,
            args=None,
            exc_info=None,
        )
        if args is not None:
            record.args = args
        return record

    def test_redacts_password_in_msg(self) -> None:
        f = _RedactSecretsFilter()
        record = self._make_record("Connected to redis://:s3cret@redis-host:6379/1")
        f.filter(record)
        assert "s3cret" not in record.msg
        assert "redis://:*****@redis-host:6379/1" in record.msg

    def test_redacts_rediss_scheme(self) -> None:
        f = _RedactSecretsFilter()
        record = self._make_record("Broker: rediss://:p@ssw0rd!@host:6380/2")
        f.filter(record)
        assert "p@ssw0rd!" not in record.msg
        assert "rediss://:*****@host:6380/2" in record.msg

    def test_no_password_unchanged(self) -> None:
        f = _RedactSecretsFilter()
        record = self._make_record("Connected to redis://redis-host:6379/1")
        f.filter(record)
        assert record.msg == "Connected to redis://redis-host:6379/1"

    def test_redacts_password_in_tuple_args(self) -> None:
        f = _RedactSecretsFilter()
        record = self._make_record("Trying %s", ("redis://:secret@host:6379",))
        f.filter(record)
        assert "secret" not in str(record.args)

    def test_redacts_password_in_dict_args(self) -> None:
        f = _RedactSecretsFilter()
        record = self._make_record(
            "%(url)s failed",
            {"url": "redis://:mypass@host:6379/0"},
        )
        f.filter(record)
        assert "mypass" not in str(record.args)

    def test_filter_always_returns_true(self) -> None:
        f = _RedactSecretsFilter()
        record = self._make_record("plain message")
        assert f.filter(record) is True


class TestRedactionInstalled:
    """Importing the Celery app masks secrets in every logger's records."""

    def test_factory_is_installed(self) -> None:
        from sbom_graph_model.log_redaction import redaction_installed

        assert redaction_installed()

    def test_token_in_any_logger_is_masked(self) -> None:
        jwt_like = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.bm90LXJlYWw"
        record = logging.getLogger("sbom_graph_enrichment.tasks").makeRecord(
            "x",
            logging.ERROR,
            __file__,
            1,
            "upstream said %s",
            (f"Bearer {jwt_like}",),
            None,
        )
        assert jwt_like not in record.getMessage()


class TestParseEnrichmentSources:
    """``ENRICHMENT_SOURCES`` must fail closed (2026-12-30).

    Requirement: empty means every certifier (documented). A value that is set
    but is not a JSON array of names used to fall back to *every* certifier,
    so a typo in a restrictive list sent purls to every third-party service.
    It now stops the process at start-up with a fixed message.
    """

    def test_empty_means_every_certifier(self) -> None:
        from sbom_graph_enrichment.celery_app import parse_enrichment_sources

        assert parse_enrichment_sources("") is None
        assert parse_enrichment_sources("   ") is None

    def test_a_list_of_names_is_kept(self) -> None:
        from sbom_graph_enrichment.celery_app import parse_enrichment_sources

        assert parse_enrichment_sources('["osv", "clearlydefined"]') == [
            "osv",
            "clearlydefined",
        ]

    def test_an_empty_list_runs_no_certifier(self) -> None:
        from sbom_graph_enrichment.celery_app import parse_enrichment_sources

        assert parse_enrichment_sources("[]") == []

    @pytest.mark.parametrize(
        "raw",
        [
            '["osv",]',
            "osv,clearlydefined",
            '"osv"',
            '{"osv": 1}',
            "[1, 2]",
            '["osv", null]',
        ],
    )
    def test_a_malformed_value_is_refused(self, raw: str) -> None:
        from sbom_graph_enrichment.celery_app import parse_enrichment_sources

        with pytest.raises(ValueError) as excinfo:
            parse_enrichment_sources(raw)
        # Fixed message: the raw value is not echoed into logs.
        assert raw not in str(excinfo.value)


class TestUpstreamLatestInterval:
    """UPSTREAM_LATEST_INTERVAL is validated like the other UPSTREAM_LATEST_*
    settings (review finding L2): before 2026-12-30 a non-integer stopped
    every worker importing the app and 0 scheduled the task with interval 0."""

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [("", 600), ("abc", 600), ("0", 600), ("-3", 600), ("1.5", 600), ("900", 900)],
    )
    def test_validated_fallback(self, raw: str, expected: int) -> None:
        from sbom_graph_enrichment.celery_app import upstream_latest_interval

        assert upstream_latest_interval({"UPSTREAM_LATEST_INTERVAL": raw}) == expected

    def test_bad_value_does_not_stop_import(self) -> None:
        import subprocess
        import sys

        env = {**os.environ, "UPSTREAM_LATEST_INTERVAL": "ten minutes"}
        out = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "from sbom_graph_enrichment.celery_app import app; "
                    "print(app.conf.beat_schedule['refresh-upstream-latest']"
                    "['schedule'])"
                ),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert out.returncode == 0, out.stderr
        assert out.stdout.strip().endswith("600")
