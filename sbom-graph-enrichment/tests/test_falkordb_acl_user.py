"""Per-component FalkorDB ACL user support (docs/design/e4-s2-falkordb-acl-users.md).

Covers the worker's Redis URL credentials (broker and result backend), the
log redaction of those URLs once a username is present, and the username
reaching ``Persistence``.
"""

from __future__ import annotations

import logging
import secrets
from unittest.mock import MagicMock, patch
from urllib.parse import unquote, urlsplit

from sbom_graph_enrichment.celery_app import _RedactSecretsFilter, _url_auth
from sbom_graph_enrichment.persistence_helpers import create_persistence


def _record(msg: str, args: tuple | dict | None = None) -> logging.LogRecord:
    record = logging.LogRecord("kombu", logging.ERROR, "", 0, msg, None, None)
    if args is not None:
        record.args = args
    return record


class TestUrlAuth:
    """``_url_auth`` builds the credentials part of the broker/result URLs."""

    def test_username_and_password(self) -> None:
        password = secrets.token_urlsafe(24)
        assert _url_auth("sbom-ingest", password) == f"sbom-ingest:{password}@"

    def test_no_password_means_no_credentials(self) -> None:
        # Local development against an auth-less FalkorDB: no userinfo at all.
        assert _url_auth("sbom-ingest", "") == ""

    def test_password_without_username_uses_default_user(self) -> None:
        password = secrets.token_urlsafe(24)
        assert _url_auth("", password) == f":{password}@"

    def test_special_characters_cannot_change_the_host(self) -> None:
        # A password from an operator-supplied Secret may contain URL
        # delimiters; percent-encoding keeps them inside the userinfo.
        password = "a@b/c:d#" + secrets.token_urlsafe(8)
        url = f"redis://{_url_auth('sbom-ingest', password)}falkordb:6379/1"
        parts = urlsplit(url)
        assert parts.hostname == "falkordb"
        assert parts.port == 6379
        assert unquote(parts.username or "") == "sbom-ingest"
        assert unquote(parts.password or "") == password


class TestRedactionWithUsername:
    """The URL filter masks the password and keeps the ACL username."""

    def test_user_and_password_in_msg(self) -> None:
        password = secrets.token_urlsafe(24)
        record = _record(f"Cannot connect to redis://sbom-ingest:{password}@fdb:6379/1")
        _RedactSecretsFilter().filter(record)
        assert password not in record.msg
        assert "redis://sbom-ingest:*****@fdb:6379/1" in record.msg

    def test_user_and_password_in_args(self) -> None:
        password = secrets.token_urlsafe(24)
        url = f"rediss://sbom-enrichment:{password}@fdb:6379/2"
        record = _record("backend %s", (url,))
        _RedactSecretsFilter().filter(record)
        assert password not in str(record.args)
        assert "sbom-enrichment:*****@" in str(record.args)

    def test_encoded_password_with_at_sign(self) -> None:
        password = "p@ss" + secrets.token_urlsafe(8)
        url = f"redis://{_url_auth('sbom-ingest', password)}fdb:6379/1"
        record = _record(url)
        _RedactSecretsFilter().filter(record)
        assert unquote(record.msg) == "redis://sbom-ingest:*****@fdb:6379/1"


class TestPersistenceUsername:
    """``create_persistence`` passes FALKORDB_USERNAME to ``Persistence``."""

    @patch("sbom_graph_enrichment.persistence_helpers.Persistence")
    def test_username_from_env(self, mock_cls: MagicMock, monkeypatch) -> None:  # type: ignore[no-untyped-def]
        monkeypatch.setenv("FALKORDB_USERNAME", "sbom-enrichment")
        monkeypatch.setenv("FALKORDB_PASSWORD", secrets.token_urlsafe(24))
        create_persistence()
        assert mock_cls.call_args.kwargs["username"] == "sbom-enrichment"

    @patch("sbom_graph_enrichment.persistence_helpers.Persistence")
    def test_empty_username_is_default_user(
        self, mock_cls: MagicMock, monkeypatch
    ) -> None:  # type: ignore[no-untyped-def]
        monkeypatch.setenv("FALKORDB_USERNAME", "")
        monkeypatch.setenv("FALKORDB_PASSWORD", secrets.token_urlsafe(24))
        create_persistence()
        assert mock_cls.call_args.kwargs["username"] is None


class TestBrokerUrlFromEnv:
    """BROKER_URL / RESULT_URL carry FALKORDB_USERNAME (module-level, so a fresh interpreter)."""

    def _urls(self, env: dict[str, str]) -> list[str]:
        import os
        import subprocess
        import sys

        # The package re-exports the Celery app as ``celery_app``, so the
        # module itself has to be fetched by its dotted name.
        code = (
            "import importlib; c = importlib.import_module('sbom_graph_enrichment.celery_app');"
            "print(c.BROKER_URL); print(c.RESULT_URL)"
        )
        full_env = {
            k: v for k, v in os.environ.items() if not k.startswith("FALKORDB_")
        }
        full_env.update(env)
        out = subprocess.run(
            [sys.executable, "-c", code],
            env=full_env,
            capture_output=True,
            text=True,
            check=True,
        )
        return out.stdout.split()

    def test_username_in_both_urls(self) -> None:
        password = secrets.token_urlsafe(24)
        broker, result = self._urls(
            {
                "FALKORDB_HOST": "fdb",
                "FALKORDB_USERNAME": "sbom-ingest",
                "FALKORDB_PASSWORD": password,
            }
        )
        assert broker == f"redis://sbom-ingest:{password}@fdb:6379/1"
        assert result == f"redis://sbom-ingest:{password}@fdb:6379/2"

    def test_no_username_keeps_default_user_url(self) -> None:
        password = secrets.token_urlsafe(24)
        broker, _ = self._urls({"FALKORDB_HOST": "fdb", "FALKORDB_PASSWORD": password})
        assert broker == f"redis://:{password}@fdb:6379/1"
