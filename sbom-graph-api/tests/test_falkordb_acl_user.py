"""The API authenticates to FalkorDB as its own ACL user (docs/design/e4-s2-falkordb-acl-users.md).

Covers FALKORDB_USERNAME in ``FalkorDBConfig``, its use by every API
connection (``FalkorDBService``, ``ingestion_persistence`` and the Celery
client), and that the broker password stays out of log records once a
username is in the URL.
"""

from __future__ import annotations

import logging
import secrets
from unittest.mock import MagicMock, patch

import pytest

from sbom_graph_api.config import FalkorDBConfig
from sbom_graph_api.services import celery_client
from sbom_graph_api.services.falkordb_service import FalkorDBService


def _config(username: str | None, password: str) -> FalkorDBConfig:
    return FalkorDBConfig(
        host="fdb",
        port=6379,
        password=password,
        graph_name="g",
        socket_timeout=1.0,
        socket_connect_timeout=1.0,
        internal_label="INTERNAL",
        ssl=False,
        ssl_ca_certs=None,
        username=username,
    )


class TestConfigUsername:
    def test_from_env_reads_username(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("FALKORDB_USERNAME", "sbom-api")
        assert FalkorDBConfig.from_env().username == "sbom-api"

    def test_empty_username_is_default_user(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("FALKORDB_USERNAME", "")
        assert FalkorDBConfig.from_env().username is None

    def test_unset_username_is_default_user(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("FALKORDB_USERNAME", raising=False)
        assert FalkorDBConfig.from_env().username is None


class TestServiceUsername:
    @patch("sbom_graph_api.services.falkordb_service.FalkorDB")
    def test_username_passed_to_client(self, mock_fdb: MagicMock) -> None:
        password = secrets.token_urlsafe(24)
        _ = FalkorDBService(_config("sbom-api", password)).db
        kwargs = mock_fdb.call_args.kwargs
        assert kwargs["username"] == "sbom-api"
        assert kwargs["password"] == password

    @patch("sbom_graph_api.services.falkordb_service.FalkorDB")
    def test_no_username_kwarg_without_username(self, mock_fdb: MagicMock) -> None:
        _ = FalkorDBService(_config(None, secrets.token_urlsafe(24))).db
        assert "username" not in mock_fdb.call_args.kwargs


class TestIngestionPersistenceUsername:
    @patch("sbom_graph_api.services.ingestion_persistence.Persistence")
    def test_username_passed_to_persistence(self, mock_cls: MagicMock) -> None:
        from sbom_graph_api.services.ingestion_persistence import (
            create_ingestion_persistence,
        )

        app_config = MagicMock()
        app_config.falkordb = _config("sbom-api", secrets.token_urlsafe(24))
        mock_cls.parse_internal_prefixes.return_value = []
        create_ingestion_persistence(app_config)
        assert mock_cls.call_args.kwargs["username"] == "sbom-api"


class TestCeleryClientUsername:
    @pytest.fixture(autouse=True)
    def _creds(self, monkeypatch: pytest.MonkeyPatch):
        self.password = secrets.token_urlsafe(24)
        monkeypatch.setattr(celery_client, "_REDIS_USERNAME", "sbom-api")
        monkeypatch.setattr(celery_client, "_REDIS_PASSWORD", self.password)
        monkeypatch.setattr(celery_client, "_REDIS_HOST", "fdb")
        monkeypatch.setattr(celery_client, "_REDIS_PORT", "6379")
        monkeypatch.setattr(celery_client, "_REDIS_SSL", False)

    def test_url_carries_username(self) -> None:
        assert celery_client._build_url("1") == f"redis://sbom-api:{self.password}@fdb:6379/1"

    def test_url_auth_encodes_delimiters(self) -> None:
        assert celery_client._url_auth("sbom-api", "a@b/c") == "sbom-api:a%40b%2Fc@"

    def test_filter_redacts_password_keeps_username(self) -> None:
        url = celery_client._build_url("2")
        record = logging.LogRecord("celery", logging.ERROR, "", 0, "backend %s", (url,), None)
        celery_client._RedactSecretsFilter().filter(record)
        assert self.password not in record.getMessage()
        assert "redis://sbom-api:*****@fdb:6379/2" in record.getMessage()
