"""The API creates the graph indexes once at start-up.

Requirement (2026-12-30): before this nothing in production called
``Persistence.create_indexes``, so a deployed graph had no indexes. The
API's ``create_app`` creates them after the configuration is loaded. A
failure is logged with its traceback and does not stop the API starting:
the indexes affect query speed, not correctness, ``/ready`` reports the
database state, and a restart tries again.
"""

import logging
from unittest.mock import MagicMock, patch

from sbom_graph_api import app as app_module
from sbom_graph_api.config import reset_config


def _create(mock_app_config, persistence):
    reset_config()
    with (
        patch("sbom_graph_api.config.AppConfig.from_env", return_value=mock_app_config),
        patch.object(app_module, "Persistence", return_value=persistence) as cls,
    ):
        app = app_module.create_app()
    reset_config()
    return app, cls


def test_create_app_creates_indexes_once(mock_app_config):
    persistence = MagicMock()
    persistence.create_indexes.return_value = {"created": 19, "existing": 0, "failed": 0}
    app, cls = _create(mock_app_config, persistence)
    assert app is not None
    persistence.create_indexes.assert_called_once_with()
    persistence.close.assert_called_once_with()
    kwargs = cls.call_args.kwargs
    falk = mock_app_config.falkordb
    assert kwargs["host"] == falk.host and kwargs["graph_name"] == falk.graph_name
    # Bounded, so an unreachable FalkorDB cannot hold up start-up.
    assert kwargs["socket_connect_timeout"] == falk.socket_connect_timeout
    assert kwargs["socket_timeout"] == falk.socket_timeout


def test_index_failure_is_logged_and_not_fatal(mock_app_config, caplog):
    persistence = MagicMock()
    persistence.create_indexes.side_effect = ConnectionError("refused")
    with caplog.at_level(logging.ERROR, logger="sbom_graph_api.app"):
        app, _ = _create(mock_app_config, persistence)
    assert app is not None
    records = [r for r in caplog.records if "indexes" in r.getMessage()]
    assert records and (records[0].exc_info or records[0].exc_text)
    persistence.close.assert_called_once_with()


def test_connection_setup_failure_is_not_fatal(mock_app_config, caplog):
    reset_config()
    with (
        patch("sbom_graph_api.config.AppConfig.from_env", return_value=mock_app_config),
        patch.object(app_module, "Persistence", side_effect=ValueError("bad TLS")),
        caplog.at_level(logging.ERROR, logger="sbom_graph_api.app"),
    ):
        assert app_module.create_app() is not None
    reset_config()
    assert any("indexes" in r.getMessage() for r in caplog.records)


def test_partial_failure_is_reported(mock_app_config, caplog):
    persistence = MagicMock()
    persistence.create_indexes.return_value = {"created": 10, "existing": 0, "failed": 9}
    with caplog.at_level(logging.WARNING, logger="sbom_graph_api.app"):
        _create(mock_app_config, persistence)
    assert any("9" in r.getMessage() for r in caplog.records)
