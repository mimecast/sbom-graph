"""Tests for the development-server entry point (``sbom_graph_api.app.main``).

Production runs under gunicorn (see the Dockerfile). ``main`` starts the
Flask development server, whose Werkzeug debugger (``FLASK_DEBUG=true``)
allows arbitrary code execution, so it must never listen on every interface.
"""

from __future__ import annotations

import dataclasses
from unittest.mock import MagicMock, patch

import pytest

from sbom_graph_api import app as app_module
from sbom_graph_api.config import AppConfig


def _run_main(monkeypatch: pytest.MonkeyPatch, env: dict[str, str]) -> MagicMock:
    for name in ("FLASK_DEBUG", "FLASK_HOST"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    config = AppConfig.from_env()
    config = dataclasses.replace(config, tls=dataclasses.replace(config.tls, enabled=False))
    flask_app = MagicMock()
    with (
        patch.object(app_module, "get_config", return_value=config),
        patch.object(app_module, "create_app", return_value=flask_app),
    ):
        app_module.main()
    return flask_app


class TestDevServer:
    """The development server binds to loopback unless told otherwise."""

    def test_binds_loopback_by_default(self, monkeypatch: pytest.MonkeyPatch) -> None:
        flask_app = _run_main(monkeypatch, {})
        assert flask_app.run.call_args.kwargs["host"] == "127.0.0.1"
        assert flask_app.run.call_args.kwargs["debug"] is False

    def test_host_can_be_overridden_without_debug(self, monkeypatch: pytest.MonkeyPatch) -> None:
        flask_app = _run_main(monkeypatch, {"FLASK_HOST": "0.0.0.0"})  # nosec B104
        assert flask_app.run.call_args.kwargs["host"] == "0.0.0.0"  # nosec B104

    @pytest.mark.parametrize("host", ["0.0.0.0", "::", "10.1.2.3"])  # nosec B104
    def test_debugger_refuses_non_loopback_host(
        self, monkeypatch: pytest.MonkeyPatch, host: str
    ) -> None:
        with pytest.raises(SystemExit):
            _run_main(monkeypatch, {"FLASK_DEBUG": "true", "FLASK_HOST": host})
