"""Tests for the development-server entry point (``python -m ... app``).

Production runs under gunicorn (see the Dockerfile); ``app.run`` is only for
local development. The Werkzeug debugger it enables with ``FLASK_DEBUG``
allows arbitrary code execution, so it must never listen on every interface.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from sonatype_lifecycle_release_listener.app import run_dev_server


class TestDevServer:
    """The development server binds to loopback unless told otherwise."""

    def test_binds_loopback_by_default(self) -> None:
        flask_app = MagicMock()
        run_dev_server(flask_app, {})
        flask_app.run.assert_called_once_with(debug=False, host="127.0.0.1", port=5000)

    def test_host_can_be_overridden_without_debug(self) -> None:
        flask_app = MagicMock()
        run_dev_server(flask_app, {"FLASK_RUN_HOST": "0.0.0.0"})  # nosec B104
        flask_app.run.assert_called_once_with(debug=False, host="0.0.0.0", port=5000)  # nosec B104

    def test_debugger_with_loopback_is_allowed(self) -> None:
        flask_app = MagicMock()
        run_dev_server(flask_app, {"FLASK_DEBUG": "true"})
        flask_app.run.assert_called_once_with(debug=True, host="127.0.0.1", port=5000)

    @pytest.mark.parametrize("host", ["0.0.0.0", "::", "10.1.2.3"])  # nosec B104
    def test_debugger_refuses_non_loopback_host(self, host: str) -> None:
        flask_app = MagicMock()
        with pytest.raises(SystemExit):
            run_dev_server(flask_app, {"FLASK_DEBUG": "true", "FLASK_RUN_HOST": host})
        flask_app.run.assert_not_called()
