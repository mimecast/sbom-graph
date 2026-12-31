"""The gunicorn config must work on the pod's read-only root filesystem.

The chart runs the listener with ``readOnlyRootFilesystem: true`` and an
``emptyDir`` at ``/tmp``. gunicorn 27 opens a control socket, by default under
``$HOME/.gunicorn``, which is read-only there: it then logs
``Control server error: Permission denied`` at every start. The socket and the
worker heartbeat files therefore go under ``/tmp``, as in the API's config.
"""

from __future__ import annotations

import runpy
from pathlib import Path

CONF = Path(__file__).resolve().parent.parent / "gunicorn.conf.py"


def _settings() -> dict[str, object]:
    return runpy.run_path(str(CONF))


def test_control_socket_is_under_tmp() -> None:
    assert _settings().get("control_socket") == "/tmp/gunicorn.ctl"  # nosec B108


def test_worker_tmp_dir_is_tmp() -> None:
    assert _settings().get("worker_tmp_dir") == "/tmp"  # nosec B108
