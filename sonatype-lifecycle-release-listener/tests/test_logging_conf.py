"""``logging.conf`` must write each record exactly once.

Records below ERROR go to stdout; ERROR and above go to stderr. Before
2026-12-30 the stdout handler accepted INFO and above, so every error line was
written twice (once per stream), which doubled error counts in the pod's logs.
"""

from __future__ import annotations

import io
import logging
import logging.config
import sys
from pathlib import Path

import pytest

CONF = Path(__file__).resolve().parent.parent / "logging.conf"
LOGGER = "sonatype_lifecycle_release_listener.test_logging_conf"


@pytest.fixture
def streams(monkeypatch: pytest.MonkeyPatch):
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    names = ("", "sonatype_lifecycle_release_listener", "sbom_graph_model")
    saved = {
        name: (logging.getLogger(name).handlers[:], logging.getLogger(name).level)
        for name in names
    }
    logging.config.fileConfig(CONF, disable_existing_loggers=False)
    yield out, err
    for name, (handlers, level) in saved.items():
        logger = logging.getLogger(name)
        logger.handlers[:] = handlers
        logger.setLevel(level)


@pytest.mark.parametrize("logger_name", [LOGGER, "some.library"])
def test_each_level_written_once(streams, logger_name: str) -> None:
    out, err = streams
    log = logging.getLogger(logger_name)
    log.info("marker-info")
    log.warning("marker-warning")
    log.error("marker-error")
    log.critical("marker-critical")
    both = out.getvalue() + err.getvalue()
    for marker in ("marker-info", "marker-warning", "marker-error", "marker-critical"):
        assert both.count(marker) == 1, marker
    assert "marker-info" in out.getvalue()
    assert "marker-warning" in out.getvalue()
    assert "marker-error" in err.getvalue()
    assert "marker-critical" in err.getvalue()


def test_model_errors_still_reach_stderr(streams) -> None:
    out, err = streams
    logging.getLogger("sbom_graph_model.x").error("model-error")
    assert err.getvalue().count("model-error") == 1
    assert "model-error" not in out.getvalue()
