"""The listener's vendored ``log_redaction`` module.

The listener does not depend on ``sbom-graph-model`` (see the monorepo
``AGENTS.md``), so it carries a copy of
``sbom_graph_model/log_redaction.py``. These tests check the copy is
installed at start-up and has not drifted from the original; the full
behavioural tests live with the original in ``sbom-graph-model``.
"""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

import sonatype_lifecycle_release_listener.app  # noqa: F401 - installs redaction
from sonatype_lifecycle_release_listener import log_redaction

_ORIGINAL = (
    Path(__file__).resolve().parents[2]
    / "sbom-graph-model"
    / "src"
    / "sbom_graph_model"
    / "log_redaction.py"
)


def test_copy_matches_the_original() -> None:
    if not _ORIGINAL.exists():
        pytest.skip("not running inside the monorepo; nothing to compare with")
    copy = Path(log_redaction.__file__).read_text(encoding="utf-8")
    assert copy == _ORIGINAL.read_text(encoding="utf-8"), (
        "log_redaction.py differs from sbom-graph-model's; copy it across"
    )


def test_installed_when_the_app_is_imported() -> None:
    assert log_redaction.redaction_installed()


def test_broker_password_is_masked_in_records() -> None:
    record = logging.getLogger("celery").makeRecord(
        "celery",
        logging.ERROR,
        __file__,
        1,
        "Cannot connect to %s",
        ("redis://:pw-123@host:6379/0",),
        None,
    )
    assert "pw-123" not in record.getMessage()
