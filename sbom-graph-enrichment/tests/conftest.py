"""Shared fixtures for the enrichment tests."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from sbom_graph_enrichment.certifiers import depsdev


@pytest.fixture
def external_packages_only():
    """Let the internal-package guard allow every purl.

    Requirement change 2026-12-30 (certifier review, item 1): every outbound
    certifier, ``enrich_package`` and ``enrich_all_packages`` now ask the
    internal-package guard first, and the guard fails closed when there is
    no graph, as in unit tests. Tests about requests for external packages
    use this fixture; the refusals have their own tests in
    ``tests/test_internal_never_sent.py``.
    """
    guard = MagicMock()
    guard.refuses.return_value = False
    guard.refused.return_value = set()
    with patch.object(depsdev, "get_internal_guard", return_value=guard):
        yield guard
