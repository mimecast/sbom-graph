"""Persistence authenticates as a named Redis ACL user (docs/design/e4-s2-falkordb-acl-users.md)."""

from __future__ import annotations

import secrets
from unittest.mock import MagicMock, patch

from sbom_graph_model.persistence import Persistence


def _connect(username: str | None) -> MagicMock:
    with patch("sbom_graph_model.persistence.FalkorDB") as mock_fdb:
        mock_fdb.return_value.select_graph.return_value = MagicMock()
        Persistence(
            host="fdb",
            port=6379,
            graph_name="g",
            password=secrets.token_urlsafe(24),
            ssl=False,
            username=username,
        )
        return mock_fdb


def test_username_passed_to_falkordb() -> None:
    assert _connect("sbom-ingest").call_args.kwargs["username"] == "sbom-ingest"


def test_no_username_means_default_user() -> None:
    # No ``username`` kwarg at all, so redis-py sends AUTH <password> as before.
    assert "username" not in _connect(None).call_args.kwargs
    assert "username" not in _connect("").call_args.kwargs
