"""Policy annotations stop applying when they expire (threat model L2).

``expires_at`` was stored without a format check and never compared with the
clock, so an expired ``bad`` annotation failed the CI policy gate for ever.
Requirements:

* ``expires_at`` must be an ISO 8601 date-time with a time zone, in the
  future; it is stored normalised to UTC (``+00:00``), so stored values
  compare as strings in time order. Anything else is a fixed 400.
* Every reader that decides policy (the gate, violations and their counts,
  the per-purl map used by reports and graphs) ignores expired annotations.
  The gate still lists them, marked ``expired``, so the history is visible.
* A stored value that is not a valid date (from before validation) keeps
  applying: an unreadable expiry never lifts a block.

The real-FalkorDB cases are skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest

from sbom_graph_api.config import FalkorDBConfig
from sbom_graph_api.services.falkordb_service import FalkorDBService

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))

PURL = "pkg:npm/other-team-lib@1.0.0"


def _future(days: int = 30) -> str:
    return (datetime.now(UTC) + timedelta(days=days)).isoformat()


class TestAnnotateValidation:
    @pytest.mark.parametrize(
        "value",
        ["not-a-date", "2030-01-01", "2030-01-01T00:00:00", "2000-01-01T00:00:00Z", ""],
    )
    def test_bad_or_past_expiry_is_refused(self, client, value) -> None:
        with patch("sbom_graph_api.routes.api_v1.get_falkordb_service") as gs:
            r = client.post(
                "/api/v1/policy/annotate",
                json={"purl": PURL, "type": "bad", "justification": "x", "expires_at": value},
            )
        assert r.status_code == 400
        body = r.get_json()
        assert value not in str(body) or value == ""
        gs.return_value.execute_write.assert_not_called()

    def test_expiry_is_stored_normalised_to_utc(self, client) -> None:
        with patch("sbom_graph_api.routes.api_v1.get_falkordb_service") as gs:
            gs.return_value.execute_query.return_value = [[1]]
            r = client.post(
                "/api/v1/policy/annotate",
                json={
                    "purl": PURL,
                    "type": "hold",
                    "justification": "x",
                    "expires_at": "2099-06-01T12:00:00+02:00",
                },
            )
        assert r.status_code == 201
        stored = [
            c.args[1]
            for c in gs.return_value.execute_write.call_args_list
            if "expires_at" in c.args[0]
        ]
        assert stored and stored[0]["ea"] == "2099-06-01T10:00:00+00:00"


def _service(rows: list) -> FalkorDBService:
    svc = FalkorDBService.__new__(FalkorDBService)
    svc.execute_query = MagicMock(return_value=rows)  # type: ignore[method-assign]
    svc.config = MagicMock(internal_label="INTERNAL")
    return svc


class TestReadersIgnoreExpired:
    def test_gate_passes_when_the_only_bad_annotation_expired(self) -> None:
        past = (datetime.now(UTC) - timedelta(days=1)).isoformat()
        svc = _service([["a1", "bad", "x", "u", "2026-01-01", past]])
        out = svc.check_policy(PURL)
        assert out["status"] == "pass"
        assert out["annotations"][0]["expired"] is True

    def test_unparseable_stored_expiry_keeps_blocking(self) -> None:
        svc = _service([["a1", "bad", "x", "u", "2026-01-01", "never"]])
        out = svc.check_policy(PURL)
        assert out["status"] == "fail"
        assert out["annotations"][0]["expired"] is False

    def test_active_bad_annotation_still_fails(self) -> None:
        svc = _service([["a1", "bad", "x", "u", "2026-01-01", _future()]])
        assert svc.check_policy(PURL)["status"] == "fail"

    @pytest.mark.parametrize(
        "call",
        [
            lambda s: s.get_policy_violations(),
            lambda s: s.count_policy_violations(),
            lambda s: s.get_policy_violations_total_dependants(),
            lambda s: s.get_policy_annotations_for_purls([PURL]),
        ],
    )
    def test_cypher_readers_filter_on_expiry(self, call) -> None:
        svc = _service([])
        call(svc)
        query, params = svc.execute_query.call_args.args[:2]
        assert FalkorDBService._ACTIVE_ANNOTATION in query
        assert params["policy_now"].endswith("+00:00")


@pytest.mark.skipif(not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set")
class TestOnFalkorDB:
    def test_expired_annotation_no_longer_fails_the_gate(self) -> None:
        graph = f"test_policy_expiry_{uuid.uuid4().hex}"
        svc = FalkorDBService(
            FalkorDBConfig(
                host=HOST or "",
                port=PORT,
                password=None,
                graph_name=graph,
                socket_timeout=10.0,
                socket_connect_timeout=5.0,
                internal_label="INTERNAL",
                ssl=False,
                ssl_ca_certs=None,
            )
        )
        past = (datetime.now(UTC) - timedelta(days=1)).isoformat()
        try:
            svc.execute_write(
                "CREATE (v:Version:Library {package_url: $p, name: '1.0.0',"
                " project_name: 'lib'})"
                " CREATE (v)-[:HAS_POLICY]->(:PolicyAnnotation {annotation_id: 'old',"
                " type: 'bad', created_at: '2026-01-01', expires_at: $past})"
                " CREATE (v)-[:HAS_POLICY]->(:PolicyAnnotation {annotation_id: 'odd',"
                " type: 'hold', created_at: '2026-01-02', expires_at: 'never'})",
                {"p": PURL, "past": past},
            )
            assert svc.check_policy(PURL)["status"] == "hold"
            assert svc.count_policy_violations() == 0
            assert svc.get_policy_annotations_for_purls([PURL]) == {PURL: "hold"}
        finally:
            svc.db.select_graph(graph).delete()
