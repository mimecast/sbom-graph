"""trust-check also gates on the weakest dependency path (``min_path_score``).

``effective_score`` averages a package's dependencies, so one dependency
scored 0 among healthy ones is diluted: with 99 healthy dependencies the
effective score stays at 8.95 and the gate passed. Maintainer decision
(Brett Crawley, 2026-12-30): add a ``min_path_score`` threshold, so a single
very weak dependency fails the gate whatever the average. The default, 4.0,
matches the enrichment alert threshold (``TRUST_SCORE_ALERT_THRESHOLD``);
``min_path_score=0`` turns the check off.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

URL = "/api/v1/package/pkg:maven/org/app@1.0/trust-check"


def _check(client, score: dict, query: str = "") -> dict:
    service = MagicMock()
    service.get_trust_score_for_purl.return_value = score
    with patch("sbom_graph_api.routes.api_v1.get_falkordb_service", return_value=service):
        resp = client.get(URL + query)
    assert resp.status_code == 200
    return resp.get_json()


# A healthy average hiding one dependency scored 0 (the real _propagate output
# for 99 healthy dependencies and one at 0, with the default alpha and decay).
DILUTED = {
    "effective_score": 8.95,
    "direct_score": 9.0,
    "min_path_score": 0.0,
    "confidence": 0.8,
}


def test_weak_dependency_fails_by_default(client) -> None:
    data = _check(client, DILUTED)
    assert data["pass"] is False
    assert "min_path_score 0.0 < 4.0" in data["reason"]
    assert data["min_path_score"] == 0.0


def test_threshold_is_configurable(client) -> None:
    score = dict(DILUTED, min_path_score=3.0)
    assert _check(client, score)["pass"] is False
    assert _check(client, score, "?min_path_score=2.5")["pass"] is True


def test_zero_turns_the_path_check_off(client) -> None:
    data = _check(client, DILUTED, "?min_path_score=0")
    assert data["pass"] is True
    assert data["reason"] == "OK"


def test_reasons_are_combined(client) -> None:
    score = dict(DILUTED, effective_score=3.0)
    reason = _check(client, score)["reason"]
    assert "effective_score 3.0 < 5.0" in reason
    assert "min_path_score 0.0 < 4.0" in reason


def test_missing_min_path_uses_direct_score(client) -> None:
    """A score written before propagation ran has no min_path_score."""
    data = _check(client, {"effective_score": 7.0, "direct_score": 7.0, "confidence": 0.8})
    assert data["pass"] is True
    assert data["min_path_score"] == 7.0
    low = _check(client, {"effective_score": 7.0, "direct_score": 3.0, "confidence": 0.8})
    assert low["pass"] is False


@pytest.mark.parametrize("bad", ["-1", "11", "abc", "nan"])
def test_out_of_range_threshold_uses_default(client, bad: str) -> None:
    assert _check(client, DILUTED, f"?min_path_score={bad}")["pass"] is False
