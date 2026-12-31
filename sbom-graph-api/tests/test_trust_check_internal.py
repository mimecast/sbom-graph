"""trust-check reports internal packages as internal (maintainer decision,
Brett Crawley, 2026-12-30).

Internal packages are never sent to an external enrichment service, so no
service scores them and the gate used to answer "No trust score available".
It now says the package is internal, ignores any stored score (one written
before 2026-12-30 came from looking up the public name, which may be a
squatted package), and passes it only with ``allow_internal=true``. When the
internal rules cannot be read the answer is a failure whatever
``allow_internal`` says, so an outage never lets a package through.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

URL = "/api/v1/package/pkg:npm/%40acme/secret@1.0.0/trust-check"
GOOD = {"effective_score": 9.0, "direct_score": 9.0, "min_path_score": 9.0, "confidence": 0.9}


def _guard(*, ready: bool = True, internal: bool = False) -> MagicMock:
    guard = MagicMock()
    guard.ready.return_value = ready
    guard.refuses.return_value = internal or not ready
    return guard


def _check(client, guard: MagicMock, score: dict | None = None, query: str = "") -> dict:
    service = MagicMock()
    service.get_trust_score_for_purl.return_value = score
    with (
        patch("sbom_graph_api.routes.api_v1.get_falkordb_service", return_value=service),
        patch("sbom_graph_api.routes.api_v1.get_internal_guard", return_value=guard),
    ):
        resp = client.get(URL + query)
    assert resp.status_code == 200
    return resp.get_json()


def test_internal_package_fails_by_default(client) -> None:
    data = _check(client, _guard(internal=True))
    assert data["pass"] is False
    assert data["internal"] is True
    assert "internal" in data["reason"].lower()
    assert "No trust score" not in data["reason"]


def test_allow_internal_passes_it(client) -> None:
    data = _check(client, _guard(internal=True), query="?allow_internal=true")
    assert data["pass"] is True
    assert data["internal"] is True


def test_stored_score_of_an_internal_package_is_ignored(client) -> None:
    """A good score from a public-name lookup must not pass an internal package."""
    data = _check(client, _guard(internal=True), score=GOOD)
    assert data["pass"] is False
    assert data["internal"] is True
    assert "effective_score" not in data


def test_external_package_is_scored_as_before(client) -> None:
    data = _check(client, _guard(internal=False), score=GOOD)
    assert data["pass"] is True
    assert data["internal"] is False
    assert data["reason"] == "OK"


def test_unavailable_rules_fail_closed_even_when_allowed(client) -> None:
    data = _check(client, _guard(ready=False), score=GOOD, query="?allow_internal=true")
    assert data["pass"] is False
    assert data["internal"] is None
    assert data["reason"] == "Could not determine whether the package is internal"


@pytest.mark.parametrize("value", ["yes", "1", "TRUE", "nonsense"])
def test_allow_internal_is_true_only_for_true(client, value: str) -> None:
    """The API's boolean rule (validate_boolean): only "true", any case."""
    data = _check(client, _guard(internal=True), query=f"?allow_internal={value}")
    assert data["pass"] is (value.lower() == "true")
