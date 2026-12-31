"""InternalGuard.ready: True only when refuses() is exact, not failing closed."""

from __future__ import annotations

from sbom_graph_model.internal_guard import InternalGuard


def _guard(load):
    return InternalGuard(load, clock=lambda: 0.0)


def test_ready_when_rules_and_keys_load() -> None:
    g = _guard(lambda: (lambda _q, _p: [], "INTERNAL", lambda *_a: False, True))
    assert g.ready()
    assert not g.refuses("pkg:npm/lodash@4.17.21")


def test_not_ready_when_rules_are_incomplete() -> None:
    g = _guard(lambda: (lambda _q, _p: [], "INTERNAL", lambda *_a: False, False))
    assert not g.ready()
    assert g.refuses("pkg:npm/lodash@4.17.21")


def test_not_ready_when_loading_raises() -> None:
    def load():
        raise ConnectionError("graph unavailable")

    g = _guard(load)
    assert not g.ready()
    assert g.refuses("pkg:npm/lodash@4.17.21")
