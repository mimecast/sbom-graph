"""The demo-data loader never wipes a graph that already holds data (threat model).

The Helm init-data job ran ``MATCH (n) DETACH DELETE n`` on the configured
graph after every install, so reinstalling onto an existing volume destroyed
real data. The loader now loads only into an empty graph, unless
``INIT_DATA_RESET=true`` asks for the old behaviour explicitly.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import MagicMock

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "populate_acme_corp.py"


def _module():
    spec = importlib.util.spec_from_file_location("populate_acme_corp", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _graph(nodes: int) -> MagicMock:
    graph = MagicMock()
    graph.query.return_value.result_set = [[nodes]]
    return graph


def _queries(graph: MagicMock) -> list[str]:
    return [c.args[0] for c in graph.query.call_args_list]


class TestPrepareGraph:
    def test_non_empty_graph_is_left_alone(self) -> None:
        graph = _graph(42)
        assert _module().prepare_graph(graph, reset=False) is False
        assert not any("DELETE" in q for q in _queries(graph))

    def test_empty_graph_is_loaded(self) -> None:
        graph = _graph(0)
        assert _module().prepare_graph(graph, reset=False) is True
        assert not any("DELETE" in q for q in _queries(graph))

    def test_reset_clears_explicitly(self) -> None:
        graph = _graph(42)
        assert _module().prepare_graph(graph, reset=True) is True
        assert "MATCH (n) DETACH DELETE n" in _queries(graph)

    def test_reset_flag_read_from_environment(self, monkeypatch) -> None:
        module = _module()
        monkeypatch.setenv("INIT_DATA_RESET", "true")
        assert module.reset_requested() is True
        monkeypatch.setenv("INIT_DATA_RESET", "yes")
        assert module.reset_requested() is False
        monkeypatch.delenv("INIT_DATA_RESET")
        assert module.reset_requested() is False
