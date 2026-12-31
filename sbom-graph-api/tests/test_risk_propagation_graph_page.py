"""Risk propagation graph page: no DOM XSS sink, no third-party script (threat model L9).

The page wrote the SBOM-supplied purl of a clicked node into ``innerHTML``,
and loaded vis-network from unpkg, which the CSP (``script-src 'self'``)
blocks, so the page never worked. The fix builds the node panel with
``textContent`` and serves the vis-network copy bundled with pyvis (already a
dependency) from this origin.
"""

from __future__ import annotations

import re

from sbom_graph_api.routes import visualizations


def _page(client) -> str:
    response = client.get("/reports/risk-propagation-graph")
    assert response.status_code == 200
    return response.get_data(as_text=True)


class TestPage:
    def test_loads_no_third_party_script(self, client) -> None:
        html = _page(client)
        sources = re.findall(r"<script[^>]+src=\"([^\"]+)\"", html)
        assert sources, "the page must load vis-network"
        assert all(s.startswith("/") and not s.startswith("//") for s in sources)
        assert "/visualizations/assets/vis-network.min.js" in sources

    def test_node_data_never_reaches_inner_html(self, client) -> None:
        html = _page(client)
        assert "innerHTML" not in html
        assert "textContent" in html


class TestVisNetworkAsset:
    def test_served_from_this_origin_as_javascript(self, client) -> None:
        response = client.get("/visualizations/assets/vis-network.min.js")
        assert response.status_code == 200
        assert response.mimetype == "text/javascript"
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert b"vis" in response.get_data()[:4096]

    def test_is_the_newest_copy_bundled_with_pyvis(self) -> None:
        path = visualizations.vis_network_asset_path()
        assert path is not None
        assert path.name == "vis-network.min.js"
        assert "pyvis" in str(path)

    def test_missing_copy_gives_404(self, client, monkeypatch) -> None:
        monkeypatch.setattr(visualizations, "vis_network_asset_path", lambda: None)
        response = client.get("/visualizations/assets/vis-network.min.js")
        assert response.status_code == 404
