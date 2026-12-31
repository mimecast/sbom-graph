"""HTML cell helpers must never emit attacker-controlled markup or links.

``source_repo_url`` comes from ingested SBOMs, so any uploader controls it.
Escaping alone does not make an ``href`` safe: ``javascript:`` survives HTML
escaping and runs when clicked.
"""

import pytest

from sbom_graph_api.routes.reports._common import (
    confidence_badge,
    external_link,
    trust_score_cell,
)


@pytest.mark.parametrize(
    "url",
    [
        "javascript:alert(document.cookie)",
        "JaVaScRiPt:alert(1)",
        " javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "//evil.example/x",
    ],
)
def test_non_http_urls_are_not_links(url: str) -> None:
    html = str(external_link(url))
    assert "<a " not in html
    assert "<script>" not in html


def test_http_url_is_a_safe_link() -> None:
    html = str(external_link('https://github.com/acme/lib"onmouseover="alert(1)'))
    assert html.startswith('<a href="https://github.com/acme/lib&#34;onmouseover=&#34;')
    assert 'rel="noopener noreferrer"' in html


def test_empty_url_is_empty() -> None:
    assert external_link(None) == ""
    assert external_link("") == ""


def test_numeric_cells_render() -> None:
    assert str(trust_score_cell(2.5)) == '<span class="trust-score trust-score-low">2.5</span>'
    assert str(confidence_badge(0.85)) == '<span class="confidence-badge">85%</span>'
