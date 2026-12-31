"""Report of suspected past mis-merges (threat model T29), without a graph.

Requirements: the pairing rule (see ``tests/test_report_mismerges_falkordb.py``
for the full statement), and the command line: a failure returns 1 and prints
a fixed message with no exception text (root AGENTS.md rule 10), and the
connection is always closed.
"""

import json
import logging
from unittest.mock import MagicMock

import pytest

from sbom_graph_model import report_mismerges

FIELDS = ("name", "project_name", "project_group", "package_url")


def _ids(identities):
    pairs, invalid = report_mismerges.suspected_pairs(identities)
    return [(a, b) for a, b, _missing in pairs], invalid


def test_an_under_specified_form_pairs_with_the_specific_node():
    identities = {
        1: ("1.0", "lodash", "acme", "pkg:npm/lodash@1.0"),
        2: ("1.0", "lodash", None, None),
    }
    pairs, invalid = report_mismerges.suspected_pairs(identities)
    assert pairs == [(1, 2, ("project_group", "package_url"))]
    assert invalid == 0


def test_equal_identities_are_not_a_pair():
    # Exact duplicates are merge_duplicate_versions' business.
    assert _ids({1: ("1", "a", "g", None), 2: ("1", "a", "g", None)}) == ([], 0)


def test_a_node_without_a_project_name_is_invalid():
    assert _ids({1: ("1", None, None, None), 2: ("1", "  ", None, None)}) == ([], 2)


def test_numbers_are_compared_as_their_text():
    assert _ids({1: (1, "a", "g", None), 2: ("1", "a", None, None)}) == ([(1, 2)], 0)


@pytest.mark.parametrize("bad", [True, float("nan"), ["x"], {"k": 1}])
def test_a_value_that_is_not_text_or_a_number_is_invalid(bad):
    assert _ids({1: ("1", "a", bad, None), 2: ("1", "a", None, None)}) == ([], 1)


def test_the_command_line_reports_a_failure_without_its_detail(
    monkeypatch, capsys, caplog
):
    secret_text = "detail-" + "x" * 8
    fake = MagicMock()
    fake.run_query.side_effect = RuntimeError(secret_text)
    monkeypatch.setattr(report_mismerges, "_persistence_from_env", lambda: fake)

    with caplog.at_level(logging.ERROR):
        assert report_mismerges.main([]) == 1

    out = capsys.readouterr().out
    assert json.loads(out) == {"error": "report failed; see the log"}
    assert secret_text not in out
    # Logged with its traceback, for the operator (rule 10); the redaction
    # layer formats the traceback into the record's text.
    assert "Traceback" in caplog.text
    assert "RuntimeError" in caplog.text
    fake.close.assert_called_once()


def test_max_items_must_be_positive(capsys):
    with pytest.raises(SystemExit):
        report_mismerges.main(["--max-items", "0"])
