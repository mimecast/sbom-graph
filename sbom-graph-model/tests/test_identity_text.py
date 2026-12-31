"""``identity_text.normalise_identity`` (review D3, 2026-12-30).

Requirement: identity text is stripped of the ASCII whitespace FalkorDB's
index trims, and is ``None`` when nothing is left; other characters and
non-string values are kept as they are.
"""

import pytest

from sbom_graph_model.identity_text import (
    IDENTITY_WHITESPACE,
    IdentityTypeError,
    coerce_identity,
    normalise_identity,
)


@pytest.mark.parametrize("value", ["", " ", "\t", "\n", "\r\n", "\v\f", " \t\n "])
def test_blank_is_none(value):
    assert normalise_identity(value) is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("a", "a"),
        (" a", "a"),
        ("a\n", "a"),
        ("\ta b\r", "a b"),
        ("a  b", "a  b"),
    ],
)
def test_strips_edges_only(value, expected):
    assert normalise_identity(value) == expected


@pytest.mark.parametrize("value", ["x\u00a0", "\u2003x", "\x85x"])
def test_other_spaces_are_kept(value):
    # FalkorDB v4.24.1 indexes these as they are, so they need no change.
    assert normalise_identity(value) == value


@pytest.mark.parametrize("value", [None, 0, 1.5, ["a "]])
def test_non_strings_are_unchanged(value):
    assert normalise_identity(value) == value


def test_whitespace_set_is_c_isspace():
    assert set(IDENTITY_WHITESPACE) == {" ", "\t", "\n", "\r", "\v", "\f"}


# Requirement (review M2, 2026-12-31): a document value that becomes identity
# text or a node key must be text. A number is its decimal text; any other type
# (bool, list, dict, a non-finite float) is refused, and the error never
# carries the value.
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, None),
        (" 1.0 ", "1.0"),
        ("", None),
        (1, "1"),
        (5, "5"),
        (-3, "-3"),
        (1.5, "1.5"),
        (2.0, "2.0"),
    ],
)
def test_coerce_identity_accepts_text_and_numbers(value, expected):
    assert coerce_identity(value) == expected


@pytest.mark.parametrize(
    "value",
    [True, False, ["acme"], {"a": 1}, ("a",), float("nan"), float("inf"), b"x"],
)
def test_coerce_identity_refuses_other_types(value):
    with pytest.raises(IdentityTypeError) as err:
        coerce_identity(value)
    assert "acme" not in str(err.value)
    assert type(value).__name__ in str(err.value)


def test_identity_type_error_is_a_type_error():
    assert issubclass(IdentityTypeError, TypeError)
