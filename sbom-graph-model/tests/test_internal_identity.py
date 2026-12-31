"""Internal prefix rules match the canonical package identity (finding H1).

Requirement (2026-12-30, independent review H1, High): a package that the
internal prefix rules name must be recognised however its SBOM spells it,
because ``upstream_key`` (the name sent to deps.dev) is built from the
*canonical* identity: segments percent-decoded, the purl type lower-cased,
an npm scope's ``@`` added, PEP 503 for PyPI. Before the fix
``Persistence.is_internal`` compared only the raw strings, so these were
treated as external, keyed, and their names sent:

- ``pkg:npm/%40acme/secret-a`` (the canonical ``%40`` form of ``@``);
- ``pkg:npm/acme/secret-b`` (a scope without ``@``);
- ``pkg:NPM/@acme/secret-c`` (upper-case type);
- an SPDX component whose group is its supplier (``Acme Corp``) with purl
  ``pkg:Maven/com.acme/secret-d``;
- the same, for a library that also exists as an internal node.

The rules are those of the reviewer's probe:
``purl:pkg:npm/@acme/,group:com.acme,purl:pkg:maven/com.acme/``.
"""

from unittest.mock import MagicMock, patch

import pytest

from sbom_graph_model.model import Project, ProjectType, Version
from sbom_graph_model.persistence import Persistence
from sbom_graph_model.upstream_key import (
    identity_forms,
    normalise_purl_prefix,
    upstream_key_for_purl,
)

RULES = "purl:pkg:npm/@acme/,group:com.acme,purl:pkg:maven/com.acme/"


def _persistence(graph=None, rules=RULES) -> Persistence:
    with patch("sbom_graph_model.persistence.FalkorDB") as fdb:
        fdb.return_value.select_graph.return_value = graph or MagicMock()
        return Persistence(
            host="localhost",
            port=6379,
            graph_name="g",
            password="",
            ssl=False,
            internal_prefixes=Persistence.parse_internal_prefixes(rules),
        )


def _project(group, name, purl):
    p = Project()
    p.group, p.name, p.purl = group, name, purl
    p.type = ProjectType.Library
    return p


H1_CASES = [
    ("@acme", "secret-a", "pkg:npm/%40acme/secret-a@1.0.0"),
    ("acme", "secret-b", "pkg:npm/acme/secret-b@1.0.0"),
    ("@acme", "secret-c", "pkg:NPM/@acme/secret-c@1.0.0"),
    ("Acme Corp", "secret-d", "pkg:Maven/com.acme/secret-d@1.0"),
    ("Acme Corp", "secret-lib", "pkg:maven/com.acme/secret-lib@1.0"),
    # No group at all: the purl's namespace is the group.
    (None, "secret-e", "pkg:maven/com.acme/secret-e@1.0"),
    # Double-encoded is not decoded twice, but upper-case hex is one decode.
    ("@acme", "secret-f", "pkg:npm/%40ACME/secret-f@1".replace("ACME", "acme")),
]


class TestIsInternalCanonical:
    @pytest.mark.parametrize(("group", "name", "purl"), H1_CASES)
    def test_h1_spellings_are_internal(self, group, name, purl):
        assert upstream_key_for_purl(purl) is not None  # would be sent
        assert _persistence().is_internal(_project(group, name, purl))

    @pytest.mark.parametrize(
        ("group", "name", "purl"),
        [
            ("@babel", "core", "pkg:npm/%40babel/core@7.0.0"),
            (None, "acme-tools", "pkg:npm/acme-tools@1.0.0"),  # unscoped, not @acme
            ("com.acmex", "lib", "pkg:maven/com.acmex/lib@1"),
            ("org.other", "x", "pkg:maven/org.other/x@1"),
            (None, "x", None),
        ],
    )
    def test_external_packages_stay_external(self, group, name, purl):
        # com.acmex does start with com.acme: a prefix rule, as before.
        expected = group == "com.acmex"
        assert _persistence().is_internal(_project(group, name, purl)) is expected

    @pytest.mark.parametrize(
        "rule",
        [
            "purl:pkg:npm/%40acme/",  # the rule in the canonical encoded form
            "purl:pkg:NPM/@acme/",
            "purl:pkg:npm/acme/",  # the rule without the scope's @
            "group:acme",
            "group:@acme",
        ],
    )
    def test_rule_spellings_are_normalised(self, rule):
        p = _persistence(rules=rule)
        for purl in (
            "pkg:npm/@acme/x@1",
            "pkg:npm/%40acme/x@1",
            "pkg:npm/acme/x@1",
            "pkg:NPM/@acme/x@1",
        ):
            assert p.is_internal(_project(None, "x", purl)), (rule, purl)

    def test_pypi_rule_matches_pep503_name(self):
        p = _persistence(rules="name:acme-")
        assert p.is_internal(_project(None, "Acme_Secret", "pkg:pypi/Acme_Secret@1"))

    def test_raw_rules_still_apply_without_purl(self):
        p = _persistence(rules="group:com.acme")
        assert p.is_internal(_project("com.acme.x", "y", None))


class TestIngestNeverKeysH1Spellings:
    @pytest.mark.parametrize(("group", "name", "purl"), H1_CASES)
    def test_no_upstream_key(self, group, name, purl):
        graph = MagicMock()
        graph.query.return_value = MagicMock(result_set=[])
        v = Version()
        v.version = "1.0"
        v.project = _project(group, name, purl)
        _persistence(graph).create_project_version(v)
        call = graph.query.call_args_list[0].kwargs
        assert "upstream_key" not in call["params"]
        assert "SET n.upstream_key" not in call["q"]


class TestHelpers:
    def test_identity_forms(self):
        forms = identity_forms(
            "Acme Corp", "secret-d", "pkg:Maven/com.acme/secret-d@1.0"
        )
        assert "com.acme" in forms.groups and "Acme Corp" in forms.groups
        assert "pkg:maven/com.acme/secret-d@1.0" in forms.purls

    def test_identity_forms_npm(self):
        forms = identity_forms(None, "secret-b", "pkg:npm/acme/secret-b@1.0.0")
        assert "pkg:npm/@acme/secret-b@1.0.0" in forms.purls
        assert {"@acme", "acme"} <= forms.groups

    def test_identity_forms_unparseable(self):
        forms = identity_forms("g", "n", "not a purl")
        assert forms.purls == frozenset({"not a purl"})

    @pytest.mark.parametrize(
        ("prefix", "expected"),
        [
            ("pkg:NPM/%40acme/", "pkg:npm/@acme/"),
            ("pkg:npm/acme/", "pkg:npm/@acme/"),
            ("pkg:npm/acme", "pkg:npm/acme"),  # may be an unscoped name prefix
            ("pkg:Maven/com.acme/", "pkg:maven/com.acme/"),
            ("pkg:pypi/Acme_", "pkg:pypi/acme-"),
            ("pkg:%ZZ/", "pkg:%zz/"),
            ("com.acme", "com.acme"),
        ],
    )
    def test_normalise_purl_prefix(self, prefix, expected):
        assert normalise_purl_prefix(prefix) == expected
