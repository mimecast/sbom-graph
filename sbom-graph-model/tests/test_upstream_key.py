"""Tests for sbom_graph_model.upstream_key.

Requirement: docs/design/dependency-freshness-upstream.md §4.1 (the stored
``upstream_key`` and the compared version string) and §4.2 (the purl defects
the deps.dev mapping must not repeat), tested as listed in §7 item 1.
"""

import pytest

from sbom_graph_model.upstream_key import (
    UPSTREAM_SYSTEMS,
    UpstreamPurl,
    parse_upstream_purl,
    upstream_key_for_purl,
    upstream_version_for_purl,
)


class TestKeyPerSystem:
    @pytest.mark.parametrize(
        ("purl", "key"),
        [
            (
                "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0",
                "MAVEN:org.apache.logging.log4j:log4j-core",
            ),
            ("pkg:npm/%40babel/core@7.0.0", "NPM:@babel/core"),
            ("pkg:npm/lodash@4.17.21", "NPM:lodash"),
            ("pkg:pypi/Zope.Interface@5.0", "PYPI:zope-interface"),
            ("pkg:pypi/zope_interface@5.0", "PYPI:zope-interface"),
            ("pkg:pypi/foo--_.bar@1", "PYPI:foo-bar"),
            ("pkg:nuget/Newtonsoft.Json@13.0.1", "NUGET:newtonsoft.json"),
            (
                "pkg:golang/github.com/gorilla/mux@v1.8.0",
                "GO:github.com/gorilla/mux",
            ),
            ("pkg:golang/golang.org/x/net@v0.17.0", "GO:golang.org/x/net"),
            ("pkg:gem/rails@7.1.0", "RUBYGEMS:rails"),
            ("pkg:cargo/serde@1.0.190", "CARGO:serde"),
        ],
    )
    def test_key(self, purl, key):
        assert upstream_key_for_purl(purl) == key

    def test_systems_are_the_design_list(self):
        assert UPSTREAM_SYSTEMS == {
            "golang": "GO",
            "gem": "RUBYGEMS",
            "npm": "NPM",
            "cargo": "CARGO",
            "maven": "MAVEN",
            "pypi": "PYPI",
            "nuget": "NUGET",
        }


class TestPurlDefects:
    """§4.2: each defect of the old mapping, as a case that must now hold."""

    def test_qualifiers_and_subpath_are_stripped(self):
        purl = "pkg:maven/com.google.guava/guava@33.3.1-jre?type=jar#src/main"
        assert upstream_key_for_purl(purl) == "MAVEN:com.google.guava:guava"
        assert upstream_version_for_purl(purl, None) == "33.3.1-jre"

    def test_percent_encoding_is_decoded_once(self):
        # %2540 is an encoded "%40": decoding once gives "%40", never "@".
        assert upstream_key_for_purl("pkg:npm/%40babel/core") == "NPM:@babel/core"
        assert upstream_key_for_purl("pkg:npm/%2540babel/core") == "NPM:@%40babel/core"

    def test_unencoded_npm_scope(self):
        assert upstream_key_for_purl("pkg:npm/@babel/core@7.0.0") == "NPM:@babel/core"
        assert upstream_version_for_purl("pkg:npm/@babel/core@7.0.0", None) == "7.0.0"

    def test_npm_scope_without_at_sign_gets_one(self):
        assert upstream_key_for_purl("pkg:npm/babel/core@7.0.0") == "NPM:@babel/core"

    def test_type_and_scheme_are_case_insensitive(self):
        assert upstream_key_for_purl("PKG:NPM/lodash@1") == "NPM:lodash"
        assert upstream_key_for_purl("pkg:Gem/rails") == "RUBYGEMS:rails"

    def test_gem_is_mapped(self):
        assert upstream_key_for_purl("pkg:gem/nokogiri@1.15.0") == "RUBYGEMS:nokogiri"

    def test_versionless_purl_has_a_key(self):
        assert upstream_key_for_purl("pkg:npm/lodash") == "NPM:lodash"
        assert upstream_key_for_purl("pkg:npm/lodash?x=1") == "NPM:lodash"

    @pytest.mark.parametrize(
        "purl",
        [
            "pkg:npm/",
            "pkg:npm/@1.0.0",
            "pkg:npm/.",
            "pkg:npm/..",
            "pkg:npm/%2E%2E@1.0",
            "pkg:npm/%2e",
            "pkg:maven/../artifact@1",
            "pkg:golang/github.com/../mux@v1",
            "pkg:golang/github.com//mux@v1",
        ],
    )
    def test_empty_and_dot_segments_are_rejected(self, purl):
        assert upstream_key_for_purl(purl) is None
        assert parse_upstream_purl(purl) is None


class TestUnsupported:
    @pytest.mark.parametrize(
        "purl",
        [
            "pkg:deb/debian/curl@7.50.3-1",
            "pkg:github/package-url/purl-spec@244fd47",
            "pkg:generic/openssl@1.1.10g",
            "pkg:docker/library/alpine@3.18",
            "not-a-purl",
            "",
            "npm/lodash@1",
            "pkg:",
            "pkg:npm",
        ],
    )
    def test_unsupported_types_and_garbage(self, purl):
        assert upstream_key_for_purl(purl) is None

    @pytest.mark.parametrize(
        "purl",
        [
            "pkg:maven/com.acme/lib@1.0?repository_url=https://repo.acme.example/m2",
            "pkg:npm/lodash@1?REPOSITORY_URL=https%3A%2F%2Fnpm.acme.example",
            "pkg:pypi/foo@1?arch=x86&repository_url=",
        ],
    )
    def test_repository_url_qualifier_is_private(self, purl):
        # §6: a private registry's packages are never sent to deps.dev.
        assert upstream_key_for_purl(purl) is None

    def test_other_qualifiers_do_not_make_a_purl_private(self):
        purl = "pkg:maven/a.b/c@1?classifier=sources&repository_urlx=y"
        assert upstream_key_for_purl(purl) == "MAVEN:a.b:c"

    @pytest.mark.parametrize(
        "purl",
        [
            "pkg:maven/artifact-without-group@1.0",
            "pkg:maven/a/b/c@1.0",
            "pkg:npm/@a/@b/c@1",
            "pkg:pypi/ns/foo@1",
            "pkg:nuget/ns/Foo@1",
            "pkg:cargo/ns/serde@1",
            "pkg:gem/ns/rails@1",
        ],
    )
    def test_wrong_namespace_shape(self, purl):
        assert upstream_key_for_purl(purl) is None

    @pytest.mark.parametrize(
        "purl",
        [
            "pkg:npm/lo%0Adash@1",
            "pkg:npm/lo%00dash@1",
            "pkg:npm/lo%E2%80%AEdash@1",  # U+202E RIGHT-TO-LEFT OVERRIDE
            "pkg:npm/lo%FFdash@1",  # not UTF-8
            "pkg:npm/a%2Fb@1",  # a "/" inside one segment
        ],
    )
    def test_control_format_slash_and_bad_utf8_in_a_segment(self, purl):
        assert upstream_key_for_purl(purl) is None

    def test_non_string_input(self):
        assert upstream_key_for_purl(None) is None  # type: ignore[arg-type]
        assert parse_upstream_purl(42) is None  # type: ignore[arg-type]


class TestVersion:
    def test_decoded_version(self):
        assert upstream_version_for_purl("pkg:npm/x@1.0.0%2Bbuild", None) == (
            "1.0.0+build"
        )

    def test_fallback_when_versionless(self):
        assert upstream_version_for_purl("pkg:npm/lodash", "4.17.21") == "4.17.21"

    def test_fallback_when_version_empty(self):
        assert upstream_version_for_purl("pkg:npm/lodash@", "4") == "4"

    def test_fallback_when_unparseable(self):
        assert upstream_version_for_purl("garbage", "1.2") == "1.2"
        assert upstream_version_for_purl(None, "1.2") == "1.2"  # type: ignore[arg-type]

    def test_fallback_none(self):
        assert upstream_version_for_purl("pkg:npm/lodash", None) is None

    def test_version_of_unsupported_type_is_still_decoded(self):
        # The version string does not depend on the type being supported.
        assert upstream_version_for_purl("pkg:deb/debian/curl@7.5%2B1", None) == (
            "7.5+1"
        )

    def test_go_keeps_leading_v(self):
        assert (
            upstream_version_for_purl("pkg:golang/github.com/gorilla/mux@v1.8.0", None)
            == "v1.8.0"
        )

    def test_bad_utf8_version_falls_back(self):
        assert upstream_version_for_purl("pkg:npm/x@%FF", "9") == "9"


class TestParsed:
    def test_parsed_fields(self):
        parsed = parse_upstream_purl("pkg:pypi/Django_Rest@3.0?x=y#p")
        assert parsed == UpstreamPurl(system="PYPI", name="django-rest", version="3.0")
        assert parsed.key == "PYPI:django-rest"

    def test_parsed_go_name_keeps_slashes_for_the_caller_to_encode(self):
        parsed = parse_upstream_purl("pkg:golang/golang.org/x/net")
        assert parsed is not None
        assert parsed.name == "golang.org/x/net"
        assert parsed.version is None

    def test_parsed_is_immutable(self):
        parsed = parse_upstream_purl("pkg:npm/lodash@1")
        assert parsed is not None
        with pytest.raises(AttributeError):
            parsed.name = "other"  # type: ignore[misc]

    def test_key_equals_parsed_key(self):
        for purl in [
            "pkg:npm/%40babel/core@7",
            "pkg:maven/a.b/c@1",
            "pkg:golang/golang.org/x/net@v0.1.0",
        ]:
            parsed = parse_upstream_purl(purl)
            assert parsed is not None
            assert upstream_key_for_purl(purl) == parsed.key
