"""deps.dev GetPackage client: bounds and validation (design §4.3, §5, §6, §7.4).

Every test uses ``httpx.MockTransport`` and the hand-made fixtures in
``tests/fixtures/upstream`` (not network captures); no test makes a network
call.
"""

from __future__ import annotations

import gzip
import json
import logging
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

from sbom_graph_enrichment.upstream import client as upstream_client
from sbom_graph_enrichment.upstream.client import (
    DEPSDEV_BASE,
    MAX_BODY_BYTES,
    REQUEST_TIMEOUT,
    fetch_package,
)

FIXTURES = Path(__file__).parent / "fixtures" / "upstream"


def _body(fixture: str) -> dict:
    return json.loads((FIXTURES / fixture).read_text())


def _client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def _json_handler(body: dict, status: int = 200, seen: list | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        return httpx.Response(status, json=body)

    return handler


def _fetch(handler, system: str = "NPM", name: str = "lodash", deadline=None):
    with _client(handler) as client:
        return fetch_package(
            client, system, name, deadline=deadline if deadline else 1e18
        )


def _one_version(**overrides) -> dict:
    entry = {
        "versionKey": {"system": "NPM", "name": "lodash", "version": "1.0.0"},
        "publishedAt": "2020-01-01T00:00:00Z",
        "isDefault": True,
    }
    entry.update(overrides)
    return {"packageKey": {"system": "NPM", "name": "lodash"}, "versions": [entry]}


class TestRequest:
    def test_fixed_base_and_encoded_path(self) -> None:
        seen: list[httpx.Request] = []
        result = _fetch(
            _json_handler(_body("guava.json"), seen=seen),
            "MAVEN",
            "com.google.guava:guava",
        )
        assert result.outcome == "ok"
        assert len(seen) == 1
        assert str(seen[0].url).startswith(DEPSDEV_BASE + "/systems/MAVEN/packages/")
        assert seen[0].url.raw_path == (
            b"/v3/systems/MAVEN/packages/com.google.guava%3Aguava"
        )

    def test_scoped_and_go_names_encoded_once(self) -> None:
        seen: list[httpx.Request] = []
        body = {"packageKey": {"system": "NPM", "name": "@babel/core"}, "versions": []}
        _fetch(_json_handler(body, seen=seen), "NPM", "@babel/core")
        assert seen[0].url.raw_path == b"/v3/systems/NPM/packages/%40babel%2Fcore"
        body = _body("golang-x-net.json")
        _fetch(_json_handler(body, seen=seen), "GO", "golang.org/x/net")
        assert seen[1].url.raw_path == b"/v3/systems/GO/packages/golang.org%2Fx%2Fnet"

    def test_per_request_timeouts(self) -> None:
        seen: list[httpx.Request] = []
        _fetch(_json_handler(_body("lodash.json"), seen=seen))
        assert REQUEST_TIMEOUT == httpx.Timeout(connect=5, read=15, write=5, pool=5)
        assert seen[0].extensions["timeout"] == {
            "connect": 5,
            "read": 15,
            "write": 5,
            "pool": 5,
        }

    def test_unsupported_system_sends_nothing(self) -> None:
        seen: list[httpx.Request] = []
        result = _fetch(_json_handler({}, seen=seen), "HEX", "x")
        assert result.outcome == "invalid"
        assert seen == []

    @pytest.mark.parametrize("name", ["", ".", "..", "a\x00b", "a\u202eb", "x" * 600])
    def test_bad_name_sends_nothing(self, name: str) -> None:
        seen: list[httpx.Request] = []
        result = _fetch(_json_handler({}, seen=seen), "NPM", name)
        assert result.outcome == "invalid"
        assert seen == []

    def test_response_values_never_reach_a_url(self) -> None:
        # A response full of URLs and package names causes no second request.
        seen: list[httpx.Request] = []
        body = _one_version(
            links=[{"label": "SOURCE_REPO", "url": "https://evil.example/x"}]
        )
        body["nextPage"] = "https://evil.example/page2"
        _fetch(_json_handler(body, seen=seen))
        assert len(seen) == 1


class TestStatuses:
    def test_ok_parses_fixture(self) -> None:
        result = _fetch(_json_handler(_body("lodash.json")))
        assert result.outcome == "ok"
        assert result.package is not None
        assert len(result.package.versions) == 7
        default = [v for v in result.package.versions if v.is_default]
        assert [v.version for v in default] == ["4.17.21"]
        assert default[0].published_at is not None
        assert default[0].published_at.tzinfo is not None

    def test_404_is_not_found(self) -> None:
        result = _fetch(_json_handler({"error": "not found"}, 404))
        assert result.outcome == "not_found"
        assert result.http_status == 404

    @pytest.mark.parametrize("status", [301, 302, 307, 308, 429, 500, 502, 503])
    def test_transient_statuses(self, status: int) -> None:
        seen: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            return httpx.Response(status, headers={"location": "https://evil.example/"})

        result = _fetch(handler)
        assert result.outcome == "transient"
        assert result.http_status == status
        assert len(seen) == 1  # redirects are not followed

    @pytest.mark.parametrize("status", [400, 401, 403, 204])
    def test_other_statuses_invalid(self, status: int) -> None:
        assert _fetch(_json_handler({}, status)).outcome == "invalid"

    def test_transport_timeout_is_transient(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("slow", request=request)

        assert _fetch(handler).outcome == "transient"

    def test_connect_error_is_transient(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("down", request=request)

        assert _fetch(handler).outcome == "transient"


class TestBodyBounds:
    def test_oversized_body_invalid(self) -> None:
        big = b'{"packageKey": {"system": "NPM", "name": "lodash"}, "x": "'
        big += b"a" * (MAX_BODY_BYTES + 10) + b'"}'

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=big)

        assert _fetch(handler).outcome == "invalid"

    def test_gzip_bomb_invalid(self) -> None:
        bomb = gzip.compress(b" " * (MAX_BODY_BYTES * 3))
        assert len(bomb) < MAX_BODY_BYTES // 100

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, content=bomb, headers={"content-encoding": "gzip"}
            )

        assert _fetch(handler).outcome == "invalid"

    def test_compressed_normal_body_ok(self) -> None:
        raw = json.dumps(_body("lodash.json")).encode()

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, content=gzip.compress(raw), headers={"content-encoding": "gzip"}
            )

        assert _fetch(handler).outcome == "ok"

    def test_slow_drip_cut_at_deadline(self, monkeypatch: pytest.MonkeyPatch) -> None:
        clock = {"now": 100.0}
        monkeypatch.setattr(upstream_client.time, "monotonic", lambda: clock["now"])

        class Drip(httpx.SyncByteStream):
            def __iter__(self) -> Iterator[bytes]:
                for _ in range(1000):
                    clock["now"] += 1.0  # each byte takes a second
                    yield b" "

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, stream=Drip())

        result = _fetch(handler, deadline=110.0)
        assert result.outcome == "transient"
        assert clock["now"] <= 112.0

    def test_deadline_already_passed_sends_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(upstream_client.time, "monotonic", lambda: 500.0)
        seen: list[httpx.Request] = []
        result = _fetch(_json_handler({}, seen=seen), deadline=400.0)
        assert result.outcome == "transient"
        assert seen == []

    def test_not_json_invalid(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"<html>")

        assert _fetch(handler).outcome == "invalid"


class TestValidation:
    def test_canonicalised_pypi_name_accepted(self) -> None:
        body = _body("django.json")
        body["packageKey"]["name"] = "Django"
        for v in body["versions"]:
            v["versionKey"]["name"] = "Django"
        assert _fetch(_json_handler(body), "PYPI", "django").outcome == "ok"

    def test_canonicalised_nuget_name_accepted(self) -> None:
        body = _body("newtonsoft-json.json")
        body["packageKey"]["name"] = "Newtonsoft.Json"
        result = _fetch(_json_handler(body), "NUGET", "newtonsoft.json")
        assert result.outcome == "ok"

    def test_other_package_rejected(self) -> None:
        body = _body("lodash.json")
        body["packageKey"]["name"] = "lodash-es"
        assert _fetch(_json_handler(body)).outcome == "invalid"

    def test_npm_name_case_matters(self) -> None:
        body = _body("lodash.json")
        body["packageKey"]["name"] = "Lodash"
        assert _fetch(_json_handler(body)).outcome == "invalid"

    def test_mismatched_version_key_invalid(self) -> None:
        body = _body("lodash.json")
        body["versions"][2]["versionKey"]["name"] = "underscore"
        assert _fetch(_json_handler(body)).outcome == "invalid"
        body = _body("lodash.json")
        body["versions"][2]["versionKey"]["system"] = "PYPI"
        assert _fetch(_json_handler(body)).outcome == "invalid"

    def test_wrong_system_in_package_key_invalid(self) -> None:
        body = _body("lodash.json")
        body["packageKey"]["system"] = "CARGO"
        assert _fetch(_json_handler(body)).outcome == "invalid"

    @pytest.mark.parametrize(
        "version",
        ["", "x" * 257, "1.0\x00", "1.0\n", "1.0\u202e", "1.0\u200b", 5, None],
    )
    def test_bad_version_strings(self, version) -> None:
        body = _one_version()
        body["versions"][0]["versionKey"]["version"] = version
        assert _fetch(_json_handler(body)).outcome == "invalid"

    def test_version_of_256_chars_ok(self) -> None:
        body = _one_version()
        body["versions"][0]["versionKey"]["version"] = "1" * 256
        assert _fetch(_json_handler(body)).outcome == "ok"

    @pytest.mark.parametrize(
        "published",
        ["1989-12-31T23:59:59Z", "2999-01-01T00:00:00Z", "yesterday", "", 1700000000],
    )
    def test_bad_published_at(self, published) -> None:
        assert (
            _fetch(_json_handler(_one_version(publishedAt=published))).outcome
            == "invalid"
        )

    def test_published_at_optional(self) -> None:
        body = _one_version()
        del body["versions"][0]["publishedAt"]
        result = _fetch(_json_handler(body))
        assert result.outcome == "ok"
        assert result.package.versions[0].published_at is None

    @pytest.mark.parametrize("field", ["isDefault", "isDeprecated"])
    @pytest.mark.parametrize("value", ["true", 1, None, []])
    def test_booleans_must_be_booleans(self, field: str, value) -> None:
        assert _fetch(_json_handler(_one_version(**{field: value}))).outcome == (
            "invalid"
        )

    def test_missing_booleans_are_false(self) -> None:
        body = _one_version()
        del body["versions"][0]["isDefault"]
        result = _fetch(_json_handler(body))
        assert result.outcome == "ok"
        assert result.package.versions[0].is_default is False
        assert result.package.versions[0].is_deprecated is False

    def test_two_defaults_invalid(self) -> None:
        body = _body("lodash.json")
        for v in body["versions"]:
            v["isDefault"] = True
        assert _fetch(_json_handler(body)).outcome == "invalid"

    def test_too_many_versions_invalid(self) -> None:
        entry = _one_version()["versions"][0]
        entry["isDefault"] = False
        body = {
            "packageKey": {"system": "NPM", "name": "lodash"},
            "versions": [entry] * 50_001,
        }
        assert _fetch(_json_handler(body)).outcome == "invalid"

    @pytest.mark.parametrize(
        "body",
        [[], {"packageKey": "x"}, {"packageKey": {"system": "NPM"}}, {"versions": 3}],
    )
    def test_malformed_shapes_invalid(self, body) -> None:
        assert _fetch(_json_handler(body)).outcome == "invalid"


class TestLogging:
    def test_logs_key_and_status_only(self, caplog: pytest.LogCaptureFixture) -> None:
        marker = "BODY-MARKER-" + "q" * 8
        body = _one_version()
        body["versions"][0]["versionKey"]["version"] = "\x00" + marker
        body["versions"][0]["deprecatedReason"] = marker
        with caplog.at_level(logging.DEBUG):
            result = _fetch(_json_handler(body))
            _fetch(_json_handler({"detail": marker}, 503))
        assert result.outcome == "invalid"
        assert marker not in caplog.text
        assert "NPM:lodash" in caplog.text
        assert "503" in caplog.text


class _Stream(httpx.SyncByteStream):
    """A raw network-like stream (httpx does not pre-read or decode it)."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def __iter__(self) -> Iterator[bytes]:
        yield self._data


class TestBoundedInflation:
    """Review finding L4 (2026-12-30): httpx inflates a whole raw chunk before
    the decoded-size check sees it (a 64 KiB gzip chunk can become ~64 MB), and
    a 50,000 x 256-character version list costs seconds to check. The client
    now inflates gzip itself with a bounded ``max_length``, refuses any other
    content coding, asks for gzip only, and caps the total length of the
    version strings at :data:`MAX_VERSION_CHARS`."""

    def test_asks_for_gzip_only(self) -> None:
        seen: list[httpx.Request] = []
        _fetch(_json_handler(_body("lodash.json"), seen=seen))
        assert seen[0].headers["accept-encoding"] == "gzip"

    def test_one_raw_chunk_bomb_is_cut_without_inflating_it(self) -> None:
        import tracemalloc

        bomb = gzip.compress(b"\0" * (64 * 1024 * 1024))
        assert len(bomb) < 128 * 1024

        class OneChunk(httpx.SyncByteStream):
            # A network stream: one raw chunk, not read by httpx beforehand.
            def __iter__(self) -> Iterator[bytes]:
                yield bomb

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, stream=OneChunk(), headers={"content-encoding": "gzip"}
            )

        tracemalloc.start()
        try:
            outcome = _fetch(handler).outcome
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert outcome == "invalid"
        # The bomb inflates to 64 MiB; the client holds at most about the cap.
        assert peak < 3 * MAX_BODY_BYTES

    @pytest.mark.parametrize("coding", ["br", "deflate", "zstd", "gzip, gzip", "x"])
    def test_other_content_codings_invalid(self, coding: str) -> None:
        raw = json.dumps(_body("lodash.json")).encode()

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, stream=_Stream(raw), headers={"content-encoding": coding}
            )

        assert _fetch(handler).outcome == "invalid"

    def test_identity_coding_ok(self) -> None:
        raw = json.dumps(_body("lodash.json")).encode()

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, stream=_Stream(raw), headers={"content-encoding": "identity"}
            )

        assert _fetch(handler).outcome == "ok"

    def test_truncated_gzip_invalid(self) -> None:
        raw = gzip.compress(json.dumps(_body("lodash.json")).encode())

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                stream=_Stream(raw[: len(raw) // 2]),
                headers={"content-encoding": "gzip"},
            )

        assert _fetch(handler).outcome == "invalid"

    def test_gzip_in_many_chunks_ok(self) -> None:
        raw = gzip.compress(json.dumps(_body("lodash.json")).encode())

        class Chunks(httpx.SyncByteStream):
            def __iter__(self) -> Iterator[bytes]:
                for i in range(0, len(raw), 7):
                    yield raw[i : i + 7]

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, stream=Chunks(), headers={"content-encoding": "gzip"}
            )

        assert _fetch(handler).outcome == "ok"

    def test_total_version_characters_capped(self) -> None:
        cap = upstream_client.MAX_VERSION_CHARS
        assert cap == 2 * 1024 * 1024
        count = cap // 256 + 1
        versions = [
            {"versionKey": {"system": "MAVEN", "name": "g:a", "version": f"{i:0>256}"}}
            for i in range(count)
        ]
        body = {"packageKey": {"system": "MAVEN", "name": "g:a"}, "versions": versions}
        assert _fetch(_json_handler(body), system="MAVEN", name="g:a").outcome == (
            "invalid"
        )

    def test_many_short_versions_ok(self) -> None:
        versions = [
            {"versionKey": {"system": "NPM", "name": "lodash", "version": f"1.0.{i}"}}
            for i in range(50_000)
        ]
        body = {"packageKey": {"system": "NPM", "name": "lodash"}, "versions": versions}
        assert _fetch(_json_handler(body)).outcome == "ok"
