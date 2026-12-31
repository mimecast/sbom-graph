"""Every certifier's HTTP response body is read under a size bound.

Requirement (2026-12-30, certifier review, item 2): the certifiers read
bodies with ``client.get(...).json()`` / ``client.post(...).json()``, so a
third party (or anything on the path) could send an unbounded body, or a
small gzip body that httpx inflates without limit. The worker's shared
client (:func:`sbom_graph_enrichment.persistence_helpers.get_http_client`)
now asks for gzip only, refuses any other content coding, inflates gzip
itself in bounded steps, and stops at
:data:`sbom_graph_enrichment.bounded_http.MAX_BODY_BYTES` decoded bytes, as
``upstream/client.py`` does for GetPackage (review finding L4).
"""

from __future__ import annotations

import gzip
import json
import tracemalloc
from collections.abc import Iterator
from unittest.mock import patch

import httpx
import pytest

from sbom_graph_enrichment import bounded_http, persistence_helpers
from sbom_graph_enrichment.bounded_http import (
    MAX_BODY_BYTES,
    ResponseBodyRefused,
    bounded_client,
)
from sbom_graph_enrichment.certifiers import (
    depsdev,
    eol,
    ossindex,
    osv,
    scorecard,
    source_repo,
)
from sbom_graph_enrichment.certifiers.depsdev import DepsDevCertifier
from sbom_graph_enrichment.certifiers.eol import EOLCertifier
from sbom_graph_enrichment.certifiers.license import LicenseCertifier
from sbom_graph_enrichment.certifiers.ossindex import OSSIndexCertifier
from sbom_graph_enrichment.certifiers.osv import OSVCertifier
from sbom_graph_enrichment.certifiers.scorecard import ScorecardCertifier
from sbom_graph_enrichment.certifiers.source_repo import SourceRepoCertifier

pytestmark = pytest.mark.usefixtures("external_packages_only")

EXTERNAL_PURL = "pkg:npm/lodash@4.17.21"


class _Raw(httpx.SyncByteStream):
    """A network-like stream: httpx neither pre-reads nor decodes it."""

    def __init__(self, *chunks: bytes) -> None:
        self._chunks = chunks

    def __iter__(self) -> Iterator[bytes]:
        yield from self._chunks


def _client(handler) -> httpx.Client:
    return bounded_client(transport=httpx.MockTransport(handler))


def _gzip_handler(body: bytes, seen: list[httpx.Request] | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        return httpx.Response(
            200, stream=_Raw(gzip.compress(body)), headers={"content-encoding": "gzip"}
        )

    return handler


def _certifiers():
    return [
        pytest.param(OSVCertifier, id="osv"),
        pytest.param(LicenseCertifier, id="clearlydefined"),
        pytest.param(OSSIndexCertifier, id="ossindex"),
        pytest.param(
            lambda: ScorecardCertifier(repo_url="https://github.com/lodash/lodash"),
            id="scorecard",
        ),
        pytest.param(DepsDevCertifier, id="depsdev"),
        pytest.param(EOLCertifier, id="eol"),
        pytest.param(SourceRepoCertifier, id="source_repo"),
    ]


@pytest.fixture(autouse=True)
def _no_rate_limit():
    with (
        patch.object(osv, "_bucket"),
        patch.object(scorecard, "_bucket"),
        patch.object(ossindex, "_bucket"),
        patch.object(depsdev, "_bucket"),
        patch.object(eol, "_bucket"),
        patch.object(source_repo, "_bucket"),
    ):
        yield


class TestSharedClient:
    def test_worker_client_is_bounded(self, monkeypatch) -> None:
        monkeypatch.setattr(persistence_helpers, "_process_http_client", None)
        client = persistence_helpers.get_http_client()
        try:
            assert bounded_http.is_bounded(client)
        finally:
            client.close()
            monkeypatch.setattr(persistence_helpers, "_process_http_client", None)

    def test_worker_init_client_is_bounded(self, monkeypatch) -> None:
        monkeypatch.setattr(persistence_helpers, "_process_http_client", None)
        with patch.object(persistence_helpers, "create_persistence"):
            persistence_helpers._on_worker_process_init()
        client = persistence_helpers._process_http_client
        try:
            assert client is not None and bounded_http.is_bounded(client)
        finally:
            if client is not None:
                client.close()
            monkeypatch.setattr(persistence_helpers, "_process_http_client", None)
            monkeypatch.setattr(persistence_helpers, "_process_persistence", None)

    def test_plain_client_is_not_bounded(self) -> None:
        with httpx.Client() as client:
            assert not bounded_http.is_bounded(client)

    def test_asks_for_gzip_only(self) -> None:
        seen: list[httpx.Request] = []
        with _client(_gzip_handler(b"{}", seen)) as client:
            client.get("https://api.osv.dev/v1/query")
        assert seen[0].headers["accept-encoding"] == "gzip"


class TestBodies:
    def test_gzip_body_is_decoded(self) -> None:
        body = json.dumps({"vulns": []}).encode()
        with _client(_gzip_handler(body)) as client:
            assert client.get("https://api.osv.dev/").json() == {"vulns": []}

    def test_identity_body_under_cap(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, stream=_Raw(b'{"a": ', b"1}"))

        with _client(handler) as client:
            assert client.get("https://api.osv.dev/").json() == {"a": 1}

    def test_in_memory_body_under_cap(self) -> None:
        with _client(lambda r: httpx.Response(200, json={"a": 1})) as client:
            assert client.get("https://api.osv.dev/").json() == {"a": 1}

    def test_identity_body_over_cap_refused(self) -> None:
        chunk = b"a" * (1024 * 1024)
        count = MAX_BODY_BYTES // len(chunk) + 1

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, stream=_Raw(*([chunk] * count)))

        with _client(handler) as client, pytest.raises(ResponseBodyRefused):
            client.get("https://api.osv.dev/")

    def test_in_memory_body_over_cap_refused(self) -> None:
        big = b"a" * (MAX_BODY_BYTES + 1)
        with (
            _client(lambda r: httpx.Response(200, content=big)) as client,
            pytest.raises(ResponseBodyRefused),
        ):
            client.get("https://api.osv.dev/")

    def test_declared_length_over_cap_refused_before_reading(self) -> None:
        read: list[bool] = []

        class Watch(httpx.SyncByteStream):
            def __iter__(self) -> Iterator[bytes]:
                read.append(True)
                yield b"{}"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                stream=Watch(),
                headers={"content-length": str(MAX_BODY_BYTES + 1)},
            )

        with _client(handler) as client, pytest.raises(ResponseBodyRefused):
            client.get("https://api.osv.dev/")
        assert read == []

    @pytest.mark.parametrize("coding", ["br", "deflate", "zstd", "gzip, gzip", "x"])
    def test_other_content_codings_refused(self, coding: str) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, stream=_Raw(b"{}"), headers={"content-encoding": coding}
            )

        with _client(handler) as client, pytest.raises(ResponseBodyRefused):
            client.get("https://api.osv.dev/")

    def test_truncated_gzip_refused(self) -> None:
        data = gzip.compress(b"{}" * 1000)[:-8]

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, stream=_Raw(data), headers={"content-encoding": "gzip"}
            )

        with _client(handler) as client, pytest.raises(ResponseBodyRefused):
            client.get("https://api.osv.dev/")

    def test_malformed_gzip_refused(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                stream=_Raw(b"not gzip at all"),
                headers={"content-encoding": "gzip"},
            )

        with _client(handler) as client, pytest.raises(ResponseBodyRefused):
            client.get("https://api.osv.dev/")

    def test_refusal_is_a_decoding_error(self) -> None:
        # upstream/client.py maps httpx.DecodingError to "invalid".
        assert issubclass(ResponseBodyRefused, httpx.DecodingError)

    def test_streamed_read_is_bounded_too(self) -> None:
        bomb = gzip.compress(b"\0" * (MAX_BODY_BYTES * 2))
        with (
            _client(
                lambda r: httpx.Response(
                    200, stream=_Raw(bomb), headers={"content-encoding": "gzip"}
                )
            ) as client,
            client.stream("GET", "https://api.deps.dev/") as response,
            pytest.raises(ResponseBodyRefused),
        ):
            for _ in response.iter_raw():
                pass


class TestDecompressionBomb:
    @pytest.mark.parametrize("make", _certifiers())
    def test_one_chunk_bomb_is_cut_without_inflating_it(self, make) -> None:
        # 64 MiB of zeros in one raw chunk of well under 1 MiB.
        bomb = gzip.compress(b"\0" * (64 * 1024 * 1024))
        assert len(bomb) < 1024 * 1024

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, stream=_Raw(bomb), headers={"content-encoding": "gzip"}
            )

        with _client(handler) as client:
            tracemalloc.start()
            try:
                with pytest.raises(ResponseBodyRefused):
                    make().enrich(EXTERNAL_PURL, client=client)
                _current, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
        # The bomb inflates to 64 MiB; the reader holds at most about the cap.
        assert peak < 2 * MAX_BODY_BYTES

    @pytest.mark.parametrize("make", _certifiers())
    def test_normal_gzip_answer_still_parsed(self, make) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            body: object = (
                []
                if request.url.host
                in (
                    "ossindex.sonatype.org",
                    "endoflife.date",
                )
                else {}
            )
            return httpx.Response(
                200,
                stream=_Raw(gzip.compress(json.dumps(body).encode())),
                headers={"content-encoding": "gzip"},
            )

        with _client(handler) as client:
            assert isinstance(make().enrich(EXTERNAL_PURL, client=client), list)


class TestUpstreamClientThroughBoundedClient:
    """refresh_upstream_latest passes the worker's client to fetch_package."""

    def _fetch(self, handler):
        from sbom_graph_enrichment.upstream.client import fetch_package

        with _client(handler) as client:
            return fetch_package(client, "NPM", "lodash", deadline=1e18)

    def test_gzip_answer_ok(self) -> None:
        from tests.test_upstream_client import _body

        raw = json.dumps(_body("lodash.json")).encode()
        assert self._fetch(_gzip_handler(raw)).outcome == "ok"

    def test_bomb_invalid(self) -> None:
        bomb = gzip.compress(b"\0" * (64 * 1024 * 1024))
        outcome = self._fetch(
            lambda r: httpx.Response(
                200, stream=_Raw(bomb), headers={"content-encoding": "gzip"}
            )
        ).outcome
        assert outcome == "invalid"
