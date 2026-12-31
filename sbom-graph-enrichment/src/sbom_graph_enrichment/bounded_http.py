"""The worker's HTTP client, with every response body read under a bound.

Certifiers read third-party answers with ``client.get(...).json()``. Left to
httpx, that reads a body of any size, and inflates a gzip, deflate, brotli
or zstd body without limit: a body of under 100 KiB can become 64 MiB in one
step (the same fault as review finding L4 in ``upstream/client.py``).
:func:`bounded_client` builds an ``httpx.Client`` whose event hooks bound
every response it receives, so each certifier, and anything else given the
worker's client (:func:`~sbom_graph_enrichment.persistence_helpers.get_http_client`),
is covered without a per-call helper:

* the request asks for ``Accept-Encoding: gzip`` only;
* a response whose ``Content-Encoding`` is neither identity nor ``gzip``, or
  whose ``Content-Length`` is over :data:`MAX_BODY_BYTES`, is refused before
  its body is read;
* otherwise the raw body is wrapped: gzip is inflated here with
  ``zlib.decompressobj(...).decompress(data, max_length)``, at most
  :data:`_STEP` bytes at a time, and the read stops with
  :class:`ResponseBodyRefused` as soon as more than :data:`MAX_BODY_BYTES`
  raw or decoded bytes have arrived, or when gzip is malformed or
  truncated. httpx then sees an identity body and decodes nothing.

The refusal is an ``httpx.DecodingError`` with a fixed message: the task
layer retries it like any other HTTP failure, ``upstream/client.py`` maps it
to ``invalid``, and nothing from the body is ever logged (AGENTS.md
rule 10).

Event hooks run before httpx reads the body (``Client.send`` reads after
``_send_handling_redirects`` has called them), for ``get``/``post`` and for
``stream`` alike.
"""

from __future__ import annotations

import zlib
from collections.abc import Iterator
from typing import Any

import httpx

#: Decoded (and raw) body cap per response. OSV and ClearlyDefined answers
#: for large packages run to a few MiB; 32 MiB leaves room and keeps one
#: parsed body well inside the worker's memory limit.
MAX_BODY_BYTES = 32 * 1024 * 1024
#: Largest piece inflated at once, so no single step holds much memory.
_STEP = 64 * 1024
_IDENTITY_CODINGS = frozenset({"", "identity"})
#: 16 + MAX_WBITS: a gzip header and trailer, as Content-Encoding: gzip has.
_GZIP_WBITS = 16 + zlib.MAX_WBITS
#: Marks a client built here (see :func:`is_bounded`).
_MARK = "_sbom_graph_bounded"


class ResponseBodyRefused(httpx.DecodingError):
    """A response body was too large, or its content coding was refused.

    The message is fixed; it never contains any of the body.
    """


def _refuse(response: httpx.Response, reason: str) -> ResponseBodyRefused:
    return ResponseBodyRefused(
        f"response body refused: {reason}", request=response.request
    )


class _BoundedStream(httpx.SyncByteStream):
    """Yields the decoded body of ``inner``, never more than ``limit`` bytes."""

    def __init__(
        self,
        inner: httpx.SyncByteStream,
        response: httpx.Response,
        *,
        gzip: bool,
        limit: int,
    ) -> None:
        self._inner = inner
        self._response = response
        self._gzip = gzip
        self._limit = limit

    def __iter__(self) -> Iterator[bytes]:
        inflater = zlib.decompressobj(_GZIP_WBITS) if self._gzip else None
        raw_size = 0
        size = 0
        try:
            for raw in self._inner:
                raw_size += len(raw)
                if raw_size > self._limit:
                    raise _refuse(self._response, "too large")
                if inflater is None:
                    size += len(raw)
                    if size > self._limit:
                        raise _refuse(self._response, "too large")
                    yield raw
                    continue
                data = raw
                while data:
                    out = inflater.decompress(data, min(_STEP, self._limit - size + 1))
                    tail = b"" if inflater.eof else inflater.unconsumed_tail
                    if not out and tail == data:
                        # No progress: never loop on it.
                        raise _refuse(self._response, "malformed gzip")
                    data = tail
                    size += len(out)
                    if size > self._limit:
                        raise _refuse(self._response, "too large")
                    if out:
                        yield out
            if inflater is not None:
                rest = inflater.flush()
                size += len(rest)
                if size > self._limit:
                    raise _refuse(self._response, "too large")
                if not inflater.eof:
                    raise _refuse(self._response, "truncated gzip")
                if rest:
                    yield rest
        except zlib.error:
            raise _refuse(self._response, "malformed gzip") from None

    def close(self) -> None:
        self._inner.close()


def _ask_for_gzip_only(request: httpx.Request) -> None:
    """Request hook: the only coding :class:`_BoundedStream` inflates."""
    request.headers["Accept-Encoding"] = "gzip"


def _bound_body(response: httpx.Response, limit: int) -> None:
    """Response hook body: refuse early or wrap the raw stream."""
    coding = response.headers.get("content-encoding", "").strip().lower()
    if coding not in _IDENTITY_CODINGS and coding != "gzip":
        raise _refuse(response, "content coding")
    if response.is_stream_consumed:
        # Only an in-memory response (a test transport) arrives already
        # read and decoded; a network response is always a raw stream.
        if len(response.content) > limit:
            raise _refuse(response, "too large")
        return
    length = response.headers.get("content-length", "").strip()
    if length.isdigit() and int(length) > limit:
        raise _refuse(response, "too large")
    if not isinstance(response.stream, httpx.SyncByteStream):
        raise _refuse(response, "not a synchronous stream")
    response.stream = _BoundedStream(
        response.stream, response, gzip=coding == "gzip", limit=limit
    )
    # httpx must not decode again what the stream has inflated; the declared
    # length is of the compressed body.
    for header in ("content-encoding", "content-length"):
        if header in response.headers:
            del response.headers[header]


def bounded_client(*, limit: int = MAX_BODY_BYTES, **kwargs: Any) -> httpx.Client:
    """An ``httpx.Client`` whose response bodies are bounded (module doc).

    Args:
        limit: Most raw or decoded bytes accepted per response.
        **kwargs: Passed to ``httpx.Client`` (``timeout``, ``transport`` in
            tests). ``event_hooks`` may not be given: the hooks are the bound.

    Returns:
        The client; :func:`is_bounded` is true for it.
    """
    if "event_hooks" in kwargs:
        raise ValueError("event_hooks are set by bounded_client")

    def bound(response: httpx.Response) -> None:
        _bound_body(response, limit)

    client = httpx.Client(
        event_hooks={"request": [_ask_for_gzip_only], "response": [bound]},
        **kwargs,
    )
    setattr(client, _MARK, True)
    return client


def is_bounded(client: object) -> bool:
    """Whether ``client`` was built by :func:`bounded_client`."""
    return getattr(client, _MARK, False) is True
