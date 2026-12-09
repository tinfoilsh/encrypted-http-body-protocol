"""Drop-in httpx transports that encrypt request bodies and decrypt responses.

These let any httpx-based client (for example the OpenAI SDK) speak EHBP by
wrapping an existing inner transport::

    identity = ServerIdentity.from_public_key_hex(attested_hpke_key_hex)
    transport = EHBPTransport(identity, inner=tls_pinned_transport)
    client = httpx.Client(transport=transport)

Request bodies are sealed to the server's HPKE public key; bodyless requests
pass through unchanged. An encrypted response is returned only once the first
chunk of its body has authenticated (SPEC Section 5.3): the transport reads
from the inner response until then, so a 1xx or 2xx response that carries no
authenticated chunk never reaches the caller, even with ``stream=True``. A 4xx
or 5xx response may carry an empty body, and one without
``Ehbp-Response-Nonce`` is passed through unauthenticated (SPEC 5.3). The
rest of the body is decrypted as it is read, so server-sent event streams work
without buffering, and a failure in a later chunk is raised while reading.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import cast

import httpx

from ._http import (
    DEFAULT_MAX_RESPONSE_BYTES,
    raise_for_key_config_mismatch,
    is_success,
    response_nonce_for_status,
)
from .derive import AsyncFrameReader, FrameDecryptor, FrameReader, derive_response_keys
from .errors import ChunkTooLargeError
from .identity import ServerIdentity
from .protocol import ENCAPSULATED_KEY_HEADER, RESPONSE_NONCE_HEADER
from .session import SessionRecoveryToken

_FRAMING_HEADERS = ("content-length", "transfer-encoding")


def _bodyless_passthrough(request: httpx.Request) -> httpx.Request:
    """The same request with an empty body, for a stream that yielded nothing."""
    headers = httpx.Headers(request.headers)
    for name in _FRAMING_HEADERS:
        if name in headers:
            del headers[name]
    return httpx.Request(
        method=request.method,
        url=request.url,
        headers=headers,
        content=b"",
        extensions=request.extensions,
    )


def _read_capped(stream: httpx.SyncByteStream, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    for chunk in stream:
        total += len(chunk)
        if total > max_bytes:
            raise ChunkTooLargeError("response body exceeds maximum allowed size")
        chunks.append(chunk)
    return b"".join(chunks)


async def _aread_capped(stream: httpx.AsyncByteStream, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    async for chunk in stream:
        total += len(chunk)
        if total > max_bytes:
            raise ChunkTooLargeError("response body exceeds maximum allowed size")
        chunks.append(chunk)
    return b"".join(chunks)


def _encrypted_headers(request: httpx.Request, encapsulated_key: bytes) -> httpx.Headers:
    headers = httpx.Headers(request.headers)
    for name in _FRAMING_HEADERS:
        if name in headers:
            del headers[name]
    headers[ENCAPSULATED_KEY_HEADER] = encapsulated_key.hex()
    return headers


def _decrypted_headers(response: httpx.Response) -> httpx.Headers:
    headers = httpx.Headers(response.headers)
    # The decrypted body length differs from the encrypted Content-Length, so
    # drop it and let the end of the stream delimit the body.
    if "content-length" in headers:
        del headers["content-length"]
    return headers


def _buffered_response(response: httpx.Response, body: bytes) -> httpx.Response:
    return httpx.Response(
        status_code=response.status_code,
        headers=response.headers,
        content=body,
        extensions=response.extensions,
    )


def _make_decryptor(
    token: SessionRecoveryToken, nonce: bytes, max_bytes: int, status: int
) -> FrameDecryptor:
    key_material = derive_response_keys(token.exported_secret, token.request_enc, nonce)
    return FrameDecryptor(key_material, max_bytes, require_frame=is_success(status))


class _DecryptingByteStream(httpx.SyncByteStream):
    """The decrypted body: ``first`` is the plaintext of the chunk that already
    authenticated (``None`` when the body was empty), and the rest is read from
    ``frames`` one chunk at a time."""

    def __init__(
        self, response: httpx.Response, frames: FrameReader, first: bytes | None
    ) -> None:
        self._response = response
        self._frames = frames
        self._first = first

    def __iter__(self) -> Iterator[bytes]:
        try:
            plaintext, self._first = self._first, None
            while plaintext is not None:
                # A chunk sealing an empty plaintext carries no data.
                if plaintext:
                    yield plaintext
                plaintext = self._frames.next()
        finally:
            self._response.close()

    def close(self) -> None:
        self._response.close()


class _AsyncDecryptingByteStream(httpx.AsyncByteStream):
    """The asynchronous form of :class:`_DecryptingByteStream`."""

    def __init__(
        self, response: httpx.Response, frames: AsyncFrameReader, first: bytes | None
    ) -> None:
        self._response = response
        self._frames = frames
        self._first = first

    async def __aiter__(self) -> AsyncIterator[bytes]:
        try:
            plaintext, self._first = self._first, None
            while plaintext is not None:
                if plaintext:
                    yield plaintext
                plaintext = await self._frames.next()
        finally:
            await self._response.aclose()

    async def aclose(self) -> None:
        await self._response.aclose()


class EHBPTransport(httpx.BaseTransport):
    """A synchronous httpx transport that speaks EHBP over an inner transport."""

    def __init__(
        self,
        identity: ServerIdentity,
        *,
        inner: httpx.BaseTransport | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        self._identity = identity
        self._inner = inner if inner is not None else httpx.HTTPTransport()
        self._max_response_bytes = max_response_bytes

    @classmethod
    def from_public_key_hex(
        cls,
        public_key_hex: str,
        *,
        inner: httpx.BaseTransport | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> EHBPTransport:
        return cls(
            ServerIdentity.from_public_key_hex(public_key_hex),
            inner=inner,
            max_response_bytes=max_response_bytes,
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        # The stream alone decides whether a body exists: headers are caller
        # supplied, and trusting Content-Length: 0 forwarded a non-empty
        # stream in plaintext. Peeking an empty stream costs nothing.
        encrypted = self._identity.encrypt_request_stream(
            cast(httpx.SyncByteStream, request.stream)
        )
        if encrypted is None:
            return self._inner.handle_request(_bodyless_passthrough(request))

        enc_request = httpx.Request(
            method=request.method,
            url=request.url,
            headers=_encrypted_headers(request, encrypted.encapsulated_key),
            content=encrypted.frames,
            extensions=request.extensions,
        )
        response = self._inner.handle_request(enc_request)
        return self._decrypt_response(response, encrypted.token)

    def _decrypt_response(
        self, response: httpx.Response, token: SessionRecoveryToken
    ) -> httpx.Response:
        if RESPONSE_NONCE_HEADER not in response.headers:
            try:
                body = _read_capped(
                    cast(httpx.SyncByteStream, response.stream), self._max_response_bytes
                )
            finally:
                response.close()
            raise_for_key_config_mismatch(response.status_code, response.headers, body)
            nonce = response_nonce_for_status(response.status_code, response.headers)
            if nonce is None:
                return _buffered_response(response, body)
        else:
            try:
                nonce = response_nonce_for_status(response.status_code, response.headers)
            except BaseException:
                response.close()
                raise

        assert nonce is not None
        # Hold the response back until a chunk authenticates (SPEC 5.3): until
        # then its status and headers may be forged, and a caller acting on
        # them without reading the body would never learn.
        try:
            decryptor = _make_decryptor(
                token, nonce, self._max_response_bytes, response.status_code
            )
            frames = FrameReader(cast(httpx.SyncByteStream, response.stream), decryptor)
            first = frames.next()
        except BaseException:
            response.close()
            raise
        return httpx.Response(
            status_code=response.status_code,
            headers=_decrypted_headers(response),
            stream=_DecryptingByteStream(response, frames, first),
            extensions=response.extensions,
        )

    def close(self) -> None:
        self._inner.close()


class AsyncEHBPTransport(httpx.AsyncBaseTransport):
    """An asynchronous httpx transport that speaks EHBP over an inner transport."""

    def __init__(
        self,
        identity: ServerIdentity,
        *,
        inner: httpx.AsyncBaseTransport | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        self._identity = identity
        self._inner = inner if inner is not None else httpx.AsyncHTTPTransport()
        self._max_response_bytes = max_response_bytes

    @classmethod
    def from_public_key_hex(
        cls,
        public_key_hex: str,
        *,
        inner: httpx.AsyncBaseTransport | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> AsyncEHBPTransport:
        return cls(
            ServerIdentity.from_public_key_hex(public_key_hex),
            inner=inner,
            max_response_bytes=max_response_bytes,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        encrypted = await self._identity.encrypt_request_stream_async(
            cast(httpx.AsyncByteStream, request.stream)
        )
        if encrypted is None:
            return await self._inner.handle_async_request(_bodyless_passthrough(request))

        enc_request = httpx.Request(
            method=request.method,
            url=request.url,
            headers=_encrypted_headers(request, encrypted.encapsulated_key),
            content=encrypted.frames,
            extensions=request.extensions,
        )
        response = await self._inner.handle_async_request(enc_request)
        return await self._decrypt_response(response, encrypted.token)

    async def _decrypt_response(
        self, response: httpx.Response, token: SessionRecoveryToken
    ) -> httpx.Response:
        if RESPONSE_NONCE_HEADER not in response.headers:
            try:
                body = await _aread_capped(
                    cast(httpx.AsyncByteStream, response.stream), self._max_response_bytes
                )
            finally:
                await response.aclose()
            raise_for_key_config_mismatch(response.status_code, response.headers, body)
            nonce = response_nonce_for_status(response.status_code, response.headers)
            if nonce is None:
                return _buffered_response(response, body)
        else:
            try:
                nonce = response_nonce_for_status(response.status_code, response.headers)
            except BaseException:
                await response.aclose()
                raise

        assert nonce is not None
        # Hold the response back until a chunk authenticates (SPEC 5.3).
        try:
            decryptor = _make_decryptor(
                token, nonce, self._max_response_bytes, response.status_code
            )
            frames = AsyncFrameReader(cast(httpx.AsyncByteStream, response.stream), decryptor)
            first = await frames.next()
        except BaseException:
            await response.aclose()
            raise
        return httpx.Response(
            status_code=response.status_code,
            headers=_decrypted_headers(response),
            stream=_AsyncDecryptingByteStream(response, frames, first),
            extensions=response.extensions,
        )

    async def aclose(self) -> None:
        await self._inner.aclose()
