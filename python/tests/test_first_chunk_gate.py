"""A response is handed to the caller only after its first chunk authenticates.

SPEC Section 5.3: for a 1xx/2xx response carrying a response nonce, the client
must not expose the status, headers or body until a chunk has authenticated.
These tests drive the streaming paths (``Client.stream`` and the httpx
transports with ``stream=True``), where the body would otherwise be read
lazily, with response bodies scripted frame by frame.
"""

import asyncio
import os
import threading
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from typing import Callable, Union

import httpx
import pytest

from conftest import DEFAULT_BASE_URL, MockServer
from ehbp import AsyncEHBPTransport, Client, EHBPTransport, ServerIdentity
from ehbp.derive import ResponseKeyMaterial, derive_response_keys, encrypt_chunk, frame_chunk
from ehbp.errors import AEADDecryptFailedError, FramingTruncatedError
from ehbp.protocol import ENCAPSULATED_KEY_HEADER, RESPONSE_NONCE_HEADER, RESPONSE_NONCE_LENGTH

URL = "https://server.example/v1/echo"
# How long a held-back frame waits to be released before the test fails
# instead of hanging.
DEADLINE = 5.0

SyncPart = Union[bytes, threading.Event]
AsyncPart = Union[bytes, asyncio.Event]


def sealed(km: ResponseKeyMaterial, seq: int, plaintext: bytes) -> bytes:
    return frame_chunk(encrypt_chunk(km, seq, plaintext))


def garbage_frame() -> bytes:
    """What an on-path attacker can send: a well-formed frame that cannot open."""
    return frame_chunk(os.urandom(32))


class ScriptedStream(httpx.SyncByteStream):
    """Yields its parts in order; an Event holds the rest back until it is set."""

    def __init__(self, parts: "list[SyncPart]") -> None:
        self._parts = parts
        self.closed = False

    def __iter__(self) -> Iterator[bytes]:
        for part in self._parts:
            if isinstance(part, threading.Event):
                if not part.wait(DEADLINE):
                    raise AssertionError("a held-back frame was never released")
                continue
            yield part

    def close(self) -> None:
        self.closed = True


class AsyncScriptedStream(httpx.AsyncByteStream):
    def __init__(self, parts: "list[AsyncPart]") -> None:
        self._parts = parts
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for part in self._parts:
            if isinstance(part, asyncio.Event):
                try:
                    await asyncio.wait_for(part.wait(), DEADLINE)
                except asyncio.TimeoutError:
                    raise AssertionError("a held-back frame was never released") from None
                continue
            yield part

    async def aclose(self) -> None:
        self.closed = True


Script = Callable[[ResponseKeyMaterial], list]


def _respond(server: MockServer, request: httpx.Request, body: bytes, script: Script):
    enc = bytes.fromhex(request.headers[ENCAPSULATED_KEY_HEADER])
    _, exported = server._open_request(enc, body)
    nonce = os.urandom(RESPONSE_NONCE_LENGTH)
    km = derive_response_keys(exported, enc, nonce)
    return {RESPONSE_NONCE_HEADER: nonce.hex()}, script(km)


class Scripted:
    """A sync handler answering every request with ``status`` and the body
    ``script`` builds from the response keys; records the streams it serves."""

    def __init__(self, server: MockServer, status: int, script: Script) -> None:
        self._server = server
        self._status = status
        self._script = script
        self.streams: list[ScriptedStream] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        headers, parts = _respond(self._server, request, request.read(), self._script)
        stream = ScriptedStream(parts)
        self.streams.append(stream)
        return httpx.Response(self._status, headers=headers, stream=stream)


class AsyncScripted(Scripted):
    async def __call__(self, request: httpx.Request) -> httpx.Response:  # type: ignore[override]
        body = await request.aread()
        headers, parts = _respond(self._server, request, body, self._script)
        stream = AsyncScriptedStream(parts)
        self.streams.append(stream)  # type: ignore[arg-type]
        return httpx.Response(self._status, headers=headers, stream=stream)


@contextmanager
def open_stream(kind: str, server: MockServer, handler: Scripted):
    """Send one sealed request on a streaming path; yield (status, body iterator)."""
    identity = ServerIdentity.from_public_key_bytes(server.public_key_bytes)
    inner = httpx.MockTransport(handler)
    if kind == "client":
        client = Client(DEFAULT_BASE_URL, identity, http_client=httpx.Client(transport=inner))
        with client.stream("POST", "/v1/echo", body=b"payload") as response:
            yield response.status_code, response.iter_bytes()
    else:
        transport = EHBPTransport(identity, inner=inner)
        with (
            httpx.Client(transport=transport) as client,
            client.stream("POST", URL, content=b"payload") as response,
        ):
            yield response.status_code, response.iter_bytes()


def run_async(server: MockServer, handler: AsyncScripted, body) -> object:
    """Open a streamed request through AsyncEHBPTransport and run ``body`` on it."""

    async def run() -> object:
        identity = ServerIdentity.from_public_key_bytes(server.public_key_bytes)
        transport = AsyncEHBPTransport(identity, inner=httpx.MockTransport(handler))
        async with (
            httpx.AsyncClient(transport=transport) as client,
            client.stream("POST", URL, content=b"payload") as response,
        ):
            return await body(response)

    return asyncio.run(run())


KINDS = ["client", "transport"]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("status", [200, 403])
def test_forged_response_with_a_garbage_frame_is_never_returned(server, kind, status):
    """A random nonce and a frame that cannot open: the call itself fails."""
    handler = Scripted(server, status, lambda km: [garbage_frame()])
    entered = False
    with pytest.raises(AEADDecryptFailedError):
        with open_stream(kind, server, handler):
            entered = True
    assert not entered
    assert handler.streams[0].closed


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("status", [200, 204, 205])
def test_success_without_any_chunk_is_never_returned(server, kind, status):
    handler = Scripted(server, status, lambda km: [])
    entered = False
    with pytest.raises(FramingTruncatedError):
        with open_stream(kind, server, handler):
            entered = True
    assert not entered
    assert handler.streams[0].closed


@pytest.mark.parametrize("kind", KINDS)
def test_truncated_first_frame_is_never_returned(server, kind):
    handler = Scripted(server, 200, lambda km: [sealed(km, 0, b"data")[:-1]])
    with pytest.raises(FramingTruncatedError):
        with open_stream(kind, server, handler):
            pytest.fail("the response was returned before a chunk authenticated")
    assert handler.streams[0].closed


@pytest.mark.parametrize("kind", KINDS)
def test_sealed_error_may_carry_no_chunk(server, kind):
    handler = Scripted(server, 403, lambda km: [])
    with open_stream(kind, server, handler) as (status, body):
        assert status == 403
        assert b"".join(body) == b""


@pytest.mark.parametrize("kind", KINDS)
def test_empty_first_chunk_releases_the_response_before_the_next_frame(server, kind):
    """A chunk sealing an empty plaintext counts; the gate reads no further."""
    release = threading.Event()
    handler = Scripted(
        server, 200, lambda km: [sealed(km, 0, b""), release, sealed(km, 1, b"rest")]
    )
    # Had the gate waited for the held-back frame, opening would raise after
    # the deadline instead of returning.
    with open_stream(kind, server, handler) as (status, body):
        assert status == 200
        assert not release.is_set()
        release.set()
        assert b"".join(body) == b"rest"


@pytest.mark.parametrize("kind", KINDS)
def test_later_chunks_stream_incrementally_and_fail_at_read_time(server, kind):
    release = threading.Event()
    handler = Scripted(
        server,
        200,
        lambda km: [sealed(km, 0, b"first"), sealed(km, 1, b"second"), release, garbage_frame()],
    )
    with open_stream(kind, server, handler) as (status, body):
        assert status == 200
        # Delivered while the next frame is still held back.
        assert next(body) == b"first"
        assert next(body) == b"second"
        assert not release.is_set()
        release.set()
        with pytest.raises(AEADDecryptFailedError):
            next(body)
    assert handler.streams[0].closed


def test_buffered_transport_request_fails_on_a_forged_response(server):
    handler = Scripted(server, 200, lambda km: [garbage_frame()])
    transport = EHBPTransport(
        ServerIdentity.from_public_key_bytes(server.public_key_bytes),
        inner=httpx.MockTransport(handler),
    )
    with httpx.Client(transport=transport) as client, pytest.raises(AEADDecryptFailedError):
        client.post(URL, content=b"payload")
    assert handler.streams[0].closed


# AsyncEHBPTransport


@pytest.mark.parametrize("status", [200, 403])
def test_async_forged_response_with_a_garbage_frame_is_never_returned(server, status):
    handler = AsyncScripted(server, status, lambda km: [garbage_frame()])

    async def body(response: httpx.Response) -> None:
        pytest.fail("the response was returned before a chunk authenticated")

    with pytest.raises(AEADDecryptFailedError):
        run_async(server, handler, body)
    assert handler.streams[0].closed


@pytest.mark.parametrize("status", [200, 204, 205])
def test_async_success_without_any_chunk_is_never_returned(server, status):
    handler = AsyncScripted(server, status, lambda km: [])

    async def body(response: httpx.Response) -> None:
        pytest.fail("the response was returned before a chunk authenticated")

    with pytest.raises(FramingTruncatedError):
        run_async(server, handler, body)
    assert handler.streams[0].closed


def test_async_sealed_error_may_carry_no_chunk(server):
    handler = AsyncScripted(server, 403, lambda km: [])

    async def body(response: httpx.Response) -> "tuple[int, bytes]":
        return response.status_code, await response.aread()

    assert run_async(server, handler, body) == (403, b"")


def test_async_empty_first_chunk_releases_the_response_before_the_next_frame(server):
    holder: dict = {}

    def script(km: ResponseKeyMaterial) -> list:
        holder["release"] = asyncio.Event()
        return [sealed(km, 0, b""), holder["release"], sealed(km, 1, b"rest")]

    handler = AsyncScripted(server, 200, script)

    async def body(response: httpx.Response) -> bytes:
        assert response.status_code == 200
        assert not holder["release"].is_set()
        holder["release"].set()
        return await response.aread()

    assert run_async(server, handler, body) == b"rest"


def test_async_later_chunks_stream_incrementally_and_fail_at_read_time(server):
    holder: dict = {}

    def script(km: ResponseKeyMaterial) -> list:
        holder["release"] = asyncio.Event()
        return [sealed(km, 0, b"first"), holder["release"], garbage_frame()]

    handler = AsyncScripted(server, 200, script)

    async def body(response: httpx.Response) -> None:
        chunks = response.aiter_bytes()
        assert await chunks.__anext__() == b"first"
        assert not holder["release"].is_set()
        holder["release"].set()
        with pytest.raises(AEADDecryptFailedError):
            await chunks.__anext__()

    run_async(server, handler, body)
    assert handler.streams[0].closed
