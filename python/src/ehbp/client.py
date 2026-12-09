"""Synchronous EHBP client transport built on httpx.

The client encrypts request bodies to the server's HPKE public key and decrypts
the bound response body; a streamed response is yielded only once the first
chunk of its body has authenticated. It passes through nonce-less non-success
responses, fails closed on nonce-less successes or invalid nonces, and enforces
several defensive constraints (single configured origin, no credentials in URLs,
reserved protocol headers cannot be overridden, redirects disabled, response
size capped).
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from typing import IO, Any

import httpx
from httpx._client import UseClientDefault
from httpx._types import TimeoutTypes

from ._http import (
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TIMEOUT,
)
from ._http import (
    raise_for_key_config_mismatch as _raise_for_key_config_mismatch,
)
from ._http import (
    is_success as _is_success,
    response_nonce_for_status as _response_nonce_for_status,
)
from .derive import FrameReader
from .errors import ChunkTooLargeError, InvalidInputError, InvalidKeyConfigError
from .identity import REQUEST_FRAME_SIZE, EncryptedRequestStream, ServerIdentity
from .protocol import (
    ENCAPSULATED_KEY_HEADER,
    KEYS_MEDIA_TYPE,
    KEYS_PATH,
    RESPONSE_NONCE_HEADER,
)
from .session import SessionRecoveryToken

_RESERVED_REQUEST_HEADERS = frozenset(
    {
        "content-length",
        "transfer-encoding",
        "host",
        ENCAPSULATED_KEY_HEADER.lower(),
        RESPONSE_NONCE_HEADER.lower(),
    }
)

# bytes-like and str are buffered; an iterable of bytes or a binary file is
# stream-encrypted frame by frame without ever being held in memory.
Body = bytes | bytearray | str | Iterable[bytes] | IO[bytes] | None
HeadersInput = Mapping[str, str] | None
# Per-request timeout: anything httpx accepts, or USE_CLIENT_DEFAULT to keep
# the http_client's.
TimeoutInput = TimeoutTypes | UseClientDefault


@dataclass
class Response:
    status_code: int
    headers: httpx.Headers
    content: bytes

    def text(self, encoding: str = "utf-8") -> str:
        return self.content.decode(encoding)

    def json(self) -> Any:
        return json.loads(self.content)


@dataclass
class StreamingResponse:
    status_code: int
    headers: httpx.Headers
    _chunks: Iterator[bytes]

    def __iter__(self) -> Iterator[bytes]:
        return self._chunks

    def iter_bytes(self) -> Iterator[bytes]:
        return self._chunks


class Client:
    def __init__(
        self,
        base_url: str | httpx.URL,
        identity: ServerIdentity,
        *,
        http_client: httpx.Client | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        self._base_url = _normalize_base_url(base_url)
        self._identity = identity
        self._http = http_client or _default_http_client()
        self._max_response_bytes = max_response_bytes
        self._token_lock = threading.Lock()
        self._last_token: SessionRecoveryToken | None = None
        self._request_generation = 0

    @classmethod
    def discover(
        cls,
        base_url: str,
        *,
        http_client: httpx.Client | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> Client:
        """Fetch the server key configuration and build a client."""
        base = _normalize_base_url(base_url)
        http = http_client or _default_http_client()
        response = http.get(base.join(KEYS_PATH), follow_redirects=False)
        if response.status_code // 100 != 2:
            raise InvalidKeyConfigError(
                f"server returned status {response.status_code} while fetching key configuration"
            )
        content_type = response.headers.get("content-type", "")
        if content_type != KEYS_MEDIA_TYPE:
            raise InvalidKeyConfigError(f"server returned invalid key content type: {content_type}")
        identity = ServerIdentity.unmarshal_public_config(response.content)
        return cls(
            base,
            identity,
            http_client=http,
            max_response_bytes=max_response_bytes,
        )

    @classmethod
    def with_config(
        cls,
        base_url: str,
        hpke_config: bytes,
        *,
        http_client: httpx.Client | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> Client:
        identity = ServerIdentity.unmarshal_public_config(hpke_config)
        return cls(
            base_url,
            identity,
            http_client=http_client,
            max_response_bytes=max_response_bytes,
        )

    @classmethod
    def with_public_key_hex(
        cls,
        base_url: str,
        public_key_hex: str,
        *,
        http_client: httpx.Client | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> Client:
        identity = ServerIdentity.from_public_key_hex(public_key_hex)
        return cls(
            base_url,
            identity,
            http_client=http_client,
            max_response_bytes=max_response_bytes,
        )

    @property
    def server_identity(self) -> ServerIdentity:
        return self._identity

    def get_session_recovery_token(self) -> SessionRecoveryToken | None:
        with self._token_lock:
            return self._last_token

    def take_session_recovery_token(self) -> SessionRecoveryToken | None:
        with self._token_lock:
            token = self._last_token
            self._last_token = None
            return token

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        body: Body = None,
        json_body: Any = None,
        headers: HeadersInput = None,
        timeout: TimeoutInput = httpx.USE_CLIENT_DEFAULT,
    ) -> Response:
        """Send a request and return the whole decrypted response.

        ``timeout`` applies to this request only and overrides the
        ``http_client``'s timeout. httpx's read timeout is an idle timeout:
        it bounds each wait between reads, not the whole response.
        """
        url = self._resolve_url(path_or_url)
        request_headers, source = self._prepare_body(headers, body, json_body)
        generation = self._begin_request()
        encrypted = self._encrypt(source)

        if encrypted is None:
            with self._http.stream(
                method,
                url,
                headers=request_headers,
                content=None,
                follow_redirects=False,
                timeout=timeout,
            ) as resp:
                raw = self._read_body_capped(resp)
                return Response(resp.status_code, resp.headers, raw)

        request_headers[ENCAPSULATED_KEY_HEADER] = encrypted.encapsulated_key.hex()
        token = encrypted.token
        self._publish_token(generation, token)
        try:
            with self._http.stream(
                method,
                url,
                headers=request_headers,
                content=encrypted.frames,
                follow_redirects=False,
                timeout=timeout,
            ) as resp:
                status = resp.status_code
                response_headers = resp.headers
                raw = self._read_body_capped(resp)
            _raise_for_key_config_mismatch(status, response_headers, raw)
            response_nonce = _response_nonce_for_status(status, response_headers)
            if response_nonce is None:
                self._clear_token_if_current(generation)
                return Response(status, response_headers, raw)
            decrypted = token.decrypt_response_body(
                response_nonce, raw, require_frame=_is_success(status)
            )
        except BaseException:
            self._clear_token_if_current(generation)
            raise
        self._clear_token_if_current(generation)
        return Response(status, response_headers, decrypted)

    def get(
        self,
        path_or_url: str,
        *,
        headers: HeadersInput = None,
        timeout: TimeoutInput = httpx.USE_CLIENT_DEFAULT,
    ) -> Response:
        return self.request("GET", path_or_url, headers=headers, timeout=timeout)

    def delete(
        self,
        path_or_url: str,
        *,
        headers: HeadersInput = None,
        timeout: TimeoutInput = httpx.USE_CLIENT_DEFAULT,
    ) -> Response:
        return self.request("DELETE", path_or_url, headers=headers, timeout=timeout)

    def post(
        self,
        path_or_url: str,
        *,
        body: Body = None,
        json_body: Any = None,
        headers: HeadersInput = None,
        timeout: TimeoutInput = httpx.USE_CLIENT_DEFAULT,
    ) -> Response:
        return self.request(
            "POST", path_or_url, body=body, json_body=json_body, headers=headers, timeout=timeout
        )

    def put(
        self,
        path_or_url: str,
        *,
        body: Body = None,
        json_body: Any = None,
        headers: HeadersInput = None,
        timeout: TimeoutInput = httpx.USE_CLIENT_DEFAULT,
    ) -> Response:
        return self.request(
            "PUT", path_or_url, body=body, json_body=json_body, headers=headers, timeout=timeout
        )

    @contextmanager
    def stream(
        self,
        method: str,
        path_or_url: str,
        *,
        body: Body = None,
        json_body: Any = None,
        headers: HeadersInput = None,
        timeout: TimeoutInput = httpx.USE_CLIENT_DEFAULT,
    ) -> Iterator[StreamingResponse]:
        """Send a request and yield its response, decrypted as it is read.

        An encrypted response is yielded only once the first chunk of its body
        has authenticated (SPEC Section 5.3); a chunk sealing an empty
        plaintext counts. If that chunk fails to authenticate, the body ends
        before any chunk on a response with a status below 400, or reading
        fails first, entering the ``with`` block raises (for example
        :class:`~ehbp.errors.AEADDecryptFailedError` or
        :class:`~ehbp.errors.FramingTruncatedError`) and the connection is
        closed. A failure in a later chunk is raised while iterating the body.
        The status and headers themselves are not authenticated (SPEC 7.5).

        ``timeout`` behaves as in :meth:`request`; its read timeout bounds
        each gap between response chunks, so a long-lived stream that goes
        quiet needs a read timeout longer than its longest silence.
        """
        url = self._resolve_url(path_or_url)
        request_headers, source = self._prepare_body(headers, body, json_body)
        generation = self._begin_request()
        encrypted = self._encrypt(source)

        if encrypted is None:
            with self._http.stream(
                method,
                url,
                headers=request_headers,
                content=None,
                follow_redirects=False,
                timeout=timeout,
            ) as resp:
                yield StreamingResponse(resp.status_code, resp.headers, resp.iter_bytes())
            return

        request_headers[ENCAPSULATED_KEY_HEADER] = encrypted.encapsulated_key.hex()
        token = encrypted.token
        self._publish_token(generation, token)
        try:
            with self._http.stream(
                method,
                url,
                headers=request_headers,
                content=encrypted.frames,
                follow_redirects=False,
                timeout=timeout,
            ) as resp:
                status = resp.status_code
                response_headers = resp.headers
                if RESPONSE_NONCE_HEADER not in response_headers:
                    raw = self._read_body_capped(resp)
                    self._clear_token_if_current(generation)
                    _raise_for_key_config_mismatch(status, response_headers, raw)
                    response_nonce = _response_nonce_for_status(status, response_headers)
                    if response_nonce is None:
                        yield StreamingResponse(status, response_headers, iter((raw,)))
                        return
                else:
                    response_nonce = _response_nonce_for_status(status, response_headers)
                assert response_nonce is not None
                decryptor = token.create_response_decryptor(
                    response_nonce,
                    max_chunk_length=self._max_response_bytes,
                    require_frame=_is_success(status),
                )
                frames = FrameReader(resp.iter_bytes(), decryptor)
                # Hold the response back until a chunk authenticates (SPEC
                # 5.3): until then its status and headers may be forged, and a
                # caller acting on them without reading the body would never
                # learn. A failure here closes the connection on the way out.
                first = frames.next()
                if first is None:
                    self._clear_token_if_current(generation)
                yield StreamingResponse(
                    status,
                    response_headers,
                    self._decrypt_stream(frames, first, generation),
                )
        except GeneratorExit:
            raise
        except BaseException:
            self._clear_token_if_current(generation)
            raise

    def _decrypt_stream(
        self,
        frames: FrameReader,
        first: Optional[bytes],
        generation: int,
    ) -> Iterator[bytes]:
        """The decrypted body: ``first`` is the plaintext of the chunk that
        already authenticated (``None`` when the body was empty), and the rest
        is read from ``frames`` one chunk at a time."""
        if first is None:
            return
        try:
            plaintext: Optional[bytes] = first
            while plaintext is not None:
                # A chunk sealing an empty plaintext carries no data.
                if plaintext:
                    yield plaintext
                plaintext = frames.next()
            self._clear_token_if_current(generation)
        except GeneratorExit:
            raise
        except BaseException:
            self._clear_token_if_current(generation)
            raise

    def _prepare_body(
        self, headers: HeadersInput, body: Body, json_body: Any
    ) -> tuple[httpx.Headers, bytes | Iterable[bytes]]:
        request_headers = self._prepare_headers(headers)
        if json_body is not None:
            if body is not None:
                raise InvalidInputError("provide either body or json_body, not both")
            request_headers["content-type"] = "application/json"
            return request_headers, json.dumps(json_body).encode("utf-8")
        return request_headers, _as_body_source(body)

    def _encrypt(self, source: bytes | Iterable[bytes]) -> EncryptedRequestStream | None:
        """Frame-by-frame encryption for bytes and iterables alike; None when bodyless."""
        chunks = (source,) if isinstance(source, bytes) else source
        return self._identity.encrypt_request_stream(chunks)

    def _prepare_headers(self, headers: HeadersInput) -> httpx.Headers:
        prepared = httpx.Headers(headers or {})
        for name in prepared:
            if name.lower() in _RESERVED_REQUEST_HEADERS:
                raise InvalidInputError(
                    f"reserved request header cannot be set by callers: {name}"
                )
        return prepared

    def _read_body_capped(self, resp: httpx.Response) -> bytes:
        chunks = []
        total = 0
        for chunk in resp.iter_bytes():
            total += len(chunk)
            if total > self._max_response_bytes:
                raise ChunkTooLargeError("response body exceeds maximum allowed size")
            chunks.append(chunk)
        return b"".join(chunks)

    def _resolve_url(self, path_or_url: str) -> httpx.URL:
        url = self._base_url.join(path_or_url)
        if not _same_origin(self._base_url, url):
            raise InvalidInputError(
                f"request URL must use the configured origin: "
                f"{self._base_url.scheme}://{self._base_url.netloc.decode('ascii')}"
            )
        if url.username or url.password:
            raise InvalidInputError("request URL must not include credentials")
        return url

    def _begin_request(self) -> int:
        with self._token_lock:
            self._request_generation += 1
            self._last_token = None
            return self._request_generation

    def _publish_token(self, generation: int, token: SessionRecoveryToken) -> None:
        with self._token_lock:
            if self._request_generation == generation:
                self._last_token = token

    def _clear_token_if_current(self, generation: int) -> None:
        with self._token_lock:
            if self._request_generation == generation:
                self._last_token = None


def _default_http_client() -> httpx.Client:
    return httpx.Client(follow_redirects=False, timeout=DEFAULT_TIMEOUT)


def _as_body_source(body: Body) -> bytes | Iterable[bytes]:
    if body is None:
        return b""
    if isinstance(body, str):
        return body.encode("utf-8")
    if isinstance(body, (bytes, bytearray)):
        return bytes(body)
    read = getattr(body, "read", None)
    if callable(read):
        return iter(lambda: read(REQUEST_FRAME_SIZE), b"")
    if isinstance(body, Iterable):
        return body
    raise InvalidInputError("body must be bytes, str, an iterable of bytes, a binary file, or None")


def _normalize_base_url(raw: str | httpx.URL) -> httpx.URL:
    url = httpx.URL(raw)
    if not url.host:
        raise InvalidInputError("base URL must include an HTTP origin")
    if url.username or url.password:
        raise InvalidInputError("base URL must not include credentials")
    if url.scheme not in ("http", "https"):
        raise InvalidInputError("base URL scheme must be http or https")
    path = url.path or "/"
    if not path.endswith("/"):
        path = path + "/"
    return httpx.URL(scheme=url.scheme, host=url.host, port=url.port, path=path)


def _origin(url: httpx.URL) -> tuple[str, str | None, int]:
    port = url.port if url.port is not None else (443 if url.scheme == "https" else 80)
    return (url.scheme, url.host, port)


def _same_origin(left: httpx.URL, right: httpx.URL) -> bool:
    return _origin(left) == _origin(right)
