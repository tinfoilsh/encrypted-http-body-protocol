"""Response key derivation and chunk framing (SPEC Sections 4.3 and 4.4).

Request bodies are sealed with HPKE directly (see :mod:`ehbp.identity`).
Response bodies use AES-256-GCM under keys derived from the request's HPKE
context via raw HKDF (RFC 5869), following OHTTP (RFC 9458):

    salt = enc || response_nonce
    prk  = HKDF-Extract(salt, exported_secret)
    key  = HKDF-Expand(prk, "key", 32)
    base = HKDF-Expand(prk, "nonce", 12)

The per-chunk nonce is ``base XOR seq`` with ``seq`` big-endian in the low 8
bytes. Raw HKDF and AES-GCM come from the audited ``cryptography`` package so
the derivation matches the Go/Rust/JS clients byte-for-byte.
"""

from __future__ import annotations

import struct
from collections.abc import AsyncIterable, Iterable
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from .errors import (
    AEADDecryptFailedError,
    ChunkTooLargeError,
    FramingTruncatedError,
    InvalidInputError,
    SequenceOverflowError,
)
from .protocol import (
    AES256_KEY_LENGTH,
    AES_GCM_NONCE_LENGTH,
    EXPORT_LENGTH,
    LENGTH_PREFIX_SIZE,
    MAX_CHUNK_LENGTH,
    MAX_RESPONSE_CHUNK_LENGTH,
    MAX_SEQUENCE,
    REQUEST_ENC_LENGTHS,
    RESPONSE_KEY_LABEL,
    RESPONSE_NONCE_LABEL,
    RESPONSE_NONCE_LENGTH,
)


@dataclass
class ResponseKeyMaterial:
    """Derived AES-256-GCM key and base nonce for one response."""

    key: bytes
    nonce_base: bytes

    def __repr__(self) -> str:
        return "ResponseKeyMaterial(key='[redacted]', nonce_base='[redacted]')"


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    h = hmac.HMAC(salt, hashes.SHA256())
    h.update(ikm)
    return h.finalize()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=info).derive(prk)


def derive_response_keys(
    exported_secret: bytes, request_enc: bytes, response_nonce: bytes
) -> ResponseKeyMaterial:
    if len(exported_secret) != EXPORT_LENGTH:
        raise InvalidInputError(
            f"exported secret must be {EXPORT_LENGTH} bytes, got {len(exported_secret)}"
        )
    if len(request_enc) not in REQUEST_ENC_LENGTHS:
        raise InvalidInputError(
            f"request enc must be the Nenc of a supported KEM, got {len(request_enc)}"
        )
    if len(response_nonce) != RESPONSE_NONCE_LENGTH:
        raise InvalidInputError(
            f"response nonce must be {RESPONSE_NONCE_LENGTH} bytes, got {len(response_nonce)}"
        )

    salt = bytes(request_enc) + bytes(response_nonce)
    prk = _hkdf_extract(salt, bytes(exported_secret))
    key = _hkdf_expand(prk, RESPONSE_KEY_LABEL, AES256_KEY_LENGTH)
    nonce_base = _hkdf_expand(prk, RESPONSE_NONCE_LABEL, AES_GCM_NONCE_LENGTH)
    return ResponseKeyMaterial(key=key, nonce_base=nonce_base)


def compute_nonce(nonce_base: bytes, seq: int) -> bytes:
    if len(nonce_base) != AES_GCM_NONCE_LENGTH:
        raise InvalidInputError(f"nonce base must be {AES_GCM_NONCE_LENGTH} bytes")
    if seq < 0 or seq > MAX_SEQUENCE:
        raise InvalidInputError("response chunk sequence out of range")
    nonce = bytearray(nonce_base)
    for i in range(8):
        nonce[AES_GCM_NONCE_LENGTH - 1 - i] ^= (seq >> (i * 8)) & 0xFF
    return bytes(nonce)


def encrypt_chunk(km: ResponseKeyMaterial, seq: int, plaintext: bytes) -> bytes:
    nonce = compute_nonce(km.nonce_base, seq)
    try:
        return AESGCM(km.key).encrypt(nonce, bytes(plaintext), b"")
    except Exception as err:  # noqa: BLE001 - normalize to a stable error shape
        raise InvalidInputError("failed to encrypt chunk") from err


def decrypt_chunk(km: ResponseKeyMaterial, seq: int, ciphertext: bytes) -> bytes:
    nonce = compute_nonce(km.nonce_base, seq)
    try:
        return AESGCM(km.key).decrypt(nonce, bytes(ciphertext), b"")
    except Exception as err:  # noqa: BLE001 - do not leak the failing crypto stage
        raise AEADDecryptFailedError("failed to decrypt chunk") from err


def frame_chunk(ciphertext: bytes) -> bytes:
    length = len(ciphertext)
    if length > MAX_CHUNK_LENGTH:
        raise InvalidInputError("ciphertext chunk is too large")
    return struct.pack(">I", length) + bytes(ciphertext)


def decrypt_framed_response(
    km: ResponseKeyMaterial, body: bytes, *, require_frame: bool = True
) -> bytes:
    decryptor = FrameDecryptor(km, require_frame=require_frame)
    chunks = decryptor.push(body)
    decryptor.finish()
    return b"".join(chunks)


class FrameDecryptor:
    """Incrementally decrypts a length-prefixed AEAD stream.

    Feed network bytes with :meth:`push` (returns any fully decrypted plaintext
    chunks) and call :meth:`finish` at end-of-stream to detect a truncated
    trailing chunk. Zero-length frames are skipped without consuming a sequence
    number, matching the framing rules in SPEC Section 4.3.

    :meth:`feed` and :meth:`pop` are the one-frame-at-a-time form of
    :meth:`push`: :meth:`pop` opens at most one buffered frame and returns its
    plaintext even when it is empty, so a caller can tell that a chunk has
    authenticated (see :attr:`authenticated`).

    :meth:`finish` also fails a stream in which no chunk authenticated: a
    response that claims success must carry one (SPEC Section 5.3). Pass
    ``require_frame=False`` only for a 4xx or 5xx response, which may be empty.
    """

    def __init__(
        self,
        km: ResponseKeyMaterial,
        max_chunk_length: int = MAX_RESPONSE_CHUNK_LENGTH,
        *,
        require_frame: bool = True,
    ) -> None:
        self._km = km
        self._require_frame = require_frame
        self._buffer = bytearray()
        self._seq = 0
        self._max_chunk_length = max_chunk_length

    @property
    def authenticated(self) -> bool:
        """Whether at least one chunk has authenticated."""
        return self._seq > 0

    def push(self, data: bytes) -> list[bytes]:
        self.feed(data)
        chunks: list[bytes] = []
        while True:
            plaintext = self.pop()
            if plaintext is None:
                return chunks
            if plaintext:
                chunks.append(plaintext)

    def feed(self, data: bytes) -> None:
        """Buffer encrypted bytes without opening any frame."""
        self._buffer += data

    def pop(self) -> Optional[bytes]:
        """Open the next complete buffered frame.

        Returns its plaintext, which is empty for a chunk that sealed no data,
        or ``None`` when no complete frame is buffered.
        """
        while True:
            if len(self._buffer) < LENGTH_PREFIX_SIZE:
                return None
            chunk_len = struct.unpack_from(">I", self._buffer, 0)[0]
            if chunk_len == 0:
                del self._buffer[:LENGTH_PREFIX_SIZE]
                continue
            if chunk_len > self._max_chunk_length:
                raise ChunkTooLargeError("response chunk exceeds maximum allowed size")
            if len(self._buffer) < LENGTH_PREFIX_SIZE + chunk_len:
                return None

            ciphertext = bytes(
                self._buffer[LENGTH_PREFIX_SIZE : LENGTH_PREFIX_SIZE + chunk_len]
            )
            del self._buffer[: LENGTH_PREFIX_SIZE + chunk_len]
            plaintext = decrypt_chunk(self._km, self._seq, ciphertext)
            if self._seq >= MAX_SEQUENCE:
                raise SequenceOverflowError("response chunk sequence overflow")
            self._seq += 1
            return plaintext

    def finish(self) -> None:
        if self._buffer:
            raise FramingTruncatedError("truncated encrypted response chunk")
        if self._require_frame and self._seq == 0:
            raise FramingTruncatedError("response ended before any authenticated chunk")


class FrameReader:
    """Reads authenticated chunks, one at a time, from an encrypted body.

    Shared by the first-chunk gate (SPEC Section 5.3), which reads until one
    chunk authenticates before a response is handed to the caller, and by the
    stream that delivers the rest of the body, so sequence numbers continue
    across the two.
    """

    def __init__(self, source: Iterable[bytes], decryptor: FrameDecryptor) -> None:
        self._source = iter(source)
        self._decryptor = decryptor

    def next(self) -> Optional[bytes]:
        """Return the plaintext of the next authenticated chunk, possibly empty.

        Returns ``None`` at a clean end of the body. Raises on a framing, size,
        authentication or read failure, and at the end of a body that needed
        a chunk and carried none.
        """
        while True:
            plaintext = self._decryptor.pop()
            if plaintext is not None:
                return plaintext
            data = next(self._source, None)
            if data is None:
                self._decryptor.finish()
                return None
            self._decryptor.feed(data)


class AsyncFrameReader:
    """The asynchronous form of :class:`FrameReader`."""

    def __init__(self, source: AsyncIterable[bytes], decryptor: FrameDecryptor) -> None:
        self._source = source.__aiter__()
        self._decryptor = decryptor

    async def next(self) -> Optional[bytes]:
        """As :meth:`FrameReader.next`."""
        while True:
            plaintext = self._decryptor.pop()
            if plaintext is not None:
                return plaintext
            try:
                data = await self._source.__anext__()
            except StopAsyncIteration:
                self._decryptor.finish()
                return None
            self._decryptor.feed(data)
