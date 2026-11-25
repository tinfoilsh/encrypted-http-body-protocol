"""crypto: the five primitives, bytes in and bytes out, and Crypto, the core's trait over them."""

from __future__ import annotations

import os

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import pump
from .._gen import EHBPEvents as ev
from .._gen import _dafny

# crypto: one native call each, bytes in, bytes out. A failure is an empty
# result (or ok False for aead_open), which the core rejects by length.
# The cryptography package: X25519 (raw output; the core refuses an all-zero one), HMAC, AESGCM; os.urandom.


def x25519(scalar: bytes, point: bytes) -> bytes:
    try:
        priv = X25519PrivateKey.from_private_bytes(scalar)
        return priv.exchange(X25519PublicKey.from_public_bytes(point))
    except Exception:  # noqa: BLE001 - a failure is an empty result
        return b""


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    try:
        h = hmac.HMAC(key, hashes.SHA256())
        h.update(data)
        return h.finalize()
    except Exception:  # noqa: BLE001 - a failure is an empty result
        return b""


def aead_seal(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    try:
        return AESGCM(key).encrypt(nonce, plaintext, b"")
    except Exception:  # noqa: BLE001 - a failure is an empty result
        return b""


def aead_open(key: bytes, nonce: bytes, ciphertext: bytes) -> tuple[bool, bytes]:
    try:
        return True, AESGCM(key).decrypt(nonce, ciphertext, b"")
    except Exception:  # noqa: BLE001 - a failure is an empty result
        return False, b""


def random_bytes(length: int) -> bytes:
    try:
        return os.urandom(length)
    except Exception:  # noqa: BLE001 - a failure is an empty result
        return b""


class Crypto(ev.Crypto):
    """The core's Crypto: each method converts at the runtime boundary and calls one binding."""

    def X25519(self, scalar: _dafny.Seq, point: _dafny.Seq) -> _dafny.Seq:
        return pump.seq(x25519(pump.bytes_(scalar), pump.bytes_(point)))

    def HmacSha256(self, key: _dafny.Seq, data: _dafny.Seq) -> _dafny.Seq:
        return pump.seq(hmac_sha256(pump.bytes_(key), pump.bytes_(data)))

    def AeadSeal(self, key: _dafny.Seq, nonce: _dafny.Seq, plaintext: _dafny.Seq) -> _dafny.Seq:
        return pump.seq(aead_seal(pump.bytes_(key), pump.bytes_(nonce), pump.bytes_(plaintext)))

    def AeadOpen(self, key: _dafny.Seq, nonce: _dafny.Seq, ciphertext: _dafny.Seq) -> tuple[bool, _dafny.Seq]:
        ok, plaintext = aead_open(pump.bytes_(key), pump.bytes_(nonce), pump.bytes_(ciphertext))
        return ok, pump.seq(plaintext)

    def RandomBytes(self, length: int) -> _dafny.Seq:
        return pump.seq(random_bytes(length))
