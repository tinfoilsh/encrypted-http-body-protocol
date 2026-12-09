"""MLKEM768-X25519 (X-Wing) as a pyhpke KEM (draft-ietf-hpke-pq, KEM id 0x647a).

pyhpke ships no post-quantum KEM, so this plugs the hybrid into its
``CipherSuite`` through ``KEMInterface``. ML-KEM-768 and X25519 come from
``cryptography``; only the combiner and the seed expansion live here.
"""

from __future__ import annotations

import hashlib
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from pyhpke.kem_interface import KEMInterface
from pyhpke.kem_key import KEMKeyPair
from pyhpke.kem_key_interface import KEMKeyInterface

from .protocol import KEM_MLKEM768_X25519

PUBLIC_KEY_SIZE = 1216  # ML-KEM-768 encapsulation key (1184) || X25519 public key (32)
ENC_SIZE = 1120  # ML-KEM-768 ciphertext (1088) || X25519 ephemeral public key (32)
_PQ_PK = 1184
_PQ_CT = 1088
# Combiner label from draft-connolly-cfrg-xwing-kem; matches Go crypto/hpke pq.go.
_LABEL = b"\\.//^\\"


class _KEMId:
    """pyhpke reads ``kem.id.value`` to build the HPKE suite_id."""

    value = KEM_MLKEM768_X25519


class XWingPublicKey(KEMKeyInterface):
    def __init__(self, raw: bytes) -> None:
        if len(raw) != PUBLIC_KEY_SIZE:
            raise ValueError(f"public key must be {PUBLIC_KEY_SIZE} bytes, got {len(raw)}")
        # from_public_bytes rejects ML-KEM coefficients outside [0, q) (FIPS 203).
        pq = MLKEM768PublicKey.from_public_bytes(raw[:_PQ_PK])
        t = X25519PublicKey.from_public_bytes(raw[_PQ_PK:])
        super().__init__((pq, t))
        self._raw = bytes(raw)

    def to_public_bytes(self) -> bytes:
        return self._raw


class XWingPrivateKey(KEMKeyInterface):
    def __init__(self, seed: bytes) -> None:
        if len(seed) != 32:
            raise ValueError(f"private key seed must be 32 bytes, got {len(seed)}")
        expanded = hashlib.shake_256(seed).digest(96)
        pq = MLKEM768PrivateKey.from_seed_bytes(expanded[:64])
        t = X25519PrivateKey.from_private_bytes(expanded[64:])
        super().__init__((pq, t))
        self._seed = bytes(seed)
        self.public_key = XWingPublicKey(
            pq.public_key().public_bytes_raw() + t.public_key().public_bytes_raw()
        )

    def to_private_bytes(self) -> bytes:
        return self._seed

    def to_public_bytes(self) -> bytes:
        return self.public_key.to_public_bytes()


def _combine(ss_pq: bytes, ss_t: bytes, ct_t: bytes, pk_t: bytes) -> bytes:
    return hashlib.sha3_256(ss_pq + ss_t + ct_t + pk_t + _LABEL).digest()


class XWing(KEMInterface):
    id = _KEMId()  # type: ignore[assignment]

    def deserialize_public_key(self, key: bytes) -> KEMKeyInterface:
        return XWingPublicKey(key)

    def deserialize_private_key(self, key: bytes) -> KEMKeyInterface:
        return XWingPrivateKey(key)

    def derive_key_pair(self, ikm: bytes) -> KEMKeyPair:
        # draft-ietf-hpke-pq DeriveKeyPair with the SHAKE256 one-stage KDF:
        # seed = LabeledDerive(ikm, "DeriveKeyPair", "", 32); matches Go crypto/hpke.
        h = hashlib.shake_256()
        h.update(ikm)
        h.update(b"HPKE-v1" + b"KEM" + KEM_MLKEM768_X25519.to_bytes(2, "big"))
        h.update(len(b"DeriveKeyPair").to_bytes(2, "big") + b"DeriveKeyPair")
        h.update((32).to_bytes(2, "big"))
        sk = XWingPrivateKey(h.digest(32))
        return KEMKeyPair(sk, sk.public_key)

    def encap(
        self,
        pkr: KEMKeyInterface,
        sks: Optional[KEMKeyInterface] = None,
        eks: Optional[KEMKeyPair] = None,
    ) -> tuple[bytes, bytes]:
        # X-Wing defines no AuthEncap and this path takes its own randomness.
        if sks is not None or eks is not None:
            raise ValueError("X-Wing supports neither authenticated mode nor a supplied ephemeral key")
        pq, t = pkr.raw
        ss_pq, ct_pq = pq.encapsulate()
        ek = X25519PrivateKey.generate()
        ct_t = ek.public_key().public_bytes_raw()
        ss = _combine(ss_pq, ek.exchange(t), ct_t, t.public_bytes_raw())
        return ss, ct_pq + ct_t

    def decap(
        self, enc: bytes, skr: KEMKeyInterface, pks: Optional[KEMKeyInterface] = None
    ) -> bytes:
        if pks is not None:
            raise ValueError("X-Wing supports no authenticated mode")
        if len(enc) != ENC_SIZE:
            raise ValueError(f"encapsulated key must be {ENC_SIZE} bytes, got {len(enc)}")
        pq, t = skr.raw
        ct_t = enc[_PQ_CT:]
        ss_t = t.exchange(X25519PublicKey.from_public_bytes(ct_t))
        return _combine(pq.decapsulate(enc[:_PQ_CT]), ss_t, ct_t, t.public_key().public_bytes_raw())
