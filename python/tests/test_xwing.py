"""MLKEM768-X25519 KEM and SPEC 3.2 config selection."""

import pytest

from ehbp import ServerIdentity
from ehbp.errors import InvalidKeyConfigError, UnsupportedSuiteError
from ehbp.identity import _new_suite
from ehbp.protocol import (
    AEAD_AES_256_GCM,
    KDF_HKDF_SHA256,
    KEM_MLKEM768_X25519,
    KEM_X25519_HKDF_SHA256,
    KEY_ID,
)
from ehbp.xwing import ENC_SIZE, PUBLIC_KEY_SIZE, XWing

HYBRID = _new_suite(KEM_MLKEM768_X25519)
HYBRID_KP = XWing().derive_key_pair(b"ehbp-python-test-xwing-ikm")
HYBRID_PK = HYBRID_KP.public_key.to_public_bytes()


def _config(kem_id: int, public_key: bytes, kdf: int = KDF_HKDF_SHA256) -> bytes:
    return (
        bytes([KEY_ID])
        + kem_id.to_bytes(2, "big")
        + public_key
        + (4).to_bytes(2, "big")
        + kdf.to_bytes(2, "big")
        + AEAD_AES_256_GCM.to_bytes(2, "big")
    )


def test_xwing_hpke_roundtrip():
    assert len(HYBRID_PK) == PUBLIC_KEY_SIZE
    enc, sender = HYBRID.create_sender_context(HYBRID_KP.public_key, info=b"ehbp request")
    assert len(enc) == ENC_SIZE
    recipient = HYBRID.create_recipient_context(
        enc, HYBRID_KP.private_key, info=b"ehbp request"
    )
    assert recipient.open(sender.seal(b"hello", b""), b"") == b"hello"
    assert sender.export(b"ehbp response", 32) == recipient.export(b"ehbp response", 32)


def test_prefers_hybrid_regardless_of_order():
    x = _config(KEM_X25519_HKDF_SHA256, bytes([7]) * 32)
    h = _config(KEM_MLKEM768_X25519, HYBRID_PK)
    for data in (x + h, h + x, h):
        identity = ServerIdentity.unmarshal_public_config(data)
        assert identity.public_key_bytes() == HYBRID_PK
        assert identity.marshal_public_config() == h
    enc_x = ServerIdentity(bytes([7]) * 32).encrypt_request_body(b"x").encapsulated_key
    enc_h = ServerIdentity.unmarshal_public_config(h).encrypt_request_body(b"x").encapsulated_key
    assert (len(enc_x), len(enc_h)) == (32, ENC_SIZE)


def test_hybrid_is_required():
    x = _config(KEM_X25519_HKDF_SHA256, bytes([7]) * 32)
    h = _config(KEM_MLKEM768_X25519, HYBRID_PK)
    unknown = _config(0x0010, bytes(65))
    for data in (x, x + unknown, unknown + x, unknown + h):
        with pytest.raises(UnsupportedSuiteError):
            ServerIdentity.unmarshal_public_config(data)


def test_broken_second_config_rejects_all():
    x = _config(KEM_X25519_HKDF_SHA256, bytes([7]) * 32)
    h = _config(KEM_MLKEM768_X25519, HYBRID_PK)
    with pytest.raises(UnsupportedSuiteError):
        ServerIdentity.unmarshal_public_config(x + h[:-4] + bytes([0, 3]) + h[-2:])
    with pytest.raises(InvalidKeyConfigError):
        ServerIdentity.unmarshal_public_config(x + h[:100])
    with pytest.raises(InvalidKeyConfigError):
        bad = _config(KEM_MLKEM768_X25519, b"\xff" * PUBLIC_KEY_SIZE)
        ServerIdentity.unmarshal_public_config(bad)


def test_derive_key_pair_matches_go_reference():
    """The conformance hybrid key was derived in Go from this IKM (gen_fixtures.py)."""
    import hashlib
    import json
    from pathlib import Path

    from ehbp.xwing import XWing

    fixtures = json.loads(
        (Path(__file__).resolve().parents[2] / "test-vectors/conformance/config.json").read_text()
    )
    fixture = next(f for f in fixtures if f["id"] == "parse-config-mlkem768-x25519")
    expected = fixture["expect"]["body_hex"]
    ikm = hashlib.sha256(b"ehbp conformance mlkem768-x25519 key").digest()
    assert XWing().derive_key_pair(ikm).public_key.to_public_bytes().hex() == expected
