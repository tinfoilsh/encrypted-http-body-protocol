"""Protocol constants for the encrypted HTTP body protocol (EHBP).

These values are shared with the Go, JS, Rust, and Swift implementations and
MUST NOT diverge; they define the on-the-wire format and the HPKE/HKDF labels.
"""

ENCAPSULATED_KEY_HEADER = "Ehbp-Encapsulated-Key"
RESPONSE_NONCE_HEADER = "Ehbp-Response-Nonce"
KEYS_MEDIA_TYPE = "application/ohttp-keys"
KEYS_PATH = "/.well-known/hpke-keys"
PROBLEM_JSON_MEDIA_TYPE = "application/problem+json"
KEY_CONFIG_PROBLEM_TYPE = "urn:ietf:params:ehbp:error:key-config"

KEY_ID = 0
KEM_X25519_HKDF_SHA256 = 0x0020
KEM_MLKEM768_X25519 = 0x647a
# Supported KEMs, most preferred first, with (Npk, Nenc) (SPEC 3.2).
KEM_SIZES = {KEM_MLKEM768_X25519: (1216, 1120), KEM_X25519_HKDF_SHA256: (32, 32)}
KDF_HKDF_SHA256 = 0x0001
AEAD_AES_256_GCM = 0x0002

HPKE_REQUEST_INFO = b"ehbp request"
EXPORT_LABEL = b"ehbp response"

EXPORT_LENGTH = 32
REQUEST_ENC_LENGTH = 32  # DHKEM(X25519); MLKEM768-X25519 enc is 1120 bytes
REQUEST_ENC_LENGTHS = frozenset(nenc for _, nenc in KEM_SIZES.values())
RESPONSE_NONCE_LENGTH = 32
AES256_KEY_LENGTH = 32
AES_GCM_NONCE_LENGTH = 12

RESPONSE_KEY_LABEL = b"key"
RESPONSE_NONCE_LABEL = b"nonce"

LENGTH_PREFIX_SIZE = 4
MAX_CHUNK_LENGTH = 0xFFFFFFFF  # framing limit: the length prefix is a u32
# Receive-side bound on a single response frame, enforced before buffering.
# Matches the other SDKs' response decryptors; the send path is not capped.
MAX_RESPONSE_CHUNK_LENGTH = 64 * 1024 * 1024
MAX_SEQUENCE = (1 << 64) - 1
