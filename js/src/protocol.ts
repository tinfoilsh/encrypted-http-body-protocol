/**
 * Protocol constants for EHBP (Encrypted HTTP Body Protocol)
 */
export const PROTOCOL = {
  ENCAPSULATED_KEY_HEADER: 'Ehbp-Encapsulated-Key',
  RESPONSE_NONCE_HEADER: 'Ehbp-Response-Nonce',
  KEYS_MEDIA_TYPE: 'application/ohttp-keys',
  KEYS_PATH: '/.well-known/hpke-keys',
  PROBLEM_JSON_MEDIA_TYPE: 'application/problem+json',
  KEY_CONFIG_PROBLEM_TYPE: 'urn:ietf:params:ehbp:error:key-config',
} as const;

/** Plaintext bytes sealed per request frame (SPEC 4.3); bounds memory while streaming. */
export const REQUEST_FRAME_BYTES = 64 * 1024;

/**
 * HPKE suite configuration matching the Go implementation
 */
export const HPKE_CONFIG = {
  KEM: 0x0020, // X25519 HKDF SHA256
  KDF: 0x0001, // HKDF SHA256
  AEAD: 0x0002 // AES-256-GCM
} as const;

/** Supported KEMs, most preferred first, with public key and enc sizes (SPEC 3.2). */
export const KEMS = [
  { id: 0x647a, npk: 1216, nenc: 1120 }, // MLKEM768-X25519
  { id: 0x0020, npk: 32, nenc: 32 }, // DHKEM(X25519, HKDF-SHA256)
] as const;

export const REQUEST_ENC_LENGTHS: readonly number[] = KEMS.map((k) => k.nenc);
