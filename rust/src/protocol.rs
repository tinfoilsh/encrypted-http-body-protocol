pub const ENCAPSULATED_KEY_HEADER: &str = "Ehbp-Encapsulated-Key";
pub const RESPONSE_NONCE_HEADER: &str = "Ehbp-Response-Nonce";
pub const KEYS_MEDIA_TYPE: &str = "application/ohttp-keys";
pub const KEYS_PATH: &str = "/.well-known/hpke-keys";
pub const PROBLEM_JSON_MEDIA_TYPE: &str = "application/problem+json";
pub const KEY_CONFIG_PROBLEM_TYPE: &str = "urn:ietf:params:ehbp:error:key-config";

pub const KEY_ID: u8 = 0;
pub const KEM_X25519_HKDF_SHA256: u16 = 0x0020;
pub const KEM_MLKEM768_X25519: u16 = 0x647a;
pub const KDF_HKDF_SHA256: u16 = 0x0001;
pub const AEAD_AES_256_GCM: u16 = 0x0002;

pub const HPKE_REQUEST_INFO: &[u8] = b"ehbp request";
pub const EXPORT_LABEL: &[u8] = b"ehbp response";
pub const EXPORT_LENGTH: usize = 32;
/// DHKEM(X25519) enc and public key size.
pub const REQUEST_ENC_LENGTH: usize = 32;
pub const MLKEM768_X25519_PUBLIC_KEY_LENGTH: usize = 1216;
pub const MLKEM768_X25519_ENC_LENGTH: usize = 1120;

/// True when `n` is the Nenc of a supported KEM (SPEC 3.2).
pub fn is_request_enc_length(n: usize) -> bool {
    n == REQUEST_ENC_LENGTH || n == MLKEM768_X25519_ENC_LENGTH
}
pub const RESPONSE_NONCE_LENGTH: usize = 32;
pub const AES256_KEY_LENGTH: usize = 32;
pub const AES_GCM_NONCE_LENGTH: usize = 12;
pub const RESPONSE_KEY_LABEL: &[u8] = b"key";
pub const RESPONSE_NONCE_LABEL: &[u8] = b"nonce";
