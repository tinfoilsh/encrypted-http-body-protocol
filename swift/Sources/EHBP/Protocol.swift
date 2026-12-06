import Foundation

/// Protocol constants for EHBP (Encrypted HTTP Body Protocol)
public enum EHBPProtocol {
    /// Header name for the encapsulated HPKE key
    public static let encapsulatedKeyHeader = "Ehbp-Encapsulated-Key"

    /// Header name for the response nonce
    public static let responseNonceHeader = "Ehbp-Response-Nonce"

    /// Media type for HPKE key configuration
    public static let keysMediaType = "application/ohttp-keys"

    /// Media type of RFC 9457 problem-details error responses
    public static let problemJSONMediaType = "application/problem+json"

    /// Problem type identifying a key configuration mismatch (SPEC 5.4.2)
    public static let keyConfigProblemType = "urn:ietf:params:ehbp:error:key-config"

    /// Largest problem-details body the client inspects; larger ones pass through
    public static let maxProblemDetailsBytes = 64 * 1024

    /// Well-known path for HPKE keys endpoint
    public static let keysPath = "/.well-known/hpke-keys"
}

/// HPKE suite configuration matching the Go implementation
public enum HPKEConfig {
    /// KEM: X25519 HKDF SHA256 (0x0020)
    public static let kem: UInt16 = 0x0020

    /// KEM: MLKEM768-X25519 (0x647a), preferred where the OS provides it (SPEC 3.2)
    public static let kemMLKEM768X25519: UInt16 = 0x647a

    /// KDF: HKDF SHA256 (0x0001)
    public static let kdf: UInt16 = 0x0001

    /// AEAD: AES-256-GCM (0x0002)
    public static let aead: UInt16 = 0x0002
}

/// Cryptographic constants
public enum EHBPConstants {
    /// Info string for HPKE sender/receiver setup
    public static let hpkeRequestInfo = "ehbp request"

    /// Context string for HPKE Export
    public static let exportLabel = "ehbp response"

    /// Length of the exported secret (Nk for AES-256)
    public static let exportLength = 32

    /// Length of the random response nonce: max(Nn, Nk) = max(12, 32) = 32
    public static let responseNonceLength = 32

    /// AES-256 key length
    public static let aes256KeyLength = 32

    /// AES-GCM nonce length
    public static let aesGCMNonceLength = 12

    /// X25519 encapsulated key length
    public static let requestEncLength = 32

    /// MLKEM768-X25519 encapsulated key length (SPEC 3.2)
    public static let requestEncLengthMLKEM768X25519 = 1120

    /// MLKEM768-X25519 public key length (SPEC 3.2)
    public static let publicKeyLengthMLKEM768X25519 = 1216

    /// Whether `count` is the Nenc of a supported KEM (SPEC 3.2)
    public static func isRequestEncLength(_ count: Int) -> Bool {
        count == requestEncLength || count == requestEncLengthMLKEM768X25519
    }

    /// Length of a framed response chunk's big-endian length prefix
    public static let responseLengthPrefixBytes = 4

    /// Label for deriving response key
    public static let responseKeyLabel = "key"

    /// Label for deriving response nonce
    public static let responseNonceLabel = "nonce"

    /// Maximum size of a single framed response chunk the client will buffer
    /// (64 MiB). Bounds memory from an attacker-controlled length prefix.
    public static let maxResponseChunkBytes = 64 * 1024 * 1024
}
