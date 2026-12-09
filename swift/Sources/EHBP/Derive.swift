import Foundation
import Crypto

/// Response key material for AES-256-GCM encryption/decryption (SPEC Section 4.4.1)
public struct ResponseKeyMaterial: Sendable {
    /// 32-byte AES-256 key
    public let key: SymmetricKey

    /// 12-byte base nonce, XORed with chunk index for each chunk
    public let nonceBase: Data

    public init(key: SymmetricKey, nonceBase: Data) {
        self.key = key
        self.nonceBase = nonceBase
    }
}

/// Derives response encryption keys from the HPKE exported secret (SPEC Section 4.4.1)
///
/// Implements OHTTP-style derivation:
/// ```
/// salt = concat(enc, response_nonce)
/// prk = HKDF-Extract(salt, secret)
/// aead_key = HKDF-Expand(prk, "key", 32)
/// aead_nonce = HKDF-Expand(prk, "nonce", 12)
/// ```
public func deriveResponseKeys(
    exportedSecret: Data,
    requestEnc: Data,
    responseNonce: Data
) throws -> ResponseKeyMaterial {
    guard exportedSecret.count == EHBPConstants.exportLength else {
        throw EHBPError(.invalidInput, "exported secret must be \(EHBPConstants.exportLength) bytes, got \(exportedSecret.count)")
    }
    guard EHBPConstants.isRequestEncLength(requestEnc.count) else {
        throw EHBPError(.invalidInput, "request enc must be the Nenc of a supported KEM, got \(requestEnc.count)")
    }
    guard responseNonce.count == EHBPConstants.responseNonceLength else {
        throw EHBPError(.invalidInput, "response nonce must be \(EHBPConstants.responseNonceLength) bytes, got \(responseNonce.count)")
    }

    var salt = Data()
    salt.append(requestEnc)
    salt.append(responseNonce)

    let prk = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: exportedSecret), salt: salt)

    let keyData = HKDF<SHA256>.expand(
        pseudoRandomKey: prk,
        info: Data(EHBPConstants.responseKeyLabel.utf8),
        outputByteCount: EHBPConstants.aes256KeyLength
    )

    let nonceBase = HKDF<SHA256>.expand(
        pseudoRandomKey: prk,
        info: Data(EHBPConstants.responseNonceLabel.utf8),
        outputByteCount: EHBPConstants.aesGCMNonceLength
    )

    return ResponseKeyMaterial(
        key: keyData,
        nonceBase: nonceBase.withUnsafeBytes { Data($0) }
    )
}

/// Computes nonce for chunk: aead_nonce XOR seq (SPEC Section 4.4.2)
public func computeNonce(nonceBase: Data, seq: UInt64) -> Data {
    var nonce = Data(nonceBase)

    for i in 0..<8 {
        let shift = i * 8
        let byteIndex = EHBPConstants.aesGCMNonceLength - 1 - i
        nonce[byteIndex] ^= UInt8((seq >> shift) & 0xFF)
    }

    return nonce
}

/// Encrypts a chunk using AES-256-GCM. Returns ciphertext || tag.
public func encryptChunk(
    keyMaterial: ResponseKeyMaterial,
    seq: UInt64,
    plaintext: Data
) throws -> Data {
    let nonce = computeNonce(nonceBase: keyMaterial.nonceBase, seq: seq)

    let sealedBox = try AES.GCM.seal(
        plaintext,
        using: keyMaterial.key,
        nonce: try AES.GCM.Nonce(data: nonce)
    )

    return sealedBox.ciphertext + sealedBox.tag
}

/// Decrypts a chunk using AES-256-GCM. Expects ciphertext || tag format.
public func decryptChunk(
    keyMaterial: ResponseKeyMaterial,
    seq: UInt64,
    ciphertext: Data
) throws -> Data {
    let nonce = computeNonce(nonceBase: keyMaterial.nonceBase, seq: seq)

    guard ciphertext.count >= 16 else {
        throw EHBPError(.aeadDecryptFailed, "ciphertext too short")
    }

    let tagStart = ciphertext.count - 16
    let encryptedData = ciphertext.prefix(tagStart)
    let tag = ciphertext.suffix(16)

    do {
        let sealedBox = try AES.GCM.SealedBox(
            nonce: try AES.GCM.Nonce(data: nonce),
            ciphertext: encryptedData,
            tag: tag
        )
        return try AES.GCM.open(sealedBox, using: keyMaterial.key)
    } catch {
        throw EHBPError(.aeadDecryptFailed, "failed to decrypt chunk: \(error)")
    }
}

/// Incrementally decrypts an EHBP length-prefixed response stream.
///
/// Feed encrypted network bytes with ``push(_:)`` and call ``finish()`` when
/// the source reaches EOF. Each returned chunk has been authenticated and can
/// be consumed before the source reaches EOF.
public struct ResponseDecryptor {
    private let keyMaterial: ResponseKeyMaterial
    private let maxChunkLength: Int
    private var buffer = [UInt8]()
    private var readOffset = 0
    private var sequence: UInt64
    private var authenticated = false

    /// While set, ``finish()`` fails a body in which no chunk authenticated: a
    /// response that claims success must carry one (SPEC Section 5.3). Clear
    /// it only for a 4xx or 5xx response, which may be empty.
    public var requiresFrame = true

    init(
        keyMaterial: ResponseKeyMaterial,
        maxChunkLength: Int = EHBPConstants.maxResponseChunkBytes
    ) {
        self.init(
            keyMaterial: keyMaterial,
            maxChunkLength: maxChunkLength,
            initialSequence: 0
        )
    }

    init(
        keyMaterial: ResponseKeyMaterial,
        maxChunkLength: Int,
        initialSequence: UInt64
    ) {
        self.keyMaterial = keyMaterial
        self.maxChunkLength = maxChunkLength
        self.sequence = initialSequence
    }

    /// Adds encrypted bytes and returns all newly authenticated plaintext chunks.
    public mutating func push(_ data: Data) throws -> [Data] {
        buffer.append(contentsOf: data)
        defer { compactReadBytes() }
        var plaintext = [Data]()

        while let opened = try decryptNextChunk() {
            // A chunk sealing an empty plaintext authenticates the response
            // and carries no data.
            if !opened.isEmpty {
                plaintext.append(opened)
            }
        }

        return plaintext
    }

    /// Adds one encrypted byte and returns a newly authenticated plaintext chunk, if available.
    public mutating func push(_ byte: UInt8) throws -> Data? {
        guard let opened = try pushFrame(byte), !opened.isEmpty else { return nil }
        return opened
    }

    /// Adds one encrypted byte and returns the plaintext of a chunk that it
    /// completes and that authenticated, which is empty for a chunk sealing an
    /// empty plaintext. Unlike the byte overload of `push`, this tells such a chunk
    /// apart from an incomplete one, which the first-chunk gate needs.
    mutating func pushFrame(_ byte: UInt8) throws -> Data? {
        buffer.append(byte)
        defer { compactReadBytes() }
        return try decryptNextChunk()
    }

    private mutating func decryptNextChunk() throws -> Data? {
        let prefixBytes = EHBPConstants.responseLengthPrefixBytes

        while buffer.count - readOffset >= prefixBytes {
            let chunkLength = Int(buffer[readOffset]) << 24 |
                              Int(buffer[readOffset + 1]) << 16 |
                              Int(buffer[readOffset + 2]) << 8 |
                              Int(buffer[readOffset + 3])
            let ciphertextStart = readOffset + prefixBytes

            if chunkLength == 0 {
                readOffset = ciphertextStart
                continue
            }
            if chunkLength > maxChunkLength {
                throw EHBPError(.chunkTooLarge, "response chunk exceeds maximum allowed size")
            }
            guard buffer.count - ciphertextStart >= chunkLength else {
                return nil
            }
            guard sequence < UInt64.max else {
                throw EHBPError(.sequenceOverflow, "response chunk sequence overflow")
            }

            let frameEnd = ciphertextStart + chunkLength
            let ciphertext = Data(buffer[ciphertextStart..<frameEnd])
            let opened = try decryptChunk(
                keyMaterial: keyMaterial,
                seq: sequence,
                ciphertext: ciphertext
            )
            readOffset = frameEnd
            sequence += 1
            authenticated = true
            return opened
        }

        return nil
    }

    private mutating func compactReadBytes() {
        guard readOffset > 0 else { return }
        buffer.removeFirst(readOffset)
        readOffset = 0
    }

    /// Validates that source EOF occurred on a frame boundary and, when a
    /// frame is required, that one authenticated.
    public func finish() throws {
        guard buffer.count == readOffset else {
            throw EHBPError(.framingTruncated, "truncated encrypted response chunk")
        }
        guard authenticated || !requiresFrame else {
            throw EHBPError(.framingTruncated, "response ended before any authenticated chunk")
        }
    }
}

/// Canonical, cross-SDK error class (SPEC Section 5.5). Raw values are identical
/// in every SDK, so a caller's handling ports between languages.
public enum EHBPErrorCode: String, Sendable {
    case invalidKeyConfig = "INVALID_KEY_CONFIG"
    case unsupportedSuite = "UNSUPPORTED_SUITE"
    case invalidEncapsulatedKey = "INVALID_ENCAPSULATED_KEY"
    case hpkeSetupFailed = "HPKE_SETUP_FAILED"
    case missingResponseNonce = "MISSING_RESPONSE_NONCE"
    case unexpectedRedirect = "UNEXPECTED_REDIRECT"
    case invalidResponseNonce = "INVALID_RESPONSE_NONCE"
    case duplicateResponseNonce = "DUPLICATE_RESPONSE_NONCE"
    case keyConfigMismatch = "KEY_CONFIG_MISMATCH"
    case framingTruncated = "FRAMING_TRUNCATED"
    case chunkTooLarge = "CHUNK_TOO_LARGE"
    case aeadDecryptFailed = "AEAD_DECRYPT_FAILED"
    case sequenceOverflow = "SEQUENCE_OVERFLOW"
    case invalidToken = "INVALID_TOKEN"
    case invalidInput = "INVALID_INPUT"
}

/// EHBP error: a canonical code (SPEC Section 5.5) plus detail, described as
/// "<CODE>: <detail>". Compare `code`, as with `URLError.code`. Codes are for the
/// in-process caller only and are never sent on the wire (SPEC 5.4.4).
public struct EHBPError: Error, LocalizedError {
    /// `nil` for a transport failure, which carries no canonical code.
    public let code: EHBPErrorCode?
    public let detail: String

    public init(_ code: EHBPErrorCode, _ detail: String) {
        self.code = code
        self.detail = detail
    }

    public static func network(_ detail: String) -> EHBPError {
        EHBPError(code: nil, detail: detail)
    }

    private init(code: EHBPErrorCode?, detail: String) {
        self.code = code
        self.detail = detail
    }

    public var errorDescription: String? {
        guard let code else { return detail }
        return "\(code.rawValue): \(detail)"
    }
}
