import Foundation
import Crypto

/// Context retained after encrypting a request, used to derive response keys (SPEC Section 4.4)
public struct RequestContext: Sendable {
    /// HPKE sender for exporting the shared secret
    public let sender: HPKE.Sender

    /// Encapsulated key sent in Ehbp-Encapsulated-Key header
    public let requestEnc: Data

    public init(sender: HPKE.Sender, requestEnc: Data) {
        self.sender = sender
        self.requestEnc = requestEnc
    }
}

/// Serializable token for decrypting a response without a live HPKE context
public struct SessionRecoveryToken: Sendable, Codable {
    public let exportedSecret: Data
    public let requestEnc: Data

    public init(exportedSecret: Data, requestEnc: Data) {
        self.exportedSecret = exportedSecret
        self.requestEnc = requestEnc
    }

    enum CodingKeys: String, CodingKey {
        case exportedSecret
        case requestEnc
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(exportedSecret.hexString, forKey: .exportedSecret)
        try container.encode(requestEnc.hexString, forKey: .requestEnc)
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)

        let exportedSecretHex = try container.decode(String.self, forKey: .exportedSecret)
        guard let exportedSecretData = Data(hexString: exportedSecretHex),
              exportedSecretData.count == EHBPConstants.exportLength else {
            throw DecodingError.dataCorruptedError(
                forKey: .exportedSecret,
                in: container,
                debugDescription: "invalid exportedSecret hex"
            )
        }
        self.exportedSecret = exportedSecretData

        let requestEncHex = try container.decode(String.self, forKey: .requestEnc)
        guard let requestEncData = Data(hexString: requestEncHex),
              EHBPConstants.isRequestEncLength(requestEncData.count) else {
            throw DecodingError.dataCorruptedError(
                forKey: .requestEnc,
                in: container,
                debugDescription: "invalid requestEnc hex"
            )
        }
        self.requestEnc = requestEncData
    }

    /// Parses the SPEC 6.1.1 JSON form; any malformation is `EHBPError` with code `.invalidToken`.
    public init(json: Data) throws {
        do {
            self = try JSONDecoder().decode(SessionRecoveryToken.self, from: json)
        } catch let error as DecodingError {
            throw EHBPError(.invalidToken, "invalid session recovery token: \(error.brief)")
        } catch {
            throw EHBPError(.invalidToken, "invalid session recovery token: \(error)")
        }
    }

    /// Creates an incremental authenticated decryptor for this response.
    public func makeResponseDecryptor(
        responseNonce: Data,
        maxChunkLength: Int = EHBPConstants.maxResponseChunkBytes
    ) throws -> ResponseDecryptor {
        guard maxChunkLength > 0 else {
            throw EHBPError(.invalidInput, "maximum chunk length must be positive")
        }
        let keyMaterial = try deriveResponseKeys(
            exportedSecret: exportedSecret,
            requestEnc: requestEnc,
            responseNonce: responseNonce
        )
        return ResponseDecryptor(
            keyMaterial: keyMaterial,
            maxChunkLength: maxChunkLength
        )
    }
}

/// Extracts a session recovery token from an HPKE request context
public func extractSessionRecoveryToken(context: RequestContext) throws -> SessionRecoveryToken {
    let exportLabel = Data(EHBPConstants.exportLabel.utf8)
    let exportedSecret = try context.sender.exportSecret(
        context: exportLabel,
        outputByteCount: EHBPConstants.exportLength
    )

    return SessionRecoveryToken(
        exportedSecret: exportedSecret.withUnsafeBytes { Data($0) },
        requestEnc: context.requestEnc
    )
}

/// Decrypts a response body using a session recovery token. A body in which
/// no chunk authenticated is refused; pass `requireFrame: false` only for a
/// 4xx or 5xx response, which may be empty.
public func decryptResponseBody(
    token: SessionRecoveryToken,
    responseNonce: Data,
    encryptedData: Data,
    requireFrame: Bool = true
) throws -> Data {
    var decryptor = try token.makeResponseDecryptor(responseNonce: responseNonce)
    decryptor.requiresFrame = requireFrame
    var result = Data()
    for plaintext in try decryptor.push(encryptedData) {
        result.append(plaintext)
    }
    try decryptor.finish()
    return result
}

/// Client identity for EHBP encryption/decryption (SPEC Section 5.1)
public final class Identity: Sendable {
    // The key is kept as bytes because the MLKEM768-X25519 key type only
    // exists on OS 26+; it is validated here and rebuilt per request.
    private let kemId: UInt16
    private let publicKeyBytes: Data

    /// Whether this OS can encapsulate to MLKEM768-X25519 (SPEC 3.2 preference).
    static var hybridAvailable: Bool {
        if #available(macOS 26, iOS 26, tvOS 26, watchOS 26, *) { return true }
        return false
    }

    /// Creates an Identity from a server's raw public key bytes
    ///
    /// - Parameter publicKeyBytes: 32-byte X25519 or 1216-byte MLKEM768-X25519 public key
    public init(publicKeyBytes: Data) throws {
        switch publicKeyBytes.count {
        case EHBPConstants.requestEncLength:
            kemId = HPKEConfig.kem
        case EHBPConstants.publicKeyLengthMLKEM768X25519:
            guard Identity.hybridAvailable else {
                throw EHBPError(.unsupportedSuite, "MLKEM768-X25519 requires macOS 26 / iOS 26")
            }
            kemId = HPKEConfig.kemMLKEM768X25519
        default:
            throw EHBPError(.invalidKeyConfig, "public key must be 32 or 1216 bytes, got \(publicKeyBytes.count)")
        }
        try Identity.validate(publicKeyBytes, kem: kemId)
        self.publicKeyBytes = publicKeyBytes
    }

    /// Rejects a malformed key at parse time (SPEC 3.2, INVALID_KEY_CONFIG).
    private static func validate(_ key: Data, kem: UInt16) throws {
        do {
            if kem == HPKEConfig.kem {
                _ = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: key)
            } else {
                try validateMLKEM768(key)
                // Below OS 26 the type does not exist; only the structural check above runs.
                if #available(macOS 26, iOS 26, tvOS 26, watchOS 26, *) {
                    _ = try XWingMLKEM768X25519.PublicKey(rawRepresentation: key)
                }
            }
        } catch let error as EHBPError {
            throw error
        } catch {
            throw EHBPError(.invalidKeyConfig, "invalid public key: \(error)")
        }
    }

    /// FIPS 203 modulus check: CryptoKit accepts any 1216 bytes, but each of the
    /// 768 12-bit coefficients packed in the first 1152 bytes must be below q = 3329.
    private static func validateMLKEM768(_ key: Data) throws {
        let start = key.startIndex
        for i in stride(from: 0, to: 1152, by: 3) {
            let b0 = Int(key[start + i]), b1 = Int(key[start + i + 1]), b2 = Int(key[start + i + 2])
            if b0 | (b1 & 0x0f) << 8 >= 3329 || b1 >> 4 | b2 << 4 >= 3329 {
                throw EHBPError(.invalidKeyConfig, "ML-KEM-768 public key coefficient out of range")
            }
        }
    }

    /// Creates an Identity from a hex-encoded public key string.
    ///
    /// This is used by clients who already have the server's public key
    /// and don't need to fetch it.
    ///
    /// - Parameter publicKeyHex: 64-character hex string representing a 32-byte X25519 public key
    public convenience init(publicKeyHex: String) throws {
        guard let publicKeyBytes = Data(hexString: publicKeyHex) else {
            throw EHBPError(.invalidKeyConfig, "invalid public key hex")
        }
        try self.init(publicKeyBytes: publicKeyBytes)
    }

    /// Creates an Identity from an RFC 9458 key configuration (SPEC 3.1, 3.2)
    ///
    /// The body is one or more concatenated configs, each:
    /// - Key ID (1 byte)
    /// - KEM ID (2 bytes, big-endian)
    /// - Public Key (Npk bytes for the KEM: 32 for X25519, 1216 for MLKEM768-X25519)
    /// - Cipher Suites Length (2 bytes, big-endian)
    /// - For each cipher suite:
    ///   - KDF ID (2 bytes)
    ///   - AEAD ID (2 bytes)
    ///
    /// Parsing stops at an unknown KEM, whose key length is unknown. Among the
    /// parsed configs MLKEM768-X25519 is preferred where this OS supports it.
    ///
    /// - Parameter config: RFC 9458 key configuration data
    public init(config: Data) throws {
        let chosen = try Identity.select(try Identity.parseConfigs(config),
                                         hybridAvailable: Identity.hybridAvailable)
        kemId = chosen.kem
        publicKeyBytes = chosen.key
    }

    static func parseConfigs(_ config: Data) throws -> [(kem: UInt16, key: Data)] {
        var parsed: [(kem: UInt16, key: Data)] = []
        var offset = config.startIndex
        func take(_ n: Int, _ what: String) throws -> Data {
            guard config.endIndex - offset >= n else {
                throw EHBPError(.invalidKeyConfig, "config too short for \(what)")
            }
            defer { offset += n }
            return config[offset..<(offset + n)]
        }
        func u16(_ d: Data) -> UInt16 { UInt16(d[d.startIndex]) << 8 | UInt16(d[d.startIndex + 1]) }

        repeat {
            _ = try take(1, "key id")
            let kemId = u16(try take(2, "KEM id"))
            let publicKeySize: Int
            switch kemId {
            case HPKEConfig.kem:
                publicKeySize = EHBPConstants.requestEncLength
            case HPKEConfig.kemMLKEM768X25519:
                publicKeySize = EHBPConstants.publicKeyLengthMLKEM768X25519
            default:
                // Unknown KEM: its key length is unknown, so nothing after it can be read.
                guard !parsed.isEmpty else {
                    throw EHBPError(.unsupportedSuite, "unsupported KEM: 0x\(String(kemId, radix: 16))")
                }
                return parsed
            }
            let publicKeyBytes = Data(try take(publicKeySize, "public key"))
            let cipherSuitesLength = Int(u16(try take(2, "cipher suites length")))
            let suites = try take(cipherSuitesLength, "cipher suites")
            guard cipherSuitesLength > 0 else {
                throw EHBPError(.invalidKeyConfig, "no cipher suites in config")
            }
            guard cipherSuitesLength % 4 == 0 else {
                throw EHBPError(.invalidKeyConfig, "cipher suites length is not a multiple of 4")
            }
            // SPEC 3.2: a key_config advertises exactly one suite.
            guard cipherSuitesLength == 4 else {
                throw EHBPError(.unsupportedSuite, "expected exactly one cipher suite, got \(cipherSuitesLength / 4)")
            }
            let kdfId = u16(suites)
            let aeadId = u16(suites.dropFirst(2))
            guard kdfId == HPKEConfig.kdf else {
                throw EHBPError(.unsupportedSuite, "unsupported KDF: 0x\(String(kdfId, radix: 16))")
            }
            guard aeadId == HPKEConfig.aead else {
                throw EHBPError(.unsupportedSuite, "unsupported AEAD: 0x\(String(aeadId, radix: 16))")
            }
            try validate(publicKeyBytes, kem: kemId)
            parsed.append((kemId, publicKeyBytes))
        } while offset < config.endIndex
        return parsed
    }

    /// SPEC 3.2 preference: MLKEM768-X25519 where usable, else X25519.
    /// A platform that has the hybrid requires it: X25519 configs are validated
    /// but never selected, so a stripped config cannot downgrade the client (SPEC 3.2).
    /// Below OS 26 the hybrid is unusable and X25519 is the only option.
    static func select(_ parsed: [(kem: UInt16, key: Data)], hybridAvailable: Bool) throws -> (kem: UInt16, key: Data) {
        let wanted = hybridAvailable ? HPKEConfig.kemMLKEM768X25519 : HPKEConfig.kem
        guard let chosen = parsed.first(where: { $0.kem == wanted }) else {
            throw EHBPError(.unsupportedSuite, hybridAvailable ? "no MLKEM768-X25519 key config" : "no X25519 key config; MLKEM768-X25519 requires macOS 26 / iOS 26")
        }
        return chosen
    }

    /// Encrypts a request body as a sequence of framed chunks (SPEC 4.3).
    /// Large bodies produce several frames; see `makeRequestEncryptor()` for
    /// the incremental form.
    public func encryptRequest(body: Data) throws -> (encryptedBody: Data, context: RequestContext) {
        // seal() splits into 64 KiB frames and emits a tag-only frame for an
        // empty body, preserving the pre-streaming output for Data().
        let encryptor = try makeRequestEncryptor()
        return (try encryptor.seal(body), encryptor.context)
    }

    /// Sets up the HPKE sender once; each `seal` call then yields one framed
    /// chunk, so a body of any size streams with memory bounded by the frame.
    public func makeRequestEncryptor() throws -> RequestEncryptor {
        let info = Data(EHBPConstants.hpkeRequestInfo.utf8)
        let sender: HPKE.Sender
        if kemId == HPKEConfig.kemMLKEM768X25519 {
            guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, *) else {
                throw EHBPError(.unsupportedSuite, "MLKEM768-X25519 requires macOS 26 / iOS 26")
            }
            sender = try HPKE.Sender(
                recipientKey: try XWingMLKEM768X25519.PublicKey(rawRepresentation: publicKeyBytes),
                ciphersuite: HPKE.Ciphersuite(kem: .XWingMLKEM768X25519, kdf: .HKDF_SHA256, aead: .AES_GCM_256),
                info: info
            )
        } else {
            sender = try HPKE.Sender(
                recipientKey: try Curve25519.KeyAgreement.PublicKey(rawRepresentation: publicKeyBytes),
                ciphersuite: HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_256),
                info: info
            )
        }
        return RequestEncryptor(sender: sender)
    }

    /// Derives response decryption keys using OHTTP-style derivation (SPEC Section 4.4.1)
    ///
    /// - Parameters:
    ///   - context: Request context from encryptRequest
    ///   - responseNonce: 32 bytes from Ehbp-Response-Nonce header
    /// - Returns: Key material for decrypting response chunks
    public func deriveResponseKeys(
        context: RequestContext,
        responseNonce: Data
    ) throws -> ResponseKeyMaterial {
        let token = try extractSessionRecoveryToken(context: context)

        return try EHBP.deriveResponseKeys(
            exportedSecret: token.exportedSecret,
            requestEnc: token.requestEnc,
            responseNonce: responseNonce
        )
    }
}

private extension DecodingError {
    /// One-line cause without Foundation's debug dump.
    var brief: String {
        switch self {
        case .keyNotFound(let key, _):
            return "missing \(key.stringValue)"
        case .dataCorrupted(let context):
            return context.debugDescription
        case .typeMismatch(_, let context), .valueNotFound(_, let context):
            let path = context.codingPath.map(\.stringValue).joined(separator: ".")
            return path.isEmpty ? "expected JSON object" : "wrong type for \(path)"
        @unknown default:
            return String(describing: self)
        }
    }
}

/// Incremental request encryptor: one HPKE sender, one framed chunk per `seal`.
public final class RequestEncryptor {
    /// Plaintext bytes per frame; well under the 64 MiB receiver bound.
    public static let frameSize = 64 * 1024

    private var sender: HPKE.Sender
    /// Available before any chunk is sealed, so the session recovery token
    /// can be persisted ahead of the upload.
    public let context: RequestContext

    init(sender: HPKE.Sender) {
        self.sender = sender
        self.context = RequestContext(sender: sender, requestEnc: sender.encapsulatedKey)
    }

    /// Seals one plaintext chunk (split into `frameSize` frames if larger)
    /// and returns the framed ciphertext: LEN(4, big-endian) || CIPHERTEXT per frame.
    public func seal(_ plaintext: Data) throws -> Data {
        var out = Data()
        var offset = plaintext.startIndex
        repeat {
            let end = min(offset + RequestEncryptor.frameSize, plaintext.endIndex)
            let encrypted = try sender.seal(plaintext[offset..<end])
            var length = UInt32(encrypted.count).bigEndian
            out.append(Data(bytes: &length, count: 4))
            out.append(encrypted)
            offset = end
        } while offset < plaintext.endIndex
        return out
    }
}
