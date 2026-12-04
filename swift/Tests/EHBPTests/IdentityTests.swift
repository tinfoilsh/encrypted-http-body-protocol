import XCTest
import Crypto
@testable import EHBP

final class IdentityTests: XCTestCase {

    // MARK: - Identity Creation Tests

    func testIdentityFromPublicKeyCanEncrypt() throws {
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let publicKeyBytes = privateKey.publicKey.rawRepresentation

        let identity = try Identity(publicKeyBytes: Data(publicKeyBytes))

        // Verify the identity can actually encrypt data
        let plaintext = Data("test message".utf8)
        let (encrypted, context) = try identity.encryptRequest(body: plaintext)

        // Encrypted output should have length prefix + ciphertext + tag
        XCTAssertGreaterThan(encrypted.count, plaintext.count)
        XCTAssertEqual(context.requestEnc.count, 32)
    }

    func testIdentityFromInvalidPublicKey() {
        // Too short
        XCTAssertThrowsError(try Identity(publicKeyBytes: Data(repeating: 0, count: 16))) { error in
            XCTAssertTrue(error is EHBPError)
        }

        // Too long
        XCTAssertThrowsError(try Identity(publicKeyBytes: Data(repeating: 0, count: 64))) { error in
            XCTAssertTrue(error is EHBPError)
        }

        // Empty
        XCTAssertThrowsError(try Identity(publicKeyBytes: Data())) { error in
            XCTAssertTrue(error is EHBPError)
        }
    }

    // MARK: - RFC 9458 Config Parsing Tests

    func testIdentityFromConfigCanEncrypt() throws {
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let publicKeyBytes = privateKey.publicKey.rawRepresentation

        // Build RFC 9458 config
        var config = Data()

        // Key ID (1 byte)
        config.append(0)

        // KEM ID (2 bytes, big-endian) - X25519
        config.append(0x00)
        config.append(0x20)

        // Public Key (32 bytes)
        config.append(contentsOf: publicKeyBytes)

        // Cipher Suites Length (2 bytes) - 4 bytes for one suite
        config.append(0x00)
        config.append(0x04)

        // KDF ID (2 bytes) - HKDF-SHA256
        config.append(0x00)
        config.append(0x01)

        // AEAD ID (2 bytes) - AES-256-GCM
        config.append(0x00)
        config.append(0x02)

        // X25519 only: selected where the hybrid is unavailable, rejected where it is (SPEC 3.2)
        let chosen = try Identity.select(try Identity.parseConfigs(config), hybridAvailable: false)
        XCTAssertEqual(chosen.key, publicKeyBytes)
        XCTAssertThrowsError(try Identity.select(try Identity.parseConfigs(config), hybridAvailable: true)) { error in
            XCTAssertEqual((error as? EHBPError)?.code, .unsupportedSuite)
        }
        if Identity.hybridAvailable {
            XCTAssertThrowsError(try Identity(config: config))
        } else {
            let (encrypted, context) = try Identity(config: config).encryptRequest(body: Data("test".utf8))
            XCTAssertGreaterThan(encrypted.count, 4)
            XCTAssertEqual(context.requestEnc.count, 32)
        }
    }

    func testIdentityFromConfigWithWrongKEM() {
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let publicKeyBytes = privateKey.publicKey.rawRepresentation

        var config = Data()
        config.append(0) // Key ID
        config.append(0x00)
        config.append(0x10) // Wrong KEM ID (P-256 instead of X25519)
        config.append(contentsOf: publicKeyBytes)
        config.append(0x00)
        config.append(0x04)
        config.append(0x00)
        config.append(0x01)
        config.append(0x00)
        config.append(0x02)

        XCTAssertThrowsError(try Identity(config: config)) { error in
            if let ehbpError = error as? EHBPError {
                XCTAssertTrue("\(ehbpError)".contains("KEM"))
            }
        }
    }

    func testIdentityFromConfigWithTwoSuites() {
        var config = Data([0, 0x00, 0x20])
        config.append(contentsOf: Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation)
        config.append(contentsOf: [0x00, 0x08, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x02])
        XCTAssertThrowsError(try Identity(config: config)) { error in
            XCTAssertEqual((error as? EHBPError)?.code, .unsupportedSuite)
        }
    }

    func testIdentityFromConfigWithWrongKDF() {
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let publicKeyBytes = privateKey.publicKey.rawRepresentation

        var config = Data()
        config.append(0) // Key ID
        config.append(0x00)
        config.append(0x20) // Correct KEM
        config.append(contentsOf: publicKeyBytes)
        config.append(0x00)
        config.append(0x04)
        config.append(0x00)
        config.append(0x02) // Wrong KDF ID
        config.append(0x00)
        config.append(0x02)

        XCTAssertThrowsError(try Identity(config: config)) { error in
            if let ehbpError = error as? EHBPError {
                XCTAssertTrue("\(ehbpError)".contains("KDF"))
            }
        }
    }

    func testIdentityFromConfigWithWrongAEAD() {
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let publicKeyBytes = privateKey.publicKey.rawRepresentation

        var config = Data()
        config.append(0) // Key ID
        config.append(0x00)
        config.append(0x20) // Correct KEM
        config.append(contentsOf: publicKeyBytes)
        config.append(0x00)
        config.append(0x04)
        config.append(0x00)
        config.append(0x01) // Correct KDF
        config.append(0x00)
        config.append(0x01) // Wrong AEAD ID (AES-128-GCM instead of AES-256-GCM)

        XCTAssertThrowsError(try Identity(config: config)) { error in
            if let ehbpError = error as? EHBPError {
                XCTAssertTrue("\(ehbpError)".contains("AEAD"))
            }
        }
    }

    func testIdentityFromTruncatedConfig() {
        // Too short to contain header
        XCTAssertThrowsError(try Identity(config: Data([0, 1, 2])))

        // Too short for public key
        var config = Data()
        config.append(0) // Key ID
        config.append(0x00)
        config.append(0x20) // KEM
        config.append(contentsOf: Data(repeating: 0, count: 16)) // Only 16 bytes, need 32

        XCTAssertThrowsError(try Identity(config: config))
    }

    // MARK: - MLKEM768-X25519 (SPEC 3.2)

    private func keyConfig(kem: UInt16, key: Data, kdf: UInt16 = 0x0001) -> Data {
        var c = Data([0, UInt8(kem >> 8), UInt8(kem & 0xff)])
        c.append(key)
        c.append(contentsOf: [0x00, 0x04, UInt8(kdf >> 8), UInt8(kdf & 0xff), 0x00, 0x02])
        return c
    }

    private let x25519Key = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
    // Any 1216 bytes with every 12-bit coefficient below q; not a real key, parse-only.
    private let structurallyValidHybridKey = Data(repeating: 0x07, count: 1216)

    func testConfigPrefersHybridRegardlessOfOrder() throws {
        let x = keyConfig(kem: 0x0020, key: x25519Key)
        let h = keyConfig(kem: 0x647a, key: structurallyValidHybridKey)
        for config in [x + h, h + x] {
            let chosen = try Identity.select(try Identity.parseConfigs(config), hybridAvailable: true)
            XCTAssertEqual(chosen.kem, 0x647a)
            let fallback = try Identity.select(try Identity.parseConfigs(config), hybridAvailable: false)
            XCTAssertEqual(fallback.kem, 0x0020)
            XCTAssertEqual(fallback.key, x25519Key)
        }
    }

    func testConfigHybridOnlyWithoutHybridSupportIsUnsupportedSuite() throws {
        let parsed = try Identity.parseConfigs(keyConfig(kem: 0x647a, key: structurallyValidHybridKey))
        XCTAssertThrowsError(try Identity.select(parsed, hybridAvailable: false)) { error in
            XCTAssertEqual((error as? EHBPError)?.code, .unsupportedSuite)
        }
    }

    func testConfigStopsAtUnknownKEMAfterSupportedConfig() throws {
        let unknown = Data([0, 0x00, 0x10]) + Data(repeating: 0x04, count: 65) + Data([0x00, 0x04, 0x00, 0x01, 0x00, 0x02])
        let parsed = try Identity.parseConfigs(keyConfig(kem: 0x0020, key: x25519Key) + unknown)
        XCTAssertEqual(parsed.map(\.kem), [0x0020])
    }

    func testConfigRejectsBrokenSecondConfig() {
        let config = keyConfig(kem: 0x0020, key: x25519Key)
            + keyConfig(kem: 0x647a, key: structurallyValidHybridKey, kdf: 0x0003)
        XCTAssertThrowsError(try Identity(config: config)) { error in
            XCTAssertEqual((error as? EHBPError)?.code, .unsupportedSuite)
        }
    }

    func testConfigHybridTruncatedOrInvalidKeyIsInvalidKeyConfig() {
        let truncated = Data([0, 0x64, 0x7a]) + structurallyValidHybridKey.prefix(1000)
        XCTAssertThrowsError(try Identity(config: truncated)) { error in
            XCTAssertEqual((error as? EHBPError)?.code, .invalidKeyConfig)
        }
        let outOfRange = keyConfig(kem: 0x647a, key: Data(repeating: 0xff, count: 1216))
        XCTAssertThrowsError(try Identity(config: outOfRange)) { error in
            XCTAssertEqual((error as? EHBPError)?.code, .invalidKeyConfig)
        }
    }

    func testHybridRoundTripWithServer() throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, *) else {
            throw XCTSkip("MLKEM768-X25519 needs OS 26")
        }
        let serverKey = try XWingMLKEM768X25519.PrivateKey()
        let config = keyConfig(kem: 0x0020, key: x25519Key)
            + keyConfig(kem: 0x647a, key: serverKey.publicKey.rawRepresentation)
        let identity = try Identity(config: config)
        let (encryptedBody, context) = try identity.encryptRequest(body: Data("Hello, PQ!".utf8))
        XCTAssertEqual(context.requestEnc.count, EHBPConstants.requestEncLengthMLKEM768X25519)

        var recipient = try HPKE.Recipient(
            privateKey: serverKey,
            ciphersuite: HPKE.Ciphersuite(kem: .XWingMLKEM768X25519, kdf: .HKDF_SHA256, aead: .AES_GCM_256),
            info: Data(EHBPConstants.hpkeRequestInfo.utf8),
            encapsulatedKey: context.requestEnc
        )
        XCTAssertEqual(try recipient.open(encryptedBody.suffix(from: 4)), Data("Hello, PQ!".utf8))

        // Response derivation and the recovery token carry the 1120-byte enc.
        let nonce = Data(repeating: 0xAB, count: 32)
        _ = try identity.deriveResponseKeys(context: context, responseNonce: nonce)
        let token = try extractSessionRecoveryToken(context: context)
        let decoded = try SessionRecoveryToken(json: try JSONEncoder().encode(token))
        XCTAssertEqual(decoded.requestEnc, context.requestEnc)
    }

    func testDeriveResponseKeysRejectsNonKEMEncLength() {
        XCTAssertThrowsError(try deriveResponseKeys(
            exportedSecret: Data(repeating: 1, count: 32),
            requestEnc: Data(repeating: 2, count: 64),
            responseNonce: Data(repeating: 3, count: 32))) { error in
            XCTAssertEqual((error as? EHBPError)?.code, .invalidInput)
        }
    }

    // MARK: - Request Encryption Tests

    func testEncryptRequestCanBeDecryptedByServer() throws {
        let serverPrivateKey = Curve25519.KeyAgreement.PrivateKey()
        let serverPublicKeyBytes = Data(serverPrivateKey.publicKey.rawRepresentation)

        let identity = try Identity(publicKeyBytes: serverPublicKeyBytes)

        let plaintext = Data("Hello, EHBP!".utf8)
        let (encryptedBody, context) = try identity.encryptRequest(body: plaintext)

        // Verify framing structure
        let length = Int(encryptedBody[0]) << 24 |
                     Int(encryptedBody[1]) << 16 |
                     Int(encryptedBody[2]) << 8 |
                     Int(encryptedBody[3])
        XCTAssertEqual(length, encryptedBody.count - 4)
        XCTAssertEqual(context.requestEnc.count, 32)

        // Simulate server decryption using HPKE.Recipient
        let ciphertext = encryptedBody.suffix(from: 4)
        let ciphersuite = HPKE.Ciphersuite(
            kem: .Curve25519_HKDF_SHA256,
            kdf: .HKDF_SHA256,
            aead: .AES_GCM_256
        )

        var recipient = try HPKE.Recipient(
            privateKey: serverPrivateKey,
            ciphersuite: ciphersuite,
            info: Data(EHBPConstants.hpkeRequestInfo.utf8),
            encapsulatedKey: context.requestEnc
        )

        let decrypted = try recipient.open(ciphertext)
        XCTAssertEqual(decrypted, plaintext, "Server should be able to decrypt client's request")
    }

    func testEncryptRequestProducesDifferentOutputsEachTime() throws {
        let serverPrivateKey = Curve25519.KeyAgreement.PrivateKey()
        let serverPublicKeyBytes = Data(serverPrivateKey.publicKey.rawRepresentation)

        let identity = try Identity(publicKeyBytes: serverPublicKeyBytes)

        let plaintext = Data("Same message".utf8)

        let (encrypted1, context1) = try identity.encryptRequest(body: plaintext)
        let (encrypted2, context2) = try identity.encryptRequest(body: plaintext)

        // Each encryption should use a new ephemeral key
        XCTAssertNotEqual(context1.requestEnc, context2.requestEnc, "Each request should have unique enc")
        XCTAssertNotEqual(encrypted1, encrypted2, "Ciphertexts should be different")
    }

    func testEncryptEmptyRequest() throws {
        let serverPrivateKey = Curve25519.KeyAgreement.PrivateKey()
        let serverPublicKeyBytes = Data(serverPrivateKey.publicKey.rawRepresentation)

        let identity = try Identity(publicKeyBytes: serverPublicKeyBytes)

        let (encryptedBody, context) = try identity.encryptRequest(body: Data())

        // Should still produce valid output with just the tag
        XCTAssertGreaterThan(encryptedBody.count, 4)
        XCTAssertEqual(context.requestEnc.count, 32)
    }

    func testEncryptLargeRequest() throws {
        let serverPrivateKey = Curve25519.KeyAgreement.PrivateKey()
        let serverPublicKeyBytes = Data(serverPrivateKey.publicKey.rawRepresentation)

        let identity = try Identity(publicKeyBytes: serverPublicKeyBytes)

        // 1MB of data: streamed as 64 KiB frames (SPEC 4.3), each LEN || CIPHERTEXT.
        let plaintext = Data(repeating: 0xAB, count: 1024 * 1024)
        let (encryptedBody, context) = try identity.encryptRequest(body: plaintext)

        var offset = 0
        var frames = 0
        while offset < encryptedBody.count {
            let length = Int(encryptedBody[offset]) << 24 |
                         Int(encryptedBody[offset + 1]) << 16 |
                         Int(encryptedBody[offset + 2]) << 8 |
                         Int(encryptedBody[offset + 3])
            XCTAssertLessThanOrEqual(length, RequestEncryptor.frameSize + 16)
            offset += 4 + length
            frames += 1
        }
        XCTAssertEqual(offset, encryptedBody.count)
        XCTAssertEqual(frames, 16)
        XCTAssertEqual(context.requestEnc.count, 32)
    }

    // MARK: - Response Key Derivation Tests

    func testDeriveResponseKeysFromContext() throws {
        let serverPrivateKey = Curve25519.KeyAgreement.PrivateKey()
        let serverPublicKeyBytes = Data(serverPrivateKey.publicKey.rawRepresentation)

        let identity = try Identity(publicKeyBytes: serverPublicKeyBytes)

        let plaintext = Data("Hello, EHBP!".utf8)
        let (_, context) = try identity.encryptRequest(body: plaintext)

        var responseNonce = Data(count: 32)
        _ = responseNonce.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }

        let keyMaterial = try identity.deriveResponseKeys(context: context, responseNonce: responseNonce)

        // Key should be 32 bytes (256 bits)
        XCTAssertEqual(keyMaterial.key.bitCount, 256)

        // Nonce base should be 12 bytes
        XCTAssertEqual(keyMaterial.nonceBase.count, 12)
    }

    func testDeriveResponseKeysWithInvalidNonce() throws {
        let serverPrivateKey = Curve25519.KeyAgreement.PrivateKey()
        let serverPublicKeyBytes = Data(serverPrivateKey.publicKey.rawRepresentation)

        let identity = try Identity(publicKeyBytes: serverPublicKeyBytes)

        let (_, context) = try identity.encryptRequest(body: Data("test".utf8))

        // Wrong nonce length
        let shortNonce = Data(repeating: 0, count: 16)
        XCTAssertThrowsError(try identity.deriveResponseKeys(context: context, responseNonce: shortNonce))
    }

    func testDeriveResponseKeysDeterminism() throws {
        let serverPrivateKey = Curve25519.KeyAgreement.PrivateKey()
        let serverPublicKeyBytes = Data(serverPrivateKey.publicKey.rawRepresentation)

        let identity = try Identity(publicKeyBytes: serverPublicKeyBytes)

        let (_, context) = try identity.encryptRequest(body: Data("test".utf8))

        var responseNonce = Data(count: 32)
        _ = responseNonce.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }

        let km1 = try identity.deriveResponseKeys(context: context, responseNonce: responseNonce)
        let km2 = try identity.deriveResponseKeys(context: context, responseNonce: responseNonce)

        // Same context + nonce should produce same keys
        XCTAssertEqual(km1.nonceBase, km2.nonceBase)
    }

    func testDifferentNoncesProduceDifferentKeys() throws {
        let serverPrivateKey = Curve25519.KeyAgreement.PrivateKey()
        let serverPublicKeyBytes = Data(serverPrivateKey.publicKey.rawRepresentation)

        let identity = try Identity(publicKeyBytes: serverPublicKeyBytes)

        let (_, context) = try identity.encryptRequest(body: Data("test".utf8))

        var nonce1 = Data(count: 32)
        _ = nonce1.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }

        var nonce2 = Data(count: 32)
        _ = nonce2.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }

        let km1 = try identity.deriveResponseKeys(context: context, responseNonce: nonce1)
        let km2 = try identity.deriveResponseKeys(context: context, responseNonce: nonce2)

        XCTAssertNotEqual(km1.nonceBase, km2.nonceBase)
    }
}
