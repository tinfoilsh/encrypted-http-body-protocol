// crypto: the five primitives of the Swift native glue (docs/ports.md
// section 1), bytes in and bytes out. The core is reached over a C ABI that
// carries Step only, so there is no Crypto trait object here: Pump.swift
// dispatches to these in `perform`.

import CryptoKit
import Foundation

// crypto: one native call each, bytes in, bytes out. A failure is an empty
// result (or ok false for aeadOpen), which the core rejects by length.
// CryptoKit: Curve25519.KeyAgreement (its raw output; the core refuses an all-zero one), HMAC<SHA256>, AES.GCM, SystemRandomNumberGenerator.

func x25519(_ scalar: Data, _ point: Data) -> Data {
    guard let sk = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: scalar),
          let pk = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: point),
          let shared = try? sk.sharedSecretFromKeyAgreement(with: pk) else { return Data() }
    return shared.withUnsafeBytes { Data($0) }
}

func hmacSha256(_ key: Data, _ data: Data) -> Data {
    return Data(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
}

func aeadSeal(_ key: Data, _ nonce: Data, _ plaintext: Data) -> Data {
    guard key.count == 32, nonce.count == 12, let n = try? AES.GCM.Nonce(data: nonce),
          let box = try? AES.GCM.seal(plaintext, using: SymmetricKey(data: key), nonce: n) else { return Data() }
    return box.ciphertext + box.tag
}

func aeadOpen(_ key: Data, _ nonce: Data, _ ciphertext: Data) -> (Bool, Data) {
    guard key.count == 32, nonce.count == 12, ciphertext.count >= 16, let n = try? AES.GCM.Nonce(data: nonce),
          let box = try? AES.GCM.SealedBox(nonce: n, ciphertext: ciphertext.dropLast(16), tag: ciphertext.suffix(16)),
          let plaintext = try? AES.GCM.open(box, using: SymmetricKey(data: key)) else { return (false, Data()) }
    return (true, plaintext)
}

func randomBytes(_ length: Int) -> Data {
    var rng = SystemRandomNumberGenerator()
    return Data((0..<length).map { _ in UInt8.random(in: .min ... .max, using: &rng) })
}
