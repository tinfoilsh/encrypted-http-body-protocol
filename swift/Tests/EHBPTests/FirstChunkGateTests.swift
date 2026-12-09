import Crypto
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import XCTest
@testable import EHBP

/// `requestStream` returns only once the first chunk of an encrypted response
/// has authenticated (SPEC 5.3), so a forged status never reaches the caller.
final class FirstChunkGateTests: XCTestCase {
    private let serverPrivateKey = Curve25519.KeyAgreement.PrivateKey()

    override func tearDown() {
        GateURLProtocol.reset()
        super.tearDown()
    }

    private func makeClient() throws -> EHBPClient {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [GateURLProtocol.self]
        return try EHBPClient(
            baseURL: "https://server.test",
            publicKey: Data(serverPrivateKey.publicKey.rawRepresentation),
            session: URLSession(configuration: configuration)
        )
    }

    private static func randomNonce() -> Data {
        Data((0..<EHBPConstants.responseNonceLength).map { _ in UInt8.random(in: 0...255) })
    }

    private static func frame(_ ciphertext: Data) -> Data {
        var length = UInt32(ciphertext.count).bigEndian
        var framed = Data(bytes: &length, count: EHBPConstants.responseLengthPrefixBytes)
        framed.append(ciphertext)
        return framed
    }

    /// A frame of the right shape that no key opens: what an on-path attacker
    /// without the response key can send.
    private static let garbageFrame = frame(Data((0..<32).map { _ in UInt8.random(in: 0...255) }))

    /// Seals `plaintexts` as consecutive frames, as the server would answer
    /// `request`, and returns the response nonce and one framed chunk each.
    private func seal(_ plaintexts: [Data], for request: URLRequest) throws -> (nonce: Data, frames: [Data]) {
        guard let encHex = request.value(forHTTPHeaderField: EHBPProtocol.encapsulatedKeyHeader),
              let requestEnc = Data(hexString: encHex) else {
            throw EHBPError(.invalidInput, "missing encapsulated key header")
        }
        let recipient = try HPKE.Recipient(
            privateKey: serverPrivateKey,
            ciphersuite: HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_256),
            info: Data(EHBPConstants.hpkeRequestInfo.utf8),
            encapsulatedKey: requestEnc
        )
        let secret = try recipient.exportSecret(
            context: Data(EHBPConstants.exportLabel.utf8),
            outputByteCount: EHBPConstants.exportLength
        )
        let nonce = Self.randomNonce()
        let keyMaterial = try deriveResponseKeys(
            exportedSecret: secret.withUnsafeBytes { Data($0) },
            requestEnc: requestEnc,
            responseNonce: nonce
        )
        let frames = try plaintexts.enumerated().map { index, plaintext in
            Self.frame(try encryptChunk(keyMaterial: keyMaterial, seq: UInt64(index), plaintext: plaintext))
        }
        return (nonce, frames)
    }

    private static func response(_ request: URLRequest, status: Int, nonce: Data) -> HTTPURLResponse {
        HTTPURLResponse(
            url: request.url!,
            statusCode: status,
            httpVersion: "HTTP/1.1",
            // A declared type stops URLSession from holding back the first
            // bytes to sniff one, which would hide a short held-back body.
            headerFields: [
                EHBPProtocol.responseNonceHeader: nonce.hexString,
                "Content-Type": "application/octet-stream",
            ]
        )!
    }

    /// Calls `requestStream` and expects it to throw `code` without returning.
    private func assertCallFails(
        _ client: EHBPClient,
        with code: EHBPErrorCode,
        bodySource: Bool = false,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        do {
            if bodySource {
                var sent = false
                _ = try await client.requestStream(method: "POST", path: "/secure", bodySource: {
                    defer { sent = true }
                    return sent ? nil : Data("hello".utf8)
                })
            } else {
                _ = try await client.requestStream(method: "POST", path: "/secure", body: Data("hello".utf8))
            }
            XCTFail("expected requestStream to throw \(code.rawValue) before returning", file: file, line: line)
        } catch let error as EHBPError {
            XCTAssertEqual(error.code, code, "\(error)", file: file, line: line)
        } catch {
            XCTFail("expected \(code.rawValue), got \(error)", file: file, line: line)
        }
        XCTAssertThrowsError(try client.getSessionRecoveryToken(), file: file, line: line)
    }

    // MARK: Forged or failing first chunk

    func testForgedSuccessWithGarbageFrameFailsBeforeReturning() async throws {
        GateURLProtocol.handler = { request in
            (Self.response(request, status: 200, nonce: Self.randomNonce()), [Self.garbageFrame], nil)
        }
        let client = try makeClient()
        await assertCallFails(client, with: .aeadDecryptFailed)
        await assertCallFails(client, with: .aeadDecryptFailed, bodySource: true)
    }

    func testForgedSuccessWithEmptyBodyFailsBeforeReturning() async throws {
        GateURLProtocol.handler = { request in
            (Self.response(request, status: 200, nonce: Self.randomNonce()), [], nil)
        }
        let client = try makeClient()
        await assertCallFails(client, with: .framingTruncated)
        await assertCallFails(client, with: .framingTruncated, bodySource: true)
    }

    func testFirstFrameCutShortFailsBeforeReturning() async throws {
        GateURLProtocol.handler = { [self] request in
            let (nonce, frames) = try seal([Data("hello".utf8)], for: request)
            return (Self.response(request, status: 200, nonce: nonce), [frames[0].dropLast()], nil)
        }
        await assertCallFails(try makeClient(), with: .framingTruncated)
    }

    func testOversizedFirstFrameFailsBeforeReturning() async throws {
        GateURLProtocol.handler = { request in
            let length = Data([0xFF, 0xFF, 0xFF, 0xFF])
            return (Self.response(request, status: 200, nonce: Self.randomNonce()), [length], nil)
        }
        await assertCallFails(try makeClient(), with: .chunkTooLarge)
    }

    func testBodylessSuccessWithNonceStillFails() async throws {
        for status in [204, 205] {
            GateURLProtocol.handler = { request in
                (Self.response(request, status: status, nonce: Self.randomNonce()), [], nil)
            }
            await assertCallFails(try makeClient(), with: .framingTruncated)
        }
    }

    func testSealedErrorWhoseFrameFailsFails() async throws {
        GateURLProtocol.handler = { request in
            (Self.response(request, status: 403, nonce: Self.randomNonce()), [Self.garbageFrame], nil)
        }
        await assertCallFails(try makeClient(), with: .aeadDecryptFailed)
    }

    func testTransportFailureBeforeFirstChunkFailsTheCall() async throws {
        GateURLProtocol.handler = { request in
            (Self.response(request, status: 200, nonce: Self.randomNonce()), [Data([0, 0])], nil)
        }
        GateURLProtocol.failAfterBody = URLError(.networkConnectionLost)
        let client = try makeClient()
        do {
            _ = try await client.requestStream(method: "POST", path: "/secure", body: Data("hello".utf8))
            XCTFail("expected the transport failure from requestStream")
        } catch let error as URLError {
            XCTAssertEqual(error.code, .networkConnectionLost)
        }
        XCTAssertThrowsError(try client.getSessionRecoveryToken())
    }

    /// A failed gate cancels the transfer instead of leaving it downloading.
    func testFailedFirstChunkCancelsTheTransfer() async throws {
        GateURLProtocol.handler = { request in
            // The garbage frame arrives; the rest of the body never does.
            (Self.response(request, status: 200, nonce: Self.randomNonce()), [Self.garbageFrame], 1)
        }
        let stopped = expectation(description: "transfer cancelled")
        GateURLProtocol.onStop = { stopped.fulfill() }
        await assertCallFails(try makeClient(), with: .aeadDecryptFailed)
        await fulfillment(of: [stopped], timeout: 5)
    }

    // MARK: Responses that pass the gate

    func testSealedErrorWithEmptyBodySucceeds() async throws {
        GateURLProtocol.handler = { request in
            (Self.response(request, status: 403, nonce: Self.randomNonce()), [], nil)
        }
        let client = try makeClient()
        let (stream, response) = try await client.requestStream(
            method: "POST", path: "/secure", body: Data("hello".utf8)
        )
        XCTAssertEqual(response.statusCode, 403)
        var data = Data()
        for try await chunk in stream { data.append(chunk) }
        XCTAssertTrue(data.isEmpty)
        XCTAssertThrowsError(try client.getSessionRecoveryToken())
    }

    /// A chunk sealing an empty plaintext authenticates the response, so the
    /// call returns while the next frame is still held back by the server.
    func testEmptyFirstChunkReleasesTheCallWhileTheNextIsHeldBack() async throws {
        GateURLProtocol.handler = { [self] request in
            let (nonce, frames) = try seal([Data(), Data("later".utf8)], for: request)
            return (Self.response(request, status: 200, nonce: nonce), frames, 1)
        }
        let client = try makeClient()
        let returned = expectation(description: "requestStream returned before the second frame")
        let call = Task {
            let result = try await client.requestStream(method: "POST", path: "/secure", body: Data("hello".utf8))
            returned.fulfill()
            return result
        }
        await fulfillment(of: [returned], timeout: 5)
        let (stream, response) = try await call.value
        XCTAssertEqual(response.statusCode, 200)
        XCTAssertNoThrow(try client.getSessionRecoveryToken())

        GateURLProtocol.releaseRest()
        var chunks = [Data]()
        for try await chunk in stream { chunks.append(chunk) }
        // The empty chunk yields nothing, and the next one opens at sequence 1.
        XCTAssertEqual(chunks, [Data("later".utf8)])
        XCTAssertThrowsError(try client.getSessionRecoveryToken())
    }

    /// After the gate, chunks are delivered as they arrive, not at EOF.
    func testChunksAfterTheFirstStayIncremental() async throws {
        GateURLProtocol.handler = { [self] request in
            let (nonce, frames) = try seal([Data("one".utf8), Data("two".utf8)], for: request)
            return (Self.response(request, status: 200, nonce: nonce), frames, 1)
        }
        let client = try makeClient()
        let (stream, _) = try await client.requestStream(method: "POST", path: "/secure", body: Data("hello".utf8))

        let firstYielded = expectation(description: "first chunk yielded while the second is held back")
        let reader = Task {
            var iterator = stream.makeAsyncIterator()
            let first = try await iterator.next()
            firstYielded.fulfill()
            var rest = [Data]()
            while let chunk = try await iterator.next() { rest.append(chunk) }
            return (first, rest)
        }
        await fulfillment(of: [firstYielded], timeout: 5)
        GateURLProtocol.releaseRest()
        let (first, rest) = try await reader.value
        XCTAssertEqual(first, Data("one".utf8))
        XCTAssertEqual(rest, [Data("two".utf8)])
    }

    func testLaterCorruptChunkFailsWhileIterating() async throws {
        GateURLProtocol.handler = { [self] request in
            let (nonce, frames) = try seal([Data("one".utf8), Data("two".utf8)], for: request)
            var corrupted = frames[1]
            corrupted[corrupted.index(before: corrupted.endIndex)] ^= 1
            return (Self.response(request, status: 200, nonce: nonce), [frames[0], corrupted], nil)
        }
        let client = try makeClient()
        let (stream, response) = try await client.requestStream(method: "POST", path: "/secure", body: Data("hello".utf8))
        XCTAssertEqual(response.statusCode, 200)

        var chunks = [Data]()
        do {
            for try await chunk in stream { chunks.append(chunk) }
            XCTFail("expected the corrupt second chunk to fail the stream")
        } catch let error as EHBPError {
            XCTAssertEqual(error.code, .aeadDecryptFailed)
        }
        XCTAssertEqual(chunks, [Data("one".utf8)])
        XCTAssertThrowsError(try client.getSessionRecoveryToken())
    }
}

/// Answers with a response and body parts from `handler`. When the handler
/// names a hold index, parts from that index on wait for `releaseRest()`.
private final class GateURLProtocol: URLProtocol {
    typealias Handler = (URLRequest) throws -> (HTTPURLResponse, [Data], Int?)

    nonisolated(unsafe) static var handler: Handler?
    nonisolated(unsafe) static var failAfterBody: Error?
    nonisolated(unsafe) static var onStop: (() -> Void)?
    nonisolated(unsafe) private static var rest: (() -> Void)?
    private static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = Self.handler else {
            client?.urlProtocol(self, didFailWithError: EHBPError(.invalidInput, "no gate handler"))
            return
        }
        let response: HTTPURLResponse
        let parts: [Data]
        let hold: Int?
        do {
            (response, parts, hold) = try handler(request)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        let split = min(hold ?? parts.count, parts.count)
        for part in parts[..<split] { client?.urlProtocol(self, didLoad: part) }
        let finish = { [weak self] in
            guard let self else { return }
            for part in parts[split...] { self.client?.urlProtocol(self, didLoad: part) }
            if let error = Self.failAfterBody {
                self.client?.urlProtocol(self, didFailWithError: error)
            } else {
                self.client?.urlProtocolDidFinishLoading(self)
            }
        }
        if hold == nil {
            finish()
        } else {
            Self.lock.lock()
            Self.rest = finish
            Self.lock.unlock()
        }
    }

    override func stopLoading() {
        Self.lock.lock()
        let onStop = Self.onStop
        Self.onStop = nil
        Self.lock.unlock()
        onStop?()
    }

    static func releaseRest() {
        lock.lock()
        let deliver = rest
        rest = nil
        lock.unlock()
        deliver?()
    }

    static func reset() {
        lock.lock()
        handler = nil
        failAfterBody = nil
        onStop = nil
        rest = nil
        lock.unlock()
    }
}
