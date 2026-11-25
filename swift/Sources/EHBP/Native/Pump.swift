// pump: docs/ports.md section 2, written by hand: the C ABI carries Step,
// not Perform, and the HTTP bindings await, so `perform` dispatches every
// action here and `run` is the loop. Then the bodies handed to the caller,
// the conversions at the runtime boundary and the mapping of the core's
// codes. Nothing here decides anything about the protocol; the files of
// this directory mirror Go's internal/native. (Older text called this the
// residue.)

import Foundation

enum Control {
    case none          // no result event
    case event(Event)  // feed the event back
    case stop          // the upload sink is gone; this lane ends
}

extension Http {
    /// Maps one action to one binding call and returns the result event.
    func perform(_ a: Action) async -> Control {
        switch a {
        case .beginSession:
            let generation = session.beginSession()
            lock.withLock { out.generation = generation }
            return .event(.sessionBegun(generation: generation))
        case let .publishToken(generation, exportedSecret, requestEnc): session.publishToken(generation, exportedSecret, requestEnc); return .none
        case let .clearToken(generation): session.clearToken(generation); return .none
        case let .randomBytes(length): return .event(.randomResult(data: randomBytes(Int(length))))
        case let .x25519(scalar, point): return .event(.x25519Result(point: x25519(scalar, point)))
        case let .hmacSha256(key, data): return .event(.hmacResult(mac: hmacSha256(key, data)))
        case let .aeadSeal(key, nonce, plaintext): return .event(.aeadSealResult(ciphertext: aeadSeal(key, nonce, plaintext)))
        case let .aeadOpen(key, nonce, ciphertext):
            let (ok, plaintext) = aeadOpen(key, nonce, ciphertext)
            return .event(.aeadOpenResult(ok: ok, plaintext: plaintext))
        case let .send(verb, url, headers, hasBody):
            guard let (status, headers, redirected) = await send(verb, url, headers, hasBody) else { return .event(.streamFailed(stream: .responseBody)) }
            return .event(.responseHead(status: status, headers: headers, redirected: redirected))
        case let .write(data, end): return await write(data, end) ? .none : .stop
        case let .read(stream):
            guard let (data, eof) = await read(stream) else { return .event(.streamFailed(stream: stream)) }
            return .event(.chunk(stream: stream, data: data, eof: eof))
        case let .close(stream): await close(stream); return .none
        default: return .none
        }
    }

    /// Feeds events to Step until a terminal action. A Send with a body hands
    /// the rest of its action list, the upload, to a second lane (a Task) so
    /// the transaction can await the response head; this lane stops there.
    func run(_ first: [Action]) async {
        var acts = first
        var events: [Event] = []
        while true {
            lane: for (i, a) in acts.enumerated() {
                let settled: Bool = lock.withLock {
                    switch a {
                    case let .emitPlaintext(data): out.plain.append(data); return false
                    case let .passthrough(status, headers, prefix): (out.passthrough, out.status, out.headers, out.prefix) = (true, status, headers, prefix); return true
                    case let .done(status, headers): (out.done, out.status, out.headers) = (true, status, headers); return true
                    case .finished: out.finished = true; return true
                    case let .discovered(publicKey): out.publicKey = publicKey; return true
                    case let .fail(code, message): out.failure = error(code, message, out.cause); out.cause = nil; return true
                    case .send(_, _, _, true):
                        let rest = Array(acts[(i + 1)...])
                        out.lane = Task { await self.run(rest) }
                        return false
                    default: return false
                    }
                }
                if case .emitPlaintext = a { continue }
                if settled { return }
                switch await perform(a) {
                case .stop: return
                case .event(let e): events.append(e)
                case .none: break
                }
                if case .send(_, _, _, true) = a { break lane }
            }
            guard let e = events.popLast() else { return }
            acts = state.step(e)
        }
    }

    /// Runs the pump on one caller event: Start, DiscoverStart, ResponseHead
    /// (the token-only path), CallerRead or CallerClose.
    func feed(_ e: Event) async {
        await run(state.step(e))
    }
}

/// Keeps `onDrop` alive with the caller's stream; dropping the stream runs it.
private final class Lifetime { let onDrop: () -> Void; init(_ onDrop: @escaping () -> Void) { self.onDrop = onDrop }; deinit { onDrop() } }

/// The pass-through body: the bytes the core read ahead, then the rest of the native response.
func passthrough(_ x: Http) -> Chunks {
    let lifetime = Lifetime { x.cancel() }
    var prefix: Data? = x.out.prefix.isEmpty ? nil : x.out.prefix
    return Chunks {
        _ = lifetime
        if let p = prefix { prefix = nil; return p }
        return try await x.response?.next()
    }
}

/// The decrypted body after Done: each pull drives the core with CallerRead until it emits plaintext, finishes or fails.
func plaintext(_ x: Http) -> Chunks {
    let lifetime = Lifetime { if !x.out.finished { Task { await x.feed(.callerClose) } } }
    return Chunks {
        _ = lifetime
        while true {
            if x.out.finished || x.out.failure != nil { return nil }
            await x.feed(.callerRead)
            let plain = x.lock.withLock { defer { x.out.plain = Data() }; return x.out.plain }
            if !plain.isEmpty { return plain }
            if let failure = x.out.failure { throw failure }
            if x.out.finished { return nil }
        }
    }
}

// conversions: the runtime boundary only. Bytes and strings cross the FFI as
// they are; only headers change shape.

/// The core's header list: URLSession coalesces repeated names into one value.
func headerSeq(_ response: HTTPURLResponse) -> Headers {
    response.allHeaderFields.compactMap { name, value in (name as? String).map { ($0, "\(value)") } }
}

/// The core's header list back as the native dictionary; repeated names join with ", ".
func headerPairs(_ headers: Headers) -> [String: String] {
    var map = [String: String]()
    for (name, value) in headers { map[name] = map[name].map { "\($0), \(value)" } ?? value }
    return map
}

// mapping: from the core's CodeString; no table of strings.

/// The canonical code of a core code; Transport has none.
func code(_ c: Code) -> EHBPErrorCode? {
    EHBPErrorCode(rawValue: Core.codeString(c))
}

/// A core failure as a Swift error: a coded protocol error, or the native
/// cause of a Transport failure.
func error(_ c: Code, _ message: String, _ cause: Error?) -> Error {
    switch (code(c), cause) {
    case (let code?, let cause?): return EHBPError(code, "\(message): \(cause.localizedDescription)")
    case (let code?, nil): return EHBPError(code, message)
    case (nil, let cause?): return cause
    case (nil, nil): return EHBPError.network(message)
    }
}

// Self-check: the core's primitive vectors through this port's crypto.

func selfCheck() async -> [String] {
    let x = Http(state: CoreState(origin: Origin(scheme: "https", host: "localhost", port: 443), publicKey: Data()),
                 session: Session(), urlSession: .shared, body: nil)
    var results: [Event] = []
    for a in Core.selfCheckActions() {
        if case .event(let e) = await x.perform(a) { results.append(e) }
    }
    return Core.selfCheckJudge(results)
}
