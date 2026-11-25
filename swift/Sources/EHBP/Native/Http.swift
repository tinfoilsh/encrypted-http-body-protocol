import Foundation

// http: the only block holding native state. One Http per request or
// discovery; the bindings are its methods. The upload is a bound stream pair
// (URLSession reads the InputStream as a chunked body while `write` fills the
// OutputStream); the response arrives through a per-task delegate.

/// Pull-based request body: return the next plaintext chunk, or nil at end.
public typealias RequestBodySource = () throws -> Data?

typealias Chunks = AsyncThrowingStream<Data, Error>

/// The outcome, written by the terminal actions and read by the shim.
struct Outcome {
    var failure: Error?
    var passthrough = false, done = false, finished = false
    var status: Int64 = 0
    var headers: Headers = []
    var prefix = Data(), publicKey = Data()
    var plain = Data()        // EmitPlaintext since the last Read
    var cause: Error?         // the native error behind a Transport failure
    var generation: UInt64?   // what beginSession handed out, for cancellation
    var lane: Task<Void, Never>? // the upload lane
}

final class Http: @unchecked Sendable {
    let state: CoreState
    let session: Session
    let urlSession: URLSession
    let lock = NSLock()
    var out = Outcome()
    private var body: RequestBodySource?          // the caller's request body, nil when absent
    private var output: OutputStream?             // the encrypted upload, fed by write
    private let uploadQueue = DispatchQueue(label: "sh.tinfoil.ehbp.upload")
    private var task: URLSessionDataTask?         // the native transaction
    var response: Chunks.AsyncIterator?           // the native response body

    /// Binds a core state to the native pieces: `urlSession` performs one HTTP
    /// transaction; `body` is the caller's body or nil; `response` is a
    /// pre-supplied body for the token-only path.
    init(state: CoreState, session: Session, urlSession: URLSession, body: RequestBodySource?, response: Chunks? = nil) {
        self.state = state; self.session = session; self.urlSession = urlSession; self.body = body
        self.response = response?.makeAsyncIterator()
    }

    // http: the four performers over URLSession (send, write, read, close), written by hand.
    /// Performs the transaction and reports its head; with a body the upload
    /// lane feeds the bound stream meanwhile. The task delegate refuses every
    /// redirect, so `redirected` is never true.
    func send(_ verb: String, _ url: String, _ headers: Headers, _ hasBody: Bool) async -> (Int64, Headers, Bool)? {
        guard let target = URL(string: url) else { return nil }
        var request = URLRequest(url: target)
        request.httpMethod = verb
        for (name, value) in headers { request.addValue(value, forHTTPHeaderField: name) }
        if hasBody {
            var input: InputStream?
            Foundation.Stream.getBoundStreams(withBufferSize: 64 * 1024, inputStream: &input, outputStream: &output)
            request.httpBodyStream = input
            output?.open()
        }
        let delegate = ResponseDelegate()
        let task = urlSession.dataTask(with: request)
        task.delegate = delegate
        lock.withLock { self.task = task; response = delegate.chunks.makeAsyncIterator() }
        let head = await withTaskCancellationHandler {
            await withCheckedContinuation { delegate.head = $0; task.resume() }
        } onCancel: { task.cancel() }
        guard let head else { lock.withLock { out.cause = out.cause ?? delegate.error }; return nil }
        return (Int64(head.statusCode), headerSeq(head), false)
    }

    /// Feeds one encrypted chunk and, by `end`, ends the upload: Last closes
    /// the stream, Aborted cancels the transaction with the code as the cause;
    /// false once the stream is gone. Writes block on the bound buffer, so
    /// they run off the cooperative pool.
    func write(_ data: Data, _ end: BodyEnd) async -> Bool {
        if case .aborted(let code) = end {
            lock.withLock { out.cause = error(code, "request body failed", out.cause); task?.cancel() }
        }
        return await withCheckedContinuation { c in uploadQueue.async {
            guard let output = self.lock.withLock({ self.output }) else { return c.resume(returning: false) }
            var ok = true
            data.withUnsafeBytes { (buf: UnsafeRawBufferPointer) in
                var at = 0
                while ok, at < buf.count {
                    let n = output.write(buf.baseAddress!.advanced(by: at).assumingMemoryBound(to: UInt8.self), maxLength: buf.count - at)
                    if n <= 0 { ok = false } else { at += n }
                }
            }
            if case .more = end {} else { output.close(); self.lock.withLock { self.output = nil; self.body = nil } }
            c.resume(returning: ok)
        } }
    }

    /// Reads once from the caller's body or the native response: the chunk and eof; nil on a failure, kept as the cause.
    func read(_ stream: Stream) async -> (Data, Bool)? {
        do {
            if stream == .requestBody {
                guard let body else { return nil }
                return try body().map { ($0, false) } ?? (Data(), true)
            }
            let next = try await withTaskCancellationHandler { try await response?.next() } onCancel: { task?.cancel() }
            return next.map { ($0, false) } ?? (Data(), true)
        } catch {
            lock.withLock { out.cause = error }
            return nil
        }
    }

    /// Releases the native stream.
    func close(_ stream: Stream) async {
        lock.withLock {
            if stream == .requestBody { body = nil; output?.close(); output = nil } else { task?.cancel(); response = nil }
        }
    }

    /// Cancellation: the upload lane stops and the token this exchange
    /// published, if still current, is cleared.
    func cancel() {
        let (lane, generation) = lock.withLock { defer { out.lane = nil; out.generation = nil }; return (out.lane, out.generation) }
        lane?.cancel()
        task?.cancel()
        if let generation { session.clearToken(generation) }
    }
}

/// One URLSession transaction: the head, then the body as chunks.
private final class ResponseDelegate: NSObject, URLSessionDataDelegate {
    var head: CheckedContinuation<HTTPURLResponse?, Never>?
    var error: Error?
    private var feed: Chunks.Continuation!
    private(set) lazy var chunks = Chunks { feed = $0 }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse, completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        head?.resume(returning: response as? HTTPURLResponse); head = nil
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) { feed.yield(data) }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        self.error = error
        head?.resume(returning: nil); head = nil
        feed.finish(throwing: error)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
