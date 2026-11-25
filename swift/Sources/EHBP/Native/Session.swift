import Foundation

// session: a mutex around one SessionStore value; every rule is SessionApply.

final class Session: @unchecked Sendable {
    private let lock = NSLock()
    private var store = Core.newSession()

    private func apply(_ a: SessionAction) -> SessionStore {
        lock.withLock { store = Core.sessionApply(store, a); return store }
    }

    func beginSession() -> UInt64 {
        apply(.begin).generation
    }

    func publishToken(_ generation: UInt64, _ exportedSecret: Data, _ requestEnc: Data) {
        _ = apply(.publish(generation: generation, token: Token(exportedSecret: exportedSecret, requestEnc: requestEnc)))
    }

    func clearToken(_ generation: UInt64) {
        _ = apply(.clear(generation: generation))
    }

    /// The stored token, or none; never computes anything.
    func token() -> (Data, Data)? {
        lock.withLock { store }.token.map { ($0.exportedSecret, $0.requestEnc) }
    }
}
