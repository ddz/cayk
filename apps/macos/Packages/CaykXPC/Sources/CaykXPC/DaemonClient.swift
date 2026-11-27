import Foundation

/// Sends one message to `caykd` over a new connection, which accepts only `caykd` signed by `team`.
///
/// A connection per message keeps long-lived clients, such as `ssh-agent`, working across daemon
/// restarts and reinstalls.
/// `Protocol` objects are immutable, but not annotated as `Sendable`.
public struct DaemonClient<Proxy>: @unchecked Sendable {
    private let service: String
    private let interface: Protocol
    private let team: String

    /// `interface` must be the protocol `Proxy` names, such as `SSHKeyService.self`.
    public init(service: String, interface: Protocol, team: String) {
        self.service = service
        self.interface = interface
        self.team = team
    }

    /// Waits for the reply on the calling thread, for callers that must block, such as PKCS#11.
    public func callSynchronously<Value: Codable & Sendable>(
        _ send: @Sendable (Proxy, @escaping @Sendable (Data) -> Void) -> Void
    ) throws -> Value {
        let connection = makeConnection()
        defer { connection.invalidate() }

        let box = ReplyBox<Value>()
        let proxy = connection.synchronousRemoteObjectProxyWithErrorHandler { _ in
            box.resolve(.failure(DaemonError.unavailable))
        }
        guard let proxy = proxy as? Proxy else { throw DaemonError.unavailable }
        // A synchronous proxy runs the reply, or the error handler, before the call returns.
        send(proxy) { data in box.resolve(Result { try Reply<Value>.decode(data) }) }
        guard let result = box.result else { throw DaemonError.unavailable }
        return try result.get()
    }

    public func call<Value: Codable & Sendable>(
        _ send: @Sendable (Proxy, @escaping @Sendable (Data) -> Void) -> Void
    ) async throws -> Value {
        let connection = makeConnection()
        defer { connection.invalidate() }

        return try await withCheckedThrowingContinuation { continuation in
            let box = ReplyBox<Value>(continuation)
            let proxy = connection.remoteObjectProxyWithErrorHandler { _ in
                box.resolve(.failure(DaemonError.unavailable))
            }
            guard let proxy = proxy as? Proxy else {
                box.resolve(.failure(DaemonError.unavailable))
                return
            }
            send(proxy) { data in box.resolve(Result { try Reply<Value>.decode(data) }) }
        }
    }

    private func makeConnection() -> NSXPCConnection {
        let connection = NSXPCConnection(machServiceName: service)
        connection.remoteObjectInterface = NSXPCInterface(with: interface)
        connection.setCodeSigningRequirement(CodeSigning.requirement(identifier: Daemon.identifier, team: team))
        connection.resume()
        return connection
    }
}

/// Keeps the first of the reply and the error handler, since a failing connection may run both.
private final class ReplyBox<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Value, Error>?
    private(set) var result: Result<Value, Error>?

    init(_ continuation: CheckedContinuation<Value, Error>? = nil) {
        self.continuation = continuation
    }

    func resolve(_ result: Result<Value, Error>) {
        let continuation: CheckedContinuation<Value, Error>? = lock.withLock {
            guard self.result == nil else { return nil }
            self.result = result
            defer { self.continuation = nil }
            return self.continuation
        }
        continuation?.resume(with: result)
    }
}
