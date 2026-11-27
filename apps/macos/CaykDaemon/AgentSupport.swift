import CaykAgent
import CaykKit
import CaykXPC
import Foundation
import LocalAuthentication
import launch

/// Offers the key service's keys to the SSH agent. Signing goes through the same path as the
/// PKCS#11 module: the agent hands over a digest or `DigestInfo` and gets a raw signature back.
struct KeyServiceAgentBackend: AgentBackend {
    let service: Service

    func keys() async throws -> [AgentKey] {
        try await service.keys().compactMap(AgentKey.init)
    }

    func sign(_ data: Data, keyID: Data, request: SignRequest) async throws -> Data {
        if request.confirm {
            try await confirmWithTouchID(for: request.requester)
        }
        do {
            return try await service.sign(data, keyID: keyID, context: SigningContext(request))
        } catch DaemonError.keyNotFound {
            throw AgentBackendError.keyNotFound
        } catch DaemonError.canceledByUser {
            await service.touches.record(failure: DaemonError.canceledByUser)
            throw AgentBackendError.canceled
        } catch {
            await service.touches.record(failure: error)
            throw AgentBackendError.failed(error.localizedDescription)
        }
    }

    func lock() async {
        _ = try? await service.disconnect()
    }

    /// The confirm constraint: a Touch ID check for this one signature, which is never kept.
    private func confirmWithTouchID(for requester: String) async throws {
        let context = LAContext()
        let confirmed: Bool
        do {
            confirmed = try await context.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics,
                localizedReason: "confirm a signature with your YubiKey for \(requester)"
            )
        } catch {
            throw AgentBackendError.canceled
        }
        guard confirmed else { throw AgentBackendError.canceled }
    }
}

extension RequesterProcess {
    init(_ peer: AgentPeer) {
        let signature: Signature =
            switch peer.signature {
            case .unsigned: .unsigned
            case .adHoc(let identifier): .adHoc(identifier: identifier)
            case .signed(let identifier, let authority): .signed(identifier: identifier, authority: authority)
            }
        self.init(pid: peer.pid, path: peer.path, signature: signature)
    }
}

extension SigningContext {
    /// A process and everything that started it, with the process named for the Touch ID prompt.
    init(peer: AgentPeer) {
        self.init(processes: ([peer] + peer.ancestors()).map(RequesterProcess.init), summary: peer.description)
    }

    /// What the agent knows about a signature request. The process tree is read now, while the
    /// requester waits for its answer.
    init(_ request: SignRequest) {
        self.init(
            processes: request.peer.map { ([$0] + $0.ancestors()).map(RequesterProcess.init) } ?? [],
            summary: request.requester,
            user: request.user,
            destination: request.destination,
            isForwarded: request.isForwarded,
            keyFingerprint: request.keyFingerprint,
            hostKeyFingerprint: request.hostKeyFingerprint
        )
    }
}

extension AgentKey {
    /// Nil for a key the agent cannot describe.
    init?(_ key: SSHKey) {
        let publicKey: SSHPublicKey
        switch key.publicKey {
        case .ec(let point):
            guard let curve = ECDSACurve(pointLength: point.count) else { return nil }
            publicKey = .ecdsa(curve: curve, point: point)
        case .rsa(let modulus, let exponent):
            publicKey = .rsa(exponent: exponent, modulus: modulus)
        }
        self.init(id: key.id, publicKey: publicKey, comment: key.label)
    }
}

/// The provider names `ssh-add -s` and `-e` may use for this agent's keys: `cayk`, or any path to
/// the PKCS#11 module.
func isCaykProvider(_ provider: String) -> Bool {
    provider == "cayk" || URL(fileURLWithPath: provider).lastPathComponent == "cayk-pkcs11.dylib"
}

/// The path a listening Unix socket is bound to, or nil for any other descriptor.
func socketPath(of fd: Int32) -> String? {
    var address = sockaddr_un()
    var length = socklen_t(MemoryLayout<sockaddr_un>.size)
    let status = withUnsafeMutablePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
    }
    guard status == 0, address.sun_family == sa_family_t(AF_UNIX) else { return nil }
    let path = address.sun_path
    return withUnsafePointer(to: path) { pointer in
        pointer.withMemoryRebound(to: CChar.self, capacity: MemoryLayout.size(ofValue: path)) {
            String(cString: $0)
        }
    }
}

/// The listening sockets launchd made from the entry `name` under `Sockets` in the daemon's plist.
func launchdSockets(named name: String) -> [Int32] {
    var fds: UnsafeMutablePointer<Int32>?
    var count = 0
    // The C function takes a non-optional pointer to a pointer, which has the same layout.
    let status = withUnsafeMutablePointer(to: &fds) { pointer in
        pointer.withMemoryRebound(to: UnsafeMutablePointer<Int32>.self, capacity: 1) {
            launch_activate_socket(name, $0, &count)
        }
    }
    guard status == 0, let fds else { return [] }
    defer { free(fds) }
    return Array(UnsafeBufferPointer(start: fds, count: count))
}
