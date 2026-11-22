import Foundation

/// A key the agent offers. The private half stays wherever the backend keeps it.
public struct AgentKey: Equatable, Sendable {
    /// Identifies the key to the backend.
    public let id: Data
    public let publicKey: SSHPublicKey
    public let comment: String

    public init(id: Data, publicKey: SSHPublicKey, comment: String) {
        self.id = id
        self.publicKey = publicKey
        self.comment = comment
    }
}

public enum AgentBackendError: Error, Equatable, Sendable {
    case keyNotFound
    case canceled
    case failed(String)
}

/// What the backend may tell the user about a signature before making it.
public struct SignRequest: Equatable, Sendable {
    /// The key was added with the confirm constraint, so the user must approve this signature.
    public let confirm: Bool
    /// The process that asked, when the connection's server identified it.
    public let peer: AgentPeer?
    /// The user being signed in, known when the data to sign is a publickey userauth request.
    public let user: String?
    /// The host being authenticated to, known when the key is destination-constrained.
    public let destination: String?
    /// Whether the connection was bound for agent forwarding, so the request came from another
    /// host.
    public let isForwarded: Bool
    /// The fingerprint of the key asked to sign, as `ssh-add -l` shows it.
    public let keyFingerprint: String?
    /// The fingerprint of the host key the connection was last bound to, or the request names.
    public let hostKeyFingerprint: String?

    public init(
        confirm: Bool = false,
        peer: AgentPeer? = nil,
        user: String? = nil,
        destination: String? = nil,
        isForwarded: Bool = false,
        keyFingerprint: String? = nil,
        hostKeyFingerprint: String? = nil
    ) {
        self.confirm = confirm
        self.peer = peer
        self.user = user
        self.destination = destination
        self.isForwarded = isForwarded
        self.keyFingerprint = keyFingerprint
        self.hostKeyFingerprint = hostKeyFingerprint
    }

    /// Who is asking, for the user: the peer, then the destination and whether it was forwarded.
    public var requester: String {
        var parts: [String] = []
        if let peer { parts.append(peer.description) }
        if let destination { parts.append("to " + (user.map { "\($0)@" } ?? "") + destination) }
        if isForwarded { parts.append("forwarded from another host") }
        return parts.isEmpty ? "an unidentified process" : parts.joined(separator: ", ")
    }
}

/// Where the agent's keys live and sign. `caykd` implements it over its key service.
public protocol AgentBackend: Sendable {
    /// The keys available right now. The agent asks on every request, so keys may come and go.
    func keys() async throws -> [AgentKey]

    /// Signs a digest (ECDSA) or a `DigestInfo` (RSA), the input PKCS#11 `C_Sign` takes, and returns
    /// the raw signature: `r || s` for ECDSA, or the RSA signature of the PKCS#1 v1.5 padded input.
    /// `request` says who is asking, for the user's approval.
    func sign(_ data: Data, keyID: Data, request: SignRequest) async throws -> Data

    /// Called when a client locks the agent, so the backend can lock its tokens too.
    func lock() async
}

extension AgentBackend {
    public func lock() async {}
}
