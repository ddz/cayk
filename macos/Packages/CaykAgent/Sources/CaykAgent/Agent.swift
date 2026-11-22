import CommonCrypto
import Foundation

/// One client connection, as the agent tracks it.
public struct AgentSessionID: Hashable, Sendable {
    private let id = UUID()

    fileprivate init() {}
}

/// The SSH agent protocol, RFC 9987 with OpenSSH's extensions (PROTOCOL.agent), over an
/// ``AgentBackend``.
///
/// Every key the backend offers is listed without being added, so a hardware key works as soon
/// as it is plugged in. Private keys are never accepted. Adding the `cayk` smartcard provider
/// attaches constraints and certificates to the backend's keys and restores any that were
/// removed; removing it, or removing all identities, hides them until the provider is added again
/// or the agent restarts.
///
/// Session bindings and destination constraints follow `ssh-agent.c`: a connection records the
/// hosts `ssh` binds it to, and a key added with destination constraints is listed and signs
/// only where they allow.
///
/// The protocol runs on one actor, so requests from every connection are handled one at a time.
/// A signature may wait for the user, which holds up the other connections for that long, as
/// the backend signs one at a time anyway.
public actor Agent {
    /// The longest request accepted, as `ssh-agent` limits it.
    public static let maxMessageLength = 256 * 1024
    static let maxSessionBindings = 16
    static let maxSessionIDLength = 128

    /// A host `ssh` bound the connection to, with `session-bind@openssh.com`.
    struct SessionBinding {
        let hostKey: SSHPublicKey
        let sessionID: Data
        /// Bound for agent forwarding rather than for authentication.
        let isForwarding: Bool
    }

    /// Per-connection state.
    private struct Session {
        let peer: AgentPeer?
        var bindings: [SessionBinding] = []
        /// Set by the first bind attempt, whether or not it succeeded.
        var bindAttempted = false

        /// Whether the connection comes through a forwarded agent.
        var isRemote: Bool { bindAttempted || !bindings.isEmpty }
    }

    /// A key as listed: a backend key, or a certificate grafted onto one.
    private struct Identity {
        let key: SSHPublicKey
        let backendID: Data
        let comment: String
        let constraints: KeyConstraints
    }

    private let backend: any AgentBackend
    private let isProvider: @Sendable (String) -> Bool
    private let now: @Sendable () -> Date

    private var sessions: [AgentSessionID: Session] = [:]
    /// Constraints by key identifier, for keys added with constraints.
    private var constraints: [Data: KeyConstraints] = [:]
    /// Certificates by key identifier, from `associated-certs-v00@openssh.com`.
    private var certificates: [Data: [SSHCertificate]] = [:]
    /// Set when the provider was added for its certificates only.
    private var plainKeysHidden = false
    private var allKeysHidden = false
    /// Keys removed one at a time, by identifier. Their certificates stay.
    private var hiddenKeys: Set<Data> = []
    private var lock: LockPassphrase?

    /// `isProvider` says which `ssh-add -s` provider names mean this agent's own keys.
    public init(
        backend: any AgentBackend,
        isProvider: @escaping @Sendable (String) -> Bool = { $0 == "cayk" },
        now: @escaping @Sendable () -> Date = Date.init
    ) {
        self.backend = backend
        self.isProvider = isProvider
        self.now = now
    }

    /// `peer` is the connecting process, which the user is told about before approving a
    /// signature.
    public func open(peer: AgentPeer? = nil) -> AgentSessionID {
        let id = AgentSessionID()
        sessions[id] = Session(peer: peer)
        return id
    }

    public func close(_ session: AgentSessionID) {
        sessions[session] = nil
    }

    /// Answers one request, without its length prefix. Every reply is a complete message, and a
    /// request the agent cannot parse or serve gets `SSH_AGENT_FAILURE`.
    public func handle(_ request: Data, session: AgentSessionID) async -> Data {
        do {
            return try await dispatch(request, session: session)
        } catch {
            return Self.status(false)
        }
    }

    private func dispatch(_ request: Data, session: AgentSessionID) async throws -> Data {
        var reader = WireReader(request)
        guard let message = MessageNumber(rawValue: try reader.byte()) else { return Self.status(false) }

        if lock != nil {
            switch message {
            case .requestIdentities: return Self.identitiesAnswer([])
            case .unlock: return unlock(passphrase: try reader.text())
            // A bind is accepted while locked, so a channel opened meanwhile is bound.
            case .extensionRequest where try reader.text() == Self.sessionBindExtension:
                return sessionBind(&reader, session: session)
            default: return Self.status(false)
            }
        }

        switch message {
        case .requestIdentities:
            try reader.finish()
            let identities = await identities().filter { permission(for: $0, session: sessions[session]!, user: nil) != nil }
            return Self.identitiesAnswer(identities)

        case .signRequest:
            return try await sign(&reader, session: session)

        case .addIdentity, .addIdentityConstrained:
            // The agent holds no private keys.
            return Self.status(false)

        case .removeIdentity:
            let requested = try SSHPublicKey(blob: try reader.string())
            try reader.finish()
            guard let identity = await identities().first(where: { $0.key == requested }) else { return Self.status(false) }
            // One identity goes: a key's certificates outlive the key, as in ssh-agent.
            if case .certificate(let certificate) = identity.key {
                certificates[identity.backendID]?.removeAll { $0 == certificate }
            } else {
                hiddenKeys.insert(identity.backendID)
            }
            return Self.status(true)

        case .removeAllIdentities:
            try reader.finish()
            hideAll()
            return Self.status(true)

        case .addSmartcardKey, .addSmartcardKeyConstrained:
            let provider = try reader.text()
            // The PIN `ssh-add` always sends. Nothing here needs it, so it is dropped.
            _ = try reader.string()
            var added = ParsedConstraints()
            if message == .addSmartcardKeyConstrained {
                added = try ParsedConstraints.parse(&reader, now: now(), allowCertificates: true)
            }
            try reader.finish()
            // Forwarded connections may not add providers, as ssh-agent refuses by default.
            guard isProvider(provider), !sessions[session]!.isRemote else { return Self.status(false) }
            let keys = try await backend.keys()
            var loaded = false
            allKeysHidden = false
            hiddenKeys = []
            certificates = [:]
            plainKeysHidden = added.certificatesOnly
            for key in keys {
                constraints[key.id] = added.constraints.isEmpty ? nil : added.constraints
                let matching = added.certificates.filter { $0.publicKey == key.publicKey }
                certificates[key.id] = matching.isEmpty ? nil : matching
                loaded = loaded || !added.certificatesOnly || !matching.isEmpty
            }
            return Self.status(loaded)

        case .removeSmartcardKey:
            let provider = try reader.text()
            _ = try reader.string()
            try reader.finish()
            guard isProvider(provider), !sessions[session]!.isRemote else { return Self.status(false) }
            hideAll()
            return Self.status(true)

        case .lock:
            let passphrase = try reader.text()
            try reader.finish()
            lock = LockPassphrase(passphrase)
            await backend.lock()
            return Self.status(true)

        case .unlock:
            // Not locked.
            return Self.status(false)

        case .extensionRequest:
            switch try reader.text() {
            case Self.sessionBindExtension:
                return sessionBind(&reader, session: session)
            case "query":
                try reader.finish()
                var writer = WireWriter()
                writer.byte(MessageNumber.extensionResponse.rawValue)
                writer.text("query")
                for supported in Self.supportedExtensions {
                    writer.text(supported)
                }
                return writer.data
            default:
                return Self.status(false)
            }

        case .failure, .success, .identitiesAnswer, .signResponse, .extensionFailure, .extensionResponse:
            // Replies, which a client never sends.
            return Self.status(false)
        }
    }

    static let sessionBindExtension = "session-bind@openssh.com"

    /// Names answered to the `query` extension.
    static let supportedExtensions = [sessionBindExtension]

    // MARK: Signing

    /// Answers a signature request, as `process_sign_request2` does.
    private func sign(_ reader: inout WireReader, session sessionID: AgentSessionID) async throws -> Data {
        let requested = try SSHPublicKey(blob: try reader.string())
        let message = try reader.string()
        let flags = SignFlags(rawValue: try reader.uint32())
        try reader.finish()
        let session = sessions[sessionID]!

        guard let identity = await identities().first(where: { $0.key == requested }),
            let algorithm = SigningAlgorithm(key: identity.key, flags: flags)
        else { return Self.status(false) }

        var user: String?
        var destination: String?
        if !identity.constraints.destinations.isEmpty {
            // A constrained key only signs a publickey userauth request for the latest bound
            // session, so it cannot be used anywhere the bindings do not show.
            guard let last = session.bindings.last,
                let request = UserauthRequest(message, expectedKey: identity.key),
                request.user.utf8.count <= DestinationConstraint.maxUserLength,
                let permission = permission(for: identity, session: session, user: request.user),
                request.sessionID == last.sessionID
            else { return Self.status(false) }
            // The host key in the request must be the bound one, except on the first hop, where
            // ssh may send none.
            if session.bindings.count > 1 && request.hostKey == nil { return Self.status(false) }
            if let hostKey = request.hostKey, hostKey != last.hostKey { return Self.status(false) }
            user = request.user
            destination = permission.destination
        }
        // For the user's eyes only: who is being signed in and to which host key, when the data
        // is a sign-in request. Nothing is decided by it.
        let userauth = UserauthRequest(message, expectedKey: identity.key)
        let hostKey = userauth?.hostKey ?? session.bindings.last?.hostKey

        let raw = try await backend.sign(
            algorithm.input(for: message),
            keyID: identity.backendID,
            request: SignRequest(
                confirm: identity.constraints.confirm,
                peer: session.peer,
                user: user ?? userauth?.user,
                destination: destination,
                isForwarded: session.bindings.contains(where: \.isForwarding),
                keyFingerprint: identity.key.fingerprint,
                hostKeyFingerprint: hostKey?.fingerprint
            )
        )
        var writer = WireWriter()
        writer.byte(MessageNumber.signResponse.rawValue)
        writer.string(try algorithm.signatureBlob(raw: raw))
        return writer.data
    }

    /// A `SSH2_MSG_USERAUTH_REQUEST` for public key authentication, as `parse_userauth_request`
    /// reads it from the data a signature is requested over.
    struct UserauthRequest {
        static let messageNumber: UInt8 = 50

        let sessionID: Data
        let user: String
        /// From the `publickey-hostbound-v00@openssh.com` method.
        let hostKey: SSHPublicKey?

        init?(_ data: Data, expectedKey: SSHPublicKey) {
            var reader = WireReader(data)
            guard let sessionID = try? reader.string(), !sessionID.isEmpty,
                (try? reader.byte()) == Self.messageNumber,
                let user = try? reader.text(),
                (try? reader.text()) == "ssh-connection",
                let method = try? reader.text(),
                (try? reader.byte()) == 1,
                let algorithm = try? reader.text(),
                let key = try? SSHPublicKey(blob: try reader.string()),
                key == expectedKey, expectedKey.isNamed(by: algorithm)
            else { return nil }
            var hostKey: SSHPublicKey?
            switch method {
            case "publickey-hostbound-v00@openssh.com":
                guard let bound = try? SSHPublicKey(blob: try reader.string()) else { return nil }
                hostKey = bound
            case "publickey":
                break
            default:
                return nil
            }
            guard reader.isAtEnd else { return nil }
            self.sessionID = sessionID
            self.user = user
            self.hostKey = hostKey
        }
    }

    // MARK: Session bindings

    /// Records the host `ssh` bound this connection to, as `process_ext_session_bind` does.
    private func sessionBind(_ reader: inout WireReader, session sessionID: AgentSessionID) -> Data {
        sessions[sessionID]!.bindAttempted = true
        guard let hostKey = try? SSHPublicKey(blob: try reader.string()),
            let sid = try? reader.string(), sid.count <= Self.maxSessionIDLength,
            let signature = try? reader.string(),
            let isForwarding = try? reader.bool(),
            SSHSignature.verify(signature, over: sid, with: hostKey, allowSHA1: true)
        else { return Self.extensionFailure }

        for binding in sessions[sessionID]!.bindings {
            // A connection bound for authentication is not bound again.
            guard binding.isForwarding else { return Self.extensionFailure }
            if binding.sessionID == sid {
                // The same bind twice is fine; the same session under another key is not.
                return binding.hostKey == hostKey ? Self.status(true) : Self.extensionFailure
            }
        }
        guard sessions[sessionID]!.bindings.count < Self.maxSessionBindings else { return Self.extensionFailure }
        sessions[sessionID]!.bindings.append(SessionBinding(hostKey: hostKey, sessionID: sid, isForwarding: isForwarding))
        return Self.status(true)
    }

    /// Leave to use a key, with the hostname of the final hop when a constraint names it.
    private struct Permission {
        var destination: String?
    }

    /// Whether the connection's bindings let `identity` be used, as `identity_permitted` decides.
    /// `user` is the target user of a signature request, and nil when listing.
    private func permission(for identity: Identity, session: Session, user: String?) -> Permission? {
        guard !identity.constraints.destinations.isEmpty else { return Permission() }
        if session.bindAttempted && session.bindings.isEmpty { return nil }
        // Local use.
        guard !session.bindings.isEmpty else { return Permission() }

        var fromKey: SSHPublicKey?
        var destination: String?
        for (index, binding) in session.bindings.enumerated() {
            let isLast = index == session.bindings.count - 1
            var testUser: String?
            if isLast {
                // The user can only be checked at the final hop, which must not be a forwarding
                // when signing.
                testUser = user
                if binding.isForwarding && user != nil { return nil }
            } else if !binding.isForwarding {
                // Forwarding through a hop bound for authentication.
                return nil
            }
            guard let constraint = destinationPermitting(identity, from: fromKey, to: binding.hostKey, user: testUser) else {
                return nil
            }
            if isLast { destination = constraint.to.hostname }
            fromKey = binding.hostKey
        }

        // When listing on a connection whose last binding is a forwarding, hide a key that may
        // authenticate to that host but not be used beyond it.
        if let last = session.bindings.last, last.isForwarding, user == nil,
            destinationPermitting(identity, from: last.hostKey, to: nil, user: nil) == nil
        {
            return nil
        }
        return Permission(destination: destination)
    }

    /// The first destination constraint allowing the hop from `from` to `to`, as
    /// `permitted_by_dest_constraints` finds it. `from` is nil at the origin; `to` nil asks only
    /// whether any hop may follow `from`.
    private func destinationPermitting(
        _ identity: Identity, from: SSHPublicKey?, to: SSHPublicKey?, user: String?
    ) -> DestinationConstraint? {
        identity.constraints.destinations.first { constraint in
            if let from {
                guard matches(from, hop: constraint.from) else { return false }
            } else {
                guard constraint.from.hostname == nil, constraint.from.keys.isEmpty else { return false }
            }
            if let to, !matches(to, hop: constraint.to) { return false }
            if let pattern = constraint.to.user, let user, !Pattern.matches(user, pattern: pattern) { return false }
            return true
        }
    }

    /// Whether a bound host key matches one of a hop's keys, as `match_key_hop` decides: a plain
    /// key must be listed, and a certificate must be signed by a listed CA and valid for the hop.
    private func matches(_ hostKey: SSHPublicKey, hop: DestinationConstraint.Hop) -> Bool {
        hop.keys.contains { spec in
            switch hostKey {
            case .certificate(let certificate):
                spec.isCA && certificate.signatureKey == spec.key
                    && certificate.isValidHostCertificate(for: hop.hostname ?? "(ORIGIN)", at: now())
            default:
                !spec.isCA && spec.key == hostKey
            }
        }
    }

    // MARK: Identities

    private func unlock(passphrase: String) -> Data {
        guard let lock, lock.matches(passphrase) else { return Self.status(false) }
        self.lock = nil
        return Self.status(true)
    }

    private func hideAll() {
        allKeysHidden = true
        hiddenKeys = []
        constraints = [:]
        certificates = [:]
        plainKeysHidden = false
    }

    /// The backend's keys that were not removed and have not expired, each followed by its
    /// certificates. Expiry forgets a key with its certificates, since they were added together.
    /// A backend that cannot list its keys has none to offer.
    private func identities() async -> [Identity] {
        guard !allKeysHidden else { return [] }
        let keys = (try? await backend.keys()) ?? []
        let now = now()
        for (id, constraint) in constraints {
            if let expiry = constraint.expiry, expiry <= now {
                constraints[id] = nil
                certificates[id] = nil
                hiddenKeys.insert(id)
            }
        }
        var identities: [Identity] = []
        for key in keys {
            let constraints = constraints[key.id] ?? KeyConstraints()
            if !plainKeysHidden && !hiddenKeys.contains(key.id) {
                identities.append(Identity(key: key.publicKey, backendID: key.id, comment: key.comment, constraints: constraints))
            }
            for certificate in certificates[key.id] ?? [] {
                identities.append(
                    Identity(key: .certificate(certificate), backendID: key.id, comment: key.comment, constraints: constraints)
                )
            }
        }
        return identities
    }

    private static func status(_ success: Bool) -> Data {
        Data([success ? MessageNumber.success.rawValue : MessageNumber.failure.rawValue])
    }

    private static let extensionFailure = Data([MessageNumber.extensionFailure.rawValue])

    private static func identitiesAnswer(_ identities: [Identity]) -> Data {
        var writer = WireWriter()
        writer.byte(MessageNumber.identitiesAnswer.rawValue)
        writer.uint32(UInt32(identities.count))
        for identity in identities {
            writer.string(identity.key.blob)
            writer.text(identity.comment)
        }
        return writer.data
    }
}

/// The passphrase that unlocks a locked agent, kept only as a salted, slow hash.
private struct LockPassphrase {
    private static let rounds: UInt32 = 100_000

    private let salt: Data
    private let digest: Data

    init(_ passphrase: String) {
        salt = Data((0..<16).map { _ in UInt8.random(in: .min ... .max) })
        digest = Self.derive(passphrase, salt: salt)
    }

    func matches(_ passphrase: String) -> Bool {
        let candidate = Self.derive(passphrase, salt: salt)
        // Compared in constant time, though the derivation already takes far longer.
        return zip(candidate, digest).reduce(0) { $0 | ($1.0 ^ $1.1) } == 0
    }

    private static func derive(_ passphrase: String, salt: Data) -> Data {
        var derived = Data(count: Int(CC_SHA256_DIGEST_LENGTH))
        let count = derived.count
        let status = derived.withUnsafeMutableBytes { derived in
            salt.withUnsafeBytes { salt in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    passphrase, passphrase.utf8.count,
                    salt.baseAddress?.assumingMemoryBound(to: UInt8.self), salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), rounds,
                    derived.baseAddress?.assumingMemoryBound(to: UInt8.self), count
                )
            }
        }
        precondition(status == kCCSuccess, "PBKDF2 failed: \(status)")
        return derived
    }
}
