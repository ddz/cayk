import Foundation

/// Message numbers from RFC 9987 section 5.1.
enum MessageNumber: UInt8 {
    case failure = 5
    case success = 6
    case requestIdentities = 11
    case identitiesAnswer = 12
    case signRequest = 13
    case signResponse = 14
    case addIdentity = 17
    case removeIdentity = 18
    case removeAllIdentities = 19
    case addSmartcardKey = 20
    case removeSmartcardKey = 21
    case lock = 22
    case unlock = 23
    case addIdentityConstrained = 25
    case addSmartcardKeyConstrained = 26
    case extensionRequest = 27
    case extensionFailure = 28
    case extensionResponse = 29
}

/// Constraint numbers from RFC 9987 section 5.2.
enum ConstraintNumber: UInt8 {
    case lifetime = 1
    case confirm = 2
    case maximumSignatures = 3
    case extensionConstraint = 255
}

/// Flags of a signature request, RFC 9987 section 4.5.
struct SignFlags: OptionSet {
    let rawValue: UInt32

    static let rsaSHA256 = SignFlags(rawValue: 2)
    static let rsaSHA512 = SignFlags(rawValue: 4)
}

enum ConstraintError: Error, Equatable {
    case invalid
    case unsupported(String)
}

/// Where a key may be used, from `restrict-destination-v00@openssh.com` (PROTOCOL.agent
/// section 2): one hop, from a host to the next, that the key may authenticate.
public struct DestinationConstraint: Hashable, Sendable {
    public struct KeySpec: Hashable, Sendable {
        public let key: SSHPublicKey
        /// The hop's host key must be a certificate signed by `key`.
        public let isCA: Bool

        public init(key: SSHPublicKey, isCA: Bool) {
            self.key = key
            self.isCA = isCA
        }
    }

    public struct Hop: Hashable, Sendable {
        /// A pattern the user name must match, only for the destination.
        public let user: String?
        /// Nil for the host running the agent.
        public let hostname: String?
        public let keys: [KeySpec]

        public init(user: String? = nil, hostname: String?, keys: [KeySpec]) {
            self.user = user
            self.hostname = hostname
            self.keys = keys
        }
    }

    public let from: Hop
    public let to: Hop

    public init(from: Hop, to: Hop) {
        self.from = from
        self.to = to
    }

    /// As `ssh-agent` limits them.
    static let maxConstraints = 1024
    static let maxKeys = 16384
    static let maxUserLength = 256

    var keyCount: Int { from.keys.count + to.keys.count }

    /// Parses one constraint, as `parse_dest_constraint` does.
    static func parse(_ reader: inout WireReader) throws -> DestinationConstraint {
        var constraint = WireReader(try reader.string())
        let from = try parseHop(try constraint.string())
        let to = try parseHop(try constraint.string())
        guard try constraint.string().isEmpty, constraint.isAtEnd else { throw ConstraintError.unsupported("constraint extension") }

        // The origin is the host running the agent, named by neither a hostname nor keys.
        guard (from.hostname == nil) == from.keys.isEmpty, from.user == nil else { throw ConstraintError.invalid }
        guard to.hostname != nil, !to.keys.isEmpty else { throw ConstraintError.invalid }
        return DestinationConstraint(from: from, to: to)
    }

    private static func parseHop(_ data: Data) throws -> Hop {
        var reader = WireReader(data)
        let user = try reader.text()
        let hostname = try reader.text()
        guard try reader.string().isEmpty else { throw ConstraintError.unsupported("hop extension") }
        guard user.utf8.count <= maxUserLength else { throw ConstraintError.invalid }
        var keys: [KeySpec] = []
        while !reader.isAtEnd {
            keys.append(KeySpec(key: try SSHPublicKey(blob: try reader.string()), isCA: try reader.bool()))
        }
        return Hop(user: user.isEmpty ? nil : user, hostname: hostname.isEmpty ? nil : hostname, keys: keys)
    }
}

/// What a client attached when it added keys.
public struct KeyConstraints: Equatable, Sendable {
    /// When the keys are forgotten, from the lifetime constraint.
    public var expiry: Date?
    /// Whether every signature needs the user's confirmation.
    public var confirm: Bool
    /// Where the keys may be used. Empty means anywhere.
    public var destinations: [DestinationConstraint]

    public init(expiry: Date? = nil, confirm: Bool = false, destinations: [DestinationConstraint] = []) {
        self.expiry = expiry
        self.confirm = confirm
        self.destinations = destinations
    }

    var isEmpty: Bool { expiry == nil && !confirm && destinations.isEmpty }
}

/// Everything parsed from the constraints of an add request.
struct ParsedConstraints {
    static let maxCertificates = 1024

    var constraints = KeyConstraints()
    /// From `associated-certs-v00@openssh.com`, to graft onto the keys they certify.
    var certificates: [SSHCertificate] = []
    /// Whether only the certificates, not the keys themselves, are to be offered.
    var certificatesOnly = false

    /// Parses the constraints that follow a constrained add request, as `ssh-agent` does: any
    /// constraint it does not support fails the request. Certificates are only valid when adding
    /// a smartcard provider.
    static func parse(_ reader: inout WireReader, now: Date, allowCertificates: Bool) throws -> ParsedConstraints {
        var parsed = ParsedConstraints()
        var destinationsSet = false
        var certificatesSet = false
        while !reader.isAtEnd {
            let number = try reader.byte()
            switch ConstraintNumber(rawValue: number) {
            case .lifetime:
                let seconds = try reader.uint32()
                guard seconds > 0, parsed.constraints.expiry == nil else { throw ConstraintError.invalid }
                parsed.constraints.expiry = now.addingTimeInterval(TimeInterval(seconds))
            case .confirm:
                guard !parsed.constraints.confirm else { throw ConstraintError.invalid }
                parsed.constraints.confirm = true
            case .extensionConstraint:
                let name = try reader.text()
                switch name {
                case "restrict-destination-v00@openssh.com":
                    guard !destinationsSet else { throw ConstraintError.invalid }
                    destinationsSet = true
                    var list = WireReader(try reader.string())
                    var keyCount = 0
                    while !list.isAtEnd {
                        guard parsed.constraints.destinations.count < DestinationConstraint.maxConstraints else {
                            throw ConstraintError.invalid
                        }
                        let constraint = try DestinationConstraint.parse(&list)
                        keyCount += constraint.keyCount
                        guard keyCount <= DestinationConstraint.maxKeys else { throw ConstraintError.invalid }
                        parsed.constraints.destinations.append(constraint)
                    }
                case "associated-certs-v00@openssh.com":
                    guard allowCertificates, !certificatesSet else { throw ConstraintError.invalid }
                    certificatesSet = true
                    parsed.certificatesOnly = try reader.bool()
                    var list = WireReader(try reader.string())
                    var count = 0
                    while !list.isAtEnd {
                        count += 1
                        guard count <= maxCertificates else { throw ConstraintError.invalid }
                        // A plain key here is parsed and then ignored, as ssh-agent ignores it.
                        if case .certificate(let certificate) = try SSHPublicKey(blob: try list.string()) {
                            parsed.certificates.append(certificate)
                        }
                    }
                default:
                    throw ConstraintError.unsupported(name)
                }
            case .maximumSignatures, nil:
                throw ConstraintError.unsupported("constraint \(number)")
            }
        }
        return parsed
    }
}
