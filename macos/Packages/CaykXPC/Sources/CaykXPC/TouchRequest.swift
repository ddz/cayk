import Foundation

/// One process in the chain that asked for a signature, as the user is told about it.
public struct RequesterProcess: Codable, Equatable, Sendable {
    public enum Signature: Codable, Equatable, Sendable {
        case unsigned
        /// Signed without a certificate, so the identifier is the developer's own claim.
        case adHoc(identifier: String)
        /// `authority` is Apple, or the subject of the leaf certificate, such as a Developer ID.
        case signed(identifier: String, authority: String)
    }

    public let pid: Int32
    /// Nil when the executable could not be found.
    public let path: String?
    public let signature: Signature

    public init(pid: Int32, path: String?, signature: Signature) {
        self.pid = pid
        self.path = path
        self.signature = signature
    }

    /// The executable's name, or an application's without its extension.
    public var name: String {
        guard let path else { return "process \(pid)" }
        let url = URL(fileURLWithPath: path)
        return url.pathExtension == "app" ? url.deletingPathExtension().lastPathComponent : url.lastPathComponent
    }

    /// Whether a certificate vouches for the signature, so `signer` names who made the program.
    public var isSignedByCertificate: Bool {
        if case .signed = signature { true } else { false }
    }

    /// Who signed it, as a short label.
    public var signer: String {
        switch signature {
        case .unsigned: "Not signed"
        case .adHoc: "Ad hoc signed"
        case .signed(_, let authority): "Signed by \(authority)"
        }
    }

    public var identifier: String? {
        switch signature {
        case .unsigned: nil
        case .adHoc(let identifier), .signed(let identifier, _): identifier
        }
    }
}

/// Who asked for a signature and what for, as far as `caykd` could tell.
public struct SigningContext: Codable, Equatable, Sendable {
    /// The process that asked, then its parent, and so on up to launchd. The first is identified
    /// by the kernel, from the connection; the rest are read from parent process IDs afterwards,
    /// so they are as found, not proven. Empty when the requester could not be identified.
    public var processes: [RequesterProcess]
    /// The requester in a phrase, for the Touch ID prompt.
    public var summary: String?
    /// The user being signed in, when the request is an SSH sign-in.
    public var user: String?
    /// The host a destination-constrained key is being used for.
    public var destination: String?
    /// Whether the connection was bound for agent forwarding, so the request came from another host.
    public var isForwarded: Bool
    /// The SSH key's fingerprint, as `ssh-add -l` shows it.
    public var keyFingerprint: String?
    /// The fingerprint of the host key the connection was bound to.
    public var hostKeyFingerprint: String?

    public init(
        processes: [RequesterProcess] = [],
        summary: String? = nil,
        user: String? = nil,
        destination: String? = nil,
        isForwarded: Bool = false,
        keyFingerprint: String? = nil,
        hostKeyFingerprint: String? = nil
    ) {
        self.processes = processes
        self.summary = summary
        self.user = user
        self.destination = destination
        self.isForwarded = isForwarded
        self.keyFingerprint = keyFingerprint
        self.hostKeyFingerprint = hostKeyFingerprint
    }

    public var requester: RequesterProcess? { processes.first }

    /// The processes that started the requester, outermost first, without launchd.
    public var startedBy: [RequesterProcess] {
        processes.dropFirst().filter { $0.pid != 1 }.reversed()
    }

    /// The process nearest the requester that no certificate vouches for, the requester included.
    public var unvouchedProcess: RequesterProcess? {
        processes.first { !$0.isSignedByCertificate }
    }
}

/// A signature a YubiKey is holding until it is touched.
public struct PendingTouch: Codable, Equatable, Sendable, Identifiable {
    /// Names this wait, to cancel it.
    public let id: UInt64
    public let serial: UInt
    /// The product name, "YubiKey 5C Nano", when known.
    public let yubiKeyName: String?
    public let slot: UInt8
    /// The slot's PIV name, "Authentication" for 9A.
    public let slotName: String
    /// The key's type, "ECDSA P-256".
    public let keyType: String
    /// Whether the slot's touch policy is cached, so this touch also lets the key sign whatever
    /// is asked of it in the next 15 seconds. False when every signature needs its own.
    public let cachesTouch: Bool
    /// Nil when the caller said nothing about who asked.
    public let context: SigningContext?

    public init(
        id: UInt64,
        serial: UInt,
        yubiKeyName: String?,
        slot: UInt8,
        slotName: String,
        keyType: String,
        cachesTouch: Bool = false,
        context: SigningContext?
    ) {
        self.id = id
        self.serial = serial
        self.yubiKeyName = yubiKeyName
        self.slot = slot
        self.slotName = slotName
        self.keyType = keyType
        self.cachesTouch = cachesTouch
        self.context = context
    }
}

/// Whether a YubiKey is waiting for a touch. `generation` changes whenever `pending` does, so a
/// client can ask to be answered only once what it has seen is out of date.
public struct TouchState: Codable, Equatable, Sendable {
    public let generation: UInt64
    public let pending: PendingTouch?
    /// Why the last signature that failed did, with when, for a developer: the agent protocol
    /// tells its client only that it was refused. It names no secret.
    public let lastFailure: String?

    public init(generation: UInt64, pending: PendingTouch?, lastFailure: String? = nil) {
        self.generation = generation
        self.pending = pending
        self.lastFailure = lastFailure
    }
}
