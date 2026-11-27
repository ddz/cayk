import Foundation

/// Names shared by `caykd` and its clients.
public enum Daemon {
    /// Mach service for the menu bar app. Only `appIdentifier`, signed by the same team, may connect.
    public static let appService = "org.theta44.cayk.daemon.app"
    /// Mach service for the PKCS#11 module, which runs inside Apple's OpenSSH binaries.
    public static let sshService = "org.theta44.cayk.daemon.ssh"

    public static let identifier = "org.theta44.cayk.daemon"
    /// The `Sockets` entry in the launchd property list for the SSH agent socket.
    public static let agentListeners = "AgentListeners"
    /// The environment variable launchd sets to the agent socket's path, for `SSH_AUTH_SOCK` or
    /// `IdentityAgent`.
    public static let agentSocketVariable = "CAYK_AUTH_SOCK"
    public static let appIdentifier = "org.theta44.cayk"
    /// The `SMAppService` property list in `Contents/Library/LaunchAgents` of the app.
    public static let launchAgentPlist = "org.theta44.cayk.daemon.plist"

    /// Apple's OpenSSH binaries that load PKCS#11 providers. `ssh-keygen` loads them in-process.
    /// `ssh` never does: it re-executes itself as `ssh-apple-pkcs11`, which may load third-party
    /// libraries. `ssh-agent` loads them in `ssh-pkcs11-helper`.
    public static let sshIdentifiers = ["com.apple.ssh-apple-pkcs11", "com.apple.ssh-keygen", "com.apple.ssh-pkcs11-helper"]
}

/// What the PKCS#11 module may ask of `caykd`. Each reply is an encoded ``Reply``.
@objc public protocol SSHKeyService {
    /// Replies with `[SSHKey]`: the keys of every paired YubiKey that is plugged in.
    func listKeys(reply: @escaping @Sendable (Data) -> Void)
    /// Replies with the raw signature PKCS#11 specifies: `r || s` for ECDSA, or the RSA signature
    /// of a PKCS#1 v1.5 padded `DigestInfo`.
    func sign(_ data: Data, keyID: Data, reply: @escaping @Sendable (Data) -> Void)
}

/// What the menu bar app may ask of `caykd`. Each reply is an encoded ``Reply``.
@objc public protocol PairingService {
    /// Replies with `[YubiKeyStatus]`: one per plugged-in YubiKey, then one per paired YubiKey that
    /// is not plugged in. Empty when there is neither.
    func statuses(reply: @escaping @Sendable (Data) -> Void)
    /// Pairs the plugged-in YubiKey with `serial` and replies with its `YubiKeyStatus`. The PIN is
    /// verified, stored, then read back with Touch ID. Nothing is written to the YubiKey.
    func pair(serial: UInt64, pin: String, reply: @escaping @Sendable (Data) -> Void)
    /// Deletes what this Mac keeps for the YubiKey with `serial`, plugged in or not, and replies
    /// with `[YubiKeyStatus]`, as ``statuses(reply:)`` does. With `erase`, an owned YubiKey has its
    /// PIV applet and Security Domain reset first, and must be plugged in; a paired one is never
    /// erased.
    func unpair(serial: UInt64, erase: Bool, reply: @escaping @Sendable (Data) -> Void)
    /// Erases the plugged-in YubiKey with `serial` and sets it up as owned: its PIV applet and
    /// Security Domain are reset, then it is given a secure channel key set, a random PIN, PUK and
    /// management key, and an SSH key in slot 9A. With `recoverable`, the PUK is kept. Replies
    /// with its `YubiKeyStatus`.
    func takeOwnership(serial: UInt64, recoverable: Bool, reply: @escaping @Sendable (Data) -> Void)
    /// Sets a new random PIN on the owned, plugged-in YubiKey with `serial` whose stored PIN was
    /// lost, using the PUK kept for it, which is read with Touch ID or the Mac's password. Replies
    /// as ``statuses(reply:)`` does.
    func recover(serial: UInt64, reply: @escaping @Sendable (Data) -> Void)
    /// Deletes the PUK kept for the owned YubiKey with `serial`, which cannot be undone short of
    /// erasing it, and replies as ``statuses(reply:)`` does.
    func turnOffRecovery(serial: UInt64, reply: @escaping @Sendable (Data) -> Void)
    /// Connects the paired YubiKey with `serial`, as the first use of one of its keys would: it is
    /// attested, its stored PIN is read with Touch ID and verified, and `caykd` holds it. Replies as
    /// ``statuses(reply:)`` does. A connected YubiKey is left as it is.
    func connect(serial: UInt64, reply: @escaping @Sendable (Data) -> Void)
    /// Disconnects the YubiKey with `serial` if it is connected, then replies as
    /// ``statuses(reply:)`` does.
    func disconnect(serial: UInt64, reply: @escaping @Sendable (Data) -> Void)
    /// Takes JSON-encoded `KeySettings` for the key in `slot` of the paired or owned YubiKey with
    /// `serial`, keeps them on this Mac, and replies as ``statuses(reply:)`` does. Nothing is
    /// written to the YubiKey.
    func setKeySettings(serial: UInt64, slot: UInt8, settings: Data, reply: @escaping @Sendable (Data) -> Void)
    /// Takes a JSON-encoded `KeyRequest` and generates that key on the owned, plugged-in YubiKey
    /// with `serial`, after Touch ID, disconnecting it first. Replies as ``statuses(reply:)`` does.
    func generateKey(serial: UInt64, request: Data, reply: @escaping @Sendable (Data) -> Void)
    /// Destroys the key in `slot` of the owned, plugged-in YubiKey with `serial`, and any
    /// certificate stored with it, after Touch ID, disconnecting it first. Its last generated key
    /// is refused. Replies as ``statuses(reply:)`` does.
    func deleteKey(serial: UInt64, slot: UInt8, reply: @escaping @Sendable (Data) -> Void)
    /// Replies with `CertificateRequest`: the public key of the key in `slot` of the paired or
    /// owned YubiKey with `serial`, its attestation with the certificate that signed it, and an
    /// App Attest assertion over that attestation. Nothing is written to the YubiKey.
    func certificateRequest(serial: UInt64, slot: UInt8, reply: @escaping @Sendable (Data) -> Void)
    /// Replies with `String?`: the path of the SSH agent socket launchd handed `caykd`, or nil when
    /// it handed over none.
    func agentSocketPath(reply: @escaping @Sendable (Data) -> Void)
    /// Replies with `DisconnectSettings`.
    func disconnectSettings(reply: @escaping @Sendable (Data) -> Void)
    /// Takes JSON-encoded `DisconnectSettings` and replies with the settings now in effect.
    func setDisconnectSettings(_ settings: Data, reply: @escaping @Sendable (Data) -> Void)
    /// Replies with `TouchState`: at once when its generation is not `generation`, and otherwise
    /// when it next changes or after about a minute, whichever is first. The app asks again each
    /// time it is answered, which is how it learns that a YubiKey waits for a touch.
    func touchState(after generation: UInt64, reply: @escaping @Sendable (Data) -> Void)
    /// Gives up on the signature the YubiKey is holding for the touch with `id`: the requester is
    /// refused at once, and a signature made by a later touch is discarded. Replies with `Bool`,
    /// false when that touch is no longer waited for.
    func cancelTouch(id: UInt64, reply: @escaping @Sendable (Data) -> Void)
}

/// A reply crossing the connection. Errors travel as ``DaemonError`` so the app can describe them.
public enum Reply<Value: Codable & Sendable>: Codable, Sendable {
    case success(Value)
    case failure(DaemonError)

    /// Runs `body`, capturing any error as a ``DaemonError``.
    public static func capture(
        _ describe: (Error) -> DaemonError,
        _ body: () async throws -> Value
    ) async -> Reply {
        do {
            return .success(try await body())
        } catch {
            return .failure(describe(error))
        }
    }

    public func encoded() -> Data {
        // Encoding plain Codable values into JSON cannot fail.
        try! JSONEncoder().encode(self)
    }

    public static func decode(_ data: Data) throws -> Value {
        switch try JSONDecoder().decode(Reply.self, from: data) {
        case .success(let value): value
        case .failure(let error): throw error
        }
    }
}

public enum DaemonError: Error, Codable, Equatable, Sendable {
    /// The connection failed: `caykd` is not registered, not running, or failed its signature check.
    case unavailable
    case noYubiKey
    /// No paired, plugged-in YubiKey holds the requested key.
    case keyNotFound
    case notPaired

    // Attestation, which runs before any PIN is sent.
    case serialMismatch(piv: UInt, management: UInt)
    case attestedSerialMismatch(slot: UInt8, attested: UInt, reported: UInt)
    case policyMismatch(slot: UInt8)
    case publicKeyMismatch(slot: UInt8)
    case untrustedChain(slot: UInt8)
    case malformedCertificate(slot: UInt8)
    case noAttestableKeys

    // Pairing.
    case wrongPIN(retriesRemaining: Int)
    case pinLocked
    case serialUnavailable

    // Presenting a stored PIN.
    case storedPINRejected(retriesRemaining: Int)
    case tooFewRetries
    /// The YubiKey is owned, but its stored PIN is gone, so it cannot connect until recovered.
    case storedPINLost

    // Secure channel.
    /// The YubiKey's Security Domain holds key sets from another computer or tool.
    case securityDomainClaimed
    /// The YubiKey no longer has the secure channel key set stored for it.
    case channelKeySetMissing
    /// The YubiKey has a key set under Cayk's key version that is not the stored one.
    case channelKeySetRejected
    /// A paired YubiKey no longer answers to the Security Domain key pinned for it.
    case securityDomainKeyChanged

    // Setting up.
    /// The slot already holds a key, which Cayk never overwrites.
    case slotOccupied(slot: UInt8)
    case wrongPUK(retriesRemaining: Int)
    case pukLocked
    /// One PUK attempt remains, so the stored PUK was not tried.
    case tooFewPUKRetries
    /// The management key is neither the factory default nor stored on the YubiKey, so the
    /// request must carry it.
    case managementKeyRequired
    case managementKeyRejected

    // Managing keys.
    /// Only an owned YubiKey's keys are made, replaced and deleted.
    case notOwned
    /// The slot holds no key to replace, delete or attest.
    case slotEmpty(slot: UInt8)
    /// The slot holds the YubiKey's last generated key, which its attestation needs.
    case lastGeneratedKey(slot: UInt8)
    /// The key was imported, so the YubiKey cannot attest it.
    case notAttestable(slot: UInt8)
    /// The YubiKey's firmware cannot do what was asked, such as deleting a key before 5.7.
    case unsupportedByFirmware

    /// The YubiKey held a signature for a touch and gave up waiting for one.
    case touchNotGiven

    // App Attest, which vouches for a certificate request.
    /// This Mac, or this build of `caykd`, has no App Attest.
    case appAttestUnsupported
    /// Apple's servers, which attest a new App Attest key, could not be reached.
    case appAttestUnreachable

    // Touch ID and the keychain.
    case canceledByUser
    case biometryUnavailable
    case authenticationFailed
    case keychain(status: Int32)

    /// Anything else, such as a card error, described in English.
    case other(String)
}

/// A private key held on a YubiKey, as the PKCS#11 module publishes it.
public struct SSHKey: Codable, Equatable, Sendable {
    public enum PublicKey: Codable, Equatable, Sendable {
        /// `point` is the uncompressed X9.63 encoding.
        case ec(point: Data)
        /// Big-endian, with no leading zero bytes.
        case rsa(modulus: Data, exponent: Data)
    }

    /// SHA-1 of the public key, as Security framework uses for `kSecAttrApplicationLabel`.
    public let id: Data
    public let label: String
    public let publicKey: PublicKey

    public init(id: Data, label: String, publicKey: PublicKey) {
        self.id = id
        self.label = label
        self.publicKey = publicKey
    }
}

/// What the menu bar app shows about one YubiKey: one that is plugged in, or a paired one that is
/// not.
public struct YubiKeyStatus: Codable, Equatable, Sendable {
    /// What the YubiKey is to this Mac.
    public enum Relationship: Codable, Equatable, Sendable {
        case unknown
        /// This Mac keeps its PIN and changes nothing on it.
        case paired
        /// This Mac erased it, set it up and keeps all its secrets. `recoverable` says whether the
        /// PUK is among them, to set a new PIN with should the stored one be lost.
        case owned(recoverable: Bool)
        /// Owned, but the stored PIN is gone, as after a change of fingerprints. The PUK is still
        /// kept, and can set a new PIN.
        case needsRecovery
        /// Owned, but the stored PIN is gone and no PUK is kept, so the YubiKey can only be erased.
        case ownershipLost
    }

    /// How the YubiKey's sessions are protected on their way over USB.
    public enum Channel: Codable, Equatable, Sendable {
        /// Not at all: its PIN crosses in the clear.
        case none
        /// SCP11b, agreed with the Security Domain key pinned when it was paired. `verified` says
        /// whether that key's certificate chained to Yubico.
        case scp11b(verified: Bool)
        /// SCP03, keyed with the set this Mac put on an owned YubiKey.
        case scp03
    }

    public enum Verification: Codable, Equatable, Sendable {
        case attested([SlotSummary])
        /// The serial number is known, but attestation failed.
        case failed(DaemonError)
    }

    public let serial: UInt
    /// The product name, "YubiKey 5C Nano". Nil when attestation failed, since it is read then. A
    /// YubiKey that is not plugged in has the name it had when it was last seen.
    public let name: String?
    public let relationship: Relationship
    public let channel: Channel
    /// The firmware version, "5.7.1". Nil when attestation failed or the YubiKey is not plugged in.
    public let firmware: String?
    /// Whether `caykd` holds the YubiKey with its PIN verified. See ``DisconnectSettings``.
    public let isConnected: Bool
    /// Nil when the YubiKey is not plugged in, so there was nothing to attest.
    public let verification: Verification?

    public var isPaired: Bool { relationship == .paired }
    /// Whether this Mac owns the YubiKey, usable or not.
    public var isOwned: Bool {
        switch relationship {
        case .owned, .needsRecovery, .ownershipLost: true
        case .unknown, .paired: false
        }
    }
    public var isPresent: Bool { verification != nil }

    public init(
        serial: UInt,
        name: String? = nil,
        relationship: Relationship,
        channel: Channel = .none,
        firmware: String? = nil,
        isConnected: Bool = false,
        verification: Verification?
    ) {
        self.serial = serial
        self.name = name
        self.relationship = relationship
        self.channel = channel
        self.firmware = firmware
        self.isConnected = isConnected
        self.verification = verification
    }
}

/// When a connected YubiKey disconnects, like the lock settings of a keychain.
///
/// Connecting a YubiKey reads its PIN with Touch ID and verifies it. `caykd` then keeps exclusive
/// access to the YubiKey, so slots with a PIN policy of once sign without asking again.
/// Disconnecting releases the YubiKey, which forgets the PIN. Slots whose policy is always ask
/// every time.
public struct DisconnectSettings: Codable, Equatable, Sendable {
    /// Minutes without a signature before the YubiKey disconnects, or nil to stay connected.
    public var disconnectAfterMinutes: Int?
    public var disconnectOnSleep: Bool

    public static let `default` = DisconnectSettings(disconnectAfterMinutes: 15, disconnectOnSleep: true)

    /// The names from when connecting was called unlocking, so saved settings carry over.
    private enum CodingKeys: String, CodingKey {
        case disconnectAfterMinutes = "lockAfterMinutes"
        case disconnectOnSleep = "lockOnSleep"
    }

    public init(disconnectAfterMinutes: Int?, disconnectOnSleep: Bool) {
        self.disconnectAfterMinutes = disconnectAfterMinutes
        self.disconnectOnSleep = disconnectOnSleep
    }
}

public struct SlotSummary: Codable, Equatable, Sendable {
    public enum PINPolicy: String, Codable, Sendable {
        case defaultPolicy, never, once, always, matchOnce, matchAlways
    }

    public enum TouchPolicy: String, Codable, Sendable {
        case defaultPolicy, never, always, cached
    }

    public let slot: UInt8
    /// The slot's PIV name, "Authentication" for 9A, as the SSH key labels use it.
    public let name: String
    public let pinPolicy: PINPolicy
    public let touchPolicy: TouchPolicy
    /// False for an imported key, which the YubiKey cannot attest. Its policies are only reported.
    public let isAttested: Bool
    /// Whether SSH is offered the key: false for one it cannot be offered (``isSupported``), and
    /// for one this Mac was told not to offer.
    public var isOffered: Bool
    /// False for a key SSH cannot be offered at all, an Ed25519 or X25519 key today.
    public var isSupported: Bool
    /// The key's type as the user is told it, "ECDSA P-256". Nil when it was not read.
    public var algorithm: String?
    /// The public key, for a key SSH can be offered.
    public var publicKey: SSHKey.PublicKey?
    /// The key's SSH comment: the one this Mac keeps for it, or the default naming its slot.
    public var comment: String

    public init(
        slot: UInt8,
        name: String,
        pinPolicy: PINPolicy,
        touchPolicy: TouchPolicy,
        isAttested: Bool,
        isOffered: Bool = true,
        isSupported: Bool? = nil,
        algorithm: String? = nil,
        publicKey: SSHKey.PublicKey? = nil,
        comment: String = ""
    ) {
        self.slot = slot
        self.name = name
        self.pinPolicy = pinPolicy
        self.touchPolicy = touchPolicy
        self.isAttested = isAttested
        self.isOffered = isOffered
        self.isSupported = isSupported ?? isOffered
        self.algorithm = algorithm
        self.publicKey = publicKey
        self.comment = comment
    }

    /// A summary from a `caykd` that predates the later fields decodes with their defaults.
    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        slot = try values.decode(UInt8.self, forKey: .slot)
        name = try values.decode(String.self, forKey: .name)
        pinPolicy = try values.decode(PINPolicy.self, forKey: .pinPolicy)
        touchPolicy = try values.decode(TouchPolicy.self, forKey: .touchPolicy)
        isAttested = try values.decode(Bool.self, forKey: .isAttested)
        isOffered = try values.decodeIfPresent(Bool.self, forKey: .isOffered) ?? true
        isSupported = try values.decodeIfPresent(Bool.self, forKey: .isSupported) ?? isOffered
        algorithm = try values.decodeIfPresent(String.self, forKey: .algorithm)
        publicKey = try values.decodeIfPresent(SSHKey.PublicKey.self, forKey: .publicKey)
        comment = try values.decodeIfPresent(String.self, forKey: .comment) ?? ""
    }

    /// When the key asks for the PIN, which Touch ID stands in for: the policy the YubiKey gave
    /// it, or the PIV default for its slot.
    public var effectivePINPolicy: PINPolicy {
        guard pinPolicy == .defaultPolicy else { return pinPolicy }
        return slot == PIVSlots.cardAuthentication ? .never : slot == PIVSlots.signature ? .always : .once
    }

    /// When the key waits for a touch. The PIV default is never.
    public var effectiveTouchPolicy: TouchPolicy {
        touchPolicy == .defaultPolicy ? .never : touchPolicy
    }
}

/// What the Setup window shows about a YubiKey's PIV applet.
public struct SetupState: Codable, Equatable, Sendable {
    public enum ManagementKey: String, Codable, Sendable {
        /// The factory key, which anyone knows.
        case factoryDefault
        /// A key Cayk generated and keeps in caykd's keychain on this Mac.
        case storedOnMac
        /// A key set some other way, which only the user knows.
        case custom
    }

    public var pinIsDefault: Bool
    public var pukIsDefault: Bool
    public var managementKey: ManagementKey
    /// Slot 9A holds a key.
    public var hasSSHKey: Bool
    public var pinRetriesRemaining: Int

    public init(pinIsDefault: Bool, pukIsDefault: Bool, managementKey: ManagementKey, hasSSHKey: Bool, pinRetriesRemaining: Int) {
        self.pinIsDefault = pinIsDefault
        self.pukIsDefault = pukIsDefault
        self.managementKey = managementKey
        self.hasSSHKey = hasSSHKey
        self.pinRetriesRemaining = pinRetriesRemaining
    }
}

/// Replaces the PIN and PUK, and sets a random management key, which Cayk keeps on this Mac.
public struct FirstTimeSetup: Codable, Sendable {
    public var currentPIN: String
    public var newPIN: String
    public var currentPUK: String
    public var newPUK: String
    /// The current management key, needed only when it is neither the factory default nor one
    /// Cayk keeps.
    public var managementKey: Data?

    public init(currentPIN: String, newPIN: String, currentPUK: String, newPUK: String, managementKey: Data? = nil) {
        self.currentPIN = currentPIN
        self.newPIN = newPIN
        self.currentPUK = currentPUK
        self.newPUK = newPUK
        self.managementKey = managementKey
    }
}

/// Generates the SSH key. The management key is needed when it is custom; the factory key and one
/// Cayk keeps need nothing.
public struct SSHKeyRequest: Codable, Sendable {
    public var managementKey: Data?

    public init(managementKey: Data? = nil) {
        self.managementKey = managementKey
    }
}
