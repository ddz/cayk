import CryptoKit
import Foundation

/// The PIV slots that can hold a private key, as the app and `caykd` both name them.
public enum PIVSlots {
    public static let authentication: UInt8 = 0x9A
    public static let signature: UInt8 = 0x9C
    public static let keyManagement: UInt8 = 0x9D
    public static let cardAuthentication: UInt8 = 0x9E

    /// The four slots the PIV standard names.
    public static let standard: [UInt8] = [authentication, signature, keyManagement, cardAuthentication]
    /// The slots for retired key management keys, 82 to 95.
    public static let retired: [UInt8] = Array(0x82...0x95)
    public static let all: [UInt8] = standard + retired

    /// The slot's number as the PIV standard writes it, "9A".
    public static func number(_ slot: UInt8) -> String {
        String(slot, radix: 16, uppercase: true)
    }

    /// The slot's name as Yubico's own apps give it, which for 9A is "Authentication" where the
    /// PIV standard says "PIV Authentication", or its number for a retired slot.
    public static func name(_ slot: UInt8) -> String {
        switch slot {
        case authentication: "Authentication"
        case signature: "Digital Signature"
        case keyManagement: "Key Management"
        case cardAuthentication: "Card Authentication"
        default: "PIV Slot \(number(slot))"
        }
    }

    /// The slot as an SSH key's comment names it: its PIV name and its number,
    /// "Authentication 9A". A retired slot's name already ends in its number.
    public static func commentName(_ slot: UInt8) -> String {
        standard.contains(slot) ? "\(name(slot)) \(number(slot))" : name(slot)
    }

    /// The comment a key has until it is given another, "Authentication 9A (YubiKey 12345678)".
    public static func defaultComment(slot: UInt8, serial: UInt) -> String {
        "\(commentName(slot)) (YubiKey \(serial))"
    }

    /// The policies Cayk gives a key it generates in `slot`, by what the slot is for.
    ///
    /// | Slot | PIN | Touch |
    /// | --- | --- | --- |
    /// | 9A, Authentication | once | cached |
    /// | 9C, Digital Signature | always | always |
    /// | 9D, Key Management | once | cached |
    /// | 9E, Card Authentication | never | never |
    ///
    /// A cached touch stands for 15 seconds, so a burst of sign-ins asks for one. A retired slot
    /// holds a former key management key and takes 9D's.
    public static func defaultPolicies(_ slot: UInt8) -> (pin: SlotSummary.PINPolicy, touch: SlotSummary.TouchPolicy) {
        switch slot {
        case signature: (.always, .always)
        case cardAuthentication: (.never, .never)
        default: (.once, .cached)
        }
    }
}

/// What this Mac keeps about one key of a paired or owned YubiKey. Nothing here is written to the
/// YubiKey.
public struct KeySettings: Codable, Equatable, Sendable {
    /// Whether the key is listed and signs for SSH, through the agent and the PKCS#11 module.
    public var offersToSSH: Bool
    /// The key's SSH comment, or nil for ``PIVSlots/defaultComment(slot:serial:)``.
    public var comment: String?

    public static let `default` = KeySettings()

    public init(offersToSSH: Bool = true, comment: String? = nil) {
        self.offersToSSH = offersToSSH
        self.comment = comment
    }

    /// The settings with the comment made fit for one line of an `authorized_keys` file: control
    /// characters removed, trimmed, at most 100 characters, and nil when nothing is left or it is
    /// the comment the key would have anyway.
    public func normalized(slot: UInt8, serial: UInt) -> KeySettings {
        var cleaned = (comment ?? "").unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }
            .reduce(into: "") { $0.unicodeScalars.append($1) }
            .trimmingCharacters(in: .whitespaces)
        cleaned = String(cleaned.prefix(100))
        let kept = cleaned.isEmpty || cleaned == PIVSlots.defaultComment(slot: slot, serial: serial) ? nil : cleaned
        return KeySettings(offersToSSH: offersToSSH, comment: kept)
    }
}

/// The kinds of key Cayk generates. Ed25519 waits until SSH can be offered it.
public enum KeyAlgorithm: String, Codable, CaseIterable, Sendable {
    case ecP256, ecP384, rsa2048, rsa3072, rsa4096

    /// The key's type as the user is told it, "ECDSA P-256".
    public var name: String {
        switch self {
        case .ecP256: "ECDSA P-256"
        case .ecP384: "ECDSA P-384"
        case .rsa2048: "RSA 2048"
        case .rsa3072: "RSA 3072"
        case .rsa4096: "RSA 4096"
        }
    }

    /// Whether a YubiKey needs firmware 5.7 to generate it.
    public var needsFirmware57: Bool {
        self == .rsa3072 || self == .rsa4096
    }
}

/// Generates a key on an owned YubiKey.
public struct KeyRequest: Codable, Equatable, Sendable {
    public var slot: UInt8
    public var algorithm: KeyAlgorithm
    public var pinPolicy: SlotSummary.PINPolicy
    public var touchPolicy: SlotSummary.TouchPolicy
    /// Whether the slot's current key is to be destroyed. Without it, a slot that holds a key is
    /// refused with ``DaemonError/slotOccupied(slot:)``; with it, an empty slot is refused.
    public var replaces: Bool
    /// What this Mac keeps for the new key, or nil to keep what the slot has.
    public var settings: KeySettings?

    public init(
        slot: UInt8,
        algorithm: KeyAlgorithm = .ecP256,
        pinPolicy: SlotSummary.PINPolicy? = nil,
        touchPolicy: SlotSummary.TouchPolicy? = nil,
        replaces: Bool = false,
        settings: KeySettings? = nil
    ) {
        let defaults = PIVSlots.defaultPolicies(slot)
        self.slot = slot
        self.algorithm = algorithm
        self.pinPolicy = pinPolicy ?? defaults.pin
        self.touchPolicy = touchPolicy ?? defaults.touch
        self.replaces = replaces
        self.settings = settings
    }
}

extension SSHKey.PublicKey {
    /// The key's algorithm name in SSH, "ecdsa-sha2-nistp256", or nil for a curve SSH has none for.
    public var sshType: String? {
        switch self {
        case .ec: curveName.map { "ecdsa-sha2-\($0)" }
        case .rsa: "ssh-rsa"
        }
    }

    private var curveName: String? {
        guard case .ec(let point) = self else { return nil }
        return switch point.count {
        case 65: "nistp256"
        case 97: "nistp384"
        case 133: "nistp521"
        default: nil
        }
    }

    /// The key in SSH's wire encoding (RFC 4253 and RFC 5656), as `authorized_keys` holds it in
    /// base64.
    public var sshBlob: Data? {
        guard let sshType else { return nil }
        var blob = Self.string(Data(sshType.utf8))
        switch self {
        case .ec(let point):
            guard let curveName else { return nil }
            blob += Self.string(Data(curveName.utf8)) + Self.string(point)
        case .rsa(let modulus, let exponent):
            blob += Self.mpint(exponent) + Self.mpint(modulus)
        }
        return blob
    }

    /// The key's fingerprint as `ssh-add -l` prints it, "SHA256:" and unpadded base64.
    public var fingerprint: String? {
        sshBlob.map { blob in
            let digest = Data(SHA256.hash(data: blob)).base64EncodedString()
            return "SHA256:" + digest.trimmingCharacters(in: CharacterSet(charactersIn: "="))
        }
    }

    /// The key as one line of an `authorized_keys` file or a `.pub` file.
    public func authorizedKey(comment: String) -> String? {
        guard let sshType, let sshBlob else { return nil }
        let line = "\(sshType) \(sshBlob.base64EncodedString())"
        return comment.isEmpty ? line : "\(line) \(comment)"
    }

    private static func string(_ bytes: Data) -> Data {
        withUnsafeBytes(of: UInt32(bytes.count).bigEndian) { Data($0) } + bytes
    }

    /// A non-negative integer: no leading zero bytes, except the one that keeps the sign bit clear.
    private static func mpint(_ magnitude: Data) -> Data {
        var bytes = Data(magnitude.drop { $0 == 0 })
        if let first = bytes.first, first & 0x80 != 0 {
            bytes.insert(0, at: 0)
        }
        return string(bytes)
    }
}
