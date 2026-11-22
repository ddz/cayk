@preconcurrency import CryptoTokenKit
import Foundation
import Security
import YubiKit

public enum KeyAttestationError: Error, Equatable {
    /// The PIV and Management applets disagree about which YubiKey this is.
    case serialMismatch(piv: UInt, management: UInt)
    /// A slot's attestation names a different YubiKey from the one that produced it.
    case attestedSerialMismatch(slot: UInt8, attested: UInt, reported: UInt)
    /// A slot's attestation disagrees with the PIN or touch policy the slot reports.
    case policyMismatch(slot: UInt8)
    /// A slot's attestation is for a different public key from the one in the slot.
    case publicKeyMismatch(slot: UInt8)
    /// A slot's attestation does not chain to one of Yubico's PIV attestation authorities.
    case untrustedChain(slot: UInt8)
    /// A slot's attestation certificate lacks the Yubico extensions.
    case malformedCertificate(slot: UInt8)
    /// No slot holds a key that was generated on the YubiKey, so nothing can be attested.
    case noAttestableKeys
}

/// The Yubico extensions of a PIV attestation certificate.
///
/// See https://developers.yubico.com/PIV/Introduction/PIV_attestation.html
public struct AttestedProperties: Equatable, Sendable {
    public let serial: UInt
    public let pinPolicy: UInt8
    public let touchPolicy: UInt8

    /// DER encoding of 1.3.6.1.4.1.41482.3, the prefix of each extension OID.
    private static let oidPrefix = Data([0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xC4, 0x0A, 0x03])
    private static let serialArc: UInt8 = 7
    private static let policyArc: UInt8 = 8

    private static let tagSequence: TKTLVTag = 0x30
    private static let tagOID: TKTLVTag = 0x06
    private static let tagInteger: TKTLVTag = 0x02
    private static let tagOctetString: TKTLVTag = 0x04
    private static let tagExtensions: TKTLVTag = 0xA3

    /// Returns nil unless `certificate` is DER carrying both the serial and policy extensions.
    public init?(certificate: Data) {
        guard let cert = TKBERTLVRecord(from: certificate), cert.tag == Self.tagSequence,
            let tbs = TKBERTLVRecord.sequenceOfRecords(from: cert.value)?.first,
            tbs.tag == Self.tagSequence,
            let fields = TKBERTLVRecord.sequenceOfRecords(from: tbs.value),
            let wrapper = fields.first(where: { $0.tag == Self.tagExtensions }),
            let list = TKBERTLVRecord(from: wrapper.value), list.tag == Self.tagSequence,
            let extensions = TKBERTLVRecord.sequenceOfRecords(from: list.value)
        else { return nil }

        var serial: UInt?
        var policy: Data?
        for item in extensions {
            guard let parts = TKBERTLVRecord.sequenceOfRecords(from: item.value),
                let oid = parts.first(where: { $0.tag == Self.tagOID })?.value,
                let value = parts.last(where: { $0.tag == Self.tagOctetString })?.value,
                oid.count == Self.oidPrefix.count + 1, oid.starts(with: Self.oidPrefix)
            else { continue }

            switch oid.last {
            case Self.serialArc:
                serial = Self.integer(value)
            case Self.policyArc:
                policy = value
            default:
                break
            }
        }

        guard let serial, let policy, policy.count == 2 else { return nil }
        self.serial = serial
        self.pinPolicy = policy[policy.startIndex]
        self.touchPolicy = policy[policy.startIndex + 1]
    }

    private static func integer(_ der: Data) -> UInt? {
        guard let record = TKBERTLVRecord(from: der), record.tag == tagInteger,
            !record.value.isEmpty, record.value.count <= MemoryLayout<UInt>.size + 1
        else { return nil }
        return record.value.reduce(UInt(0)) { ($0 << 8) | UInt($1) }
    }
}

/// What a YubiKey's attestation established about one slot.
public struct SlotAttestation: Sendable {
    public let slot: PIV.Slot
    public let pinPolicy: PIV.PinPolicy
    public let touchPolicy: PIV.TouchPolicy
    /// False for an imported key, which the YubiKey cannot attest. Its policies are only reported.
    public let isAttested: Bool
    /// False for a key SSH is not offered, an Ed25519 or X25519 key today.
    public let isOffered: Bool
    /// The slot's public key, as its metadata reports it. Nil when it was not read.
    public let publicKey: PublicKey?

    public init(
        slot: PIV.Slot,
        pinPolicy: PIV.PinPolicy,
        touchPolicy: PIV.TouchPolicy,
        isAttested: Bool,
        isOffered: Bool = true,
        publicKey: PublicKey? = nil
    ) {
        self.slot = slot
        self.pinPolicy = pinPolicy
        self.touchPolicy = touchPolicy
        self.isAttested = isAttested
        self.isOffered = isOffered
        self.publicKey = publicKey
    }
}

public struct AttestationReport: Sendable {
    public let serial: UInt
    /// The product name, "YubiKey 5C Nano", from the Management applet. See ``YubiKeyName``.
    public let name: String
    public let slots: [SlotAttestation]
    /// The firmware version, "5.7.1", from the Management applet.
    public let firmware: String?

    public init(serial: UInt, name: String, slots: [SlotAttestation], firmware: String? = nil) {
        self.serial = serial
        self.name = name
        self.slots = slots
        self.firmware = firmware
    }
}

public protocol KeyAttestor: Sendable {
    /// Establishes which YubiKey is connected and how its keys are protected.
    ///
    /// Sends no PIN, so a failure here costs no retries. With `scpKeyParams`, every session runs
    /// over that secure channel, so the handshake also proves which YubiKey is answering.
    func attest(connection: SmartCardConnection, scpKeyParams: SCPKeyParams?) async throws -> AttestationReport
}

/// Attests a YubiKey's keys and checks them against what the YubiKey says about itself.
public struct YubicoKeyAttestor: KeyAttestor {
    public init() {}

    public func attest(connection: SmartCardConnection, scpKeyParams: SCPKeyParams?) async throws -> AttestationReport {
        // Opening the PIV session second leaves that applet selected for the caller.
        let management = try await ManagementSession.makeSession(connection: connection, scpKeyParams: scpKeyParams)
        let info = try await management.getDeviceInfo()
        let piv = try await PIVSession.makeSession(connection: connection, scpKeyParams: scpKeyParams)
        let serial = try await piv.getSerialNumber()
        guard serial == info.serialNumber else {
            throw KeyAttestationError.serialMismatch(piv: serial, management: info.serialNumber)
        }

        let intermediate = try await piv.getCertificate(in: .attestation)
        var results: [SlotAttestation] = []
        for slot in PIV.Slot.keySlots {
            // Only a slot holding a key has metadata.
            guard let metadata = try? await piv.getMetadata(in: slot) else { continue }
            var isAttested = false
            if metadata.generated {
                let certificate = try await piv.attestKey(in: slot)
                try Self.check(certificate, intermediate: intermediate, slot: slot, metadata: metadata, serial: serial)
                isAttested = true
            }
            let isOffered =
                switch metadata.publicKey {
                case .ec, .rsa: true
                case .ed25519, .x25519: false
                }
            results.append(
                SlotAttestation(
                    slot: slot,
                    pinPolicy: metadata.pinPolicy,
                    touchPolicy: metadata.touchPolicy,
                    isAttested: isAttested,
                    isOffered: isOffered,
                    publicKey: metadata.publicKey
                )
            )
        }

        guard results.contains(where: \.isAttested) else {
            throw KeyAttestationError.noAttestableKeys
        }
        return AttestationReport(
            serial: serial,
            name: YubiKeyName.name(for: info),
            slots: results,
            firmware: info.version.description
        )
    }

    private static func check(
        _ certificate: X509Cert,
        intermediate: X509Cert,
        slot: PIV.Slot,
        metadata: PIV.SlotMetadata,
        serial: UInt
    ) throws {
        // The chain comes first: nothing in the certificate means anything until it is trusted.
        guard chainsToYubicoRoot(leaf: certificate.der, intermediate: intermediate.der) else {
            throw KeyAttestationError.untrustedChain(slot: slot.rawValue)
        }
        guard let attested = AttestedProperties(certificate: certificate.der) else {
            throw KeyAttestationError.malformedCertificate(slot: slot.rawValue)
        }
        guard attested.serial == serial else {
            throw KeyAttestationError.attestedSerialMismatch(
                slot: slot.rawValue,
                attested: attested.serial,
                reported: serial
            )
        }
        guard certificate.publicKey == metadata.publicKey else {
            throw KeyAttestationError.publicKeyMismatch(slot: slot.rawValue)
        }
        guard attested.pinPolicy == metadata.pinPolicy.rawValue,
            attested.touchPolicy == metadata.touchPolicy.rawValue
        else {
            throw KeyAttestationError.policyMismatch(slot: slot.rawValue)
        }
    }

    /// Verifies offline against the pinned authorities only, ignoring the system's trust settings:
    /// the root that signed the certificate in F9 on older firmware, and the PIV authorities that
    /// sign it on newer.
    static func chainsToYubicoRoot(leaf: Data, intermediate: Data) -> Bool {
        YubicoSecurityDomainKeyReader.chains(
            leaf: leaf,
            intermediates: [intermediate],
            authorities: [YubicoPIVRoot.der] + YubicoPIVAttestationCAs.all
        )
    }
}
