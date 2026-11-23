import CaykXPC
import Foundation
import YubiKit

public enum KeyManagementError: Error, Equatable {
    /// The slot holds no key to replace, delete or attest.
    case slotEmpty(slot: UInt8)
    /// The slot holds the YubiKey's last generated key, which its attestation needs.
    case lastGeneratedKey(slot: UInt8)
    /// The key was imported, so the YubiKey cannot attest it.
    case notAttestable(slot: UInt8)
    /// The number names no slot that holds a private key.
    case notAKeySlot(slot: UInt8)
    /// The YubiKey's firmware cannot do what was asked.
    case unsupportedByFirmware
}

/// Makes, replaces and deletes keys on an owned YubiKey, and reads a key's attestation.
///
/// Besides ``Ownership``, this is the only place where Cayk writes to a YubiKey, and it writes to
/// an owned one only: every session runs over the YubiKey's SCP03 channel, which a paired YubiKey
/// has none of, and the writes are authenticated with the management key Cayk set when it took
/// ownership and keeps in `managementKeys`. The caller confirms each write with Touch ID first.
///
/// A key is only ever generated on the YubiKey, never imported, so each one can be attested.
public struct KeyManagement: Sendable {
    private let connection: any SmartCardConnection
    private let serial: UInt
    private let channel: any SCPKeyParams
    private let managementKeys: any ManagementKeyStore

    public init(
        connection: any SmartCardConnection,
        serial: UInt,
        channel: any SCPKeyParams,
        managementKeys: any ManagementKeyStore
    ) {
        self.connection = connection
        self.serial = serial
        self.channel = channel
        self.managementKeys = managementKeys
    }

    /// Generates the key `request` describes. A slot that holds a key is refused unless the
    /// request replaces it, and then the new key takes its place and the old one is destroyed,
    /// with any certificate stored for it. An empty slot is refused when the request replaces.
    public func generate(_ request: KeyRequest) async throws {
        let slot = try Self.keySlot(request.slot)
        let piv = try await session()
        let isOccupied = (try? await piv.getMetadata(in: slot)) != nil
        if isOccupied, !request.replaces { throw PIVSetupError.slotOccupied(slot: request.slot) }
        if !isOccupied, request.replaces { throw KeyManagementError.slotEmpty(slot: request.slot) }

        try await authenticate(piv)
        if isOccupied {
            // A certificate for the old key would name a key the slot no longer holds.
            try? await piv.deleteCertificate(in: slot)
        }
        do {
            _ = try await piv.generateKey(
                in: slot,
                type: PIV.KeyType(request.algorithm),
                pinPolicy: PIV.PinPolicy(request.pinPolicy),
                touchPolicy: PIV.TouchPolicy(request.touchPolicy)
            )
        } catch PIVSessionError.featureNotSupported {
            throw KeyManagementError.unsupportedByFirmware
        }
    }

    /// Destroys the key in `slot` and any certificate stored for it, which needs firmware 5.7.
    /// The YubiKey's last generated key is refused: with none left there is nothing to attest, and
    /// the YubiKey would read as one that cannot be verified.
    public func delete(slot number: UInt8) async throws {
        let slot = try Self.keySlot(number)
        let piv = try await session()
        guard let metadata = try? await piv.getMetadata(in: slot) else {
            throw KeyManagementError.slotEmpty(slot: number)
        }
        if metadata.generated {
            var another = false
            for other in PIV.Slot.keySlots where other != slot && !another {
                another = (try? await piv.getMetadata(in: other))?.generated == true
            }
            guard another else { throw KeyManagementError.lastGeneratedKey(slot: number) }
        }

        try await authenticate(piv)
        do {
            try await piv.deleteKey(in: slot)
        } catch PIVSessionError.featureNotSupported {
            throw KeyManagementError.unsupportedByFirmware
        }
        try? await piv.deleteCertificate(in: slot)
    }

    /// The public key of the key in `slot`, and its attestation, then the certificate that signed
    /// it, as PEM: what a certificate authority or an auditor checks against Yubico's root.
    /// Nothing is written, and `piv` may be a session on a paired YubiKey.
    public static func attestation(
        of number: UInt8,
        with piv: PIVSession
    ) async throws -> (publicKey: PublicKey, certificates: String) {
        let slot = try keySlot(number)
        guard let metadata = try? await piv.getMetadata(in: slot) else {
            throw KeyManagementError.slotEmpty(slot: number)
        }
        guard metadata.generated else { throw KeyManagementError.notAttestable(slot: number) }
        let certificate: X509Cert
        do {
            certificate = try await piv.attestKey(in: slot)
        } catch PIVSessionError.featureNotSupported {
            throw KeyManagementError.unsupportedByFirmware
        }
        let intermediate = try await piv.getCertificate(in: .attestation)
        return (metadata.publicKey, pem(certificate.der) + pem(intermediate.der))
    }

    static func pem(_ der: Data) -> String {
        let body = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN CERTIFICATE-----\n\(body)\n-----END CERTIFICATE-----\n"
    }

    private static func keySlot(_ number: UInt8) throws -> PIV.Slot {
        guard let slot = PIV.Slot(rawValue: number), PIV.Slot.keySlots.contains(slot) else {
            throw KeyManagementError.notAKeySlot(slot: number)
        }
        return slot
    }

    private func session() async throws -> PIVSession {
        try await PIVSession.makeSession(connection: connection, scpKeyParams: channel)
    }

    /// Management key authentication with the key Cayk keeps. One it does not have, or that the
    /// YubiKey refuses, means the applet was set up elsewhere since ownership was taken.
    private func authenticate(_ piv: PIVSession) async throws {
        guard let key = try managementKeys.key(serial: serial) else { throw PIVSetupError.managementKeyRequired }
        do {
            try await piv.authenticate(with: key)
        } catch PIVSessionError.authenticationFailed, PIVSessionError.invalidKeyLength {
            throw PIVSetupError.managementKeyRejected
        } catch let error as PIVSessionError where error.responseStatus?.status == .securityConditionNotSatisfied {
            throw PIVSetupError.managementKeyRejected
        }
    }
}

extension PIV.KeyType {
    init(_ algorithm: KeyAlgorithm) {
        self =
            switch algorithm {
            case .ecP256: .ec(.secp256r1)
            case .ecP384: .ec(.secp384r1)
            case .rsa2048: .rsa(.bits2048)
            case .rsa3072: .rsa(.bits3072)
            case .rsa4096: .rsa(.bits4096)
            }
    }
}

extension PublicKey {
    /// The key's type as the user is told it, "ECDSA P-256".
    var algorithmName: String {
        switch self {
        case .ec(let key): "ECDSA P-\(key.curve.keySizeInBytes * 8)"
        case .rsa(let key): "RSA \(key.size.byteCount * 8)"
        case .ed25519: "Ed25519"
        case .x25519: "X25519"
        }
    }

    /// The key as the PKCS#11 module and the agent publish it, or nil for one SSH is not offered.
    var sshPublicKey: SSHKey.PublicKey? {
        switch self {
        case .ec(let key): .ec(point: key.x963)
        case .rsa(let key): .rsa(modulus: Data(key.n.drop { $0 == 0 }), exponent: Data(key.e.drop { $0 == 0 }))
        case .ed25519, .x25519: nil
        }
    }
}
