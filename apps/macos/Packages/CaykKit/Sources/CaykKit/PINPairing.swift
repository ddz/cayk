import Foundation
import YubiKit

public enum PINPairingError: Error, Equatable {
    /// The card rejected the PIN and has this many attempts left.
    case wrongPIN(retriesRemaining: Int)
    case pinLocked
    /// The YubiKey does not expose a serial number (requires YubiKey 5 or later).
    case serialUnavailable
}

/// What pairing found: the YubiKey's attestation, and the SCP11b key to pin for it, if it has one.
public struct Pairing: Sendable {
    public let report: AttestationReport
    public let securityDomainKey: SecurityDomainKey?
}

/// Saves a user-entered PIN for the connected YubiKey. Nothing is written to the YubiKey.
public struct PINPairing<Vault: PINVault, Attestor: KeyAttestor>: Sendable {
    private let vault: Vault
    private let attestor: Attestor
    private let securityDomainKeys: any SecurityDomainKeyReader

    public init(vault: Vault, attestor: Attestor, securityDomainKeys: any SecurityDomainKeyReader) {
        self.vault = vault
        self.attestor = attestor
        self.securityDomainKeys = securityDomainKeys
    }

    /// Attests the YubiKey, reads its SCP11b key, verifies `pin` against it, stores it, then reads
    /// it back through Touch ID so a pairing that could never be connected is rolled back instead
    /// of being left in place. Attestation comes first so that a YubiKey that fails it never
    /// spends a PIN retry.
    ///
    /// `serial` is what the caller read from the YubiKey, which the attestation must agree with.
    /// The attestation runs in the clear. When the YubiKey has an SCP11b key, the PIN is verified
    /// over a channel agreed with it, and the caller pins the key so that every later session
    /// does the same. Otherwise the PIN crosses USB in the clear, now and each time it connects.
    @discardableResult
    public func pair(
        connection: SmartCardConnection,
        serial: UInt,
        pin: String,
        reason: String
    ) async throws -> Pairing {
        let report = try await attestor.attest(connection: connection, scpKeyParams: nil)
        guard serial == report.serial else {
            throw KeyAttestationError.serialMismatch(piv: serial, management: report.serial)
        }

        let securityDomainKey = try await securityDomainKeys.key(connection: connection)
        let session = try await PIVSession.makeSession(connection: connection, scpKeyParams: securityDomainKey?.params)
        guard let sessionSerial = try? await session.getSerialNumber() else {
            throw PINPairingError.serialUnavailable
        }
        guard sessionSerial == serial else {
            throw KeyAttestationError.serialMismatch(piv: sessionSerial, management: serial)
        }

        switch try await session.verifyPin(pin) {
        case .success:
            break
        case .fail(let retries):
            throw PINPairingError.wrongPIN(retriesRemaining: retries)
        case .pinLocked:
            throw PINPairingError.pinLocked
        }

        try vault.save(pin: pin, serial: serial)
        do {
            _ = try vault.pin(serial: serial, reason: reason)
        } catch {
            try? vault.unpair(serial: serial)
            throw error
        }
        return Pairing(report: report, securityDomainKey: securityDomainKey)
    }
}

public enum StoredPINError: Error, Equatable {
    /// The card rejected the stored PIN, so the pairing has been deleted.
    case rejected(retriesRemaining: Int)
    case pinLocked
    /// One attempt remains, so a stale stored PIN would lock the key. Nothing was sent to the card.
    case tooFewRetries
}

/// Presents a paired YubiKey's stored PIN to its PIV applet.
public struct StoredPINUnlock<Vault: PINVault>: Sendable {
    private let vault: Vault

    public init(vault: Vault) {
        self.vault = vault
    }

    /// Unlocks `session` with the PIN stored for the card's own serial number.
    ///
    /// A rejected PIN deletes the pairing before throwing. A stored PIN goes stale when it is
    /// changed elsewhere, and retrying it on each use would silently lock the key after a few
    /// signatures; each stored PIN therefore gets exactly one attempt.
    public func unlock(_ session: PIVSession, reason: String) async throws {
        let serial = try await session.getSerialNumber()
        // Metadata needs firmware 5.3; older keys have no way to read the count without spending it.
        if let metadata = try? await session.getPinMetadata(), metadata.retriesRemaining <= 1 {
            throw StoredPINError.tooFewRetries
        }
        let pin = try vault.pin(serial: serial, reason: reason)

        switch try await session.verifyPin(pin) {
        case .success:
            return
        case .fail(let retries):
            try? vault.unpair(serial: serial)
            throw StoredPINError.rejected(retriesRemaining: retries)
        case .pinLocked:
            try? vault.unpair(serial: serial)
            throw StoredPINError.pinLocked
        }
    }
}
