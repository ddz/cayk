import CaykXPC
import Foundation
import Security
import YubiKit

public enum PIVSetupError: Error, Equatable {
    case slotOccupied(slot: UInt8)
    case wrongPUK(retriesRemaining: Int)
    case pukLocked
    /// One attempt remains, so a stale stored PUK would lock it. Nothing was sent to the card.
    case tooFewPUKRetries
    case managementKeyRequired
    case managementKeyRejected
    /// A data object on the YubiKey, or a response, is not in the expected form.
    case malformed(String)
    case keychain(OSStatus)
}

/// Sets a YubiKey's PIV applet up for Cayk: reset, first-time PIN, PUK and management key, and the
/// SSH key in slot 9A. Everything here needs the YubiKey connected.
///
/// Every session runs over the secure channel in `scpKeyParams`, which the caller sets up before
/// anything is changed, so the new PIN, PUK and management key cross USB encrypted. The management
/// key Cayk generates is kept in `managementKeys`, on this Mac, and never written to the YubiKey.
public struct PIVSetup: Sendable {
    public static let factoryPIN = "123456"
    public static let factoryPUK = "12345678"
    public static let factoryManagementKey = Data(
        [1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8]
    )

    public static let sshSlot = PIV.Slot.authentication

    private let connection: any SmartCardConnection
    private let serial: UInt
    private let scpKeyParams: SCPKeyParams?
    private let managementKeys: any ManagementKeyStore

    public init(
        connection: any SmartCardConnection,
        serial: UInt,
        scpKeyParams: SCPKeyParams?,
        managementKeys: any ManagementKeyStore
    ) {
        self.connection = connection
        self.serial = serial
        self.scpKeyParams = scpKeyParams
        self.managementKeys = managementKeys
    }

    private func session() async throws -> PIVSession {
        try await PIVSession.makeSession(connection: connection, scpKeyParams: scpKeyParams)
    }

    public func state() async throws -> SetupState {
        let piv = try await session()
        let pin = try await piv.getPinMetadata()
        let puk = try await piv.getPukMetadata()
        let management = try await piv.getManagementKeyMetadata()
        let hasSSHKey = (try? await piv.getMetadata(in: Self.sshSlot)) != nil
        let managementKey: SetupState.ManagementKey =
            if management.isDefault {
                .factoryDefault
            } else if try managementKeys.key(serial: serial) != nil {
                .storedOnMac
            } else {
                .custom
            }
        return SetupState(
            pinIsDefault: pin.isDefault,
            pukIsDefault: puk.isDefault,
            managementKey: managementKey,
            hasSSHKey: hasSSHKey,
            pinRetriesRemaining: pin.retriesRemaining
        )
    }

    /// Resets the applet, which restores the factory management key, so the stored one goes too.
    /// YubiKit blocks the PIN and PUK first, as the YubiKey requires.
    public func reset() async throws -> SetupState {
        let piv = try await session()
        try await piv.reset()
        try managementKeys.delete(serial: serial)
        return try await state()
    }

    /// Replaces the PIN and PUK, then generates a management key, sets it on the YubiKey and keeps
    /// it on this Mac. The PIN changes first, so that a wrong PIN costs nothing else.
    public func setUp(_ request: FirstTimeSetup) async throws -> SetupState {
        let piv = try await session()
        let currentKey = try await currentManagementKey(provided: request.managementKey, piv: piv)

        try await changePIN(from: request.currentPIN, to: request.newPIN, with: piv)
        try await changePUK(from: request.currentPUK, to: request.newPUK, with: piv)

        try await authenticate(with: currentKey, piv: piv)
        let newKey = try Self.randomManagementKey()
        let type: PIV.ManagementKeyType = await piv.supports(.aesKey) ? .aes192 : .tripleDES
        // The new key is kept before the YubiKey takes it, so a keychain failure cannot leave the
        // YubiKey with a key nobody has. If the YubiKey then refuses it, the old entry comes back.
        let previous = try managementKeys.key(serial: serial)
        try managementKeys.save(newKey, serial: serial)
        do {
            try await piv.setManagementKey(newKey, type: type, requiresTouch: false)
        } catch {
            if let previous {
                try? managementKeys.save(previous, serial: serial)
            } else {
                try? managementKeys.delete(serial: serial)
            }
            throw error
        }
        return try await state()
    }

    /// Generates the SSH key in slot 9A: P-256, with the slot's ``PIV/Slot/generationPolicy``, PIN
    /// once and touch cached.
    public func generateSSHKey(_ request: SSHKeyRequest) async throws -> SetupState {
        let piv = try await session()
        if (try? await piv.getMetadata(in: Self.sshSlot)) != nil {
            throw PIVSetupError.slotOccupied(slot: Self.sshSlot.rawValue)
        }
        let key = try await currentManagementKey(provided: request.managementKey, piv: piv)
        try await authenticate(with: key, piv: piv)
        let policy = Self.sshSlot.generationPolicy
        _ = try await piv.generateKey(in: Self.sshSlot, type: .ec(.secp256r1), pinPolicy: policy.pin, touchPolicy: policy.touch)
        return try await state()
    }

    // MARK: PIN, PUK and management key

    /// The factory key while the YubiKey has it, otherwise the one the user typed, otherwise the
    /// one Cayk keeps for this YubiKey.
    private func currentManagementKey(provided: Data?, piv: PIVSession) async throws -> Data {
        if try await piv.getManagementKeyMetadata().isDefault {
            return Self.factoryManagementKey
        }
        if let provided {
            return provided
        }
        if let stored = try managementKeys.key(serial: serial) {
            return stored
        }
        throw PIVSetupError.managementKeyRequired
    }

    private func changePIN(from old: String, to new: String, with piv: PIVSession) async throws {
        do {
            try await piv.changePin(from: old, to: new)
        } catch PIVSessionError.invalidPin(let retries, _) {
            throw retries == 0 ? PINPairingError.pinLocked : PINPairingError.wrongPIN(retriesRemaining: retries)
        }
    }

    private func changePUK(from old: String, to new: String, with piv: PIVSession) async throws {
        do {
            try await piv.changePuk(from: old, to: new)
        } catch PIVSessionError.invalidPin(let retries, _) {
            throw retries == 0 ? PIVSetupError.pukLocked : PIVSetupError.wrongPUK(retriesRemaining: retries)
        }
    }

    /// Management key authentication, with a refusal as ``PIVSetupError/managementKeyRejected``:
    /// a key of the wrong length, a witness the YubiKey does not accept, or an answer made with
    /// another key.
    private func authenticate(with key: Data, piv: PIVSession) async throws {
        do {
            try await piv.authenticate(with: key)
        } catch PIVSessionError.authenticationFailed, PIVSessionError.invalidKeyLength {
            throw PIVSetupError.managementKeyRejected
        } catch let error as PIVSessionError where error.responseStatus?.status == .securityConditionNotSatisfied {
            throw PIVSetupError.managementKeyRejected
        }
    }

    static func randomManagementKey() throws -> Data {
        var bytes = [UInt8](repeating: 0, count: 24)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw PIVSetupError.malformed("no random bytes")
        }
        return Data(bytes)
    }
}
