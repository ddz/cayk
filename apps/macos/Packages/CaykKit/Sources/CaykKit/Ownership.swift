import CaykXPC
import Foundation
import Security
import YubiKit

/// Takes ownership of a YubiKey and gives it up again. An owned YubiKey is one Cayk erased and
/// set up itself, so that everything on its PIV applet and Security Domain is Cayk's: the secure
/// channel key set, the PIN, the PUK, the management key and the SSH key. Nobody is shown any of
/// them, so its PIV keys work only through Cayk on this Mac.
///
/// These are the only places where Cayk resets a YubiKey.
public struct Ownership<Vault: PINVault, Attestor: KeyAttestor>: Sendable {
    private let vault: Vault
    private let attestor: Attestor
    private let channelKeys: any ChannelKeyStore
    private let managementKeys: any ManagementKeyStore
    private let puks: any PUKStore

    public init(
        vault: Vault,
        attestor: Attestor,
        channelKeys: any ChannelKeyStore,
        managementKeys: any ManagementKeyStore,
        puks: any PUKStore
    ) {
        self.vault = vault
        self.attestor = attestor
        self.channelKeys = channelKeys
        self.managementKeys = managementKeys
        self.puks = puks
    }

    /// Erases the YubiKey with `serial` on `connection`, then sets it up: Cayk's key set on the
    /// Security Domain, and over that channel a random PIN, PUK and management key and the SSH key
    /// in slot 9A. The PIN is stored under Touch ID and read back, so ownership that could never be
    /// used is not left in place. With `recoverable` the PUK is stored too; without, it is set on
    /// the YubiKey and kept nowhere.
    ///
    /// Touch ID is checked before anything is erased. Each secret is stored before the YubiKey
    /// takes it, so a failure cannot leave the YubiKey with one nobody has. After a failure
    /// everything stored is deleted, and the YubiKey is left partly set up; because taking
    /// ownership begins by erasing, running it again is the repair.
    ///
    /// The new key set crosses USB wrapped under the factory key-encryption key, which is public,
    /// so the bus is trusted for that one step. Everything after it is encrypted.
    ///
    /// - Returns: The attestation of the YubiKey as set up, read over the channel.
    public func take(
        connection: any SmartCardConnection,
        serial: UInt,
        recoverable: Bool,
        reason: String
    ) async throws -> AttestationReport {
        guard vault.isAvailable else { throw PINVaultError.biometryUnavailable }
        try await erase(connection: connection, serial: serial)
        do {
            let channel = try await ChannelProvisioner(store: channelKeys).provision(connection: connection, serial: serial)
            let pin = try Self.randomCode()
            let puk = try Self.randomCode()
            try vault.save(pin: pin, serial: serial)
            if recoverable {
                try puks.save(puk, serial: serial)
            }

            let setup = PIVSetup(connection: connection, serial: serial, scpKeyParams: channel, managementKeys: managementKeys)
            _ = try await setup.setUp(
                FirstTimeSetup(currentPIN: PIVSetup.factoryPIN, newPIN: pin, currentPUK: PIVSetup.factoryPUK, newPUK: puk)
            )
            _ = try await setup.generateSSHKey(SSHKeyRequest())

            let report = try await attestor.attest(connection: connection, scpKeyParams: channel)
            guard report.serial == serial else {
                throw KeyAttestationError.serialMismatch(piv: serial, management: report.serial)
            }
            _ = try vault.pin(serial: serial, reason: reason)
            return report
        } catch {
            forget(serial: serial)
            throw error
        }
    }

    /// Resets the PIV applet and the Security Domain of the YubiKey with `serial` on `connection`,
    /// then deletes everything stored for it. Neither reset needs a credential: the YubiKey resets
    /// its PIV applet once the PIN and PUK are blocked, and its Security Domain once its keys are.
    /// Other applets, such as FIDO and OATH, are untouched.
    public func erase(connection: any SmartCardConnection, serial: UInt) async throws {
        let piv = try await PIVSession.makeSession(connection: connection)
        let reported = try await piv.getSerialNumber()
        guard reported == serial else {
            throw KeyAttestationError.serialMismatch(piv: reported, management: serial)
        }
        try await piv.reset()
        let securityDomain = try await SecurityDomainSession.makeSession(connection: connection)
        try await securityDomain.reset()
        forget(serial: serial)
    }

    /// Sets a new random PIN on an owned YubiKey whose stored PIN was lost, as a change of
    /// fingerprints loses it, and stores it. The PUK kept for the YubiKey is read with Touch ID or
    /// the Mac's password, and everything crosses USB over `channel`. The YubiKey's keys are kept.
    ///
    /// The PIN is stored after the YubiKey takes it, so if storing fails the YubiKey can be
    /// recovered again. Like a stored PIN, the stored PUK gets one attempt: one the YubiKey rejects
    /// is deleted, since trying it again would only lock the PUK, and it is never tried at all
    /// when a single attempt remains.
    public func recover(
        connection: any SmartCardConnection,
        serial: UInt,
        channel: any SCPKeyParams,
        reason: String
    ) async throws {
        let piv = try await PIVSession.makeSession(connection: connection, scpKeyParams: channel)
        if let metadata = try? await piv.getPukMetadata(), metadata.retriesRemaining <= 1 {
            throw PIVSetupError.tooFewPUKRetries
        }
        let puk = try puks.puk(serial: serial, reason: reason)
        let pin = try Self.randomCode()
        do {
            try await piv.unblockPin(with: puk, newPin: pin)
        } catch PIVSessionError.invalidPin(let retries, _) {
            try? puks.delete(serial: serial)
            throw retries == 0 ? PIVSetupError.pukLocked : PIVSetupError.wrongPUK(retriesRemaining: retries)
        }
        try vault.save(pin: pin, serial: serial)
    }

    /// Deletes every secret stored for the YubiKey with `serial`, leaving the YubiKey itself alone.
    public func forget(serial: UInt) {
        try? vault.unpair(serial: serial)
        try? puks.delete(serial: serial)
        try? managementKeys.delete(serial: serial)
        try? channelKeys.delete(serial: serial)
    }

    /// Eight characters for a PIN or a PUK, the most a YubiKey takes, drawn evenly from letters
    /// and digits.
    static func randomCode() throws -> String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        // Bytes at or above the largest multiple of the alphabet's size would favour its start.
        let limit = UInt8(256 - 256 % alphabet.count)
        var code = ""
        while code.count < 8 {
            var bytes = [UInt8](repeating: 0, count: 16)
            guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
                throw SecureChannelError.randomUnavailable
            }
            for byte in bytes where byte < limit && code.count < 8 {
                code.append(alphabet[Int(byte) % alphabet.count])
            }
        }
        return code
    }
}
