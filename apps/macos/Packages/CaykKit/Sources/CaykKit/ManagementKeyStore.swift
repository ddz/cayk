import Foundation

/// Storage for the PIV management key Cayk generates when it sets a YubiKey up, keyed by serial.
///
/// The key lives only here. It is never written to the YubiKey as a data object, since YubiKit
/// offers no way to do that over the secure channel, and ykman's protected storage would put it
/// on the bus in the clear. A PIV reset deletes it along with the applet it opened; forgetting the
/// YubiKey keeps it, since the key is still the one the applet wants.
public protocol ManagementKeyStore: Sendable {
    func save(_ key: Data, serial: UInt) throws
    /// The stored key, or nil when Cayk never set this YubiKey up.
    func key(serial: UInt) throws -> Data?
    func delete(serial: UInt) throws
}

/// A ``ManagementKeyStore`` in the Data Protection keychain, in `caykd`'s access group.
public struct KeychainManagementKeyStore: ManagementKeyStore {
    private let items: KeychainSecrets

    public init(accessGroup: String) {
        items = KeychainSecrets(service: "org.theta44.cayk.piv-management-key", accessGroup: accessGroup)
    }

    /// Creates a store using the access group declared in the running bundle's Info.plist.
    public init() {
        self.init(accessGroup: KeychainSecrets.bundleAccessGroup)
    }

    public func save(_ key: Data, serial: UInt) throws {
        do { try items.save(key, account: String(serial)) } catch { throw PIVSetupError.keychain(error.status) }
    }

    public func key(serial: UInt) throws -> Data? {
        do { return try items.read(account: String(serial)) } catch { throw PIVSetupError.keychain(error.status) }
    }

    public func delete(serial: UInt) throws {
        do { try items.delete(account: String(serial)) } catch { throw PIVSetupError.keychain(error.status) }
    }
}
