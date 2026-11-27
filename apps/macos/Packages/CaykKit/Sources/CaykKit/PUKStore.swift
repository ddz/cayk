import Foundation
import LocalAuthentication
import Security

/// Storage for the PUK of each owned YubiKey whose owner chose to keep recovery, keyed by serial
/// number. The PUK sets a new PIN when the stored one is lost, as a change of fingerprints loses it.
public protocol PUKStore: Sendable {
    func save(_ puk: String, serial: UInt) throws
    /// Whether a PUK is stored for `serial`. Never prompts the user.
    func exists(serial: UInt) -> Bool
    /// Returns the stored PUK, prompting for Touch ID or the Mac's password with `reason`.
    func puk(serial: UInt, reason: String) throws -> String
    func delete(serial: UInt) throws
}

/// A ``PUKStore`` backed by the Data Protection keychain, in `caykd`'s access group.
///
/// Unlike the PIN, an item is readable after Touch ID or the Mac's password, and is not tied to
/// the enrolled fingerprints, so it survives the change that destroys the stored PIN.
public struct KeychainPUKStore: PUKStore {
    private static let service = "org.theta44.cayk.piv-puk"

    private let accessGroup: String

    public init(accessGroup: String) {
        self.accessGroup = accessGroup
    }

    /// Creates a store using the access group declared in the running bundle's Info.plist.
    public init() {
        self.init(accessGroup: KeychainSecrets.bundleAccessGroup)
    }

    public func save(_ puk: String, serial: UInt) throws {
        var error: Unmanaged<CFError>?
        guard
            let access = SecAccessControlCreateWithFlags(
                nil,
                kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                .userPresence,
                &error
            )
        else {
            throw PINVaultError.biometryUnavailable
        }

        try delete(serial: serial)

        var attributes = baseQuery(serial: serial)
        attributes[kSecAttrAccessControl] = access
        attributes[kSecValueData] = Data(puk.utf8)
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else { throw PINVaultError.keychain(status) }
    }

    public func exists(serial: UInt) -> Bool {
        let context = LAContext()
        context.interactionNotAllowed = true

        var query = baseQuery(serial: serial)
        query[kSecReturnAttributes] = true
        query[kSecUseAuthenticationContext] = context
        // A protected item answers even attribute reads this way: it exists but is locked.
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    public func puk(serial: UInt, reason: String) throws -> String {
        let context = LAContext()
        context.localizedReason = reason

        var query = baseQuery(serial: serial)
        query[kSecReturnData] = true
        query[kSecUseAuthenticationContext] = context

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data, let puk = String(data: data, encoding: .utf8) else {
                throw PINVaultError.keychain(errSecDecode)
            }
            return puk
        case errSecItemNotFound:
            throw PINVaultError.notPaired
        case errSecUserCanceled:
            throw PINVaultError.canceledByUser
        case errSecAuthFailed:
            throw PINVaultError.authenticationFailed
        case errSecNotAvailable, errSecInteractionNotAllowed:
            throw PINVaultError.biometryUnavailable
        default:
            throw PINVaultError.keychain(status)
        }
    }

    public func delete(serial: UInt) throws {
        let status = SecItemDelete(baseQuery(serial: serial) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw PINVaultError.keychain(status)
        }
    }

    private func baseQuery(serial: UInt) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecUseDataProtectionKeychain: true,
            kSecAttrAccessGroup: accessGroup,
            kSecAttrService: Self.service,
            kSecAttrAccount: String(serial),
            kSecAttrSynchronizable: false,
        ]
    }
}
