import Foundation
import LocalAuthentication
import Security

/// Storage for the PIV PIN of each paired YubiKey, keyed by serial number.
public protocol PINVault: Sendable {
    /// Whether a stored PIN could be read right now. False while Touch ID is unavailable.
    var isAvailable: Bool { get }
    func save(pin: String, serial: UInt) throws
    /// Whether a PIN is stored for `serial`. Never prompts the user.
    func isPaired(serial: UInt) -> Bool
    /// Returns the stored PIN, prompting for Touch ID with `reason`. Blocks until the user responds.
    func pin(serial: UInt, reason: String) throws -> String
    func unpair(serial: UInt) throws
}

public enum PINVaultError: Error, Equatable {
    case notPaired
    case canceledByUser
    case biometryUnavailable
    case authenticationFailed
    case keychain(OSStatus)
}

/// A ``PINVault`` backed by the Data Protection keychain.
///
/// Items live in `caykd`'s keychain access group, never leave this device, and are readable only
/// after a Touch ID match by the currently enrolled fingers. Enrolling or removing a fingerprint
/// invalidates them, which unpairs the key.
public struct KeychainPINVault: PINVault {
    /// Info.plist key holding the fully qualified (team-prefixed) keychain access group.
    public static let accessGroupInfoKey = KeychainSecrets.accessGroupInfoKey

    private static let service = "org.theta44.cayk.piv-pin"

    private let accessGroup: String

    public init(accessGroup: String) {
        self.accessGroup = accessGroup
    }

    /// Creates a vault using the access group declared in the running bundle's Info.plist.
    public init() {
        guard
            let group = Bundle.main.object(forInfoDictionaryKey: Self.accessGroupInfoKey) as? String,
            !group.isEmpty
        else {
            preconditionFailure("\(Self.accessGroupInfoKey) is missing from Info.plist")
        }
        self.init(accessGroup: group)
    }

    /// Whether Touch ID can be used right now. False with the lid closed or no enrolled fingers.
    public static var isBiometryAvailable: Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    public var isAvailable: Bool { Self.isBiometryAvailable }

    public func save(pin: String, serial: UInt) throws {
        var error: Unmanaged<CFError>?
        guard
            let access = SecAccessControlCreateWithFlags(
                nil,
                kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                .biometryCurrentSet,
                &error
            )
        else {
            throw PINVaultError.biometryUnavailable
        }

        try unpair(serial: serial)

        var attributes = baseQuery(serial: serial)
        attributes[kSecAttrAccessControl] = access
        attributes[kSecValueData] = Data(pin.utf8)
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else { throw PINVaultError.keychain(status) }
    }

    public func isPaired(serial: UInt) -> Bool {
        let context = LAContext()
        context.interactionNotAllowed = true

        var query = baseQuery(serial: serial)
        query[kSecReturnAttributes] = true
        query[kSecUseAuthenticationContext] = context
        // A Touch ID protected item answers even attribute reads this way: it exists but is locked.
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    public func pin(serial: UInt, reason: String) throws -> String {
        let context = LAContext()
        context.localizedReason = reason

        var query = baseQuery(serial: serial)
        query[kSecReturnData] = true
        query[kSecUseAuthenticationContext] = context

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data, let pin = String(data: data, encoding: .utf8) else {
                throw PINVaultError.keychain(errSecDecode)
            }
            return pin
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

    public func unpair(serial: UInt) throws {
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
