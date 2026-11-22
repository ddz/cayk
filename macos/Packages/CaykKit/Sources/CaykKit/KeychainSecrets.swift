import Foundation
import Security

/// A keychain call that failed, with its status.
struct KeychainFailure: Error {
    let status: OSStatus
}

/// Generic password items in the Data Protection keychain, in `caykd`'s access group, one service
/// per kind of secret and one account per YubiKey serial. Items never leave this device and need
/// no Touch ID: these are the secrets `caykd` needs before any prompt, not the PIN.
struct KeychainSecrets: Sendable {
    /// Info.plist key holding the fully qualified (team-prefixed) keychain access group.
    static let accessGroupInfoKey = "CaykKeychainAccessGroup"

    private let service: String
    private let accessGroup: String

    init(service: String, accessGroup: String) {
        self.service = service
        self.accessGroup = accessGroup
    }

    /// The access group declared in the running bundle's Info.plist.
    static var bundleAccessGroup: String {
        guard
            let group = Bundle.main.object(forInfoDictionaryKey: accessGroupInfoKey) as? String,
            !group.isEmpty
        else {
            preconditionFailure("\(accessGroupInfoKey) is missing from Info.plist")
        }
        return group
    }

    /// Replaces the item for `account`.
    func save(_ data: Data, account: String) throws(KeychainFailure) {
        try delete(account: account)
        var attributes = query(account: account)
        attributes[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        attributes[kSecValueData] = data
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainFailure(status: status) }
    }

    /// The item for `account`, or nil when there is none.
    func read(account: String) throws(KeychainFailure) -> Data? {
        var query = query(account: account)
        query[kSecReturnData] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data else { throw KeychainFailure(status: errSecDecode) }
            return data
        case errSecItemNotFound:
            return nil
        default:
            throw KeychainFailure(status: status)
        }
    }

    /// Every item of this service, by account.
    func readAll() throws(KeychainFailure) -> [String: Data] {
        var query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecUseDataProtectionKeychain: true,
            kSecAttrAccessGroup: accessGroup,
            kSecAttrService: service,
            kSecAttrSynchronizable: false,
        ]
        query[kSecMatchLimit] = kSecMatchLimitAll
        query[kSecReturnAttributes] = true
        query[kSecReturnData] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let items = result as? [[CFString: Any]] else { throw KeychainFailure(status: errSecDecode) }
            var found: [String: Data] = [:]
            for item in items {
                guard let account = item[kSecAttrAccount] as? String, let data = item[kSecValueData] as? Data else { continue }
                found[account] = data
            }
            return found
        case errSecItemNotFound:
            return [:]
        default:
            throw KeychainFailure(status: status)
        }
    }

    func delete(account: String) throws(KeychainFailure) {
        let status = SecItemDelete(query(account: account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainFailure(status: status) }
    }

    private func query(account: String) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecUseDataProtectionKeychain: true,
            kSecAttrAccessGroup: accessGroup,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecAttrSynchronizable: false,
        ]
    }
}
