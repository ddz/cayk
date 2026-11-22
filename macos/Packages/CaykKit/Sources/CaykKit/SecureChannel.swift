import Foundation
import Security
import YubiKit

/// The SCP03 key set Cayk puts on the Security Domain of a YubiKey it manages.
///
/// Every session Cayk opens on such a YubiKey runs over an SCP03 channel keyed with this set,
/// so the PIN, digests and signatures cross USB encrypted and authenticated, and the card
/// cryptogram in the handshake proves that the YubiKey Cayk gave it to is the one answering. Three
/// random AES-128 keys: encryption, MAC and the key-encryption key the Security Domain uses to
/// unwrap new sets.
public struct ChannelKeySet: Equatable, Sendable {
    /// The key version Cayk's set lives under. The factory set is 0xFF.
    public static let kvn: UInt8 = 0x01

    public let enc: Data
    public let mac: Data
    public let dek: Data

    public init(enc: Data, mac: Data, dek: Data) {
        self.enc = enc
        self.mac = mac
        self.dek = dek
    }

    public static func random() throws -> ChannelKeySet {
        func key() throws -> Data {
            var bytes = [UInt8](repeating: 0, count: 16)
            guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
                throw SecureChannelError.randomUnavailable
            }
            return Data(bytes)
        }
        return ChannelKeySet(enc: try key(), mac: try key(), dek: try key())
    }

    /// The set as stored: the three keys in order.
    public var data: Data { enc + mac + dek }

    public init?(data: Data) {
        guard data.count == 48 else { return nil }
        enc = data.prefix(16)
        mac = data.dropFirst(16).prefix(16)
        dek = data.suffix(16)
    }

    public static let keyRef = SCPKeyRef(kid: .scp03, kvn: kvn)

    var staticKeys: StaticKeys { StaticKeys(enc: enc, mac: mac, dek: dek) }

    /// Parameters that open a channel keyed with this set.
    public var params: SCP03KeyParams {
        // The only failing check is on the KID, which is a constant here.
        try! SCP03KeyParams(keyRef: Self.keyRef, staticKeys: staticKeys)
    }

    /// Parameters for the factory set every YubiKey ships with, which anyone can open.
    public static var factoryParams: SCP03KeyParams {
        try! SCP03KeyParams(keyRef: SCPKeyRef(kid: .scp03, kvn: 0xFF), staticKeys: .defaultKeys())
    }
}

/// Storage for the ``ChannelKeySet`` of each YubiKey that has one, keyed by serial number.
///
/// Unlike the PIN, the set is read without Touch ID: it is needed to list keys and read metadata,
/// which happen before any prompt.
public protocol ChannelKeyStore: Sendable {
    func save(_ keys: ChannelKeySet, serial: UInt) throws
    /// The stored set, or nil when the YubiKey has none.
    func keys(serial: UInt) throws -> ChannelKeySet?
    func delete(serial: UInt) throws
}

public enum SecureChannelError: Error, Equatable {
    /// The Security Domain holds key sets this Mac does not know, so no channel can be opened and
    /// none can be added. Another computer or tool put them there.
    case securityDomainClaimed
    /// The YubiKey no longer has the key set stored for it: its Security Domain was reset or the
    /// set was deleted elsewhere.
    case keySetMissing
    /// The YubiKey has a set under Cayk's key version, but not the one stored for it.
    case keySetRejected
    /// A paired YubiKey did not complete the SCP11b handshake with the key pinned for it: its
    /// Security Domain was reset, which makes a new key, or another device is answering.
    case securityDomainKeyChanged
    case randomUnavailable
    case keychain(OSStatus)
}

/// A ``ChannelKeyStore`` in the Data Protection keychain, in `caykd`'s access group. Items never
/// leave this device and need no Touch ID.
public struct KeychainChannelKeyStore: ChannelKeyStore {
    private let items: KeychainSecrets

    public init(accessGroup: String) {
        items = KeychainSecrets(service: "org.theta44.cayk.scp03-keys", accessGroup: accessGroup)
    }

    /// Creates a store using the access group declared in the running bundle's Info.plist.
    public init() {
        self.init(accessGroup: KeychainSecrets.bundleAccessGroup)
    }

    public func save(_ keys: ChannelKeySet, serial: UInt) throws {
        do { try items.save(keys.data, account: String(serial)) } catch { throw SecureChannelError.keychain(error.status) }
    }

    public func keys(serial: UInt) throws -> ChannelKeySet? {
        let data: Data?
        do { data = try items.read(account: String(serial)) } catch { throw SecureChannelError.keychain(error.status) }
        guard let data else { return nil }
        guard let keys = ChannelKeySet(data: data) else { throw SecureChannelError.keychain(errSecDecode) }
        return keys
    }

    public func delete(serial: UInt) throws {
        do { try items.delete(account: String(serial)) } catch { throw SecureChannelError.keychain(error.status) }
    }
}

/// Puts Cayk's key set on a YubiKey's Security Domain. Pairing no longer does this, so nothing
/// calls it until taking ownership does.
public struct ChannelProvisioner: Sendable {
    private let store: any ChannelKeyStore

    public init(store: any ChannelKeyStore) {
        self.store = store
    }

    /// Parameters for a channel to the YubiKey with `serial`, adding Cayk's key set first when the
    /// YubiKey still has its factory set.
    ///
    /// A set already stored for this serial is tried first, so a YubiKey that still has it keeps
    /// it. A stored set the YubiKey no longer has is replaced. The new set crosses USB wrapped under the factory key-encryption key, which is
    /// public, so the bus has to be trusted while it does.
    public func provision(connection: any SmartCardConnection, serial: UInt) async throws -> SCP03KeyParams {
        if let keys = try store.keys(serial: serial) {
            do {
                _ = try await SecurityDomainSession.makeSession(connection: connection, scpKeyParams: keys.params)
                return keys.params
            } catch let error where SecureChannelError(error) == .keySetMissing {
                // The YubiKey lost the set, so give it a new one below if it can take one.
            } catch let error where SecureChannelError(error) == .keySetRejected {
                throw SecureChannelError.securityDomainClaimed
            }
        }

        let factory: SecurityDomainSession
        do {
            factory = try await SecurityDomainSession.makeSession(
                connection: connection,
                scpKeyParams: ChannelKeySet.factoryParams
            )
        } catch let error where SecureChannelError(error) != nil {
            throw SecureChannelError.securityDomainClaimed
        }

        let keys = try ChannelKeySet.random()
        try await factory.putStaticKeys(keys.staticKeys, for: ChannelKeySet.keyRef, replacing: 0)
        try store.save(keys, serial: serial)
        // Check the set took, over a channel keyed with it, before anything relies on it.
        _ = try await SecurityDomainSession.makeSession(connection: connection, scpKeyParams: keys.params)
        return keys.params
    }
}

extension SecureChannelError {
    /// Reads a failed SCP03 handshake out of a YubiKit error: a key version the YubiKey does not
    /// have, or a card cryptogram made with other keys. Nil for every other error.
    public init?(_ error: Error) {
        switch error {
        case SCPError.failedResponse(let response, _),
            PIVSessionError.failedResponse(let response, _),
            ManagementSessionError.failedResponse(let response, _):
            guard response.status == .referencedDataNotFound else { return nil }
            self = .keySetMissing
        case SCPError.responseParseError(let message, _),
            PIVSessionError.responseParseError(let message, _),
            ManagementSessionError.responseParseError(let message, _):
            // YubiKit's words for a card cryptogram, or an SCP11 receipt, made with other keys.
            if message.contains("SCP03") {
                self = .keySetRejected
            } else if message.contains("Receipt does not match") {
                self = .securityDomainKeyChanged
            } else {
                return nil
            }
        default:
            return nil
        }
    }
}
