import CaykXPC
import Foundation
import Security

/// What this Mac remembers about a YubiKey it has a relationship with, apart from its secrets:
/// enough to list the YubiKey while it is not plugged in.
public struct RelationshipRecord: Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable {
        case paired
        case owned
    }

    public var kind: Kind
    /// The product name, "YubiKey 5C Nano", as last attested.
    public var name: String?
    /// The SCP11b key pinned when a YubiKey was paired, which its sessions then run over. Nil for
    /// one paired without a channel, and for an owned one, whose channel is SCP03.
    public var securityDomainKey: SecurityDomainKey?
    /// What this Mac keeps for each key, by slot number as the PIV standard writes it, "9A". A
    /// slot with nothing set is absent, and the whole dictionary is nil until something is.
    public var keySettings: [String: KeySettings]?

    public init(
        kind: Kind,
        name: String?,
        securityDomainKey: SecurityDomainKey? = nil,
        keySettings: [String: KeySettings]? = nil
    ) {
        self.kind = kind
        self.name = name
        self.securityDomainKey = securityDomainKey
        self.keySettings = keySettings
    }

    /// What is kept for the key in `slot`, or the defaults.
    public func settings(slot: UInt8) -> KeySettings {
        keySettings?[PIVSlots.number(slot)] ?? .default
    }

    /// Keeps `settings` for the key in `slot`. The defaults are kept by keeping nothing.
    public mutating func set(_ settings: KeySettings, slot: UInt8) {
        var all = keySettings ?? [:]
        all[PIVSlots.number(slot)] = settings == .default ? nil : settings
        keySettings = all.isEmpty ? nil : all
    }
}

/// Storage for the ``RelationshipRecord`` of each YubiKey, keyed by serial number. Read without
/// Touch ID, like the channel key set.
public protocol RelationshipStore: Sendable {
    func save(_ record: RelationshipRecord, serial: UInt) throws
    func record(serial: UInt) throws -> RelationshipRecord?
    func all() throws -> [UInt: RelationshipRecord]
    func delete(serial: UInt) throws
}

public enum RelationshipStoreError: Error, Equatable {
    case keychain(OSStatus)
}

/// A ``RelationshipStore`` in the Data Protection keychain, in `caykd`'s access group, as JSON.
public struct KeychainRelationshipStore: RelationshipStore {
    private let items: KeychainSecrets

    public init(accessGroup: String) {
        items = KeychainSecrets(service: "org.theta44.cayk.relationship", accessGroup: accessGroup)
    }

    /// Creates a store using the access group declared in the running bundle's Info.plist.
    public init() {
        self.init(accessGroup: KeychainSecrets.bundleAccessGroup)
    }

    public func save(_ record: RelationshipRecord, serial: UInt) throws {
        // Encoding plain Codable values into JSON cannot fail.
        let data = try! JSONEncoder().encode(record)
        do { try items.save(data, account: String(serial)) } catch { throw RelationshipStoreError.keychain(error.status) }
    }

    public func record(serial: UInt) throws -> RelationshipRecord? {
        let data: Data?
        do { data = try items.read(account: String(serial)) } catch { throw RelationshipStoreError.keychain(error.status) }
        return data.flatMap(Self.decode)
    }

    public func all() throws -> [UInt: RelationshipRecord] {
        let found: [String: Data]
        do { found = try items.readAll() } catch { throw RelationshipStoreError.keychain(error.status) }
        var records: [UInt: RelationshipRecord] = [:]
        for (account, data) in found {
            guard let serial = UInt(account), let record = Self.decode(data) else { continue }
            records[serial] = record
        }
        return records
    }

    public func delete(serial: UInt) throws {
        do { try items.delete(account: String(serial)) } catch { throw RelationshipStoreError.keychain(error.status) }
    }

    /// A record this build cannot read is treated as absent, not as an error.
    private static func decode(_ data: Data) -> RelationshipRecord? {
        try? JSONDecoder().decode(RelationshipRecord.self, from: data)
    }
}
