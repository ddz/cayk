import CaykXPC
import CryptoKit
import Foundation
import YubiKit

/// Opens connections to the YubiKeys that are plugged in.
public protocol YubiKeyConnector: Sendable {
    associatedtype Device: Hashable & Sendable

    func devices() async throws -> [Device]
    func connect(to device: Device) async throws -> any SmartCardConnection
}

public struct USBYubiKeyConnector: YubiKeyConnector {
    public init() {}

    public func devices() async throws -> [USBSmartCard.YubiKeyDevice] {
        try await USBSmartCardConnection.availableDevices()
    }

    public func connect(to device: USBSmartCard.YubiKeyDevice) async throws -> any SmartCardConnection {
        try await USBSmartCardConnection(slot: device)
    }
}

/// Where ``KeyService`` keeps its ``DisconnectSettings``.
public protocol DisconnectSettingsStore: Sendable {
    func load() -> DisconnectSettings
    func save(_ settings: DisconnectSettings)
}

/// Keeps ``DisconnectSettings`` in the standard user defaults, as JSON.
public struct DefaultsDisconnectSettingsStore: DisconnectSettingsStore {
    /// The name these settings had when connecting was called unlocking, kept so they carry over.
    private static let key = "LockSettings"

    public init() {}

    public func load() -> DisconnectSettings {
        guard let data = UserDefaults.standard.data(forKey: Self.key),
            let settings = try? JSONDecoder().decode(DisconnectSettings.self, from: data)
        else { return .default }
        return settings
    }

    public func save(_ settings: DisconnectSettings) {
        UserDefaults.standard.set(try? JSONEncoder().encode(settings), forKey: Self.key)
    }
}

/// Everything `caykd` does with YubiKeys. Only paired and owned YubiKeys offer their keys.
///
/// A YubiKey is disconnected until a key that needs its PIN is used. Connecting attests the
/// YubiKey, reads its stored PIN with Touch ID and verifies it, then keeps the connection open: the
/// YubiKey stays verified, and no other process can reach it. Slots with a PIN policy of once then
/// sign without asking again; slots whose policy is always read the PIN with Touch ID on every use.
/// Disconnecting selects another applet, which makes the YubiKey forget the PIN, then releases it.
/// Neither the PIN nor a Touch ID result is kept here.
///
/// A paired YubiKey is one with a ``RelationshipRecord`` and a stored PIN. Pairing is read-only:
/// nothing here writes to a paired YubiKey. When pairing pinned its ``SecurityDomainKey``, every
/// session on it runs over an SCP11b channel agreed with that key, and one that will not agree is
/// reported, never used in the clear. One paired without such a key, as firmware before 5.7.2 has
/// none, is used in the clear, so its PIN crosses USB unencrypted each time it connects.
///
/// An owned YubiKey is one ``Ownership`` erased and set up. Every session on it runs over an SCP03
/// channel keyed with the ``ChannelKeySet`` that put on it, so its PIN, digests and signatures
/// cross USB encrypted, and the handshake proves the owned YubiKey is the one answering. Nothing
/// owned is ever sent in the clear: only its serial number is read that way, to find its key set.
///
/// Operations run one at a time, in order: YubiKit allows one connection per YubiKey, and an
/// operation may hold its card session while it waits for Touch ID.
public actor KeyService<Vault: PINVault, Attestor: KeyAttestor, Connector: YubiKeyConnector> {
    /// A connected YubiKey: its open connection, and what was read when it was connected.
    private struct ConnectedYubiKey {
        let connection: any SmartCardConnection
        let piv: PIVSession
        let status: YubiKeyStatus
        let keys: [SlotKey]
    }

    private let vault: Vault
    private let attestor: Attestor
    private let connector: Connector
    private let channelKeys: any ChannelKeyStore
    private let managementKeys: any ManagementKeyStore
    private let puks: any PUKStore
    private let securityDomainKeys: any SecurityDomainKeyReader
    private let relationships: any RelationshipStore
    private let settingsStore: any DisconnectSettingsStore
    /// How long a minute of ``DisconnectSettings/disconnectAfterMinutes`` lasts. Tests shorten it.
    private let minute: Duration
    /// How long a slot must have held a signature for a refusal to mean a missed touch. A YubiKey
    /// answers a signature it cannot make at once with the status it gives up waiting with,
    /// `6982`, after about 15 seconds. Tests shorten it.
    private let missedTouchAfter: Duration
    private let queue = CardQueue()
    /// Told whenever a signature waits for a touch, so the app can say so on screen.
    public nonisolated let touches: TouchMonitor
    /// How long a slot with a cached touch policy is given to sign before its wait is shown,
    /// since a touch within the last 15 seconds means none is needed.
    private static var cachedTouchDelay: Duration { .milliseconds(300) }

    private var settings: DisconnectSettings
    private var connected: [Connector.Device: ConnectedYubiKey] = [:]
    /// The attested status of each plugged-in YubiKey that is disconnected, kept until it is
    /// unplugged so that showing the menu does not attest it again. Pairing is read from the stores
    /// each time.
    /// A YubiKey that failed attestation is not remembered, so the failure is read again.
    private var remembered: [Connector.Device: YubiKeyStatus] = [:]
    private var inactivityDisconnect: Task<Void, Never>?
    /// Changes whenever the inactivity disconnect restarts, so a disconnect that fired but is still
    /// waiting its turn knows it was overtaken by later use.
    private var inactivityGeneration = 0

    public init(
        vault: Vault,
        attestor: Attestor,
        connector: Connector,
        channelKeys: any ChannelKeyStore,
        managementKeys: any ManagementKeyStore,
        puks: any PUKStore,
        securityDomainKeys: any SecurityDomainKeyReader,
        relationships: any RelationshipStore,
        settings: any DisconnectSettingsStore,
        touches: TouchMonitor = TouchMonitor()
    ) {
        self.init(
            vault: vault,
            attestor: attestor,
            connector: connector,
            channelKeys: channelKeys,
            managementKeys: managementKeys,
            puks: puks,
            securityDomainKeys: securityDomainKeys,
            relationships: relationships,
            settings: settings,
            touches: touches,
            minute: .seconds(60)
        )
    }

    init(
        vault: Vault,
        attestor: Attestor,
        connector: Connector,
        channelKeys: any ChannelKeyStore,
        managementKeys: any ManagementKeyStore,
        puks: any PUKStore,
        securityDomainKeys: any SecurityDomainKeyReader,
        relationships: any RelationshipStore,
        settings: any DisconnectSettingsStore,
        touches: TouchMonitor = TouchMonitor(),
        minute: Duration,
        missedTouchAfter: Duration = .seconds(5)
    ) {
        self.vault = vault
        self.attestor = attestor
        self.connector = connector
        self.channelKeys = channelKeys
        self.managementKeys = managementKeys
        self.puks = puks
        self.securityDomainKeys = securityDomainKeys
        self.relationships = relationships
        self.settingsStore = settings
        self.settings = settings.load()
        self.touches = touches
        self.minute = minute
        self.missedTouchAfter = missedTouchAfter
    }

    public func keys() async throws -> [SSHKey] {
        try await serially { try await $0.keysNow() }
    }

    /// Signs with the key whose ``SSHKey/id`` is `keyID`, connecting its YubiKey first if the key
    /// needs a PIN and the YubiKey is disconnected.
    /// `context` says who is asking and what for: its summary goes in the Touch ID prompt, and all
    /// of it in ``touches`` while a slot that needs a touch holds the signature. The agent passes
    /// the process at the other end of its socket, and `caykd` the PKCS#11 module's caller.
    ///
    /// When the user gives up on a touch (``TouchMonitor/cancel(id:)``) this throws
    /// ``DaemonError/canceledByUser`` at once. The YubiKey still holds the request until it is
    /// touched or gives up itself, and later operations wait for that; a signature it then makes
    /// is discarded.
    public func sign(_ data: Data, keyID: Data, context: SigningContext? = nil) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            let answer = SignatureAnswer(continuation)
            Task {
                do {
                    answer.resolve(.success(try await self.serially {
                        try await $0.signNow(data, keyID: keyID, context: context, answer: answer)
                    }))
                } catch {
                    answer.resolve(.failure(error))
                }
            }
        }
    }

    /// Describes every plugged-in YubiKey, in the order they are found, then every paired or owned
    /// YubiKey that is not plugged in, by serial number.
    public func statuses() async throws -> [YubiKeyStatus] {
        try await serially { try await $0.statusesNow() }
    }

    /// The first of ``statuses()``, or nil when there is none.
    public func status() async throws -> YubiKeyStatus? {
        try await statuses().first
    }

    /// Connects the paired or owned YubiKey with `serial`, as the first use of one of its keys would, and
    /// returns the statuses afterwards. A connected YubiKey is left as it is.
    public func connect(serial: UInt) async throws -> [YubiKeyStatus] {
        try await serially { service in
            try await service.connectNow(serial: serial)
            return try await service.statusesNow()
        }
    }

    /// Pairs the plugged-in YubiKey with `serial`, disconnecting it first. See ``PINPairing``.
    public func pair(serial: UInt, pin: String) async throws -> YubiKeyStatus {
        try await serially { try await $0.pairNow(serial: serial, pin: pin) }
    }

    /// Forgets the YubiKey with `serial`, disconnecting it first. For a paired one only this Mac
    /// changes: the stored PIN and the record are deleted, whether or not it is plugged in, and
    /// `erase` is ignored, since a paired YubiKey is never erased. An owned one is erased first
    /// when `erase` is set, which needs it plugged in and fails with ``DaemonError/noYubiKey``
    /// otherwise, before anything stored is deleted. Without `erase` its secrets are deleted and
    /// the YubiKey is left as it is, unusable until someone erases it.
    public func unpair(serial: UInt, erase: Bool = false) async throws -> [YubiKeyStatus] {
        try await serially { service in
            await service.disconnectNow { $1.status.serial == serial }
            if (try? service.relationships.record(serial: serial))?.kind == .owned {
                if erase {
                    try await service.eraseNow(serial: serial)
                }
                service.ownership.forget(serial: serial)
            }
            try service.vault.unpair(serial: serial)
            try service.relationships.delete(serial: serial)
            return try await service.statusesNow()
        }
    }

    /// Sets a new PIN on the owned, plugged-in YubiKey with `serial` whose stored PIN was lost.
    /// See ``Ownership/recover(connection:serial:channel:reason:)``.
    public func recover(serial: UInt) async throws -> [YubiKeyStatus] {
        try await serially { service in
            try await service.recoverNow(serial: serial)
            return try await service.statusesNow()
        }
    }

    /// Deletes the PUK kept for the owned YubiKey with `serial`, plugged in or not. From then on a
    /// lost PIN means erasing it, and nothing short of erasing it turns recovery back on.
    public func turnOffRecovery(serial: UInt) async throws -> [YubiKeyStatus] {
        try await serially { service in
            guard (try? service.relationships.record(serial: serial))?.kind == .owned else { throw DaemonError.notPaired }
            try service.puks.delete(serial: serial)
            return try await service.statusesNow()
        }
    }

    /// Takes ownership of the plugged-in YubiKey with `serial`, disconnecting it first. See
    /// ``Ownership/take(connection:serial:recoverable:reason:)``.
    public func takeOwnership(serial: UInt, recoverable: Bool) async throws -> YubiKeyStatus {
        try await serially { try await $0.takeOwnershipNow(serial: serial, recoverable: recoverable) }
    }

    /// Keeps `settings` for the key in `slot` of the paired or owned YubiKey with `serial`, plugged
    /// in or not: whether SSH is offered it, and its comment. Only this Mac changes.
    public func setKeySettings(serial: UInt, slot: UInt8, settings: KeySettings) async throws -> [YubiKeyStatus] {
        try await serially { service in
            guard service.relationship(serial: serial) != .unknown,
                var record = try service.relationships.record(serial: serial)
            else { throw DaemonError.notPaired }
            record.set(settings.normalized(slot: slot, serial: serial), slot: slot)
            try service.relationships.save(record, serial: serial)
            return try await service.statusesNow()
        }
    }

    /// Generates a key on the owned, plugged-in YubiKey with `serial`, after Touch ID,
    /// disconnecting it first. See ``KeyManagement/generate(_:)``. The settings in the request
    /// are kept for the new key; without any, a replaced key's are.
    public func generateKey(serial: UInt, request: KeyRequest) async throws -> [YubiKeyStatus] {
        try await serially { service in
            let verb = request.replaces ? "replace" : "generate"
            try await service.manageKeys(serial: serial, reason: "\(verb) a key on your YubiKey") { keys in
                try await keys.generate(request)
            }
            if let settings = request.settings, var record = try? service.relationships.record(serial: serial) {
                record.set(settings.normalized(slot: request.slot, serial: serial), slot: request.slot)
                try? service.relationships.save(record, serial: serial)
            }
            return try await service.statusesNow()
        }
    }

    /// Destroys the key in `slot` of the owned, plugged-in YubiKey with `serial`, after Touch ID,
    /// disconnecting it first. See ``KeyManagement/delete(slot:)``. What was kept for the key goes
    /// with it.
    public func deleteKey(serial: UInt, slot: UInt8) async throws -> [YubiKeyStatus] {
        try await serially { service in
            try await service.manageKeys(serial: serial, reason: "delete a key on your YubiKey") { keys in
                try await keys.delete(slot: slot)
            }
            if var record = try? service.relationships.record(serial: serial) {
                record.set(.default, slot: slot)
                try? service.relationships.save(record, serial: serial)
            }
            return try await service.statusesNow()
        }
    }

    /// The key in `slot` of the paired or owned, plugged-in YubiKey with `serial`, as a
    /// certificate authority is shown it: its public key under the comment this Mac keeps for it,
    /// and its attestation, read now. See ``KeyManagement/attestation(of:with:)``. A connected
    /// YubiKey stays connected.
    public func attestedKey(serial: UInt, slot: UInt8) async throws -> AttestedKey {
        try await serially { try await $0.attestedKeyNow(serial: serial, slot: slot) }
    }

    /// Disconnects every connected YubiKey.
    public func disconnect() async throws -> [YubiKeyStatus] {
        try await serially { service in
            await service.disconnectNow()
            return try await service.statusesNow()
        }
    }

    /// Disconnects the YubiKey with `serial` if it is connected.
    public func disconnect(serial: UInt) async throws -> [YubiKeyStatus] {
        try await serially { service in
            await service.disconnectNow { $1.status.serial == serial }
            return try await service.statusesNow()
        }
    }

    public func disconnectSettings() -> DisconnectSettings {
        settings
    }

    public func setDisconnectSettings(_ settings: DisconnectSettings) -> DisconnectSettings {
        self.settings = settings
        settingsStore.save(settings)
        restartInactivityDisconnect()
        return settings
    }

    /// Disconnects every YubiKey if the settings say to disconnect on sleep.
    public func systemWillSleep() async {
        guard settings.disconnectOnSleep else { return }
        _ = try? await serially { await $0.disconnectNow() }
    }

    private func serially<T: Sendable>(
        _ work: @escaping @Sendable (isolated KeyService) async throws -> T
    ) async throws -> T {
        try await queue.run { try await work(self) }
    }

    private func keysNow() async throws -> [SSHKey] {
        let devices = try await currentDevices()
        var keys: [SSHKey] = []
        for device in devices {
            if let yubiKey = connected[device] {
                keys += offered(yubiKey.keys, serial: yubiKey.status.serial).map(\.sshKey)
                continue
            }
            // A YubiKey that cannot be read must not hide the keys of the others.
            keys +=
                (try? await withConnection(to: device) { connection in
                    let known = try await knownKeys(connection)
                    return offered(known.keys, serial: known.serial).map(\.sshKey)
                }) ?? []
        }
        return keys
    }

    private func signNow(_ data: Data, keyID: Data, context: SigningContext?, answer: SignatureAnswer) async throws -> Data {
        let devices = try await currentDevices()
        let forRequester = context?.summary.map { " for \($0)" } ?? ""
        // Signs, and says so while the slot waits for a touch.
        func sign(with key: SlotKey, _ piv: PIVSession, serial: UInt, name: String?) async throws -> Data {
            guard key.touch != .never else { return try await key.sign(data, with: piv) }
            let wait = await touches.begin(
                after: key.touch == .cached ? Self.cachedTouchDelay : .zero,
                cancel: { answer.resolve(.failure(DaemonError.canceledByUser)) }
            ) { id in
                PendingTouch(
                    id: id,
                    serial: serial,
                    yubiKeyName: name,
                    slot: key.slot.rawValue,
                    slotName: key.slot.pivName,
                    keyType: key.algorithm.name,
                    cachesTouch: key.touch == .cached,
                    context: context
                )
            }
            let began = ContinuousClock.now
            do {
                let signature = try await key.sign(data, with: piv)
                await touches.end(wait)
                return signature
            } catch let error as PIVSessionError
                where error.responseStatus?.status == .securityConditionNotSatisfied
                && ContinuousClock.now - began >= missedTouchAfter
            {
                // Refused after a wait: nobody touched it. The PIN is still verified, which a
                // refusal at once would deny.
                await touches.end(wait)
                throw DaemonError.touchNotGiven
            } catch {
                await touches.end(wait)
                throw error
            }
        }

        for (device, yubiKey) in connected {
            guard let key = offered(yubiKey.keys, serial: yubiKey.status.serial).first(where: { $0.sshKey.id == keyID })
            else { continue }
            do {
                if key.pinUse == .everyUse {
                    try await StoredPINUnlock(vault: vault).unlock(yubiKey.piv, reason: "sign with your YubiKey" + forRequester)
                }
                let signature = try await sign(with: key, yubiKey.piv, serial: yubiKey.status.serial, name: yubiKey.status.name)
                restartInactivityDisconnect()
                return signature
            } catch let error as PINVaultError {
                // Touch ID was canceled or unavailable. The YubiKey is still verified.
                throw error
            } catch DaemonError.touchNotGiven {
                // A missed touch changes nothing, so the YubiKey stays connected.
                throw DaemonError.touchNotGiven
            } catch let error as PIVSessionError where error.responseStatus?.status == .securityConditionNotSatisfied {
                // The YubiKey forgot the PIN, so it is not really connected. Connect again below.
                await disconnectNow { candidate, _ in candidate == device }
            } catch {
                await disconnectNow { candidate, _ in candidate == device }
                throw error
            }
        }

        // A YubiKey that gave up waiting for a touch the user had already given up on is not
        // connected again, which would ask for Touch ID on behalf of nobody.
        guard !answer.isGiven else { throw DaemonError.canceledByUser }

        for device in devices where connected[device] == nil {
            let connection = try await connector.connect(to: device)
            do {
                // A YubiKey that cannot be read must not hide the key on another, but an owned one
                // whose channel will not open is reported, since the key is never found otherwise.
                let known: (piv: PIVSession, serial: UInt, keys: [SlotKey], isKnown: Bool, channel: (any SCPKeyParams)?)
                do {
                    known = try await knownKeys(connection)
                } catch let error as SecureChannelError {
                    throw error
                } catch {
                    await Self.release(connection)
                    continue
                }
                guard let key = offered(known.keys, serial: known.serial).first(where: { $0.sshKey.id == keyID }) else {
                    await Self.release(connection)
                    continue
                }
                let name = (try? relationships.record(serial: known.serial))?.name
                if key.pinUse == .never {
                    let signature = try await sign(with: key, known.piv, serial: known.serial, name: name)
                    await Self.release(connection)
                    return signature
                }
                guard !hasLostPIN(serial: known.serial) else { throw DaemonError.storedPINLost }
                let yubiKey = try await connect(
                    connection,
                    keys: known.keys,
                    channel: known.channel,
                    reason: "connect your YubiKey" + forRequester
                )
                do {
                    let signature = try await sign(with: key, yubiKey.piv, serial: known.serial, name: yubiKey.status.name ?? name)
                    connected[device] = yubiKey
                    restartInactivityDisconnect()
                    return signature
                } catch DaemonError.touchNotGiven {
                    // It connected, and a missed touch does not undo that.
                    connected[device] = yubiKey
                    restartInactivityDisconnect()
                    throw DaemonError.touchNotGiven
                }
            } catch DaemonError.touchNotGiven where connected[device] != nil {
                throw DaemonError.touchNotGiven
            } catch {
                await Self.release(connection)
                throw error
            }
        }
        throw DaemonError.keyNotFound
    }

    private func connectNow(serial: UInt) async throws {
        let devices = try await currentDevices()
        if connected.values.contains(where: { $0.status.serial == serial }) { return }

        for device in devices where connected[device] == nil {
            let connection = try await connector.connect(to: device)
            do {
                let known = try await knownKeys(connection)
                guard known.serial == serial else {
                    await Self.release(connection)
                    continue
                }
                guard known.isKnown else { throw DaemonError.notPaired }
                guard !hasLostPIN(serial: serial) else { throw DaemonError.storedPINLost }
                connected[device] = try await connect(
                    connection,
                    keys: known.keys,
                    channel: known.channel,
                    reason: "connect your YubiKey"
                )
                restartInactivityDisconnect()
                return
            } catch {
                await Self.release(connection)
                throw error
            }
        }
        throw DaemonError.noYubiKey
    }

    /// Attests the YubiKey on `connection`, then reads its stored PIN with Touch ID and verifies
    /// it, all over `channel` when the YubiKey has one. The caller keeps the connection, which holds
    /// the YubiKey verified, or releases it on error.
    private func connect(
        _ connection: any SmartCardConnection,
        keys: [SlotKey],
        channel: (any SCPKeyParams)?,
        reason: String
    ) async throws -> ConnectedYubiKey {
        // Attestation comes before the PIN, so a YubiKey that fails it is never sent one. It
        // selects PIV again last, so a new session follows it.
        let status = try await attestedStatus(connection, channel: channel)
        let piv = try await overChannel(channel) { try await PIVSession.makeSession(connection: connection, scpKeyParams: channel) }
        try await StoredPINUnlock(vault: vault).unlock(piv, reason: reason)
        return ConnectedYubiKey(connection: connection, piv: piv, status: status, keys: keys)
    }

    /// A YubiKey whose status cannot be read is left out, so that it does not hide the others. When
    /// none could be read, the first error is thrown rather than reporting no YubiKey at all.
    private func statusesNow() async throws -> [YubiKeyStatus] {
        var statuses: [YubiKeyStatus] = []
        var firstError: Error?
        for device in try await currentDevices() {
            do {
                statuses.append(try await statusNow(of: device))
            } catch {
                firstError = firstError ?? error
            }
        }
        if statuses.isEmpty, let firstError { throw firstError }
        statuses.forEach(reconcile)
        return statuses + unpluggedStatuses(besides: statuses)
    }

    /// Keeps the record of a plugged-in YubiKey in step with what was read: its name is brought
    /// up to date, and a pairing whose stored PIN is gone, as after a change of fingerprints, is
    /// deleted. An owned YubiKey's record is never deleted here.
    private func reconcile(_ status: YubiKeyStatus) {
        guard let existing = try? relationships.record(serial: status.serial) else { return }
        guard status.relationship != .unknown else {
            try? relationships.delete(serial: status.serial)
            return
        }
        if let name = status.name, name != existing.name {
            var renamed = existing
            renamed.name = name
            try? relationships.save(renamed, serial: status.serial)
        }
    }

    /// The paired and owned YubiKeys that are not among `plugged`, by serial number, with the
    /// names they had when last seen. A record whose pairing is gone is deleted and left out.
    private func unpluggedStatuses(besides plugged: [YubiKeyStatus]) -> [YubiKeyStatus] {
        let records = (try? relationships.all()) ?? [:]
        var statuses: [YubiKeyStatus] = []
        for (serial, record) in records.sorted(by: { $0.key < $1.key })
        where !plugged.contains(where: { $0.serial == serial }) {
            let relationship = relationship(serial: serial)
            guard relationship != .unknown else {
                try? relationships.delete(serial: serial)
                continue
            }
            statuses.append(
                YubiKeyStatus(
                    serial: serial,
                    name: record.name,
                    relationship: relationship,
                    channel: channelKind(serial: serial),
                    verification: nil
                )
            )
        }
        return statuses
    }

    private func statusNow(of device: Connector.Device) async throws -> YubiKeyStatus {
        if let yubiKey = connected[device] {
            return current(yubiKey.status, isConnected: true)
        }
        if let status = remembered[device] {
            if await opensChannel(to: device, serial: status.serial) {
                return current(status, isConnected: false)
            }
            // What was remembered was attested over a channel that no longer opens, so it is
            // read again below, which reports why.
            remembered[device] = nil
        }
        let status = try await withConnection(to: device) { connection in
            // The serial is read in the clear, so a YubiKey that fails attestation is still named
            // by it, and to find the YubiKey's channel. Its attestation then runs over that, and
            // one that cannot open it is reported as failing.
            let piv = try await PIVSession.makeSession(connection: connection)
            let serial = try await piv.getSerialNumber()
            do {
                return try await attestedStatus(connection, channel: try channel(serial: serial))
            } catch {
                return YubiKeyStatus(
                    serial: serial,
                    relationship: relationship(serial: serial),
                    channel: channelKind(serial: serial),
                    verification: .failed(DaemonError(error))
                )
            }
        }
        if case .attested = status.verification {
            remembered[device] = status
        }
        return status
    }

    /// Whether the YubiKey on `device`, remembered as the one with `serial`, still opens the
    /// channel its sessions run over, by opening a PIV session over it. A YubiKey with no channel
    /// passes, and so does one that cannot be reached at all, which says nothing about its keys.
    /// A Security Domain reset elsewhere while the YubiKey stays plugged in is caught here, so
    /// the menu says so before anything is asked of it. No PIN is read or sent.
    private func opensChannel(to device: Connector.Device, serial: UInt) async -> Bool {
        do {
            guard let channel = try channel(serial: serial) else { return true }
            try await withConnection(to: device) { connection in
                _ = try await overChannel(channel) {
                    try await PIVSession.makeSession(connection: connection, scpKeyParams: channel)
                }
            }
            return true
        } catch is SecureChannelError {
            return false
        } catch {
            return true
        }
    }

    /// `status` as it stands now: its attestation as read, its pairing as the stores have it.
    private func current(_ status: YubiKeyStatus, isConnected: Bool) -> YubiKeyStatus {
        YubiKeyStatus(
            serial: status.serial,
            name: status.name,
            relationship: relationship(serial: status.serial),
            channel: channelKind(serial: status.serial),
            firmware: status.firmware,
            isConnected: isConnected,
            verification: withSettings(status.verification, serial: status.serial)
        )
    }

    /// The keys among `keys` that SSH is offered, under the comments this Mac keeps for them.
    private func offered(_ keys: [SlotKey], serial: UInt) -> [SlotKey] {
        guard let record = try? relationships.record(serial: serial), record.keySettings != nil else { return keys }
        return keys.compactMap { key in
            let settings = record.settings(slot: key.slot.rawValue)
            guard settings.offersToSSH else { return nil }
            return settings.comment.map(key.commented) ?? key
        }
    }

    /// `slots` as read from a YubiKey, with what this Mac keeps for each key: whether SSH is
    /// offered it, and its comment.
    private func withSettings(_ slots: [SlotSummary], serial: UInt) -> [SlotSummary] {
        let record = try? relationships.record(serial: serial)
        return slots.map { slot in
            let settings = record?.settings(slot: slot.slot) ?? .default
            var slot = slot
            slot.isOffered = slot.isSupported && settings.offersToSSH
            slot.comment = settings.comment ?? PIVSlots.defaultComment(slot: slot.slot, serial: serial)
            return slot
        }
    }

    private func withSettings(_ verification: YubiKeyStatus.Verification?, serial: UInt) -> YubiKeyStatus.Verification? {
        guard case .attested(let slots) = verification else { return verification }
        return .attested(withSettings(slots, serial: serial))
    }

    /// What the YubiKey with `serial` is to this Mac. A pairing is a record whose PIN is still
    /// stored. Ownership is the record alone: it outlives the stored PIN.
    private func relationship(serial: UInt) -> YubiKeyStatus.Relationship {
        guard let record = try? relationships.record(serial: serial) else { return .unknown }
        switch record.kind {
        case .paired: return vault.isPaired(serial: serial) ? .paired : .unknown
        case .owned:
            let recoverable = puks.exists(serial: serial)
            guard vault.isPaired(serial: serial) else { return recoverable ? .needsRecovery : .ownershipLost }
            return .owned(recoverable: recoverable)
        }
    }

    /// Whether the YubiKey with `serial` is owned but has lost its stored PIN.
    private func hasLostPIN(serial: UInt) -> Bool {
        switch relationship(serial: serial) {
        case .needsRecovery, .ownershipLost: true
        case .unknown, .paired, .owned: false
        }
    }

    /// The channel every session on the YubiKey with `serial` runs over: SCP03 with its stored key
    /// set when it is owned, SCP11b with its pinned key when it was paired with one, and none
    /// otherwise. An owned YubiKey with no stored set cannot be reached.
    private func channel(serial: UInt) throws -> (any SCPKeyParams)? {
        guard let record = try? relationships.record(serial: serial) else { return nil }
        switch record.kind {
        case .owned:
            guard let keys = try channelKeys.keys(serial: serial) else { throw SecureChannelError.keySetMissing }
            return keys.params
        case .paired:
            guard let key = record.securityDomainKey else { return nil }
            // A pin that cannot be read must not turn into a session in the clear.
            guard let params = key.params else { throw SecureChannelError.securityDomainKeyChanged }
            return params
        }
    }

    /// The same, as the menu shows it.
    private func channelKind(serial: UInt) -> YubiKeyStatus.Channel {
        guard relationship(serial: serial) != .unknown, let record = try? relationships.record(serial: serial) else {
            return .none
        }
        switch record.kind {
        case .owned: return .scp03
        case .paired: return record.securityDomainKey.map { .scp11b(verified: $0.isVerified) } ?? .none
        }
    }

    /// Runs `body`, which opens a session over `channel`, naming a failed handshake for what it
    /// is: an SCP03 key set the YubiKey lost or has under other keys, or, for SCP11b, a Security
    /// Domain that no longer holds the pinned key, however the handshake failed.
    private func overChannel<T>(_ channel: (any SCPKeyParams)? = nil, _ body: () async throws -> T) async throws -> T {
        do {
            return try await body()
        } catch {
            guard let failure = SecureChannelError(error) else { throw error }
            throw channel is SCP11KeyParams ? SecureChannelError.securityDomainKeyChanged : failure
        }
    }

    private var ownership: Ownership<Vault, Attestor> {
        Ownership(vault: vault, attestor: attestor, channelKeys: channelKeys, managementKeys: managementKeys, puks: puks)
    }

    private func recoverNow(serial: UInt) async throws {
        for device in try await currentDevices() {
            if let status = remembered[device], status.serial != serial { continue }
            let found = try await withConnection(to: device) { connection in
                let piv = try await PIVSession.makeSession(connection: connection)
                guard try await piv.getSerialNumber() == serial else { return false }
                guard relationship(serial: serial) == .needsRecovery else {
                    throw DaemonError.other("This YubiKey has no lost PIN to recover with a kept PUK.")
                }
                guard let channel = try channel(serial: serial) else { throw SecureChannelError.keySetMissing }
                try await overChannel(channel) {
                    try await ownership.recover(
                        connection: connection,
                        serial: serial,
                        channel: channel,
                        reason: "set a new PIN on your YubiKey"
                    )
                }
                return true
            }
            if found { return }
        }
        throw DaemonError.noYubiKey
    }

    /// Erases the plugged-in YubiKey with `serial`. See ``Ownership/erase(connection:serial:)``.
    private func eraseNow(serial: UInt) async throws {
        for device in try await currentDevices() {
            if let status = remembered[device], status.serial != serial { continue }
            let found = try await withConnection(to: device) { connection in
                let piv = try await PIVSession.makeSession(connection: connection)
                guard try await piv.getSerialNumber() == serial else { return false }
                remembered[device] = nil
                try await ownership.erase(connection: connection, serial: serial)
                return true
            }
            if found { return }
        }
        throw DaemonError.noYubiKey
    }

    private func takeOwnershipNow(serial: UInt, recoverable: Bool) async throws -> YubiKeyStatus {
        for device in try await currentDevices() {
            if let yubiKey = connected[device] {
                guard yubiKey.status.serial == serial else { continue }
                await disconnectNow { candidate, _ in candidate == device }
            }
            let status: YubiKeyStatus? = try await withConnection(to: device) { connection in
                let piv = try await PIVSession.makeSession(connection: connection)
                guard try await piv.getSerialNumber() == serial else { return nil }
                // Checked here too, before the record goes: whatever this Mac had with the YubiKey
                // ends with the erase, but not if the erase never starts.
                guard vault.isAvailable else { throw PINVaultError.biometryUnavailable }
                remembered[device] = nil
                try? relationships.delete(serial: serial)
                let report = try await overChannel {
                    try await ownership.take(
                        connection: connection,
                        serial: serial,
                        recoverable: recoverable,
                        reason: "take ownership of this YubiKey"
                    )
                }
                // The record is what makes the stored secrets ownership, so without it there is none.
                do {
                    try relationships.save(RelationshipRecord(kind: .owned, name: report.name), serial: serial)
                } catch {
                    ownership.forget(serial: serial)
                    throw error
                }
                return YubiKeyStatus(
                    serial: report.serial,
                    name: report.name,
                    relationship: relationship(serial: serial),
                    channel: channelKind(serial: serial),
                    firmware: report.firmware,
                    verification: .attested(withSettings(report.slots.map(SlotSummary.init), serial: serial))
                )
            }
            if let status {
                remembered[device] = status
                return status
            }
        }
        throw DaemonError.noYubiKey
    }

    /// Runs `body`, which writes keys, on the owned, plugged-in YubiKey with `serial`. It is
    /// disconnected first, since the write needs a session of its own, and Touch ID is asked
    /// before anything is sent, by reading the stored PIN, which is then dropped. What was
    /// remembered of the YubiKey is forgotten, so its keys are attested anew.
    private func manageKeys(
        serial: UInt,
        reason: String,
        _ body: (KeyManagement) async throws -> Void
    ) async throws {
        for device in try await currentDevices() {
            if let yubiKey = connected[device] {
                guard yubiKey.status.serial == serial else { continue }
                await disconnectNow { candidate, _ in candidate == device }
            } else if let status = remembered[device], status.serial != serial {
                continue
            }
            let found = try await withConnection(to: device) { connection in
                let piv = try await PIVSession.makeSession(connection: connection)
                guard try await piv.getSerialNumber() == serial else { return false }
                switch relationship(serial: serial) {
                case .owned: break
                case .needsRecovery, .ownershipLost: throw DaemonError.storedPINLost
                case .unknown, .paired: throw DaemonError.notOwned
                }
                guard let channel = try channel(serial: serial) else { throw SecureChannelError.keySetMissing }
                _ = try vault.pin(serial: serial, reason: reason)
                remembered[device] = nil
                try await overChannel(channel) {
                    try await body(
                        KeyManagement(connection: connection, serial: serial, channel: channel, managementKeys: managementKeys)
                    )
                }
                return true
            }
            if found { return }
        }
        throw DaemonError.noYubiKey
    }

    private func attestedKeyNow(serial: UInt, slot: UInt8) async throws -> AttestedKey {
        for device in try await currentDevices() {
            if let yubiKey = connected[device] {
                guard yubiKey.status.serial == serial else { continue }
                return try await attestedKey(serial: serial, slot: slot, with: yubiKey.piv)
            }
            if let status = remembered[device], status.serial != serial { continue }
            let key: AttestedKey? = try await withConnection(to: device) { connection in
                let known = try await knownKeys(connection)
                guard known.serial == serial else { return nil }
                guard known.isKnown else { throw DaemonError.notPaired }
                return try await attestedKey(serial: serial, slot: slot, with: known.piv)
            }
            if let key { return key }
        }
        throw DaemonError.noYubiKey
    }

    private func attestedKey(serial: UInt, slot: UInt8, with piv: PIVSession) async throws -> AttestedKey {
        let (publicKey, certificates) = try await KeyManagement.attestation(of: slot, with: piv)
        let comment =
            (try? relationships.record(serial: serial))?.settings(slot: slot).comment
            ?? PIVSlots.defaultComment(slot: slot, serial: serial)
        guard let line = publicKey.sshPublicKey?.authorizedKey(comment: comment) else {
            throw DaemonError.other("SSH has no use for the key in slot \(PIVSlots.number(slot)), so there is nothing to certify.")
        }
        return AttestedKey(publicKey: line + "\n", attestation: certificates)
    }

    private func pairNow(serial: UInt, pin: String) async throws -> YubiKeyStatus {
        for device in try await currentDevices() {
            // A connected YubiKey holds its connection, so its serial is known without opening one.
            if let yubiKey = connected[device] {
                guard yubiKey.status.serial == serial else { continue }
                await disconnectNow { candidate, _ in candidate == device }
            }
            let status: YubiKeyStatus? = try await withConnection(to: device) { connection in
                let piv = try await PIVSession.makeSession(connection: connection)
                guard try await piv.getSerialNumber() == serial else { return nil }
                // Pairing would replace the PIN only Cayk knows with one that cannot be right.
                guard (try? relationships.record(serial: serial))?.kind != .owned else {
                    throw DaemonError.other("This YubiKey is owned by this Mac, so it can't be paired as well.")
                }
                let pairing = try await overChannel {
                    try await PINPairing(vault: vault, attestor: attestor, securityDomainKeys: securityDomainKeys).pair(
                        connection: connection,
                        serial: serial,
                        pin: pin,
                        reason: "pair this YubiKey with your Mac"
                    )
                }
                // The record is what makes the stored PIN a pairing, so without it there is none.
                // It also holds the pinned key, which every later session then runs over.
                let record = RelationshipRecord(
                    kind: .paired,
                    name: pairing.report.name,
                    securityDomainKey: pairing.securityDomainKey
                )
                do {
                    try relationships.save(record, serial: serial)
                } catch {
                    try? vault.unpair(serial: serial)
                    throw error
                }
                return YubiKeyStatus(
                    serial: pairing.report.serial,
                    name: pairing.report.name,
                    relationship: .paired,
                    channel: channelKind(serial: serial),
                    firmware: pairing.report.firmware,
                    verification: .attested(withSettings(pairing.report.slots.map(SlotSummary.init), serial: serial))
                )
            }
            if let status {
                remembered[device] = status
                return status
            }
        }
        throw DaemonError.noYubiKey
    }

    /// Disconnects the connected YubiKeys that match `which`, or all of them.
    private func disconnectNow(where which: (Connector.Device, ConnectedYubiKey) -> Bool = { _, _ in true }) async {
        for (device, yubiKey) in connected where which(device, yubiKey) {
            connected[device] = nil
            // The attestation made when connecting is as good as one made now.
            remembered[device] = yubiKey.status
            await Self.release(yubiKey.connection)
        }
        restartInactivityDisconnect()
    }

    /// Lists the plugged-in YubiKeys, forgetting any that was removed.
    private func currentDevices() async throws -> [Connector.Device] {
        let devices = try await connector.devices()
        for (device, yubiKey) in connected where !devices.contains(device) {
            connected[device] = nil
            await yubiKey.connection.close(error: nil)
        }
        remembered = remembered.filter { devices.contains($0.key) }
        if connected.isEmpty {
            restartInactivityDisconnect()
        }
        return devices
    }

    /// Disconnects after `disconnectAfterMinutes` without a signature, counting from now.
    private func restartInactivityDisconnect() {
        inactivityDisconnect?.cancel()
        inactivityDisconnect = nil
        inactivityGeneration += 1
        guard !connected.isEmpty, let minutes = settings.disconnectAfterMinutes else { return }
        let generation = inactivityGeneration
        let delay = minute * minutes
        inactivityDisconnect = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled, let self else { return }
            _ = try? await self.serially { service in
                guard service.inactivityGeneration == generation else { return }
                await service.disconnectNow()
            }
        }
    }

    /// Attests the YubiKey over `channel`, or in the clear for one that has none.
    private func attestedStatus(
        _ connection: any SmartCardConnection,
        channel: (any SCPKeyParams)?
    ) async throws -> YubiKeyStatus {
        let report = try await overChannel(channel) { try await attestor.attest(connection: connection, scpKeyParams: channel) }
        return YubiKeyStatus(
            serial: report.serial,
            name: report.name,
            relationship: relationship(serial: report.serial),
            channel: channelKind(serial: report.serial),
            firmware: report.firmware,
            verification: .attested(withSettings(report.slots.map(SlotSummary.init), serial: report.serial))
        )
    }

    /// Opens PIV on `connection` and reads its keys, which are empty unless the YubiKey is paired
    /// or owned. The serial is read in the clear; the keys of a YubiKey with a channel are then
    /// read over it, and the session returned runs over it.
    private func knownKeys(
        _ connection: any SmartCardConnection
    ) async throws -> (piv: PIVSession, serial: UInt, keys: [SlotKey], isKnown: Bool, channel: (any SCPKeyParams)?) {
        var piv = try await PIVSession.makeSession(connection: connection)
        let serial = try await piv.getSerialNumber()
        guard relationship(serial: serial) != .unknown else { return (piv, serial, [], false, nil) }
        let channel = try channel(serial: serial)
        if let channel {
            piv = try await overChannel(channel) { try await PIVSession.makeSession(connection: connection, scpKeyParams: channel) }
        }

        var keys: [SlotKey] = []
        for slot in PIV.Slot.keySlots {
            // Only a slot holding a key has metadata, which needs firmware 5.3.
            guard let metadata = try? await piv.getMetadata(in: slot),
                let key = SlotKey(slot: slot, metadata: metadata, serial: serial)
            else { continue }
            keys.append(key)
        }
        return (piv, serial, keys, true, channel)
    }

    /// Runs `body` with a connection that is released afterwards, so the YubiKey stays
    /// disconnected.
    private func withConnection<T>(
        to device: Connector.Device,
        _ body: (any SmartCardConnection) async throws -> T
    ) async throws -> T {
        let connection = try await connector.connect(to: device)
        do {
            let result = try await body(connection)
            await Self.release(connection)
            return result
        } catch {
            await Self.release(connection)
            throw error
        }
    }

    /// Selects the Management applet before closing, since leaving PIV makes the YubiKey forget a
    /// verified PIN. Opening the session sends the SELECT. A YubiKey that was removed has nothing
    /// left to forget.
    private static func release(_ connection: any SmartCardConnection) async {
        _ = try? await ManagementSession.makeSession(connection: connection)
        await connection.close(error: nil)
    }
}

/// Runs card operations one at a time, in the order they were requested.
actor CardQueue {
    private var tail: Task<Void, Never>?

    func run<T: Sendable>(_ work: @escaping @Sendable () async throws -> T) async throws -> T {
        let previous = tail
        let task = Task {
            await previous?.value
            return try await work()
        }
        tail = Task { _ = try? await task.value }
        return try await task.value
    }
}

extension PIV.Slot {
    /// The slots that can hold a private key.
    static let keySlots: [PIV.Slot] =
        [.authentication, .signature, .keyManagement, .cardAuth]
        + (UInt8(0x82)...0x95).compactMap { PIV.Slot(rawValue: $0) }
}

/// A private key in a PIV slot, along with how the PKCS#11 module publishes it.
///
/// Ed25519 and X25519 keys are not offered yet.
private struct SlotKey {
    enum Algorithm {
        case rsa(RSA.KeySize)
        case ec(EC.Curve)

        /// The key's type as the user is told it, "ECDSA P-256".
        var name: String {
            switch self {
            case .rsa(let size): "RSA \(size.byteCount * 8)"
            case .ec(let curve): "ECDSA P-\(curve.keySizeInBytes * 8)"
            }
        }
    }

    /// When the slot waits for a touch before it signs.
    enum TouchUse {
        case never
        case always
        /// Not within 15 seconds of the last touch.
        case cached
    }

    /// When the slot needs the PIN, which YubiKey Bio's fingerprint policies also accept.
    enum PINUse {
        case never
        case once
        case everyUse
    }

    let slot: PIV.Slot
    let algorithm: Algorithm
    let pinUse: PINUse
    let touch: TouchUse
    let sshKey: SSHKey

    init?(slot: PIV.Slot, metadata: PIV.SlotMetadata, serial: UInt) {
        let encoded: Data
        let publicKey: SSHKey.PublicKey
        switch metadata.publicKey {
        case .ec(let key):
            algorithm = .ec(key.curve)
            encoded = key.x963
            publicKey = .ec(point: key.x963)
        case .rsa(let key):
            algorithm = .rsa(key.size)
            encoded = key.pkcs1
            publicKey = .rsa(modulus: Data(key.n.drop { $0 == 0 }), exponent: Data(key.e.drop { $0 == 0 }))
        case .ed25519, .x25519:
            return nil
        }

        self.slot = slot
        pinUse =
            switch metadata.pinPolicy {
            case .never: .never
            case .once, .matchOnce: .once
            case .always, .matchAlways: .everyUse
            // The PIV defaults: none for card authentication, every use for digital signature.
            case .defaultPolicy: slot == .cardAuth ? .never : slot == .signature ? .everyUse : .once
            }
        touch =
            switch metadata.touchPolicy {
            case .always: .always
            case .cached: .cached
            // The PIV default is no touch.
            case .never, .defaultPolicy: .never
            }
        sshKey = SSHKey(
            // The same identifier Security framework derives for `kSecAttrApplicationLabel`.
            id: Data(Insecure.SHA1.hash(data: encoded)),
            label: "\(slot.commentName) (YubiKey \(serial))",
            publicKey: publicKey
        )
    }

    /// The same key under another SSH comment.
    func commented(_ comment: String) -> SlotKey {
        SlotKey(slot: slot, algorithm: algorithm, pinUse: pinUse, touch: touch,
                sshKey: SSHKey(id: sshKey.id, label: comment, publicKey: sshKey.publicKey))
    }

    private init(slot: PIV.Slot, algorithm: Algorithm, pinUse: PINUse, touch: TouchUse, sshKey: SSHKey) {
        self.slot = slot
        self.algorithm = algorithm
        self.pinUse = pinUse
        self.touch = touch
        self.sshKey = sshKey
    }

    func sign(_ data: Data, with piv: PIVSession) async throws -> Data {
        switch algorithm {
        case .ec(let curve):
            // `prehashed` passes the digest through whatever hash produced it, truncated or padded
            // to the curve's size as ECDSA requires.
            let der = try await piv.sign(data, in: slot, keyType: .ec(curve), using: .prehashed(.sha256))
            guard let raw = SignatureEncoding.rawECDSA(fromDER: der, coordinateLength: curve.keySizeInBytes) else {
                throw DaemonError.other("The YubiKey returned a malformed signature.")
            }
            return raw
        case .rsa(let size):
            guard let padded = SignatureEncoding.pkcs1v15Padded(digestInfo: data, length: size.byteCount) else {
                throw DaemonError.other("The data is too long to sign with this key.")
            }
            return try await piv.sign(padded, in: slot, keyType: .rsa(size), using: .raw)
        }
    }

}

/// A key as a certificate authority is shown it.
public struct AttestedKey: Equatable, Sendable {
    /// The key as a `.pub` file: one `authorized_keys` line.
    public let publicKey: String
    /// The slot's attestation certificate, then the certificate that signed it, as PEM.
    public let attestation: String
}

extension PIV.Slot {
    /// The slot's name in the PIV standard, or its number for a retired slot.
    var pivName: String {
        PIVSlots.name(rawValue)
    }
}

extension SlotSummary {
    init(_ attestation: SlotAttestation) {
        self.init(
            slot: attestation.slot.rawValue,
            name: attestation.slot.pivName,
            pinPolicy: PINPolicy(attestation.pinPolicy),
            touchPolicy: TouchPolicy(attestation.touchPolicy),
            isAttested: attestation.isAttested,
            isOffered: attestation.isOffered,
            algorithm: attestation.publicKey?.algorithmName,
            publicKey: attestation.publicKey?.sshPublicKey
        )
    }
}

extension SlotSummary.PINPolicy {
    init(_ policy: PIV.PinPolicy) {
        self =
            switch policy {
            case .defaultPolicy: .defaultPolicy
            case .never: .never
            case .once: .once
            case .always: .always
            case .matchOnce: .matchOnce
            case .matchAlways: .matchAlways
            }
    }
}

extension SlotSummary.TouchPolicy {
    init(_ policy: PIV.TouchPolicy) {
        self =
            switch policy {
            case .defaultPolicy: .defaultPolicy
            case .never: .never
            case .always: .always
            case .cached: .cached
            }
    }
}

extension DaemonError {
    /// Describes an error from this package for the app, which cannot see these types.
    public init(_ error: Error) {
        switch error {
        case let error as DaemonError: self = error
        case KeyAttestationError.serialMismatch(let piv, let management):
            self = .serialMismatch(piv: piv, management: management)
        case KeyAttestationError.attestedSerialMismatch(let slot, let attested, let reported):
            self = .attestedSerialMismatch(slot: slot, attested: attested, reported: reported)
        case KeyAttestationError.policyMismatch(let slot): self = .policyMismatch(slot: slot)
        case KeyAttestationError.publicKeyMismatch(let slot): self = .publicKeyMismatch(slot: slot)
        case KeyAttestationError.untrustedChain(let slot): self = .untrustedChain(slot: slot)
        case KeyAttestationError.malformedCertificate(let slot): self = .malformedCertificate(slot: slot)
        case KeyAttestationError.noAttestableKeys: self = .noAttestableKeys
        case PINPairingError.wrongPIN(let retries): self = .wrongPIN(retriesRemaining: retries)
        case PINPairingError.pinLocked, StoredPINError.pinLocked: self = .pinLocked
        case PINPairingError.serialUnavailable: self = .serialUnavailable
        case StoredPINError.rejected(let retries): self = .storedPINRejected(retriesRemaining: retries)
        case StoredPINError.tooFewRetries: self = .tooFewRetries
        case PINVaultError.notPaired: self = .notPaired
        case PINVaultError.canceledByUser: self = .canceledByUser
        case PINVaultError.biometryUnavailable: self = .biometryUnavailable
        case PINVaultError.authenticationFailed: self = .authenticationFailed
        case PINVaultError.keychain(let status): self = .keychain(status: status)
        case SecureChannelError.securityDomainClaimed: self = .securityDomainClaimed
        case SecureChannelError.keySetMissing: self = .channelKeySetMissing
        case SecureChannelError.keySetRejected: self = .channelKeySetRejected
        case SecureChannelError.securityDomainKeyChanged: self = .securityDomainKeyChanged
        case SecureChannelError.keychain(let status): self = .keychain(status: status)
        case SecureChannelError.randomUnavailable: self = .other("No random numbers were available for the secure channel keys.")
        case PIVSetupError.slotOccupied(let slot): self = .slotOccupied(slot: slot)
        case PIVSetupError.wrongPUK(let retries): self = .wrongPUK(retriesRemaining: retries)
        case PIVSetupError.pukLocked: self = .pukLocked
        case PIVSetupError.tooFewPUKRetries: self = .tooFewPUKRetries
        case PIVSetupError.managementKeyRequired: self = .managementKeyRequired
        case PIVSetupError.managementKeyRejected: self = .managementKeyRejected
        case PIVSetupError.malformed(let what): self = .other("The YubiKey answered with something unexpected: \(what).")
        case PIVSetupError.keychain(let status): self = .keychain(status: status)
        case KeyManagementError.slotEmpty(let slot): self = .slotEmpty(slot: slot)
        case KeyManagementError.lastGeneratedKey(let slot): self = .lastGeneratedKey(slot: slot)
        case KeyManagementError.notAttestable(let slot): self = .notAttestable(slot: slot)
        case KeyManagementError.notAKeySlot(let slot):
            self = .other("Slot \(PIVSlots.number(slot)) can't hold a key.")
        case KeyManagementError.unsupportedByFirmware: self = .unsupportedByFirmware
        // What firmware before 5.3 answers with: its PIV applet gives no slot metadata, and before
        // 5.0 no serial number, and nothing reaches this far without them.
        case PIVSessionError.featureNotSupported:
            self = .other("This YubiKey's firmware is too old for Cayk, which needs firmware 5.3 or later.")
        default: self = .other(error.localizedDescription)
        }
    }
}
