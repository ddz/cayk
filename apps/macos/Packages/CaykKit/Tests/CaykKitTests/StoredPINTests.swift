@preconcurrency import CryptoTokenKit
import CommonCrypto
import CryptoKit
import Foundation
import Security
import Testing
import YubiKit

@testable import CaykKit

/// In-memory vault that records what the logic under test did to it.
final class FakeVault: PINVault, @unchecked Sendable {
    private let lock = NSLock()
    private var pins: [UInt: String]
    private(set) var reads = 0
    var readError: Error?
    /// Thrown by every save while set.
    var saveError: Error?
    var isAvailable = true

    init(pins: [UInt: String] = [:]) {
        self.pins = pins
    }

    func save(pin: String, serial: UInt) throws {
        if let saveError { throw saveError }
        lock.withLock { pins[serial] = pin }
    }

    func isPaired(serial: UInt) -> Bool {
        lock.withLock { pins[serial] != nil }
    }

    func pin(serial: UInt, reason: String) throws -> String {
        try lock.withLock {
            reads += 1
            if let readError { throw readError }
            guard let pin = pins[serial] else { throw PINVaultError.notPaired }
            return pin
        }
    }

    func unpair(serial: UInt) throws {
        lock.withLock { pins[serial] = nil }
    }
}

/// Answers enough of the PIV protocol to drive SELECT, version, serial, VERIFY, slot metadata,
/// signing with P-256 keys, and setting up: PIN, PUK and management key changes, management key
/// authentication with AES-192, key generation, data objects and reset.
///
/// Like a YubiKey, it remembers a verified PIN until an applet is selected, and enforces each slot's
/// PIN policy: once needs a verified PIN, always needs a VERIFY just before each use.
/// Stands in for the finger a slot with a touch policy waits for.
final class Finger: @unchecked Sendable {
    private let lock = NSLock()
    private var isDown = false
    private var waiting: [CheckedContinuation<Bool, Never>] = []

    /// Touches the YubiKey, once: whatever waits signs, and so does the next that would wait.
    func touch() {
        let waiting = lock.withLock {
            isDown = true
            defer { self.waiting = [] }
            return self.waiting
        }
        waiting.forEach { $0.resume(returning: true) }
    }

    /// The YubiKey gives up on whatever waits, as it does after about 15 seconds.
    func stayAway() {
        let waiting = lock.withLock {
            defer { self.waiting = [] }
            return self.waiting
        }
        waiting.forEach { $0.resume(returning: false) }
    }

    /// False when the YubiKey gave up waiting.
    func wait() async -> Bool {
        await withCheckedContinuation { continuation in
            let isDown = lock.withLock {
                if !self.isDown { waiting.append(continuation) }
                return self.isDown
            }
            if isDown { continuation.resume(returning: true) }
        }
    }
}

actor FakeCard {
    static let touchPolicyNever: UInt8 = 1
    static let touchPolicyAlways: UInt8 = 2
    static let touchPolicyCached: UInt8 = 3
    static let pinPolicyNever: UInt8 = 1
    static let pinPolicyOnce: UInt8 = 2
    static let pinPolicyAlways: UInt8 = 3
    static let factoryPIN = "123456"
    static let factoryPUK = "12345678"
    static let factoryManagementKey = Data([1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8])
    static let managementAID = Data([0xA0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17])
    static let printedInformation = Data([0x5F, 0xC1, 0x09])

    let serial: UInt32
    private(set) var pin: String
    private(set) var puk = FakeCard.factoryPUK
    var retries: Int
    private(set) var pukRetries = 3
    let reportsMetadata: Bool
    private(set) var verifyAttempts = 0
    private(set) var metadataRequests = 0
    private(set) var signatures = 0
    private(set) var isVerified = false
    private(set) var managementKey = FakeCard.factoryManagementKey
    private(set) var objects: [Data: Data] = [:]
    private var isVerifiedForNextUse = false
    private var isManagementAuthenticated = false
    private var pendingWitness: Data?
    private var keys: [UInt8: (key: SecKey, pinPolicy: UInt8)] = [:]
    private var touchPolicies: [UInt8: UInt8] = [:]
    /// The slots whose key was imported, which the card will not attest.
    private var imported: Set<UInt8> = []
    /// Keys the card was asked to attest.
    private(set) var attestations = 0
    private var holdsCachedSignatures = false
    /// What a slot whose touch policy is always waits for before it signs.
    nonisolated let finger = Finger()
    /// The Security Domain's SCP03 key sets by key version. See `FakeSecurityDomain.swift`.
    var keySets: [UInt8: ChannelKeySet] = [FakeCard.factoryKeyVersion: FakeCard.factoryChannelKeys]
    var handshake: FakeHandshake?
    /// The Security Domain's SCP11b key, which firmware before 5.7.2 does not have.
    var scp11Key: P256.KeyAgreement.PrivateKey?
    /// Handshakes begun since the last one that finished. Enough of them block the key set, which
    /// is how the Security Domain is reset.
    var unfinishedHandshakes = 0
    var channel: FakeChannel?
    var inSecureDispatch = false
    /// Commands that arrived wrapped in a channel.
    var secureCommands = 0
    /// VERIFY commands that arrived in the clear, as a paired YubiKey's do.
    private(set) var clearVerifies = 0
    private(set) var selectedSecurityDomain = false

    init(serial: UInt32, correctPIN: String, retries: Int = 3, reportsMetadata: Bool = true) {
        self.reportsMetadata = reportsMetadata
        self.serial = serial
        self.pin = correctPIN
        self.retries = retries
    }

    var managementKeyIsDefault: Bool { managementKey == Self.factoryManagementKey }

    func hasKey(in slot: UInt8) -> Bool { keys[slot] != nil }

    func pinPolicy(in slot: UInt8) -> UInt8? { keys[slot]?.pinPolicy }

    func touchPolicy(in slot: UInt8) -> UInt8? { keys[slot] == nil ? nil : touchPolicies[slot] ?? Self.touchPolicyNever }

    /// The public key in `slot` in X9.63 form, or nil when the slot is empty.
    func publicKey(in slot: UInt8) -> Data? {
        keys[slot].map { SecKeyCopyExternalRepresentation(SecKeyCopyPublicKey($0.key)!, nil)! as Data }
    }

    /// PUK attempts spent elsewhere.
    func setPUKRetries(_ retries: Int) {
        pukRetries = retries
    }

    /// A management key set some other way, with nothing stored about it.
    func setManagementKey(_ key: Data) {
        managementKey = key
    }

    /// Generates a P-256 key in `slot`, returning its public key in X9.63 form.
    /// Whether `apdu` asks a slot to sign that holds the signature until it is touched. Commands
    /// inside a secure channel are not looked into.
    func waitsForTouch(_ apdu: Data) -> Bool {
        let bytes = [UInt8](apdu.prefix(4))
        guard bytes.count == 4, bytes[1] == 0x87 else { return false }
        return touchPolicies[bytes[3]] == Self.touchPolicyAlways
            || (holdsCachedSignatures && touchPolicies[bytes[3]] == Self.touchPolicyCached)
    }

    /// Makes a slot whose touch policy is cached wait for a touch too, as it does when none was
    /// given in the last 15 seconds.
    func holdSignatures() {
        holdsCachedSignatures = true
    }

    func generateKey(in slot: UInt8, pinPolicy: UInt8, touchPolicy: UInt8) -> Data {
        touchPolicies[slot] = touchPolicy
        return generateKey(in: slot, pinPolicy: pinPolicy)
    }

    /// Puts a key in `slot` that the card reports as imported.
    func importKey(in slot: UInt8, pinPolicy: UInt8) -> Data {
        let point = generateKey(in: slot, pinPolicy: pinPolicy)
        imported.insert(slot)
        return point
    }

    /// Stores a data object, as the factory stores the certificate that signs attestations.
    func setObject(_ data: Data, id: Data) {
        objects[id] = data
    }

    func generateKey(in slot: UInt8, pinPolicy: UInt8) -> Data {
        imported.remove(slot)
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256]
        let key = SecKeyCreateRandomKey(attributes as CFDictionary, nil)!
        keys[slot] = (key, pinPolicy)
        return SecKeyCopyExternalRepresentation(SecKeyCopyPublicKey(key)!, nil)! as Data
    }

    func respond(to apdu: Data) -> Data {
        let bytes = [UInt8](apdu)
        if bytes[0] & 0x04 != 0 { return respondSecure(to: apdu) }
        // A command in the clear ends any channel, as on a YubiKey.
        channel = nil
        if bytes[1] == 0x50, bytes[0] == 0x80 {  // INITIALIZE UPDATE
            return initializeUpdate(kvn: bytes[2], hostChallenge: Self.command(of: apdu))
        }
        if bytes[1] == 0x88, bytes[0] == 0x80 {  // INTERNAL AUTHENTICATE, the SCP11b handshake
            return internalAuthenticate(kvn: bytes[2], kid: bytes[3], command: Self.command(of: apdu))
        }
        return dispatch(apdu)
    }

    static func command(of apdu: Data) -> Data {
        let bytes = [UInt8](apdu)
        return bytes.count > 5 ? Data(bytes[5..<min(bytes.count, 5 + Int(bytes[4]))]) : Data()
    }

    /// Answers a command in the clear, or one unwrapped from a channel.
    func dispatch(_ apdu: Data) -> Data {
        let bytes = [UInt8](apdu)
        let command = Self.command(of: apdu)
        switch bytes[1] {
        case 0xA4:  // SELECT, which makes the applet forget a verified PIN and the management key
            isVerified = false
            isVerifiedForNextUse = false
            isManagementAuthenticated = false
            handshake = nil
            channel = nil
            selectedSecurityDomain = command == Self.securityDomainAID
            // The Management applet answers with its firmware version, which YubiKit parses.
            let version = command == Self.managementAID ? Data("5.7.2".utf8) : Data()
            return version + Data([0x90, 0x00])
        case 0xCA where selectedSecurityDomain:  // GET DATA on the Security Domain
            return securityDomainData(tag: UInt16(bytes[2]) << 8 | UInt16(bytes[3]))
        case 0xD8 where selectedSecurityDomain:  // PUT KEY
            return putKey(replacing: bytes[2], kid: bytes[3], command: command)
        case 0xE4 where selectedSecurityDomain:  // DELETE KEY
            return deleteKey(deleteLast: bytes[3] == 1, command: command)
        case 0xFD:  // GET VERSION
            return Data([5, 7, 2, 0x90, 0x00])
        case 0xF8:  // GET SERIAL
            return withUnsafeBytes(of: serial.bigEndian) { Data($0) } + Data([0x90, 0x00])
        case 0xF7 where bytes[3] == 0x80:  // GET METADATA for the PIN
            guard reportsMetadata else { return Data([0x6D, 0x00]) }
            return Data([0x05, 0x01, pin == Self.factoryPIN ? 1 : 0, 0x06, 0x02, 0x03, UInt8(retries), 0x90, 0x00])
        case 0xF7 where bytes[3] == 0x81:  // GET METADATA for the PUK
            guard reportsMetadata else { return Data([0x6D, 0x00]) }
            return Data([0x05, 0x01, puk == Self.factoryPUK ? 1 : 0, 0x06, 0x02, 0x03, UInt8(pukRetries), 0x90, 0x00])
        case 0xF7 where bytes[3] == 0x9B:  // GET METADATA for the management key: AES-192, no touch
            guard reportsMetadata else { return Data([0x6D, 0x00]) }
            return Data([0x01, 0x01, 0x0A, 0x02, 0x02, 0x00, 0x01, 0x05, 0x01, managementKeyIsDefault ? 1 : 0, 0x90, 0x00])
        case 0xF7:  // GET METADATA for a slot
            metadataRequests += 1
            guard let (key, pinPolicy) = keys[bytes[3]] else { return Data([0x6A, 0x82]) }
            let point = SecKeyCopyExternalRepresentation(SecKeyCopyPublicKey(key)!, nil)! as Data
            return TKBERTLVRecord(tag: 0x01, value: Data([0x11])).data
                + TKBERTLVRecord(tag: 0x02, value: Data([pinPolicy, touchPolicies[bytes[3]] ?? Self.touchPolicyNever])).data
                + TKBERTLVRecord(tag: 0x03, value: Data([imported.contains(bytes[3]) ? 0x02 : 0x01])).data
                + TKBERTLVRecord(tag: 0x04, value: TKBERTLVRecord(tag: 0x86, value: point).data).data
                + Data([0x90, 0x00])
        case 0x87 where bytes[3] == 0x9B:  // GENERAL AUTHENTICATE with the management key
            return authenticateManagement(keyType: bytes[2], command: command)
        case 0x87:  // GENERAL AUTHENTICATE
            return authenticate(slot: bytes[3], command: command)
        case 0x20:  // VERIFY
            verifyAttempts += 1
            if !inSecureDispatch { clearVerifies += 1 }
            if Self.pin(command.prefix(8)) == pin {
                isVerified = true
                isVerifiedForNextUse = true
                return Data([0x90, 0x00])
            }
            retries = max(retries - 1, 0)
            return Self.wrong(retries)
        case 0x24 where bytes[3] == 0x80:  // CHANGE REFERENCE DATA for the PIN
            guard Self.pin(command.prefix(8)) == pin else {
                retries = max(retries - 1, 0)
                return Self.wrong(retries)
            }
            pin = Self.pin(command.dropFirst(8).prefix(8))
            return Data([0x90, 0x00])
        case 0x24 where bytes[3] == 0x81:  // CHANGE REFERENCE DATA for the PUK
            guard Self.pin(command.prefix(8)) == puk else {
                pukRetries = max(pukRetries - 1, 0)
                return Self.wrong(pukRetries)
            }
            puk = Self.pin(command.dropFirst(8).prefix(8))
            return Data([0x90, 0x00])
        case 0x2C:  // RESET RETRY COUNTER: the PUK sets a new PIN
            guard Self.pin(command.prefix(8)) == puk else {
                pukRetries = max(pukRetries - 1, 0)
                return Self.wrong(pukRetries)
            }
            pin = Self.pin(command.dropFirst(8).prefix(8))
            retries = 3
            return Data([0x90, 0x00])
        case 0xFB:  // RESET, only once the PIN and PUK are both blocked
            guard retries == 0, pukRetries == 0 else { return Data([0x69, 0x85]) }
            pin = Self.factoryPIN
            puk = Self.factoryPUK
            retries = 3
            pukRetries = 3
            managementKey = Self.factoryManagementKey
            keys = [:]
            touchPolicies = [:]
            imported = []
            objects = [:]
            isVerified = false
            isVerifiedForNextUse = false
            isManagementAuthenticated = false
            return Data([0x90, 0x00])
        case 0x47:  // GENERATE ASYMMETRIC KEY PAIR
            guard isManagementAuthenticated else { return Data([0x69, 0x82]) }
            guard let template = TKBERTLVRecord(from: command), template.tag == 0xAC,
                let records = TKBERTLVRecord.sequenceOfRecords(from: template.value),
                records.first(where: { $0.tag == 0x80 })?.value == Data([0x11])
            else { return Data([0x6A, 0x80]) }
            let pinPolicy = records.first(where: { $0.tag == 0xAA })?.value.first ?? Self.pinPolicyOnce
            let touchPolicy = records.first(where: { $0.tag == 0xAB })?.value.first ?? Self.touchPolicyNever
            let point = generateKey(in: bytes[3], pinPolicy: pinPolicy, touchPolicy: touchPolicy)
            return TKBERTLVRecord(tag: 0x7F49, value: TKBERTLVRecord(tag: 0x86, value: point).data).data + Data([0x90, 0x00])
        case 0xF6:  // MOVE KEY, which deletes the key when the destination is FF
            guard isManagementAuthenticated else { return Data([0x69, 0x82]) }
            guard bytes[2] == 0xFF else { return Data([0x6A, 0x80]) }
            guard keys[bytes[3]] != nil else { return Data([0x6A, 0x82]) }
            keys[bytes[3]] = nil
            touchPolicies[bytes[3]] = nil
            imported.remove(bytes[3])
            return Data([0x90, 0x00])
        case 0xF9:  // ATTEST, which only a key generated on the card gets
            guard keys[bytes[2]] != nil, !imported.contains(bytes[2]) else { return Data([0x6A, 0x80]) }
            attestations += 1
            return Self.attestation(of: bytes[2]) + Data([0x90, 0x00])
        case 0xFF:  // SET MANAGEMENT KEY
            guard isManagementAuthenticated else { return Data([0x69, 0x82]) }
            guard command.first == 0x0A, let record = TKBERTLVRecord(from: command.dropFirst()),
                record.tag == 0x9B, record.value.count == 24
            else { return Data([0x6A, 0x80]) }
            managementKey = record.value
            return Data([0x90, 0x00])
        case 0xDB:  // PUT DATA
            guard isManagementAuthenticated else { return Data([0x69, 0x82]) }
            guard let records = TKBERTLVRecord.sequenceOfRecords(from: command),
                let id = records.first(where: { $0.tag == 0x5C })?.value,
                let data = records.first(where: { $0.tag == 0x53 })?.value
            else { return Data([0x6A, 0x80]) }
            objects[id] = data.isEmpty ? nil : data
            return Data([0x90, 0x00])
        case 0xCB:  // GET DATA; printed information needs the PIN
            guard let record = TKBERTLVRecord(from: command), record.tag == 0x5C else { return Data([0x6A, 0x80]) }
            if record.value == Self.printedInformation, !isVerified { return Data([0x69, 0x82]) }
            guard let data = objects[record.value] else { return Data([0x6A, 0x82]) }
            return TKBERTLVRecord(tag: 0x53, value: data).data + Data([0x90, 0x00])
        default:
            return Data([0x6D, 0x00])
        }
    }

    /// What the card answers an attestation with: not a certificate, but told apart by slot.
    static func attestation(of slot: UInt8) -> Data {
        Data("attestation of slot \(String(slot, radix: 16))".utf8)
    }

    static let attestationObject = Data([0x5F, 0xFF, 0x01])
    static let attestationIntermediate = Data("the certificate that signs attestations".utf8)

    /// Stores the certificate that signs attestations, as every YubiKey leaves the factory with.
    func installAttestationIntermediate() {
        objects[Self.attestationObject] =
            TKBERTLVRecord(tag: 0x70, value: Self.attestationIntermediate).data
            + TKBERTLVRecord(tag: 0x71, value: Data([0x00])).data
    }

    private static func pin(_ padded: Data) -> String {
        String(decoding: padded.prefix { $0 != 0xFF }, as: UTF8.self)
    }

    private static func wrong(_ retries: Int) -> Data {
        retries == 0 ? Data([0x69, 0x83]) : Data([0x63, 0xC0 | UInt8(retries)])
    }

    private func authenticate(slot: UInt8, command: Data) -> Data {
        guard let (key, pinPolicy) = keys[slot] else { return Data([0x6A, 0x82]) }
        let allowed =
            switch pinPolicy {
            case Self.pinPolicyNever: true
            case Self.pinPolicyAlways: isVerifiedForNextUse
            default: isVerified
            }
        isVerifiedForNextUse = false
        guard allowed else { return Data([0x69, 0x82]) }

        guard let template = TKBERTLVRecord(from: command),
            let challenge = TKBERTLVRecord.sequenceOfRecords(from: template.value)?.first(where: { $0.tag == 0x81 }),
            let der = SecKeyCreateSignature(key, .ecdsaSignatureDigestX962, challenge.value as CFData, nil) as Data?
        else { return Data([0x6A, 0x80]) }
        signatures += 1
        return TKBERTLVRecord(tag: 0x7C, value: TKBERTLVRecord(tag: 0x82, value: der).data).data + Data([0x90, 0x00])
    }

    /// Mutual authentication: the card encrypts a witness, the host returns it decrypted with a
    /// challenge, and the card answers with the challenge encrypted.
    private func authenticateManagement(keyType: UInt8, command: Data) -> Data {
        guard keyType == 0x0A, let template = TKBERTLVRecord(from: command), template.tag == 0x7C,
            let records = TKBERTLVRecord.sequenceOfRecords(from: template.value),
            let witness = records.first(where: { $0.tag == 0x80 })
        else { return Data([0x6A, 0x80]) }
        if witness.value.isEmpty {
            var bytes = [UInt8](repeating: 0, count: 16)
            _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
            pendingWitness = Data(bytes)
            let encrypted = TKBERTLVRecord(tag: 0x80, value: Self.aesECB(Data(bytes), key: managementKey))
            return TKBERTLVRecord(tag: 0x7C, value: encrypted.data).data + Data([0x90, 0x00])
        }
        guard witness.value == pendingWitness, let challenge = records.first(where: { $0.tag == 0x81 }) else {
            pendingWitness = nil
            return Data([0x69, 0x82])
        }
        pendingWitness = nil
        isManagementAuthenticated = true
        let response = TKBERTLVRecord(tag: 0x82, value: Self.aesECB(challenge.value, key: managementKey))
        return TKBERTLVRecord(tag: 0x7C, value: response.data).data + Data([0x90, 0x00])
    }

    static func aesECB(_ block: Data, key: Data) -> Data {
        var out = [UInt8](repeating: 0, count: block.count + kCCBlockSizeAES128)
        var moved = 0
        let status = key.withUnsafeBytes { key in
            block.withUnsafeBytes { input in
                CCCrypt(
                    CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode),
                    key.baseAddress, key.count, nil,
                    input.baseAddress, input.count, &out, out.count, &moved
                )
            }
        }
        precondition(status == kCCSuccess)
        return Data(out.prefix(moved))
    }
}

extension FakeCard: Hashable {
    nonisolated static func == (lhs: FakeCard, rhs: FakeCard) -> Bool { lhs === rhs }
    nonisolated func hash(into hasher: inout Hasher) { hasher.combine(ObjectIdentifier(self)) }
}

struct FakeConnection: SmartCardConnection {
    let card: FakeCard

    init(card: FakeCard) {
        self.card = card
    }

    init() async throws(SmartCardConnectionError) {
        throw .unsupported
    }

    static func makeConnection() async throws(SmartCardConnectionError) -> FakeConnection {
        throw .unsupported
    }

    func close(error: Error?) async {}

    func waitUntilClosed() async -> Error? { nil }

    func send(data: Data) async throws(SmartCardConnectionError) -> Data {
        if await card.waitsForTouch(data), await !card.finger.wait() {
            return Data([0x69, 0x82])
        }
        return await card.respond(to: data)
    }
}

let serial: UInt = 12_345_678

/// Counts how often something was attested.
final class AttestationLog: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0

    var attestations: Int { lock.withLock { count } }

    func record() {
        lock.withLock { count += 1 }
    }
}

/// Reports the card's own serial number, or `reportedSerial` to stand in for a lying device.
struct FakeAttestor: KeyAttestor {
    static let name = "YubiKey 5C Nano"
    var error: KeyAttestationError?
    var reportedSerial: UInt?
    var log = AttestationLog()
    /// Whether the report lists the card's keys, from their metadata, as the real attestor's does.
    var readsSlots = false

    func attest(connection: SmartCardConnection, scpKeyParams: SCPKeyParams?) async throws -> AttestationReport {
        log.record()
        if let error { throw error }
        if let reportedSerial { return AttestationReport(serial: reportedSerial, name: Self.name, slots: []) }
        let piv = try await PIVSession.makeSession(connection: connection, scpKeyParams: scpKeyParams)
        var slots: [SlotAttestation] = []
        for slot in PIV.Slot.keySlots where readsSlots {
            guard let metadata = try? await piv.getMetadata(in: slot) else { continue }
            slots.append(
                SlotAttestation(
                    slot: slot,
                    pinPolicy: metadata.pinPolicy,
                    touchPolicy: metadata.touchPolicy,
                    isAttested: metadata.generated,
                    publicKey: metadata.publicKey
                )
            )
        }
        return AttestationReport(serial: try await piv.getSerialNumber(), name: Self.name, slots: slots)
    }
}

@Suite struct StoredPINUnlockTests {
    private func session(_ card: FakeCard) async throws -> PIVSession {
        try await PIVSession.makeSession(connection: FakeConnection(card: card))
    }

    @Test func correctPINUnlocksAndKeepsPairing() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let vault = FakeVault(pins: [serial: "123456"])

        try await StoredPINUnlock(vault: vault).unlock(session(card), reason: "test")

        #expect(vault.isPaired(serial: serial))
        #expect(await card.verifyAttempts == 1)
    }

    @Test func rejectedPINDeletesPairingSoRetriesAreNotBurned() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let vault = FakeVault(pins: [serial: "999999"])
        let unlock = StoredPINUnlock(vault: vault)

        await #expect(throws: StoredPINError.rejected(retriesRemaining: 2)) {
            try await unlock.unlock(session(card), reason: "test")
        }
        #expect(!vault.isPaired(serial: serial))

        await #expect(throws: PINVaultError.notPaired) {
            try await unlock.unlock(session(card), reason: "test")
        }
        #expect(await card.verifyAttempts == 1)
    }

    @Test func lockedCardDeletesPairing() async throws {
        // Without metadata, as on firmware before 5.3, the last retry cannot be seen beforehand.
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456", retries: 1, reportsMetadata: false)
        let vault = FakeVault(pins: [serial: "999999"])

        await #expect(throws: StoredPINError.pinLocked) {
            try await StoredPINUnlock(vault: vault).unlock(session(card), reason: "test")
        }
        #expect(!vault.isPaired(serial: serial))
    }

    @Test func lastRetryIsNeverSpentOnAStoredPIN() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456", retries: 1, reportsMetadata: true)
        let vault = FakeVault(pins: [serial: "123456"])

        await #expect(throws: StoredPINError.tooFewRetries) {
            try await StoredPINUnlock(vault: vault).unlock(session(card), reason: "test")
        }
        #expect(await card.verifyAttempts == 0)
        #expect(vault.reads == 0)
        #expect(vault.isPaired(serial: serial))
    }

    @Test func twoRetriesStillAllowAStoredPIN() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456", retries: 2, reportsMetadata: true)
        let vault = FakeVault(pins: [serial: "123456"])

        try await StoredPINUnlock(vault: vault).unlock(session(card), reason: "test")
        #expect(await card.verifyAttempts == 1)
    }

    @Test func canceledTouchIDNeverReachesTheCard() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let vault = FakeVault(pins: [serial: "123456"])
        vault.readError = PINVaultError.canceledByUser

        await #expect(throws: PINVaultError.canceledByUser) {
            try await StoredPINUnlock(vault: vault).unlock(session(card), reason: "test")
        }
        #expect(await card.verifyAttempts == 0)
        #expect(vault.isPaired(serial: serial))
    }

    @Test func differentCardDoesNotReceiveAnotherCardsPIN() async throws {
        let card = FakeCard(serial: 999, correctPIN: "123456")
        let vault = FakeVault(pins: [serial: "123456"])

        await #expect(throws: PINVaultError.notPaired) {
            try await StoredPINUnlock(vault: vault).unlock(session(card), reason: "test")
        }
        #expect(await card.verifyAttempts == 0)
    }
}

@Suite struct PINPairingTests {
    @Test func storesVerifiedPIN() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let vault = FakeVault()

        let report = try await PINPairing(vault: vault, attestor: FakeAttestor(), securityDomainKeys: FakeSecurityDomainKeyReader()).pair(
            connection: FakeConnection(card: card),
            serial: serial,
            pin: "123456",
            reason: "test"
        )

        #expect(report.report.serial == serial)
        #expect(vault.isPaired(serial: serial))
        #expect(vault.reads == 1)
    }

    @Test func wrongPINIsNotStored() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let vault = FakeVault()

        await #expect(throws: PINPairingError.wrongPIN(retriesRemaining: 2)) {
            try await PINPairing(vault: vault, attestor: FakeAttestor(), securityDomainKeys: FakeSecurityDomainKeyReader()).pair(
                connection: FakeConnection(card: card),
                serial: serial,
                pin: "000000",
                reason: "test"
            )
        }
        #expect(!vault.isPaired(serial: serial))
    }

    @Test func failedTouchIDRollsBackPairing() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let vault = FakeVault()
        vault.readError = PINVaultError.canceledByUser

        await #expect(throws: PINVaultError.canceledByUser) {
            try await PINPairing(vault: vault, attestor: FakeAttestor(), securityDomainKeys: FakeSecurityDomainKeyReader()).pair(
                connection: FakeConnection(card: card),
                serial: serial,
                pin: "123456",
                reason: "test"
            )
        }
        #expect(!vault.isPaired(serial: serial))
    }

    @Test func failedAttestationSpendsNoRetryAndStoresNothing() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let vault = FakeVault()
        let attestor = FakeAttestor(error: .untrustedChain(slot: 0x9a))

        await #expect(throws: KeyAttestationError.untrustedChain(slot: 0x9a)) {
            try await PINPairing(vault: vault, attestor: attestor, securityDomainKeys: FakeSecurityDomainKeyReader()).pair(
                connection: FakeConnection(card: card),
                serial: serial,
                pin: "123456",
                reason: "test"
            )
        }
        #expect(await card.verifyAttempts == 0)
        #expect(!vault.isPaired(serial: serial))
    }

    @Test func attestationOfAnotherSerialSpendsNoRetry() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let vault = FakeVault()
        let attestor = FakeAttestor(reportedSerial: 999)

        await #expect(throws: KeyAttestationError.serialMismatch(piv: serial, management: 999)) {
            try await PINPairing(vault: vault, attestor: attestor, securityDomainKeys: FakeSecurityDomainKeyReader()).pair(
                connection: FakeConnection(card: card),
                serial: serial,
                pin: "123456",
                reason: "test"
            )
        }
        #expect(await card.verifyAttempts == 0)
        #expect(!vault.isPaired(serial: serial))
    }
    @Test func pairingWritesNothingToTheYubiKey() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        // A Security Domain and a management key that someone else set are left as they are.
        let theirs = try ChannelKeySet.random()
        await card.install(theirs)
        let custom = Data(repeating: 0x42, count: 24)
        await card.setManagementKey(custom)
        let vault = FakeVault()

        try await PINPairing(vault: vault, attestor: FakeAttestor(), securityDomainKeys: FakeSecurityDomainKeyReader()).pair(
            connection: FakeConnection(card: card),
            serial: serial,
            pin: "123456",
            reason: "test"
        )

        #expect(vault.isPaired(serial: serial))
        #expect(await card.keySets == [ChannelKeySet.kvn: theirs])
        #expect(await card.managementKey == custom)
        #expect(await card.objects.isEmpty)
        #expect(await card.secureCommands == 0)
        #expect(await card.verifyAttempts == 1)
        #expect(await card.clearVerifies == 1)
    }
}

@Suite struct ChannelProvisionerTests {
    @Test func aFactoryYubiKeyIsGivenAKeySet() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let store = FakeChannelKeyStore()

        _ = try await ChannelProvisioner(store: store).provision(connection: FakeConnection(card: card), serial: serial)

        let keys = try #require(try store.keys(serial: serial))
        #expect(await card.keySets == [ChannelKeySet.kvn: keys])
    }

    @Test func aStoredKeySetTheYubiKeyStillHasIsReused() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let keys = try ChannelKeySet.random()
        await card.install(keys)
        let store = FakeChannelKeyStore(sets: [serial: keys])

        _ = try await ChannelProvisioner(store: store).provision(connection: FakeConnection(card: card), serial: serial)

        #expect(try store.keys(serial: serial) == keys)
        #expect(await card.keySets == [ChannelKeySet.kvn: keys])
    }

    @Test func aStoredKeySetTheYubiKeyLostIsReplaced() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let old = try ChannelKeySet.random()
        let store = FakeChannelKeyStore(sets: [serial: old])

        _ = try await ChannelProvisioner(store: store).provision(connection: FakeConnection(card: card), serial: serial)

        let keys = try #require(try store.keys(serial: serial))
        #expect(keys != old)
        #expect(await card.keySets == [ChannelKeySet.kvn: keys])
    }

    @Test func aSecurityDomainUnderOtherKeysIsLeftAlone() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let theirs = try ChannelKeySet.random()
        await card.install(theirs)
        let store = FakeChannelKeyStore()

        await #expect(throws: SecureChannelError.securityDomainClaimed) {
            try await ChannelProvisioner(store: store).provision(connection: FakeConnection(card: card), serial: serial)
        }
        #expect(await card.keySets == [ChannelKeySet.kvn: theirs])
        #expect(try store.keys(serial: serial) == nil)
    }
}
