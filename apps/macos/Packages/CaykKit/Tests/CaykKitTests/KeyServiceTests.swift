import CaykXPC
import CryptoKit
import Foundation
import Security
import Testing
import YubiKit

@testable import CaykKit

/// The plugged-in YubiKeys, which a test can unplug.
private final class Cards: @unchecked Sendable {
    private let lock = NSLock()
    private var cards: [FakeCard]

    init(_ cards: [FakeCard]) {
        self.cards = cards
    }

    var all: [FakeCard] {
        get { lock.withLock { cards } }
        set { lock.withLock { cards = newValue } }
    }
}

private struct FakeConnector: YubiKeyConnector {
    let cards: Cards

    func devices() async throws -> [FakeCard] { cards.all }

    func connect(to card: FakeCard) async throws -> any SmartCardConnection {
        FakeConnection(card: card)
    }
}

private final class MemorySettingsStore: DisconnectSettingsStore, @unchecked Sendable {
    private let lock = NSLock()
    private var settings: DisconnectSettings

    init(_ settings: DisconnectSettings = .default) {
        self.settings = settings
    }

    var saved: DisconnectSettings { lock.withLock { settings } }

    func load() -> DisconnectSettings { saved }

    func save(_ settings: DisconnectSettings) {
        lock.withLock { self.settings = settings }
    }
}

private typealias Service = KeyService<FakeVault, FakeAttestor, FakeConnector>

private func makeService(
    cards: [FakeCard] = [],
    vault: FakeVault = FakeVault(),
    attestor: FakeAttestor = FakeAttestor(),
    channelKeys: FakeChannelKeyStore = FakeChannelKeyStore(),
    managementKeys: FakeManagementKeyStore = FakeManagementKeyStore(),
    puks: FakePUKStore = FakePUKStore(),
    relationships: FakeRelationshipStore = FakeRelationshipStore(),
    settings: DisconnectSettings = .default
) -> Service {
    KeyService(
        vault: vault,
        attestor: attestor,
        connector: FakeConnector(cards: Cards(cards)),
        channelKeys: channelKeys,
        managementKeys: managementKeys,
        puks: puks,
        securityDomainKeys: FakeSecurityDomainKeyReader(),
        relationships: relationships,
        settings: MemorySettingsStore(settings),
        minute: .milliseconds(20)
    )
}

/// Stores holding the pairing of `card`, as pairing leaves them. The card itself is untouched.
private func paired(_ card: FakeCard, pin: String) -> (vault: FakeVault, relationships: FakeRelationshipStore) {
    let record = RelationshipRecord(kind: .paired, name: FakeAttestor.name)
    return (FakeVault(pins: [UInt(card.serial): pin]), FakeRelationshipStore(records: [UInt(card.serial): record]))
}

@Suite struct KeyServiceTests {
    @Test func noYubiKeyMeansNoKeysAndNoStatus() async throws {
        let service = makeService()

        #expect(try await service.keys().isEmpty)
        #expect(try await service.status() == nil)
        await #expect(throws: DaemonError.keyNotFound) {
            try await service.sign(Data(count: 32), keyID: Data([1]))
        }
        await #expect(throws: DaemonError.noYubiKey) {
            try await service.pair(serial: serial, pin: "123456")
        }
    }

    @Test func pairingAnAbsentSerialSpendsNoRetry() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let vault = FakeVault()

        await #expect(throws: DaemonError.noYubiKey) {
            try await makeService(cards: [card], vault: vault).pair(serial: serial + 1, pin: "123456")
        }
        #expect(await card.verifyAttempts == 0)
        #expect(!vault.isPaired(serial: serial))
    }

    @Test func pairingPicksTheYubiKeyBySerial() async throws {
        let first = FakeCard(serial: UInt32(serial), correctPIN: "111111")
        let second = FakeCard(serial: UInt32(serial + 1), correctPIN: "222222")
        let vault = FakeVault()

        let status = try await makeService(cards: [first, second], vault: vault).pair(serial: serial + 1, pin: "222222")
        #expect(status.serial == serial + 1)
        #expect(vault.isPaired(serial: serial + 1))
        #expect(!vault.isPaired(serial: serial))
        #expect(await first.verifyAttempts == 0)
    }

    @Test func unpairedYubiKeyOffersNoKeys() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")

        #expect(try await makeService(cards: [card]).keys().isEmpty)
        #expect(await card.metadataRequests == 0)
    }

    @Test func pairedYubiKeyHasItsSlotsRead() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let (vault, relationships) = paired(card, pin: "123456")

        _ = try await makeService(cards: [card], vault: vault, relationships: relationships).keys()
        #expect(await card.metadataRequests == PIV.Slot.keySlots.count)
    }

    @Test func aStoredPINWithoutARecordIsNotAPairing() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let vault = FakeVault(pins: [serial: "123456"])
        let service = makeService(cards: [card], vault: vault)

        #expect(try await service.keys().isEmpty)
        #expect(try await service.status()?.isPaired == false)
        #expect(await card.metadataRequests == 0)
    }

    @Test func unknownKeyIsNotFoundWithoutTouchIDOrPIN() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let (vault, relationships) = paired(card, pin: "123456")

        await #expect(throws: DaemonError.keyNotFound) {
            try await makeService(cards: [card], vault: vault, relationships: relationships).sign(Data(count: 32), keyID: Data([1]))
        }
        #expect(vault.reads == 0)
        #expect(await card.verifyAttempts == 0)
    }

    @Test func statusReportsPairing() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let (vault, relationships) = paired(card, pin: "123456")

        let status = try #require(try await makeService(cards: [card], vault: vault, relationships: relationships).status())
        #expect(status == YubiKeyStatus(serial: serial, name: FakeAttestor.name, relationship: .paired, verification: .attested([])))
    }

    @Test func statusKeepsTheSerialWhenAttestationFails() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let service = makeService(cards: [card], attestor: FakeAttestor(error: .untrustedChain(slot: 0x9a)))

        let status = try #require(try await service.status())
        #expect(status.serial == serial)
        #expect(status.verification == .failed(.untrustedChain(slot: 0x9a)))
    }

    @Test func pairingAndUnpairingReportTheNewState() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let vault = FakeVault()
        let service = makeService(cards: [card], vault: vault)

        #expect(try await service.pair(serial: serial, pin: "123456").isPaired)
        #expect(vault.isPaired(serial: serial))
        #expect(try await service.status()?.isPaired == true)

        let status = try #require(try await service.unpair(serial: serial).first)
        #expect(!status.isPaired)
        #expect(!vault.isPaired(serial: serial))
    }

    @Test func pairingAndUnpairingChangeNothingOnTheYubiKey() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        // A Security Domain someone else holds does not stand in the way, and is left as it is.
        let theirs = try ChannelKeySet.random()
        await card.install(theirs)
        let service = makeService(cards: [card])

        #expect(try await service.pair(serial: serial, pin: "123456").isPaired)
        _ = try await service.unpair(serial: serial)

        #expect(await card.keySets == [ChannelKeySet.kvn: theirs])
        #expect(await card.managementKeyIsDefault)
        #expect(await card.objects.isEmpty)
        #expect(await card.secureCommands == 0)
    }

    @Test func aRecordThatCannotBeSavedLeavesNoPairing() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let vault = FakeVault()
        let relationships = FakeRelationshipStore()
        relationships.saveError = RelationshipStoreError.keychain(errSecInteractionNotAllowed)
        let service = makeService(cards: [card], vault: vault, relationships: relationships)

        await #expect(throws: RelationshipStoreError.keychain(errSecInteractionNotAllowed)) {
            try await service.pair(serial: serial, pin: "123456")
        }
        #expect(!vault.isPaired(serial: serial))
        #expect(try await service.status()?.isPaired == false)
    }

    @Test func statusesListEveryYubiKeyInOrder() async throws {
        let first = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let second = FakeCard(serial: UInt32(serial + 1), correctPIN: "654321")
        let (vault, relationships) = paired(second, pin: "654321")

        let statuses = try await makeService(cards: [first, second], vault: vault, relationships: relationships).statuses()
        #expect(statuses.map(\.serial) == [serial, serial + 1])
        #expect(statuses.map(\.isPaired) == [false, true])
    }

    @Test func aDisconnectedYubiKeyIsAttestedOnceUntilUnplugged() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let cards = Cards([card])
        let attestor = FakeAttestor()
        let vault = FakeVault()
        let service = KeyService(
            vault: vault,
            attestor: attestor,
            connector: FakeConnector(cards: cards),
            channelKeys: FakeChannelKeyStore(),
            managementKeys: FakeManagementKeyStore(),
            puks: FakePUKStore(),
            securityDomainKeys: FakeSecurityDomainKeyReader(),
            relationships: FakeRelationshipStore(),
            settings: MemorySettingsStore(),
            minute: .milliseconds(20)
        )

        for _ in 0..<3 {
            #expect(try await service.status()?.isPaired == false)
        }
        #expect(attestor.log.attestations == 1)

        // Pairing changes what the status says without attesting again afterwards.
        _ = try await service.pair(serial: serial, pin: "123456")
        #expect(try await service.status()?.isPaired == true)
        #expect(try await service.unpair(serial: serial).first?.isPaired == false)
        #expect(attestor.log.attestations == 2)

        cards.all = []
        #expect(try await service.status() == nil)
        cards.all = [card]
        #expect(try await service.status()?.serial == serial)
        #expect(attestor.log.attestations == 3)
    }

    @Test func aFailedAttestationIsReadAgain() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let attestor = FakeAttestor(error: .untrustedChain(slot: 0x9a))
        let service = makeService(cards: [card], attestor: attestor)

        for _ in 0..<2 {
            #expect(try await service.status()?.verification == .failed(.untrustedChain(slot: 0x9a)))
        }
        #expect(attestor.log.attestations == 2)
    }

    @Test func slotSummariesCarryNamesAndWhetherSSHIsOffered() throws {
        let attestation = SlotAttestation(
            slot: .authentication,
            pinPolicy: .once,
            touchPolicy: .always,
            isAttested: true,
            isOffered: false
        )
        let summary = SlotSummary(attestation)
        #expect(summary.name == "Authentication")
        #expect(!summary.isOffered)
        #expect(SlotSummary(SlotAttestation(slot: .signature, pinPolicy: .always, touchPolicy: .always, isAttested: false)).isOffered)
        #expect(try #require(PIV.Slot(rawValue: 0x82)).pivName == "PIV Slot 82")
        #expect(PIV.Slot.authentication.commentName == "Authentication 9A")
        #expect(PIV.Slot.signature.commentName == "Digital Signature 9C")
        #expect(PIV.Slot.keyManagement.commentName == "Key Management 9D")
        #expect(PIV.Slot.cardAuth.commentName == "Card Authentication 9E")
        #expect(try #require(PIV.Slot(rawValue: 0x82)).commentName == "PIV Slot 82")
    }

    @Test func eachSlotHasThePoliciesItsKeysAreGeneratedWith() throws {
        #expect(PIV.Slot.authentication.generationPolicy == SlotPolicy(pin: .once, touch: .cached))
        #expect(PIV.Slot.signature.generationPolicy == SlotPolicy(pin: .always, touch: .always))
        #expect(PIV.Slot.keyManagement.generationPolicy == SlotPolicy(pin: .once, touch: .cached))
        #expect(PIV.Slot.cardAuth.generationPolicy == SlotPolicy(pin: .never, touch: .never))
        #expect(try #require(PIV.Slot(rawValue: 0x82)).generationPolicy == SlotPolicy(pin: .once, touch: .cached))
    }

    @Test func errorsAreDescribedForTheApp() {
        #expect(DaemonError(PINPairingError.wrongPIN(retriesRemaining: 2)) == .wrongPIN(retriesRemaining: 2))
        #expect(DaemonError(StoredPINError.tooFewRetries) == .tooFewRetries)
        #expect(DaemonError(PINVaultError.keychain(errSecMissingEntitlement)) == .keychain(status: errSecMissingEntitlement))
        #expect(DaemonError(KeyAttestationError.noAttestableKeys) == .noAttestableKeys)
        #expect(DaemonError(SecureChannelError.securityDomainClaimed) == .securityDomainClaimed)
        #expect(DaemonError(SecureChannelError.keySetMissing) == .channelKeySetMissing)
        #expect(DaemonError(SecureChannelError.keySetRejected) == .channelKeySetRejected)
    }
}

@Suite struct CardQueueTests {
    private actor Log {
        var events: [String] = []
        func append(_ event: String) { events.append(event) }
    }

    @Test func operationsDoNotOverlap() async throws {
        let queue = CardQueue()
        let log = Log()

        try await withThrowingTaskGroup(of: Void.self) { group in
            for index in 0..<5 {
                group.addTask {
                    try await queue.run {
                        await log.append("start")
                        try await Task.sleep(for: .milliseconds(5))
                        await log.append("end")
                    }
                    _ = index
                }
            }
            try await group.waitForAll()
        }

        #expect(await log.events == Array(repeating: ["start", "end"], count: 5).flatMap { $0 })
    }

    @Test func aFailureDoesNotStopLaterOperations() async throws {
        struct Failure: Error {}
        let queue = CardQueue()

        await #expect(throws: Failure.self) {
            try await queue.run { throw Failure() }
        }
        #expect(try await queue.run { 42 } == 42)
    }
}

@Suite struct SignatureEncodingTests {
    private func key(_ type: CFString, bits: Int) throws -> SecKey {
        let attributes: [CFString: Any] = [kSecAttrKeyType: type, kSecAttrKeySizeInBits: bits]
        return try #require(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
    }

    @Test(arguments: [256, 384])
    func cardECDSASignaturesBecomeRawSignaturesThatVerify(bits: Int) throws {
        let privateKey = try key(kSecAttrKeyTypeECSECPrimeRandom, bits: bits)
        let publicKey = try #require(SecKeyCopyPublicKey(privateKey))

        // Enough signatures that some have integers needing a padding zero or shorter than the curve.
        for index in 0..<32 {
            let digest = Data(SHA256.hash(data: Data([UInt8(index)])))
            let der = try #require(
                SecKeyCreateSignature(privateKey, .ecdsaSignatureDigestX962, digest as CFData, nil) as Data?
            )
            let raw = try #require(SignatureEncoding.rawECDSA(fromDER: der, coordinateLength: bits / 8))
            #expect(raw.count == bits / 4)
            #expect(SecKeyVerifySignature(publicKey, .ecdsaSignatureDigestRFC4754, digest as CFData, raw as CFData, nil))
        }
    }

    @Test func malformedECDSASignaturesAreRejected() {
        #expect(SignatureEncoding.rawECDSA(fromDER: Data([0x30, 0x00]), coordinateLength: 32) == nil)
        let tooLong = Data([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01])
        #expect(SignatureEncoding.rawECDSA(fromDER: tooLong, coordinateLength: 32) != nil)
        #expect(SignatureEncoding.rawECDSA(fromDER: tooLong + Data([0x00]), coordinateLength: 0) == nil)
    }

    @Test func paddedDigestInfoSignedRawIsAPKCS1Signature() throws {
        let privateKey = try key(kSecAttrKeyTypeRSA, bits: 2048)
        let publicKey = try #require(SecKeyCopyPublicKey(privateKey))
        // DigestInfo for SHA-256, as OpenSSH passes it to CKM_RSA_PKCS.
        let prefix = Data([
            0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
            0x04, 0x20,
        ])
        let digestInfo = prefix + Data(SHA256.hash(data: Data("message".utf8)))

        let padded = try #require(SignatureEncoding.pkcs1v15Padded(digestInfo: digestInfo, length: 256))
        let signature = try #require(
            SecKeyCreateSignature(privateKey, .rsaSignatureRaw, padded as CFData, nil) as Data?
        )
        #expect(
            SecKeyVerifySignature(
                publicKey,
                .rsaSignatureDigestPKCS1v15Raw,
                digestInfo as CFData,
                signature as CFData,
                nil
            )
        )
    }

    @Test func digestInfoTooLongForTheKeyIsRefused() {
        #expect(SignatureEncoding.pkcs1v15Padded(digestInfo: Data(count: 246), length: 256) == nil)
        #expect(SignatureEncoding.pkcs1v15Padded(digestInfo: Data(count: 245), length: 256)?.count == 256)
    }
}

/// A paired YubiKey with one P-256 key, and what the service published for it.
private struct PairedCard {
    let card: FakeCard
    let vault: FakeVault
    let relationships: FakeRelationshipStore
    let publicKey: SecKey
    let keyID: Data

    init(pinPolicy: UInt8, touchPolicy: UInt8 = FakeCard.touchPolicyNever) async throws {
        card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        (vault, relationships) = paired(card, pin: "123456")
        let point = await card.generateKey(in: 0x9a, pinPolicy: pinPolicy, touchPolicy: touchPolicy)
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClass: kSecAttrKeyClassPublic]
        publicKey = try #require(SecKeyCreateWithData(point as CFData, attributes as CFDictionary, nil))
        keyID = Data(Insecure.SHA1.hash(data: point))
    }

    func service(
        cards: Cards? = nil,
        settings: DisconnectSettings = .default,
        attestor: FakeAttestor = FakeAttestor()
    ) -> Service {
        KeyService(
            vault: vault,
            attestor: attestor,
            connector: FakeConnector(cards: cards ?? Cards([card])),
            channelKeys: FakeChannelKeyStore(),
            managementKeys: FakeManagementKeyStore(),
            puks: FakePUKStore(),
            securityDomainKeys: FakeSecurityDomainKeyReader(),
            relationships: relationships,
            settings: MemorySettingsStore(settings),
            minute: .milliseconds(20),
            missedTouchAfter: .zero
        )
    }

    func expectValid(_ signature: Data, of digest: Data) {
        #expect(SecKeyVerifySignature(publicKey, .ecdsaSignatureDigestRFC4754, digest as CFData, signature as CFData, nil))
    }
}

private let digest = Data(SHA256.hash(data: Data("message".utf8)))

@Suite struct ConnectTests {
    @Test func firstSignatureConnectsAndLaterOnesDoNotAskAgain() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service()

        #expect(try await service.keys().map(\.id) == [paired.keyID])
        #expect(try await service.status()?.isConnected == false)

        for _ in 0..<3 {
            paired.expectValid(try await service.sign(digest, keyID: paired.keyID), of: digest)
        }
        #expect(paired.vault.reads == 1)
        #expect(await paired.card.verifyAttempts == 1)
        #expect(await paired.card.signatures == 3)
        #expect(try await service.status()?.isConnected == true)
    }

    @Test func aPairedYubiKeyIsUsedInTheClear() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyAlways)
        let service = paired.service()

        for _ in 0..<2 {
            paired.expectValid(try await service.sign(digest, keyID: paired.keyID), of: digest)
        }
        #expect(await paired.card.verifyAttempts == 2)
        #expect(await paired.card.clearVerifies == 2)
        #expect(await paired.card.secureCommands == 0)
        #expect(await paired.card.hasFactoryKeySet)
    }

    @Test func aConnectedYubiKeyAnswersWithoutBeingReadAgain() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service()
        _ = try await service.sign(digest, keyID: paired.keyID)
        let requests = await paired.card.metadataRequests

        #expect(try await service.keys().map(\.id) == [paired.keyID])
        #expect(try await service.status()?.serial == serial)
        #expect(await paired.card.metadataRequests == requests)
    }

    @Test func disconnectingMakesTheYubiKeyForgetThePIN() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service()
        _ = try await service.sign(digest, keyID: paired.keyID)
        #expect(await paired.card.isVerified)

        #expect(try await service.disconnect().first?.isConnected == false)
        #expect(await !paired.card.isVerified)

        _ = try await service.sign(digest, keyID: paired.keyID)
        #expect(paired.vault.reads == 2)
    }

    @Test func alwaysSlotsReadThePINForEveryUse() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyAlways)
        let service = paired.service()

        for _ in 0..<2 {
            paired.expectValid(try await service.sign(digest, keyID: paired.keyID), of: digest)
        }
        #expect(paired.vault.reads == 2)
        #expect(await paired.card.verifyAttempts == 2)
    }

    @Test func neverSlotsSignWithoutConnecting() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyNever)
        let service = paired.service()

        paired.expectValid(try await service.sign(digest, keyID: paired.keyID), of: digest)
        #expect(paired.vault.reads == 0)
        #expect(try await service.status()?.isConnected == false)
    }

    @Test func canceledTouchIDLeavesTheYubiKeyDisconnected() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        paired.vault.readError = PINVaultError.canceledByUser
        let service = paired.service()

        await #expect(throws: PINVaultError.canceledByUser) {
            try await service.sign(digest, keyID: paired.keyID)
        }
        #expect(await paired.card.verifyAttempts == 0)
        #expect(try await service.status()?.isConnected == false)
    }

    @Test func failedAttestationSendsNoPIN() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = KeyService(
            vault: paired.vault,
            attestor: FakeAttestor(error: .untrustedChain(slot: 0x9a)),
            connector: FakeConnector(cards: Cards([paired.card])),
            channelKeys: FakeChannelKeyStore(),
            managementKeys: FakeManagementKeyStore(),
            puks: FakePUKStore(),
            securityDomainKeys: FakeSecurityDomainKeyReader(),
            relationships: paired.relationships,
            settings: MemorySettingsStore(),
            minute: .milliseconds(20)
        )

        await #expect(throws: KeyAttestationError.untrustedChain(slot: 0x9a)) {
            try await service.sign(digest, keyID: paired.keyID)
        }
        #expect(paired.vault.reads == 0)
        #expect(await paired.card.verifyAttempts == 0)
    }

    @Test func inactivityDisconnects() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service(settings: DisconnectSettings(disconnectAfterMinutes: 1, disconnectOnSleep: false))
        _ = try await service.sign(digest, keyID: paired.keyID)

        try await Task.sleep(for: .milliseconds(200))
        #expect(try await service.status()?.isConnected == false)
        #expect(await !paired.card.isVerified)
    }

    @Test func neverDisconnectingStaysConnected() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service(settings: DisconnectSettings(disconnectAfterMinutes: nil, disconnectOnSleep: false))
        _ = try await service.sign(digest, keyID: paired.keyID)

        try await Task.sleep(for: .milliseconds(100))
        #expect(try await service.status()?.isConnected == true)
    }

    @Test(arguments: [true, false])
    func sleepDisconnectsOnlyWhenSetTo(disconnectOnSleep: Bool) async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service(settings: DisconnectSettings(disconnectAfterMinutes: nil, disconnectOnSleep: disconnectOnSleep))
        _ = try await service.sign(digest, keyID: paired.keyID)

        await service.systemWillSleep()
        #expect(try await service.status()?.isConnected == !disconnectOnSleep)
    }

    @Test func unpluggingForgetsTheConnectedYubiKey() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let cards = Cards([paired.card])
        let service = paired.service(cards: cards)
        _ = try await service.sign(digest, keyID: paired.keyID)

        cards.all = []
        let status = try #require(try await service.status())
        #expect(!status.isPresent && !status.isConnected)
        #expect(try await service.keys().isEmpty)

        cards.all = [paired.card]
        _ = try await service.sign(digest, keyID: paired.keyID)
        #expect(paired.vault.reads == 2)
    }

    @Test func pairingDisconnectsFirst() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service()
        _ = try await service.sign(digest, keyID: paired.keyID)

        #expect(try await service.pair(serial: serial, pin: "123456").isConnected == false)
        #expect(try await service.status()?.isConnected == false)
    }

    @Test func unpairingDisconnects() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service()
        _ = try await service.sign(digest, keyID: paired.keyID)

        let status = try #require(try await service.unpair(serial: serial).first)
        #expect(!status.isPaired && !status.isConnected)
        #expect(await !paired.card.isVerified)
    }

    @Test func connectReadsThePINOnceAndHoldsTheYubiKey() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service()

        #expect(try await service.connect(serial: serial).first?.isConnected == true)
        #expect(paired.vault.reads == 1)
        #expect(await paired.card.isVerified)

        // Connecting again asks nothing, and the first signature needs no Touch ID.
        #expect(try await service.connect(serial: serial).first?.isConnected == true)
        paired.expectValid(try await service.sign(digest, keyID: paired.keyID), of: digest)
        #expect(paired.vault.reads == 1)
        #expect(await paired.card.verifyAttempts == 1)
    }

    @Test func disconnectingOneYubiKeyLeavesTheOtherConnected() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let other = FakeCard(serial: UInt32(serial + 1), correctPIN: "654321")
        _ = await other.generateKey(in: 0x9a, pinPolicy: FakeCard.pinPolicyOnce)
        try paired.vault.save(pin: "654321", serial: serial + 1)
        try paired.relationships.save(RelationshipRecord(kind: .paired, name: FakeAttestor.name), serial: serial + 1)
        let service = paired.service(cards: Cards([paired.card, other]))

        _ = try await service.connect(serial: serial)
        #expect(try await service.connect(serial: serial + 1).map(\.isConnected) == [true, true])

        #expect(try await service.disconnect(serial: serial).map(\.isConnected) == [false, true])
        #expect(await !paired.card.isVerified)
        #expect(await other.isVerified)

        #expect(try await service.disconnect().map(\.isConnected) == [false, false])
    }

    @Test func disconnectingKeepsTheAttestationMadeWhenConnecting() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let attestor = FakeAttestor()
        let service = KeyService(
            vault: paired.vault,
            attestor: attestor,
            connector: FakeConnector(cards: Cards([paired.card])),
            channelKeys: FakeChannelKeyStore(),
            managementKeys: FakeManagementKeyStore(),
            puks: FakePUKStore(),
            securityDomainKeys: FakeSecurityDomainKeyReader(),
            relationships: paired.relationships,
            settings: MemorySettingsStore(),
            minute: .milliseconds(20)
        )

        _ = try await service.connect(serial: serial)
        _ = try await service.disconnect(serial: serial)
        #expect(try await service.status()?.isConnected == false)
        #expect(attestor.log.attestations == 1)

        // Connecting attests again before the PIN is sent, whatever is remembered.
        _ = try await service.connect(serial: serial)
        #expect(attestor.log.attestations == 2)
    }

    @Test func connectNeedsAPairing() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let vault = FakeVault()
        let service = makeService(cards: [card], vault: vault)

        await #expect(throws: DaemonError.notPaired) {
            try await service.connect(serial: serial)
        }
        #expect(vault.reads == 0)
        #expect(await card.verifyAttempts == 0)
        #expect(await !card.isVerified)
    }

    @Test func connectOfAnAbsentSerialFindsNoYubiKey() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service()

        await #expect(throws: DaemonError.noYubiKey) {
            try await service.connect(serial: serial + 1)
        }
        #expect(paired.vault.reads == 0)
        #expect(try await service.status()?.isConnected == false)
    }

    @Test func canceledTouchIDLeavesConnectDisconnected() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        paired.vault.readError = PINVaultError.canceledByUser
        let service = paired.service()

        await #expect(throws: PINVaultError.canceledByUser) {
            try await service.connect(serial: serial)
        }
        #expect(await paired.card.verifyAttempts == 0)
        #expect(await !paired.card.isVerified)
        #expect(try await service.status()?.isConnected == false)
    }

    @Test func failedAttestationConnectSendsNoPIN() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = KeyService(
            vault: paired.vault,
            attestor: FakeAttestor(error: .untrustedChain(slot: 0x9a)),
            connector: FakeConnector(cards: Cards([paired.card])),
            channelKeys: FakeChannelKeyStore(),
            managementKeys: FakeManagementKeyStore(),
            puks: FakePUKStore(),
            securityDomainKeys: FakeSecurityDomainKeyReader(),
            relationships: paired.relationships,
            settings: MemorySettingsStore(),
            minute: .milliseconds(20)
        )

        await #expect(throws: KeyAttestationError.untrustedChain(slot: 0x9a)) {
            try await service.connect(serial: serial)
        }
        #expect(paired.vault.reads == 0)
        #expect(await !paired.card.isVerified)
    }

    @Test func connectedYubiKeysDisconnectAfterInactivity() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service(settings: DisconnectSettings(disconnectAfterMinutes: 1, disconnectOnSleep: false))
        _ = try await service.connect(serial: serial)

        try await Task.sleep(for: .milliseconds(200))
        #expect(try await service.status()?.isConnected == false)
        #expect(await !paired.card.isVerified)
    }

    @Test func settingsAreSaved() async throws {
        let store = MemorySettingsStore()
        let service = KeyService(
            vault: FakeVault(),
            attestor: FakeAttestor(),
            connector: FakeConnector(cards: Cards([])),
            channelKeys: FakeChannelKeyStore(),
            managementKeys: FakeManagementKeyStore(),
            puks: FakePUKStore(),
            securityDomainKeys: FakeSecurityDomainKeyReader(),
            relationships: FakeRelationshipStore(),
            settings: store
        )
        let changed = DisconnectSettings(disconnectAfterMinutes: 5, disconnectOnSleep: false)

        #expect(await service.disconnectSettings() == .default)
        #expect(await service.setDisconnectSettings(changed) == changed)
        #expect(store.saved == changed)
    }
}

@Suite struct RelationshipTests {
    private static let record = RelationshipRecord(kind: .paired, name: FakeAttestor.name)

    private func service(
        _ cards: Cards,
        vault: FakeVault = FakeVault(),
        relationships: FakeRelationshipStore
    ) -> Service {
        KeyService(
            vault: vault,
            attestor: FakeAttestor(),
            connector: FakeConnector(cards: cards),
            channelKeys: FakeChannelKeyStore(),
            managementKeys: FakeManagementKeyStore(),
            puks: FakePUKStore(),
            securityDomainKeys: FakeSecurityDomainKeyReader(),
            relationships: relationships,
            settings: MemorySettingsStore(),
            minute: .milliseconds(20)
        )
    }

    @Test func aPairedYubiKeyIsRecordedAndListedWhileUnplugged() async throws {
        let cards = Cards([FakeCard(serial: UInt32(serial), correctPIN: "123456")])
        let relationships = FakeRelationshipStore()
        let service = service(cards, relationships: relationships)

        _ = try await service.pair(serial: serial, pin: "123456")
        #expect(try relationships.record(serial: serial) == Self.record)
        #expect(try await service.statuses().map(\.isPresent) == [true])

        cards.all = []
        let unplugged = YubiKeyStatus(serial: serial, name: FakeAttestor.name, relationship: .paired, verification: nil)
        #expect(try await service.statuses() == [unplugged])
        #expect(!unplugged.isPresent)
    }

    @Test func pluggedInYubiKeysComeBeforeUnpluggedOnes() async throws {
        let card = FakeCard(serial: UInt32(serial + 1), correctPIN: "123456")
        let away = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let (vault, relationships) = paired(away, pin: "123456")
        let service = service(Cards([card]), vault: vault, relationships: relationships)

        let statuses = try await service.statuses()
        #expect(statuses.map(\.serial) == [serial + 1, serial])
        #expect(statuses.map(\.isPresent) == [true, false])
        #expect(statuses.map(\.isPaired) == [false, true])
    }

    @Test func forgettingWhileUnpluggedTakesItOffTheList() async throws {
        let cards = Cards([FakeCard(serial: UInt32(serial), correctPIN: "123456")])
        let relationships = FakeRelationshipStore()
        let service = service(cards, relationships: relationships)
        _ = try await service.pair(serial: serial, pin: "123456")

        cards.all = []
        #expect(try await service.unpair(serial: serial).isEmpty)
        #expect(try relationships.record(serial: serial) == nil)
    }

    @Test func anUnpluggedRecordWhoseStoredPINIsGoneIsDeleted() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let (vault, relationships) = paired(card, pin: "123456")
        let service = service(Cards([]), vault: vault, relationships: relationships)
        #expect(try await service.statuses().count == 1)

        // As a change of fingerprints leaves it.
        try vault.unpair(serial: serial)
        #expect(try await service.statuses().isEmpty)
        #expect(try relationships.record(serial: serial) == nil)
    }

    @Test func aPluggedInRecordWhoseStoredPINIsGoneIsDeleted() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let (vault, relationships) = paired(card, pin: "123456")
        let service = service(Cards([card]), vault: vault, relationships: relationships)

        try vault.unpair(serial: serial)
        #expect(try await service.statuses().map(\.isPaired) == [false])
        #expect(try relationships.record(serial: serial) == nil)
    }

    @Test func theRecordTakesTheNameLastAttested() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let vault = FakeVault(pins: [serial: "123456"])
        let relationships = FakeRelationshipStore(records: [serial: RelationshipRecord(kind: .paired, name: nil)])
        let service = service(Cards([card]), vault: vault, relationships: relationships)

        #expect(try await service.statuses().map(\.isPaired) == [true])
        #expect(try relationships.record(serial: serial) == Self.record)
    }

}

/// A YubiKey with someone else's PIN, key, management key and Security Domain key set on it, and
/// the stores of a Mac that has nothing to do with it yet.
private struct OwnershipFixture {
    static let theirPIN = "246810"

    let card = FakeCard(serial: UInt32(serial), correctPIN: OwnershipFixture.theirPIN)
    let cards: Cards
    let vault = FakeVault()
    let channelKeys = FakeChannelKeyStore()
    let managementKeys = FakeManagementKeyStore()
    let puks = FakePUKStore()
    let relationships = FakeRelationshipStore()
    let theirKeySet: ChannelKeySet
    let theirKey: Data
    let service: Service

    init(attestor: FakeAttestor = FakeAttestor()) async throws {
        theirKeySet = try ChannelKeySet.random()
        await card.install(theirKeySet)
        await card.setManagementKey(Data(repeating: 0x42, count: 24))
        theirKey = await card.generateKey(in: 0x9a, pinPolicy: FakeCard.pinPolicyAlways)
        cards = Cards([card])
        service = KeyService(
            vault: vault,
            attestor: attestor,
            connector: FakeConnector(cards: cards),
            channelKeys: channelKeys,
            managementKeys: managementKeys,
            puks: puks,
            securityDomainKeys: FakeSecurityDomainKeyReader(),
            relationships: relationships,
            settings: MemorySettingsStore(),
            minute: .milliseconds(20)
        )
    }

    /// Whether nothing at all is stored for the YubiKey.
    var storesAreEmpty: Bool {
        get throws {
            try !vault.isPaired(serial: serial) && channelKeys.keys(serial: serial) == nil
                && managementKeys.key(serial: serial) == nil && !puks.exists(serial: serial)
                && relationships.record(serial: serial) == nil
        }
    }

    /// Whether the YubiKey is as its previous owner left it.
    var cardIsUntouched: Bool {
        get async { await card.holds(pin: Self.theirPIN, keySet: theirKeySet, key: theirKey) }
    }

    /// Whether the YubiKey is as it left the factory.
    var cardIsErased: Bool {
        get async { await card.isErased }
    }
}

@Suite struct OwnershipTests {
    @Test func takingOwnershipErasesTheYubiKeyAndSetsEverythingUp() async throws {
        let fixture = try await OwnershipFixture()
        let card = fixture.card

        let status = try await fixture.service.takeOwnership(serial: serial, recoverable: true)

        #expect(status.relationship == .owned(recoverable: true))
        #expect(try fixture.relationships.record(serial: serial) == RelationshipRecord(kind: .owned, name: FakeAttestor.name))
        // Everything on the YubiKey is now what this Mac keeps, and none of it is what was there.
        let keys = try #require(try fixture.channelKeys.keys(serial: serial))
        #expect(keys != fixture.theirKeySet)
        #expect(await card.keySets == [ChannelKeySet.kvn: keys])
        let pin = try fixture.vault.pin(serial: serial, reason: "test")
        #expect(pin.count == 8 && pin != FakeCard.factoryPIN)
        #expect(await card.pin == pin)
        let puk = try fixture.puks.puk(serial: serial, reason: "test")
        #expect(puk.count == 8 && puk != pin)
        #expect(await card.puk == puk)
        #expect(await !card.managementKeyIsDefault)
        #expect(try fixture.managementKeys.key(serial: serial) == (await card.managementKey))
        #expect(await card.pinPolicy(in: 0x9a) == FakeCard.pinPolicyOnce)
        #expect(await card.publicKey(in: 0x9a) != fixture.theirKey)
        #expect(await card.objects.isEmpty)
    }

    @Test func withoutRecoveryThePUKIsSetAndKeptNowhere() async throws {
        let fixture = try await OwnershipFixture()

        let status = try await fixture.service.takeOwnership(serial: serial, recoverable: false)

        #expect(status.relationship == .owned(recoverable: false))
        #expect(!fixture.puks.exists(serial: serial))
        #expect(await fixture.card.puk != FakeCard.factoryPUK)
    }

    @Test func anOwnedYubiKeyIsUsedOverItsChannelOnly() async throws {
        let fixture = try await OwnershipFixture()
        _ = try await fixture.service.takeOwnership(serial: serial, recoverable: true)
        let clearVerifies = await fixture.card.clearVerifies
        let reads = fixture.vault.reads

        let key = try #require(try await fixture.service.keys().first)
        guard case .ec(let point) = key.publicKey else {
            Issue.record("expected an EC key")
            return
        }
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClass: kSecAttrKeyClassPublic]
        let publicKey = try #require(SecKeyCreateWithData(point as CFData, attributes as CFDictionary, nil))
        let signature = try await fixture.service.sign(digest, keyID: key.id)

        #expect(SecKeyVerifySignature(publicKey, .ecdsaSignatureDigestRFC4754, digest as CFData, signature as CFData, nil))
        #expect(fixture.vault.reads == reads + 1)
        #expect(await fixture.card.clearVerifies == clearVerifies, "the PIN never crosses in the clear")
        #expect(try await fixture.service.status()?.isConnected == true)
    }

    @Test func withoutTouchIDNothingIsErased() async throws {
        let fixture = try await OwnershipFixture()
        fixture.vault.isAvailable = false

        await #expect(throws: PINVaultError.biometryUnavailable) {
            try await fixture.service.takeOwnership(serial: serial, recoverable: true)
        }
        #expect(await fixture.cardIsUntouched)
        #expect(try fixture.storesAreEmpty)
    }

    @Test func aPairingSurvivesAnOwnershipThatNeverStarts() async throws {
        let fixture = try await OwnershipFixture()
        _ = try await fixture.service.pair(serial: serial, pin: OwnershipFixture.theirPIN)
        fixture.vault.isAvailable = false

        await #expect(throws: PINVaultError.biometryUnavailable) {
            try await fixture.service.takeOwnership(serial: serial, recoverable: true)
        }
        #expect(try await fixture.service.status()?.isPaired == true)
    }

    @Test func aFailureAfterTheEraseLeavesNothingStoredAndTakingOwnershipAgainRepairsIt() async throws {
        let fixture = try await OwnershipFixture()
        // The PIN cannot be read back, which is the last step.
        fixture.vault.readError = PINVaultError.canceledByUser

        await #expect(throws: PINVaultError.canceledByUser) {
            try await fixture.service.takeOwnership(serial: serial, recoverable: true)
        }
        #expect(try fixture.storesAreEmpty)
        #expect(try await fixture.service.status()?.relationship == .unknown)
        #expect(await !fixture.card.hasFactoryKeySet, "the YubiKey is left partly set up")

        fixture.vault.readError = nil
        let status = try await fixture.service.takeOwnership(serial: serial, recoverable: true)
        #expect(status.relationship == .owned(recoverable: true))
        #expect(try fixture.vault.pin(serial: serial, reason: "test") == (await fixture.card.pin))
    }

    @Test func forgettingAnOwnedYubiKeyErasesIt() async throws {
        let fixture = try await OwnershipFixture()
        _ = try await fixture.service.takeOwnership(serial: serial, recoverable: true)
        _ = try await fixture.service.connect(serial: serial)

        let status = try #require(try await fixture.service.unpair(serial: serial, erase: true).first)

        #expect(status.relationship == .unknown && !status.isConnected)
        #expect(await fixture.cardIsErased)
        #expect(try fixture.storesAreEmpty)
    }

    @Test func anUnpluggedOwnedYubiKeyCannotBeErasedButCanBeForgotten() async throws {
        let fixture = try await OwnershipFixture()
        _ = try await fixture.service.takeOwnership(serial: serial, recoverable: true)
        let keys = try #require(try fixture.channelKeys.keys(serial: serial))
        fixture.cards.all = []

        await #expect(throws: DaemonError.noYubiKey) {
            try await fixture.service.unpair(serial: serial, erase: true)
        }
        let unplugged = try #require(try await fixture.service.status())
        #expect(unplugged.relationship == .owned(recoverable: true) && !unplugged.isPresent)
        #expect(try fixture.channelKeys.keys(serial: serial) == keys, "nothing was deleted")

        #expect(try await fixture.service.unpair(serial: serial, erase: false).isEmpty)
        #expect(try fixture.storesAreEmpty)
        #expect(await fixture.card.keySets == [ChannelKeySet.kvn: keys], "the YubiKey is left as it was")
    }

    @Test func aPairedYubiKeyIsNeverErased() async throws {
        let fixture = try await OwnershipFixture()
        _ = try await fixture.service.pair(serial: serial, pin: OwnershipFixture.theirPIN)

        let status = try #require(try await fixture.service.unpair(serial: serial, erase: true).first)

        #expect(status.relationship == .unknown)
        #expect(await fixture.cardIsUntouched)
    }

    @Test func anOwnedYubiKeyCannotBePairedAsWell() async throws {
        let fixture = try await OwnershipFixture()
        _ = try await fixture.service.takeOwnership(serial: serial, recoverable: true)
        let pin = try fixture.vault.pin(serial: serial, reason: "test")

        await #expect(throws: DaemonError.self) {
            try await fixture.service.pair(serial: serial, pin: "123456")
        }
        #expect(try fixture.vault.pin(serial: serial, reason: "test") == pin)
        #expect(try await fixture.service.status()?.isOwned == true)
    }

    @Test func ownershipOutlivesTheStoredPIN() async throws {
        let fixture = try await OwnershipFixture()
        _ = try await fixture.service.takeOwnership(serial: serial, recoverable: true)

        // As a change of fingerprints leaves it.
        try fixture.vault.unpair(serial: serial)
        let status = try #require(try await fixture.service.status())
        #expect(status.isOwned && status.relationship == .needsRecovery)
        #expect(try fixture.relationships.record(serial: serial)?.kind == .owned)
    }

    @Test func aSecurityDomainResetWhilePluggedInShowsInTheNextStatusOfAnOwnedYubiKey() async throws {
        let fixture = try await OwnershipFixture()
        _ = try await fixture.service.takeOwnership(serial: serial, recoverable: true)
        guard case .attested = try await fixture.service.status()?.verification else {
            Issue.record("the owned YubiKey was not attested")
            return
        }

        await fixture.card.resetSecurityDomain()

        let status = try #require(try await fixture.service.status())
        #expect(status.isOwned)
        #expect(status.verification == .failed(.channelKeySetMissing))
    }

    @Test func aSecurityDomainResetElsewhereIsReportedBeforeThePINIsRead() async throws {
        let fixture = try await OwnershipFixture()
        _ = try await fixture.service.takeOwnership(serial: serial, recoverable: true)
        let key = try #require(try await fixture.service.keys().first)
        let reads = fixture.vault.reads
        let verifies = await fixture.card.verifyAttempts
        fixture.cards.all = []
        _ = try await fixture.service.statuses()
        await fixture.card.resetSecurityDomain()
        fixture.cards.all = [fixture.card]

        await #expect(throws: SecureChannelError.keySetMissing) {
            try await fixture.service.sign(digest, keyID: key.id)
        }
        let status = try #require(try await fixture.service.status())
        #expect(status.isOwned)
        #expect(status.verification == .failed(.channelKeySetMissing))
        #expect(fixture.vault.reads == reads)
        #expect(await fixture.card.verifyAttempts == verifies)
    }

    @Test func generatedCodesAreEightLettersAndDigits() throws {
        let codes = try (0..<50).map { _ in try Ownership<FakeVault, FakeAttestor>.randomCode() }
        #expect(codes.allSatisfy { $0.count == 8 && $0.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber) } })
        #expect(Set(codes).count == codes.count)
    }
}

@Suite struct RecoveryTests {
    /// An owned YubiKey whose stored PIN is gone, as a change of fingerprints leaves it.
    private func lostPIN(recoverable: Bool) async throws -> OwnershipFixture {
        let fixture = try await OwnershipFixture()
        _ = try await fixture.service.takeOwnership(serial: serial, recoverable: recoverable)
        try fixture.vault.unpair(serial: serial)
        return fixture
    }

    @Test func aLostPINWithAKeptPUKNeedsRecovery() async throws {
        let fixture = try await lostPIN(recoverable: true)
        let key = try #require(try await fixture.service.keys().first)
        let verifies = await fixture.card.verifyAttempts

        #expect(try await fixture.service.status()?.relationship == .needsRecovery)
        await #expect(throws: DaemonError.storedPINLost) {
            try await fixture.service.connect(serial: serial)
        }
        await #expect(throws: DaemonError.storedPINLost) {
            try await fixture.service.sign(digest, keyID: key.id)
        }
        #expect(await fixture.card.verifyAttempts == verifies, "nothing was tried against the YubiKey")
    }

    @Test func recoveringSetsANewPINOverTheChannelAndKeepsTheKeys() async throws {
        let fixture = try await lostPIN(recoverable: true)
        let card = fixture.card
        let oldPIN = await card.pin
        let key = await card.publicKey(in: 0x9a)
        let clearVerifies = await card.clearVerifies

        let status = try #require(try await fixture.service.recover(serial: serial).first)

        #expect(status.relationship == .owned(recoverable: true))
        let pin = try fixture.vault.pin(serial: serial, reason: "test")
        #expect(pin != oldPIN && pin.count == 8)
        #expect(await card.pin == pin)
        #expect(await card.publicKey(in: 0x9a) == key)
        #expect(await card.pukRetries == 3)
        #expect(fixture.puks.reads == 1)
        #expect(await card.clearVerifies == clearVerifies)
        #expect(try await fixture.service.connect(serial: serial).first?.isConnected == true)
    }

    @Test func aLostPINWithNoPUKLosesOwnershipUntilTheYubiKeyIsErased() async throws {
        let fixture = try await lostPIN(recoverable: false)

        #expect(try await fixture.service.status()?.relationship == .ownershipLost)
        await #expect(throws: DaemonError.self) {
            try await fixture.service.recover(serial: serial)
        }
        await #expect(throws: DaemonError.storedPINLost) {
            try await fixture.service.connect(serial: serial)
        }

        // Both ways out erase it, and neither needs a credential.
        let again = try await fixture.service.takeOwnership(serial: serial, recoverable: true)
        #expect(again.relationship == .owned(recoverable: true))
        _ = try await fixture.service.unpair(serial: serial, erase: true)
        #expect(await fixture.cardIsErased)
    }

    @Test func turningRecoveryOffDeletesThePUKForGood() async throws {
        let fixture = try await OwnershipFixture()
        _ = try await fixture.service.takeOwnership(serial: serial, recoverable: true)

        let status = try #require(try await fixture.service.turnOffRecovery(serial: serial).first)

        #expect(status.relationship == .owned(recoverable: false))
        #expect(!fixture.puks.exists(serial: serial))
        try fixture.vault.unpair(serial: serial)
        #expect(try await fixture.service.status()?.relationship == .ownershipLost)
    }

    @Test func recoveryCanBeTurnedOffWhileUnplugged() async throws {
        let fixture = try await OwnershipFixture()
        _ = try await fixture.service.takeOwnership(serial: serial, recoverable: true)
        fixture.cards.all = []

        #expect(try await fixture.service.turnOffRecovery(serial: serial).first?.relationship == .owned(recoverable: false))
    }

    @Test func onlyAnOwnedYubiKeyHasRecoveryToTurnOff() async throws {
        let fixture = try await OwnershipFixture()
        _ = try await fixture.service.pair(serial: serial, pin: OwnershipFixture.theirPIN)

        await #expect(throws: DaemonError.notPaired) {
            try await fixture.service.turnOffRecovery(serial: serial)
        }
    }

    @Test func theLastPUKAttemptIsNeverSpentOnAStoredPUK() async throws {
        let fixture = try await lostPIN(recoverable: true)
        await fixture.card.setPUKRetries(1)

        await #expect(throws: PIVSetupError.tooFewPUKRetries) {
            try await fixture.service.recover(serial: serial)
        }
        #expect(await fixture.card.pukRetries == 1)
        #expect(fixture.puks.reads == 0, "the PUK was not even read")
        #expect(try await fixture.service.status()?.relationship == .needsRecovery)
    }

    @Test func aStoredPUKTheYubiKeyRejectsIsDeletedAfterOneAttempt() async throws {
        let fixture = try await lostPIN(recoverable: true)
        try fixture.puks.save("00000000", serial: serial)

        await #expect(throws: PIVSetupError.wrongPUK(retriesRemaining: 2)) {
            try await fixture.service.recover(serial: serial)
        }
        #expect(await fixture.card.pukRetries == 2)
        #expect(try await fixture.service.status()?.relationship == .ownershipLost)
    }

    @Test func aPINThatIsNotLostIsNotReplaced() async throws {
        let fixture = try await OwnershipFixture()
        _ = try await fixture.service.takeOwnership(serial: serial, recoverable: true)
        let pin = await fixture.card.pin

        await #expect(throws: DaemonError.self) {
            try await fixture.service.recover(serial: serial)
        }
        #expect(await fixture.card.pin == pin)
        #expect(fixture.puks.reads == 0)
    }

    @Test func aNewPINThatCannotBeStoredLeavesTheYubiKeyRecoverable() async throws {
        let fixture = try await lostPIN(recoverable: true)
        fixture.vault.saveError = PINVaultError.biometryUnavailable

        await #expect(throws: PINVaultError.biometryUnavailable) {
            try await fixture.service.recover(serial: serial)
        }
        #expect(try await fixture.service.status()?.relationship == .needsRecovery)

        fixture.vault.saveError = nil
        #expect(try await fixture.service.recover(serial: serial).first?.relationship == .owned(recoverable: true))
        #expect(try fixture.vault.pin(serial: serial, reason: "test") == (await fixture.card.pin))
    }

    @Test func anOwnedYubiKeyThatNeedsRecoveryIsListedWhileUnplugged() async throws {
        let fixture = try await lostPIN(recoverable: true)
        fixture.cards.all = []

        let status = try #require(try await fixture.service.status())
        #expect(status.relationship == .needsRecovery && !status.isPresent && status.isOwned)
        await #expect(throws: DaemonError.noYubiKey) {
            try await fixture.service.recover(serial: serial)
        }
    }

    @Test func aStoredPINTheYubiKeyRejectsLeavesAnOwnedYubiKeyToRecover() async throws {
        let fixture = try await OwnershipFixture()
        _ = try await fixture.service.takeOwnership(serial: serial, recoverable: true)
        try fixture.vault.save(pin: "00000000", serial: serial)

        await #expect(throws: StoredPINError.rejected(retriesRemaining: 2)) {
            try await fixture.service.connect(serial: serial)
        }
        #expect(try await fixture.service.status()?.relationship == .needsRecovery)
        #expect(try await fixture.service.recover(serial: serial).first?.relationship == .owned(recoverable: true))
        #expect(await fixture.card.retries == 3)
    }
}

/// A YubiKey on firmware with an SCP11b key, with a key in slot 9A, and a service to pair it with.
private struct SCP11bFixture {
    let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
    let cards: Cards
    let vault = FakeVault()
    let relationships = FakeRelationshipStore()
    let publicKey: SecKey
    let keyID: Data
    let service: Service

    init(isVerified: Bool = true) async throws {
        await card.enableSCP11b()
        let point = await card.generateKey(in: 0x9a, pinPolicy: FakeCard.pinPolicyOnce)
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClass: kSecAttrKeyClassPublic]
        publicKey = try #require(SecKeyCreateWithData(point as CFData, attributes as CFDictionary, nil))
        keyID = Data(Insecure.SHA1.hash(data: point))
        cards = Cards([card])
        service = KeyService(
            vault: vault,
            attestor: FakeAttestor(),
            connector: FakeConnector(cards: cards),
            channelKeys: FakeChannelKeyStore(),
            managementKeys: FakeManagementKeyStore(),
            puks: FakePUKStore(),
            securityDomainKeys: FakeSecurityDomainKeyReader(isVerified: isVerified),
            relationships: relationships,
            settings: MemorySettingsStore(),
            minute: .milliseconds(20)
        )
    }
}

@Suite struct SCP11bTests {
    @Test func pairingPinsTheSecurityDomainKeyAndVerifiesThePINOverIt() async throws {
        let fixture = try await SCP11bFixture()
        let card = fixture.card
        let point = try #require(await card.scp11PublicKey)

        let status = try await fixture.service.pair(serial: serial, pin: "123456")

        #expect(status.channel == .scp11b(verified: true))
        #expect(try fixture.relationships.record(serial: serial)?.securityDomainKey == SecurityDomainKey(point: point, isVerified: true))
        #expect(await card.verifyAttempts == 1)
        #expect(await card.clearVerifies == 0, "the PIN crossed encrypted")
        // Pairing still writes nothing: the Security Domain is as it was.
        #expect(await card.hasFactoryKeySet)
        #expect(await card.scp11PublicKey == point)
        #expect(await card.managementKeyIsDefault)
    }

    @Test func aPairedYubiKeyWithAPinnedKeyIsUsedOverSCP11bOnly() async throws {
        let fixture = try await SCP11bFixture()
        _ = try await fixture.service.pair(serial: serial, pin: "123456")

        #expect(try await fixture.service.keys().map(\.id) == [fixture.keyID])
        for _ in 0..<2 {
            let signature = try await fixture.service.sign(digest, keyID: fixture.keyID)
            #expect(SecKeyVerifySignature(fixture.publicKey, .ecdsaSignatureDigestRFC4754, digest as CFData, signature as CFData, nil))
        }
        let status = try #require(try await fixture.service.status())
        #expect(status.isConnected && status.channel == .scp11b(verified: true))
        #expect(await fixture.card.verifyAttempts == 2, "once to pair, once to connect")
        #expect(await fixture.card.clearVerifies == 0)

        // A new connection agrees new keys, and still nothing is in the clear.
        _ = try await fixture.service.disconnect()
        _ = try await fixture.service.sign(digest, keyID: fixture.keyID)
        #expect(await fixture.card.clearVerifies == 0)
    }

    @Test func aKeyThatDidNotChainToYubicoIsPinnedAndSaidToBeUnverified() async throws {
        let fixture = try await SCP11bFixture(isVerified: false)

        let status = try await fixture.service.pair(serial: serial, pin: "123456")

        #expect(status.channel == .scp11b(verified: false))
        #expect(await fixture.card.clearVerifies == 0)
        _ = try await fixture.service.sign(digest, keyID: fixture.keyID)
        #expect(await fixture.card.clearVerifies == 0)
    }

    /// The YubiKey stays plugged in, so what was remembered of it is from before the reset.
    @Test func aSecurityDomainResetWhilePluggedInShowsInTheNextStatus() async throws {
        let fixture = try await SCP11bFixture()
        _ = try await fixture.service.pair(serial: serial, pin: "123456")
        guard case .attested = try await fixture.service.status()?.verification else {
            Issue.record("the paired YubiKey was not attested")
            return
        }
        let reads = fixture.vault.reads
        let verifies = await fixture.card.verifyAttempts

        await fixture.card.resetSecurityDomain()

        let status = try #require(try await fixture.service.status())
        #expect(status.isPaired && status.verification == .failed(.securityDomainKeyChanged))
        #expect(fixture.vault.reads == reads, "the PIN was not read")
        #expect(await fixture.card.verifyAttempts == verifies, "and nothing was sent")
    }

    /// The check opens a session, which must not cost a remembered YubiKey its attestation, nor
    /// touch its PIN.
    @Test func aRememberedYubiKeyWhoseChannelOpensKeepsItsStatus() async throws {
        let fixture = try await SCP11bFixture()
        _ = try await fixture.service.pair(serial: serial, pin: "123456")
        let first = try #require(try await fixture.service.status())
        let reads = fixture.vault.reads
        let verifies = await fixture.card.verifyAttempts
        let second = try #require(try await fixture.service.status())
        #expect(second == first)
        guard case .attested = second.verification else {
            Issue.record("the remembered attestation was lost")
            return
        }
        #expect(fixture.vault.reads == reads)
        #expect(await fixture.card.verifyAttempts == verifies)
    }

    @Test func aSecurityDomainResetAfterPairingIsReportedAndNeverUsedInTheClear() async throws {
        let fixture = try await SCP11bFixture()
        _ = try await fixture.service.pair(serial: serial, pin: "123456")
        let reads = fixture.vault.reads
        let verifies = await fixture.card.verifyAttempts
        fixture.cards.all = []
        _ = try await fixture.service.statuses()
        // A reset makes a new SCP11b key, which is not the one pinned.
        await fixture.card.resetSecurityDomain()
        fixture.cards.all = [fixture.card]

        await #expect(throws: SecureChannelError.securityDomainKeyChanged) {
            try await fixture.service.sign(digest, keyID: fixture.keyID)
        }
        await #expect(throws: SecureChannelError.securityDomainKeyChanged) {
            try await fixture.service.connect(serial: serial)
        }
        let status = try #require(try await fixture.service.status())
        #expect(status.isPaired && status.verification == .failed(.securityDomainKeyChanged))
        #expect(fixture.vault.reads == reads, "the PIN was not read")
        #expect(await fixture.card.verifyAttempts == verifies, "and nothing was sent in its place")

        // Forgetting and pairing again pins the new key.
        _ = try await fixture.service.unpair(serial: serial)
        #expect(try await fixture.service.pair(serial: serial, pin: "123456").channel == .scp11b(verified: true))
        _ = try await fixture.service.sign(digest, keyID: fixture.keyID)
        #expect(await fixture.card.clearVerifies == 0)
    }

    @Test func aYubiKeyWithoutAnSCP11bKeyPairsWithoutAChannel() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        let relationships = FakeRelationshipStore()

        let status = try await makeService(cards: [card], relationships: relationships).pair(serial: serial, pin: "123456")

        #expect(status.channel == .none)
        #expect(try #require(try relationships.record(serial: serial)).securityDomainKey == nil)
        #expect(await card.clearVerifies == 1)
    }

    @Test func thePinnedKeySurvivesTheRecordBeingRenamed() async throws {
        let fixture = try await SCP11bFixture()
        _ = try await fixture.service.pair(serial: serial, pin: "123456")
        var record = try #require(try fixture.relationships.record(serial: serial))
        let key = try #require(record.securityDomainKey)
        record.name = "An older name"
        try fixture.relationships.save(record, serial: serial)
        fixture.cards.all = []
        _ = try await fixture.service.statuses()
        fixture.cards.all = [fixture.card]

        _ = try await fixture.service.statuses()
        #expect(try fixture.relationships.record(serial: serial) == RelationshipRecord(kind: .paired, name: FakeAttestor.name, securityDomainKey: key))
    }

    @Test func aPairedYubiKeyKeepsItsChannelInTheListWhileUnplugged() async throws {
        let fixture = try await SCP11bFixture()
        _ = try await fixture.service.pair(serial: serial, pin: "123456")
        fixture.cards.all = []

        #expect(try await fixture.service.status()?.channel == .scp11b(verified: true))
    }

    @Test func anOwnedYubiKeysChannelIsSCP03() async throws {
        let fixture = try await OwnershipFixture()
        #expect(try await fixture.service.takeOwnership(serial: serial, recoverable: true).channel == .scp03)
        #expect(try await fixture.service.status()?.channel == .scp03)
    }
}

@Suite struct SecurityDomainKeyTests {
    private typealias Reader = YubicoSecurityDomainKeyReader
    private typealias Fixture = SecurityDomainFixture

    @Test func theKeyIsTheLastCertificatesAndIsVerifiedThroughTheOnesBeforeIt() throws {
        let key = try #require(Reader.key(bundle: [Fixture.device, Fixture.leaf], authorities: [Fixture.authority]))
        #expect(key == SecurityDomainKey(point: Fixture.leafKey.publicKey.x963Representation, isVerified: true))
        #expect(key.params != nil)
    }

    @Test func aChainToAnotherAuthorityIsPinnedUnverified() throws {
        let key = try #require(Reader.key(bundle: [Fixture.device, Fixture.leaf], authorities: [Fixture.other]))
        #expect(key == SecurityDomainKey(point: Fixture.leafKey.publicKey.x963Representation, isVerified: false))
    }

    @Test func aCertificateWithoutItsIssuerIsPinnedUnverified() throws {
        let key = try #require(Reader.key(bundle: [Fixture.leaf], authorities: [Fixture.authority]))
        #expect(!key.isVerified)
    }

    @Test func anAuthoritysOwnCertificateDoesNotVouchForAKeyItDidNotSign() throws {
        // The device certificate chains to the authority, but it is not the Security Domain's key.
        let key = try #require(Reader.key(bundle: [Fixture.leaf, Fixture.device], authorities: [Fixture.authority]))
        #expect(key.point != Fixture.leafKey.publicKey.x963Representation)
    }

    @Test func noCertificateMeansNoKey() {
        #expect(Reader.key(bundle: [], authorities: [Fixture.authority]) == nil)
        #expect(Reader.key(bundle: [Data([0x30, 0x00])], authorities: [Fixture.authority]) == nil)
    }

    @Test func noAuthorityVerifiesNothing() throws {
        #expect(try #require(Reader.key(bundle: [Fixture.device, Fixture.leaf], authorities: [])).isVerified == false)
    }

    @Test func yubicosAuthoritiesAreTheirSecurityDomainOnesAndDoNotVouchForTheTestChain() throws {
        let names = YubicoSecurityDomainCAs.all.compactMap { der in
            SecCertificateCreateWithData(nil, der as CFData).flatMap { SecCertificateCopySubjectSummary($0) as String? }
        }
        #expect(names == ["Yubico SD Attestation A 1", "Yubico SD Attestation B 1", "Yubico SD Attestation B2 1"])
        let key = try #require(Reader.key(bundle: [Fixture.device, Fixture.leaf], authorities: YubicoSecurityDomainCAs.all))
        #expect(!key.isVerified)
    }

    @Test func aStoredPointThatIsNotAKeyOpensNoChannel() {
        #expect(SecurityDomainKey(point: Data([4, 1, 2, 3]), isVerified: true).params == nil)
    }

    @Test func recordsFromBeforeKeysWerePinnedStillDecode() throws {
        let old = Data(#"{"kind":"paired","name":"YubiKey 5C Nano"}"#.utf8)
        #expect(try JSONDecoder().decode(RelationshipRecord.self, from: old) == RelationshipRecord(kind: .paired, name: "YubiKey 5C Nano"))
    }
}

@Suite struct TouchTests {
    private let context = SigningContext(
        processes: [RequesterProcess(pid: 42, path: "/usr/bin/ssh", signature: .signed(identifier: "com.apple.ssh", authority: "Apple"))],
        summary: "/usr/bin/ssh, signed by Apple as com.apple.ssh",
        user: "git"
    )

    /// The state once a touch is waited for, or as it stands after a while.
    private func waiting(_ service: Service, after generation: UInt64) async -> TouchState {
        await service.touches.state(after: generation, timeout: .seconds(10))
    }

    @Test func aSlotThatNeedsATouchSaysWhoIsWaitingUntilItIsTouched() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce, touchPolicy: FakeCard.touchPolicyAlways)
        let service = paired.service()
        let before = await service.touches.state
        #expect(before.pending == nil)

        let signing = Task { [keyID = paired.keyID, context] in try await service.sign(digest, keyID: keyID, context: context) }
        let state = await waiting(service, after: before.generation)
        let pending = try #require(state.pending)
        #expect(pending.serial == serial)
        #expect(pending.yubiKeyName == FakeAttestor.name)
        #expect(pending.slot == 0x9a)
        #expect(pending.slotName == "Authentication")
        #expect(pending.keyType == "ECDSA P-256")
        #expect(!pending.cachesTouch)
        #expect(pending.context == context)
        #expect(await paired.card.signatures == 0)

        paired.card.finger.touch()
        paired.expectValid(try await signing.value, of: digest)
        let after = await service.touches.state
        #expect(after.pending == nil)
        #expect(after.generation != state.generation)
    }

    @Test func aSlotThatNeedsNoTouchSaysNothing() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service()
        let before = await service.touches.state

        _ = try await service.sign(digest, keyID: paired.keyID, context: context)
        #expect(await service.touches.state == before)
    }

    @Test func givingUpRefusesTheRequesterAtOnceAndDropsALateSignature() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce, touchPolicy: FakeCard.touchPolicyAlways)
        let service = paired.service()
        let before = await service.touches.state

        let signing = Task { [keyID = paired.keyID, context] in try await service.sign(digest, keyID: keyID, context: context) }
        let pending = try #require(await waiting(service, after: before.generation).pending)

        #expect(await service.touches.cancel(id: pending.id))
        await #expect(throws: DaemonError.canceledByUser) { try await signing.value }
        #expect(await service.touches.state.pending == nil)
        #expect(await !service.touches.cancel(id: pending.id))

        // The YubiKey still holds the request, and the next operation waits for it to let go.
        paired.card.finger.touch()
        #expect(try await service.keys().map(\.id) == [paired.keyID])
        #expect(await paired.card.signatures == 1)
    }

    @Test func aMissedTouchFailsTheSignatureAndLeavesTheYubiKeyConnected() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce, touchPolicy: FakeCard.touchPolicyAlways)
        let service = paired.service()

        // Whether the YubiKey was connected already or the signature connected it.
        for _ in 0..<2 {
            let before = await service.touches.state
            let signing = Task { [keyID = paired.keyID, context] in try await service.sign(digest, keyID: keyID, context: context) }
            _ = try #require(await waiting(service, after: before.generation).pending)
            paired.card.finger.stayAway()

            await #expect(throws: DaemonError.touchNotGiven) { try await signing.value }
            #expect(await service.touches.state.pending == nil)
            #expect(try await service.status()?.isConnected == true)
        }
        // Touch ID was asked once, to connect, and never again for the touch that was missed.
        #expect(paired.vault.reads == 1)
        #expect(await paired.card.verifyAttempts == 1)

        let before = await service.touches.state
        let signing = Task { [keyID = paired.keyID, context] in try await service.sign(digest, keyID: keyID, context: context) }
        _ = try #require(await waiting(service, after: before.generation).pending)
        paired.card.finger.touch()
        paired.expectValid(try await signing.value, of: digest)
        #expect(paired.vault.reads == 1)
    }

    @Test func aWaitThatEndsBeforeItIsShownIsNeverShown() async throws {
        let monitor = TouchMonitor()
        let before = await monitor.state
        let wait = await monitor.begin(after: .milliseconds(50), cancel: {}) { id in
            PendingTouch(id: id, serial: serial, yubiKeyName: nil, slot: 0x9a, slotName: "Authentication", keyType: "ECDSA P-256", context: nil)
        }
        await monitor.end(wait)

        #expect(await monitor.state(after: before.generation, timeout: .milliseconds(150)) == before)
    }

    @Test func aDelayedWaitIsShownOnceItsDelayHasPassed() async throws {
        let monitor = TouchMonitor()
        let before = await monitor.state
        _ = await monitor.begin(after: .milliseconds(20), cancel: {}) { id in
            PendingTouch(id: id, serial: serial, yubiKeyName: nil, slot: 0x9a, slotName: "Authentication", keyType: "ECDSA P-256", context: nil)
        }

        #expect(await monitor.state.pending == nil)
        #expect(await monitor.state(after: before.generation, timeout: .seconds(10)).pending?.slot == 0x9a)
    }

    @Test func aCachedSlotSaysItsTouchStandsForMoreThanOneSignature() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce, touchPolicy: FakeCard.touchPolicyCached)
        let service = paired.service()
        // The fake signs a cached slot at once, so the wait is seen by holding the card up.
        await paired.card.holdSignatures()
        let before = await service.touches.state

        let signing = Task { [keyID = paired.keyID, context] in try await service.sign(digest, keyID: keyID, context: context) }
        let pending = try #require(await waiting(service, after: before.generation).pending)
        #expect(pending.cachesTouch)

        paired.card.finger.touch()
        paired.expectValid(try await signing.value, of: digest)
    }

    @Test func aStaleGenerationIsAnsweredAtOnce() async throws {
        let monitor = TouchMonitor()
        let state = await monitor.state
        #expect(await monitor.state(after: state.generation &+ 7, timeout: .seconds(60)) == state)
    }
}

/// An attestor whose report lists the card's keys, as the real one's does.
private var slotReadingAttestor: FakeAttestor {
    var attestor = FakeAttestor()
    attestor.readsSlots = true
    return attestor
}

private func slots(of status: YubiKeyStatus?) -> [SlotSummary] {
    guard case .attested(let slots) = status?.verification else { return [] }
    return slots
}

@Suite struct KeySettingsTests {
    @Test func aKeyThatIsNotOfferedIsNeitherListedNorSigns() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service()
        #expect(try await service.keys().count == 1)

        _ = try await service.setKeySettings(serial: serial, slot: 0x9A, settings: KeySettings(offersToSSH: false))

        #expect(try await service.keys().isEmpty)
        await #expect(throws: DaemonError.keyNotFound) {
            try await service.sign(digest, keyID: paired.keyID)
        }
        #expect(await paired.card.signatures == 0)
        #expect(await paired.card.verifyAttempts == 0, "a key nobody may use costs no Touch ID and no PIN")
    }

    @Test func aConnectedYubiKeyStopsOfferingAKeyAtOnce() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service()
        paired.expectValid(try await service.sign(digest, keyID: paired.keyID), of: digest)
        #expect(try await service.status()?.isConnected == true)

        _ = try await service.setKeySettings(serial: serial, slot: 0x9A, settings: KeySettings(offersToSSH: false))

        #expect(try await service.keys().isEmpty)
        await #expect(throws: DaemonError.keyNotFound) {
            try await service.sign(digest, keyID: paired.keyID)
        }
        #expect(try await service.status()?.isConnected == true)

        _ = try await service.setKeySettings(serial: serial, slot: 0x9A, settings: KeySettings())
        paired.expectValid(try await service.sign(digest, keyID: paired.keyID), of: digest)
    }

    @Test func aCommentReplacesTheKeysLabelAndTheDefaultRestoresIt() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service()
        let standard = "Authentication 9A (YubiKey \(serial))"
        #expect(try await service.keys().first?.label == standard)

        _ = try await service.setKeySettings(serial: serial, slot: 0x9A, settings: KeySettings(comment: "  work\n"))

        let key = try #require(try await service.keys().first)
        #expect(key.label == "work")
        #expect(key.id == paired.keyID, "the key is the same under another name")
        #expect(try paired.relationships.record(serial: serial)?.keySettings == ["9A": KeySettings(comment: "work")])

        _ = try await service.setKeySettings(serial: serial, slot: 0x9A, settings: KeySettings(comment: ""))

        #expect(try await service.keys().first?.label == standard)
        #expect(try paired.relationships.record(serial: serial)?.keySettings == nil, "the defaults are kept by keeping nothing")
    }

    @Test func settingsChangeNothingOnTheYubiKey() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service()

        _ = try await service.setKeySettings(serial: serial, slot: 0x9A, settings: KeySettings(offersToSSH: false, comment: "work"))

        #expect(await paired.card.verifyAttempts == 0)
        #expect(await paired.card.objects.isEmpty)
        #expect(await paired.card.managementKeyIsDefault)
        #expect(paired.vault.reads == 0)
    }

    @Test func theStatusCarriesEachKeyAndWhatIsKeptForIt() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce, touchPolicy: FakeCard.touchPolicyCached)
        let point = try #require(await paired.card.publicKey(in: 0x9A))
        let service = paired.service(attestor: slotReadingAttestor)

        var slot = try #require(slots(of: try await service.status()).first)
        #expect(slot.slot == 0x9A && slot.name == "Authentication")
        #expect(slot.algorithm == "ECDSA P-256")
        #expect(slot.publicKey == .ec(point: point))
        #expect(slot.isOffered && slot.isSupported && slot.isAttested)
        #expect(slot.comment == "Authentication 9A (YubiKey \(serial))")
        #expect(slot.pinPolicy == .once && slot.touchPolicy == .cached)

        // The attestation is remembered, and what is kept is read each time.
        let statuses = try await service.setKeySettings(
            serial: serial, slot: 0x9A, settings: KeySettings(offersToSSH: false, comment: "work"))
        slot = try #require(slots(of: statuses.first).first)
        #expect(!slot.isOffered && slot.isSupported)
        #expect(slot.comment == "work")
    }

    @Test func aYubiKeyThisMacDoesNotKnowKeepsNoSettings() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        _ = await card.generateKey(in: 0x9A, pinPolicy: FakeCard.pinPolicyOnce)
        let service = makeService(cards: [card])

        await #expect(throws: DaemonError.notPaired) {
            try await service.setKeySettings(serial: serial, slot: 0x9A, settings: KeySettings(offersToSSH: false))
        }
    }

    @Test func takingOwnershipStartsTheSettingsAfresh() async throws {
        let fixture = try await OwnershipFixture()
        _ = try await fixture.service.pair(serial: serial, pin: OwnershipFixture.theirPIN)
        _ = try await fixture.service.setKeySettings(serial: serial, slot: 0x9A, settings: KeySettings(offersToSSH: false))

        _ = try await fixture.service.takeOwnership(serial: serial, recoverable: true)

        #expect(try fixture.relationships.record(serial: serial)?.keySettings == nil)
        #expect(try await fixture.service.keys().count == 1)
    }
}

@Suite struct KeyManagementTests {
    /// An owned YubiKey, as taking ownership leaves it: a key in 9A and nothing else.
    private static func owned(attestor: FakeAttestor = FakeAttestor()) async throws -> OwnershipFixture {
        let fixture = try await OwnershipFixture(attestor: attestor)
        _ = try await fixture.service.takeOwnership(serial: serial, recoverable: true)
        return fixture
    }

    @Test func aNewKeyTakesItsSlotsRulesAndIsOffered() async throws {
        let fixture = try await Self.owned()
        let card = fixture.card
        let reads = fixture.vault.reads
        let clearVerifies = await card.clearVerifies

        _ = try await fixture.service.generateKey(serial: serial, request: KeyRequest(slot: 0x9C))

        #expect(await card.pinPolicy(in: 0x9C) == FakeCard.pinPolicyAlways)
        #expect(await card.touchPolicy(in: 0x9C) == FakeCard.touchPolicyAlways)
        #expect(fixture.vault.reads == reads + 1, "Touch ID is asked once, before the write")
        #expect(await card.clearVerifies == clearVerifies)
        let labels = try await fixture.service.keys().map(\.label)
        #expect(labels == ["Authentication 9A (YubiKey \(serial))", "Digital Signature 9C (YubiKey \(serial))"])
    }

    @Test func theRulesAndSettingsAskedForAreTheOnesTheKeyGets() async throws {
        let fixture = try await Self.owned()
        let request = KeyRequest(
            slot: 0x9D,
            pinPolicy: .never,
            touchPolicy: .always,
            settings: KeySettings(offersToSSH: false, comment: "decryption")
        )

        _ = try await fixture.service.generateKey(serial: serial, request: request)

        #expect(await fixture.card.pinPolicy(in: 0x9D) == FakeCard.pinPolicyNever)
        #expect(await fixture.card.touchPolicy(in: 0x9D) == FakeCard.touchPolicyAlways)
        #expect(
            try fixture.relationships.record(serial: serial)?.keySettings == ["9D": KeySettings(offersToSSH: false, comment: "decryption")]
        )
        #expect(try await fixture.service.keys().count == 1, "the new key is not offered")
    }

    @Test func aSlotThatHoldsAKeyIsNotOverwrittenUnlessAsked() async throws {
        let fixture = try await Self.owned()
        let key = await fixture.card.publicKey(in: 0x9A)

        await #expect(throws: PIVSetupError.slotOccupied(slot: 0x9A)) {
            try await fixture.service.generateKey(serial: serial, request: KeyRequest(slot: 0x9A))
        }
        #expect(await fixture.card.publicKey(in: 0x9A) == key)
    }

    @Test func replacingMakesANewKeyAndKeepsWhatWasSetForTheSlot() async throws {
        let fixture = try await Self.owned()
        _ = try await fixture.service.setKeySettings(serial: serial, slot: 0x9A, settings: KeySettings(comment: "work"))
        let old = try #require(try await fixture.service.keys().first)

        _ = try await fixture.service.generateKey(
            serial: serial,
            request: KeyRequest(slot: 0x9A, touchPolicy: .always, replaces: true)
        )

        let new = try #require(try await fixture.service.keys().first)
        #expect(new.id != old.id && new.publicKey != old.publicKey)
        #expect(new.label == "work")
        #expect(await fixture.card.touchPolicy(in: 0x9A) == FakeCard.touchPolicyAlways)
        await #expect(throws: DaemonError.keyNotFound) {
            try await fixture.service.sign(digest, keyID: old.id)
        }
    }

    @Test func anEmptySlotHasNothingToReplace() async throws {
        let fixture = try await Self.owned()

        await #expect(throws: KeyManagementError.slotEmpty(slot: 0x9C)) {
            try await fixture.service.generateKey(serial: serial, request: KeyRequest(slot: 0x9C, replaces: true))
        }
        #expect(await !fixture.card.hasKey(in: 0x9C))
    }

    @Test func aSlotThatHoldsNoPrivateKeyIsRefused() async throws {
        let fixture = try await Self.owned()

        // F9 holds the key that signs attestations.
        await #expect(throws: KeyManagementError.notAKeySlot(slot: 0xF9)) {
            try await fixture.service.generateKey(serial: serial, request: KeyRequest(slot: 0xF9, replaces: true))
        }
        await #expect(throws: KeyManagementError.notAKeySlot(slot: 0xF9)) {
            try await fixture.service.deleteKey(serial: serial, slot: 0xF9)
        }
    }

    @Test func deletingAKeyDestroysItAndWhatWasKeptForIt() async throws {
        let fixture = try await Self.owned()
        _ = try await fixture.service.generateKey(
            serial: serial,
            request: KeyRequest(slot: 0x9C, settings: KeySettings(comment: "commits"))
        )
        let reads = fixture.vault.reads

        _ = try await fixture.service.deleteKey(serial: serial, slot: 0x9C)

        #expect(await !fixture.card.hasKey(in: 0x9C))
        #expect(await fixture.card.hasKey(in: 0x9A))
        #expect(try fixture.relationships.record(serial: serial)?.keySettings == nil)
        #expect(fixture.vault.reads == reads + 1)
        #expect(try await fixture.service.keys().count == 1)
    }

    @Test func theLastGeneratedKeyIsNotDeleted() async throws {
        let fixture = try await Self.owned()

        await #expect(throws: KeyManagementError.lastGeneratedKey(slot: 0x9A)) {
            try await fixture.service.deleteKey(serial: serial, slot: 0x9A)
        }
        #expect(await fixture.card.hasKey(in: 0x9A))

        // An imported key beside it does not count: the YubiKey cannot attest it.
        _ = await fixture.card.importKey(in: 0x9D, pinPolicy: FakeCard.pinPolicyOnce)
        await #expect(throws: KeyManagementError.lastGeneratedKey(slot: 0x9A)) {
            try await fixture.service.deleteKey(serial: serial, slot: 0x9A)
        }
        // The imported key itself can go, since the generated one remains.
        _ = try await fixture.service.deleteKey(serial: serial, slot: 0x9D)
        #expect(await !fixture.card.hasKey(in: 0x9D))
    }

    @Test func anEmptySlotHasNothingToDelete() async throws {
        let fixture = try await Self.owned()

        await #expect(throws: KeyManagementError.slotEmpty(slot: 0x9C)) {
            try await fixture.service.deleteKey(serial: serial, slot: 0x9C)
        }
    }

    @Test func withoutTouchIDNothingIsWritten() async throws {
        let fixture = try await Self.owned()
        _ = try await fixture.service.generateKey(serial: serial, request: KeyRequest(slot: 0x9C))
        let key = await fixture.card.publicKey(in: 0x9A)
        fixture.vault.readError = PINVaultError.canceledByUser

        await #expect(throws: PINVaultError.canceledByUser) {
            try await fixture.service.generateKey(serial: serial, request: KeyRequest(slot: 0x9D))
        }
        await #expect(throws: PINVaultError.canceledByUser) {
            try await fixture.service.generateKey(serial: serial, request: KeyRequest(slot: 0x9A, replaces: true))
        }
        await #expect(throws: PINVaultError.canceledByUser) {
            try await fixture.service.deleteKey(serial: serial, slot: 0x9C)
        }
        #expect(await !fixture.card.hasKey(in: 0x9D))
        #expect(await fixture.card.publicKey(in: 0x9A) == key)
        #expect(await fixture.card.hasKey(in: 0x9C))
    }

    @Test func aPairedYubiKeyIsNeverWritten() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        let key = await paired.card.publicKey(in: 0x9A)
        _ = await paired.card.generateKey(in: 0x9C, pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service()

        await #expect(throws: DaemonError.notOwned) {
            try await service.generateKey(serial: serial, request: KeyRequest(slot: 0x9D))
        }
        await #expect(throws: DaemonError.notOwned) {
            try await service.generateKey(serial: serial, request: KeyRequest(slot: 0x9A, replaces: true))
        }
        await #expect(throws: DaemonError.notOwned) {
            try await service.deleteKey(serial: serial, slot: 0x9C)
        }
        #expect(await paired.card.publicKey(in: 0x9A) == key)
        #expect(await paired.card.hasKey(in: 0x9C))
        #expect(await !paired.card.hasKey(in: 0x9D))
        #expect(paired.vault.reads == 0, "it is refused before Touch ID is asked")
        #expect(await paired.card.verifyAttempts == 0)
    }

    @Test func aYubiKeyThisMacDoesNotKnowIsNeverWritten() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        _ = await card.generateKey(in: 0x9A, pinPolicy: FakeCard.pinPolicyOnce)
        let service = makeService(cards: [card])

        await #expect(throws: DaemonError.notOwned) {
            try await service.generateKey(serial: serial, request: KeyRequest(slot: 0x9C))
        }
        #expect(await !card.hasKey(in: 0x9C))
    }

    @Test func anOwnedYubiKeyWhoseStoredPINIsLostIsNotWritten() async throws {
        let fixture = try await Self.owned()
        try fixture.vault.unpair(serial: serial)

        await #expect(throws: DaemonError.storedPINLost) {
            try await fixture.service.generateKey(serial: serial, request: KeyRequest(slot: 0x9C))
        }
        #expect(await !fixture.card.hasKey(in: 0x9C))
    }

    @Test func aYubiKeyThatIsNotPluggedInIsReported() async throws {
        let fixture = try await Self.owned()
        fixture.cards.all = []

        await #expect(throws: DaemonError.noYubiKey) {
            try await fixture.service.generateKey(serial: serial, request: KeyRequest(slot: 0x9C))
        }
        await #expect(throws: DaemonError.noYubiKey) {
            try await fixture.service.attestedKey(serial: serial, slot: 0x9A)
        }
    }

    @Test func aManagementKeyChangedElsewhereIsReportedAndNothingIsWritten() async throws {
        let fixture = try await Self.owned()
        await fixture.card.setManagementKey(Data(repeating: 0x42, count: 24))

        await #expect(throws: PIVSetupError.managementKeyRejected) {
            try await fixture.service.generateKey(serial: serial, request: KeyRequest(slot: 0x9C))
        }
        #expect(await !fixture.card.hasKey(in: 0x9C))
    }

    @Test func writingDisconnectsAConnectedYubiKeyAndShowsTheNewKeyAtOnce() async throws {
        let fixture = try await Self.owned(attestor: slotReadingAttestor)
        _ = try await fixture.service.connect(serial: serial)
        #expect(try await fixture.service.status()?.isConnected == true)
        #expect(slots(of: try await fixture.service.status()).map(\.slot) == [0x9A])

        let statuses = try await fixture.service.generateKey(serial: serial, request: KeyRequest(slot: 0x9C))

        #expect(statuses.first?.isConnected == false)
        #expect(await !fixture.card.isVerified, "a YubiKey that is let go is not left verified")
        let summaries = slots(of: statuses.first)
        #expect(summaries.map(\.slot) == [0x9A, 0x9C])
        #expect(summaries.last?.pinPolicy == .always && summaries.last?.touchPolicy == .always)
        #expect(summaries.last?.comment == "Digital Signature 9C (YubiKey \(serial))")

        let afterDelete = try await fixture.service.deleteKey(serial: serial, slot: 0x9C)
        #expect(slots(of: afterDelete.first).map(\.slot) == [0x9A])
    }

    @Test func anAttestationIsTheKeysCertificateAndTheOneThatSignedIt() async throws {
        let fixture = try await Self.owned()
        await fixture.card.installAttestationIntermediate()
        let reads = fixture.vault.reads

        let key = try await fixture.service.attestedKey(serial: serial, slot: 0x9A)
        let pem = key.attestation

        #expect(key.publicKey.hasPrefix("ecdsa-sha2-nistp256 "))
        #expect(key.publicKey.hasSuffix(" Authentication 9A (YubiKey \(serial))\n"))
        #expect(pem == KeyManagement.pem(FakeCard.attestation(of: 0x9A)) + KeyManagement.pem(FakeCard.attestationIntermediate))
        #expect(pem.hasPrefix("-----BEGIN CERTIFICATE-----\n"))
        #expect(pem.hasSuffix("-----END CERTIFICATE-----\n"))
        #expect(fixture.vault.reads == reads, "reading an attestation asks for no Touch ID")
        #expect(try await fixture.service.status()?.isConnected == false)
    }

    @Test func aConnectedYubiKeyStaysConnectedWhileItsAttestationIsRead() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        await paired.card.installAttestationIntermediate()
        let service = paired.service()
        _ = try await service.connect(serial: serial)

        let pem = try await service.attestedKey(serial: serial, slot: 0x9A).attestation

        #expect(pem.contains("BEGIN CERTIFICATE"))
        #expect(try await service.status()?.isConnected == true)
        paired.expectValid(try await service.sign(digest, keyID: paired.keyID), of: digest)
        #expect(paired.vault.reads == 1, "the signature needed no second Touch ID")
    }

    @Test func anImportedKeyAndAnEmptySlotHaveNoAttestation() async throws {
        let paired = try await PairedCard(pinPolicy: FakeCard.pinPolicyOnce)
        _ = await paired.card.importKey(in: 0x9D, pinPolicy: FakeCard.pinPolicyOnce)
        let service = paired.service()

        await #expect(throws: KeyManagementError.notAttestable(slot: 0x9D)) {
            try await service.attestedKey(serial: serial, slot: 0x9D)
        }
        await #expect(throws: KeyManagementError.slotEmpty(slot: 0x9C)) {
            try await service.attestedKey(serial: serial, slot: 0x9C)
        }
        #expect(await paired.card.attestations == 0)
    }

    @Test func anUnknownYubiKeysAttestationIsNotRead() async throws {
        let card = FakeCard(serial: UInt32(serial), correctPIN: "123456")
        _ = await card.generateKey(in: 0x9A, pinPolicy: FakeCard.pinPolicyOnce)
        let service = makeService(cards: [card])

        await #expect(throws: DaemonError.notPaired) {
            try await service.attestedKey(serial: serial, slot: 0x9A)
        }
        #expect(await card.attestations == 0)
    }

    @Test func errorsReachTheAppByName() {
        #expect(DaemonError(KeyManagementError.slotEmpty(slot: 0x9C)) == .slotEmpty(slot: 0x9C))
        #expect(DaemonError(KeyManagementError.lastGeneratedKey(slot: 0x9A)) == .lastGeneratedKey(slot: 0x9A))
        #expect(DaemonError(KeyManagementError.notAttestable(slot: 0x9D)) == .notAttestable(slot: 0x9D))
        #expect(DaemonError(KeyManagementError.unsupportedByFirmware) == .unsupportedByFirmware)
        #expect(DaemonError(KeyManagementError.notAKeySlot(slot: 0xF9)) == .other("Slot F9 can't hold a key."))
        #expect(
            DaemonError(PIVSessionError.featureNotSupported(source: .here()))
                == .other("This YubiKey's firmware is too old for Cayk, which needs firmware 5.3 or later.")
        )
    }

    @Test func aRecordFromBeforeKeySettingsStillReads() throws {
        let old = Data(#"{"kind":"owned","name":"YubiKey 5C"}"#.utf8)
        let record = try JSONDecoder().decode(RelationshipRecord.self, from: old)
        #expect(record == RelationshipRecord(kind: .owned, name: "YubiKey 5C"))
        #expect(record.settings(slot: 0x9A) == .default)
    }
}
