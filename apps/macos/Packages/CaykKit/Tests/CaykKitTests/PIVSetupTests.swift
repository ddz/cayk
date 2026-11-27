import CaykXPC
import Foundation
import Testing
import YubiKit

@testable import CaykKit

@Suite struct PIVSetupTests {
    private func card() -> FakeCard {
        FakeCard(serial: UInt32(serial), correctPIN: FakeCard.factoryPIN, reportsMetadata: true)
    }

    /// A setup over the channel, as `KeyService` runs it: the card already holds the set.
    private func setup(
        _ card: FakeCard,
        managementKeys: FakeManagementKeyStore = FakeManagementKeyStore()
    ) async throws -> PIVSetup {
        let keys = try ChannelKeySet.random()
        await card.install(keys)
        return PIVSetup(
            connection: FakeConnection(card: card),
            serial: serial,
            scpKeyParams: keys.params,
            managementKeys: managementKeys
        )
    }

    private let firstTime = FirstTimeSetup(
        currentPIN: FakeCard.factoryPIN,
        newPIN: "654321",
        currentPUK: FakeCard.factoryPUK,
        newPUK: "87654321"
    )

    @Test func aFreshYubiKeyIsAllFactoryDefaults() async throws {
        let state = try await setup(card()).state()
        #expect(state == SetupState(pinIsDefault: true, pukIsDefault: true, managementKey: .factoryDefault, hasSSHKey: false, pinRetriesRemaining: 3))
    }

    @Test func stateCanBeReadInTheClearBeforeAnyChannelExists() async throws {
        let card = card()
        let setup = PIVSetup(
            connection: FakeConnection(card: card),
            serial: serial,
            scpKeyParams: nil,
            managementKeys: FakeManagementKeyStore()
        )
        #expect(try await setup.state().pinIsDefault)
        #expect(await card.secureCommands == 0)
    }

    @Test func firstTimeSetupReplacesPINAndPUKAndKeepsAManagementKeyOnTheMac() async throws {
        let card = card()
        let managementKeys = FakeManagementKeyStore()

        let state = try await setup(card, managementKeys: managementKeys).setUp(firstTime)

        #expect(state == SetupState(pinIsDefault: false, pukIsDefault: false, managementKey: .storedOnMac, hasSSHKey: false, pinRetriesRemaining: 3))
        #expect(await card.pin == "654321")
        #expect(await card.puk == "87654321")
        #expect(await !card.managementKeyIsDefault)
        #expect(try managementKeys.key(serial: serial) == (await card.managementKey))
        #expect(await card.objects.isEmpty, "nothing is written to the YubiKey's data objects")
        #expect(await card.clearVerifies == 0)
    }

    @Test func aWrongCurrentPINStopsSetupBeforeAnythingChanges() async throws {
        let card = card()
        var request = firstTime
        request.currentPIN = "000000"
        let managementKeys = FakeManagementKeyStore()

        await #expect(throws: PINPairingError.wrongPIN(retriesRemaining: 2)) {
            try await setup(card, managementKeys: managementKeys).setUp(request)
        }
        #expect(await card.pin == FakeCard.factoryPIN)
        #expect(await card.puk == FakeCard.factoryPUK)
        #expect(await card.managementKeyIsDefault)
        #expect(try managementKeys.key(serial: serial) == nil)
    }

    @Test func aWrongCurrentPUKIsReported() async throws {
        let card = card()
        var request = firstTime
        request.currentPUK = "00000000"

        await #expect(throws: PIVSetupError.wrongPUK(retriesRemaining: 2)) {
            try await setup(card).setUp(request)
        }
        // The PIN had already changed, so the user retries with the new one.
        #expect(await card.pin == "654321")
    }

    @Test func theFactoryManagementKeyGeneratesTheSSHKeyWithoutAPIN() async throws {
        let card = card()

        let state = try await setup(card).generateSSHKey(SSHKeyRequest())

        #expect(state.hasSSHKey)
        #expect(await card.hasKey(in: 0x9a))
        #expect(await card.pinPolicy(in: 0x9a) == FakeCard.pinPolicyOnce)
        #expect(await card.touchPolicy(in: 0x9a) == FakeCard.touchPolicyCached)
        #expect(await card.verifyAttempts == 0)
    }

    @Test func theStoredManagementKeyGeneratesTheSSHKeyWithoutAPIN() async throws {
        let card = card()
        let setup = try await setup(card)
        _ = try await setup.setUp(firstTime)

        #expect(try await setup.generateSSHKey(SSHKeyRequest()).hasSSHKey)
        #expect(await card.hasKey(in: 0x9a))
        #expect(await card.verifyAttempts == 0)
    }

    @Test func aManagementKeyNobodyHasIsReported() async throws {
        let card = card()
        await card.setManagementKey(Data(repeating: 0x42, count: 24))

        await #expect(throws: PIVSetupError.managementKeyRequired) {
            try await setup(card).generateSSHKey(SSHKeyRequest())
        }
        #expect(await !card.hasKey(in: 0x9a))
    }

    @Test func anOccupiedSlotIsNeverOverwritten() async throws {
        let card = card()
        _ = await card.generateKey(in: 0x9a, pinPolicy: FakeCard.pinPolicyAlways)

        await #expect(throws: PIVSetupError.slotOccupied(slot: 0x9a)) {
            try await setup(card).generateSSHKey(SSHKeyRequest())
        }
        #expect(await card.pinPolicy(in: 0x9a) == FakeCard.pinPolicyAlways)
    }

    @Test func aCustomManagementKeyMustBeProvided() async throws {
        let card = card()
        let custom = Data(repeating: 0x42, count: 24)
        await card.setManagementKey(custom)
        let setup = try await setup(card)

        #expect(try await setup.state().managementKey == .custom)
        await #expect(throws: PIVSetupError.managementKeyRequired) {
            try await setup.generateSSHKey(SSHKeyRequest())
        }
        await #expect(throws: PIVSetupError.managementKeyRejected) {
            try await setup.generateSSHKey(SSHKeyRequest(managementKey: Data(repeating: 0x43, count: 24)))
        }
        #expect(try await setup.generateSSHKey(SSHKeyRequest(managementKey: custom)).hasSSHKey)

        // First-time setup with a custom key sets a new one, which Cayk then keeps.
        var request = firstTime
        request.managementKey = custom
        #expect(try await setup.setUp(request).managementKey == .storedOnMac)
    }

    @Test func resetRestoresTheFactoryStateAndForgetsTheManagementKey() async throws {
        let card = card()
        let managementKeys = FakeManagementKeyStore()
        let setup = try await setup(card, managementKeys: managementKeys)
        _ = try await setup.setUp(firstTime)
        _ = try await setup.generateSSHKey(SSHKeyRequest())

        let state = try await setup.reset()

        #expect(state == SetupState(pinIsDefault: true, pukIsDefault: true, managementKey: .factoryDefault, hasSSHKey: false, pinRetriesRemaining: 3))
        #expect(await card.pin == FakeCard.factoryPIN)
        #expect(await !card.hasKey(in: 0x9a))
        #expect(try managementKeys.key(serial: serial) == nil)
        #expect(await !card.hasFactoryKeySet, "the Security Domain is not touched")
    }
}
