import CryptoKit
import Foundation
import Security
import Testing

@testable import CaykAgent

/// Builds requests and reads replies, as a client would.
enum Client {
    static func requestIdentities() -> Data { Data([11]) }

    static func sign(_ key: SSHPublicKey, message: Data, flags: UInt32 = 0) -> Data {
        var writer = WireWriter()
        writer.byte(13)
        writer.string(key.blob)
        writer.string(message)
        writer.uint32(flags)
        return writer.data
    }

    static func removeIdentity(_ key: SSHPublicKey) -> Data {
        var writer = WireWriter()
        writer.byte(18)
        writer.string(key.blob)
        return writer.data
    }

    static func removeAll() -> Data { Data([19]) }

    /// With `constraints` the constrained request is sent.
    static func addSmartcard(_ provider: String, pin: String = "", constraints: Data? = nil) -> Data {
        var writer = WireWriter()
        writer.byte(constraints == nil ? 20 : 26)
        writer.text(provider)
        writer.text(pin)
        if let constraints { writer.raw(constraints) }
        return writer.data
    }

    static func removeSmartcard(_ provider: String) -> Data {
        var writer = WireWriter()
        writer.byte(21)
        writer.text(provider)
        writer.text("")
        return writer.data
    }

    static func lock(_ passphrase: String) -> Data {
        var writer = WireWriter()
        writer.byte(22)
        writer.text(passphrase)
        return writer.data
    }

    static func unlock(_ passphrase: String) -> Data {
        var writer = WireWriter()
        writer.byte(23)
        writer.text(passphrase)
        return writer.data
    }

    static func extensionRequest(_ name: String) -> Data {
        var writer = WireWriter()
        writer.byte(27)
        writer.text(name)
        return writer.data
    }

    static let confirmConstraint = Data([2])

    static func lifetimeConstraint(seconds: UInt32) -> Data {
        var writer = WireWriter()
        writer.byte(1)
        writer.uint32(seconds)
        return writer.data
    }

    static func extensionConstraint(_ name: String) -> Data {
        var writer = WireWriter()
        writer.byte(255)
        writer.text(name)
        return writer.data
    }

    static func identities(in reply: Data) throws -> [(key: SSHPublicKey, comment: String)] {
        var reader = WireReader(reply)
        try #require(try reader.byte() == 12)
        let count = try reader.uint32()
        var identities: [(SSHPublicKey, String)] = []
        for _ in 0..<count {
            identities.append((try SSHPublicKey(blob: try reader.string()), try reader.text()))
        }
        try reader.finish()
        return identities
    }

    static func signature(in reply: Data) throws -> (type: String, blob: Data) {
        var reader = WireReader(reply)
        try #require(try reader.byte() == 14)
        var inner = WireReader(try reader.string())
        try reader.finish()
        let type = try inner.text()
        let blob = try inner.string()
        try inner.finish()
        return (type, blob)
    }
}

let failure = Data([5])
let success = Data([6])

@Suite struct AgentTests {
    let backend: SoftwareBackend
    let agent: Agent
    let ecdsa: SoftwareBackend.Key
    let rsa: SoftwareBackend.Key
    let message = Data("sign me".utf8)

    init() throws {
        ecdsa = try SoftwareBackend.ecdsaKey(id: 1, comment: "Authentication 9A (YubiKey 1)")
        rsa = try SoftwareBackend.rsaKey(id: 2, comment: "Digital Signature 9C (YubiKey 1)")
        backend = SoftwareBackend(keys: [ecdsa, rsa])
        agent = Agent(backend: backend)
    }

    func send(_ request: Data, to agent: Agent? = nil) async -> Data {
        let agent = agent ?? self.agent
        let session = await agent.open()
        let reply = await agent.handle(request, session: session)
        await agent.close(session)
        return reply
    }

    @Test func listsEveryBackendKey() async throws {
        let identities = try Client.identities(in: await send(Client.requestIdentities()))
        #expect(identities.map(\.key) == [ecdsa.agentKey.publicKey, rsa.agentKey.publicKey])
        #expect(identities.map(\.comment) == [ecdsa.agentKey.comment, rsa.agentKey.comment])
    }

    @Test func signsECDSAOverSHA256() async throws {
        let (type, blob) = try Client.signature(in: await send(Client.sign(ecdsa.agentKey.publicKey, message: message)))
        #expect(type == "ecdsa-sha2-nistp256")

        var reader = WireReader(blob)
        let r = try reader.mpint()
        let s = try reader.mpint()
        try reader.finish()
        let raw = Data(repeating: 0, count: 32 - r.count) + r + Data(repeating: 0, count: 32 - s.count) + s
        guard case .ecdsa(_, let point) = ecdsa.agentKey.publicKey else { Issue.record("not ECDSA"); return }
        let publicKey = try P256.Signing.PublicKey(x963Representation: point)
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: raw)
        #expect(publicKey.isValidSignature(signature, for: SHA256.hash(data: message)))
        #expect(backend.confirmations == [false])
    }

    @Test(arguments: [(UInt32(2), "rsa-sha2-256"), (UInt32(4), "rsa-sha2-512"), (UInt32(6), "rsa-sha2-256")])
    func signsRSAWithTheRequestedHash(flags: UInt32, expectedType: String) async throws {
        let (type, blob) = try Client.signature(in: await send(Client.sign(rsa.agentKey.publicKey, message: message, flags: flags)))
        #expect(type == expectedType)
        let algorithm: SecKeyAlgorithm =
            expectedType == "rsa-sha2-256" ? .rsaSignatureMessagePKCS1v15SHA256 : .rsaSignatureMessagePKCS1v15SHA512
        var error: Unmanaged<CFError>?
        #expect(SecKeyVerifySignature(rsa.publicKey, algorithm, message as CFData, blob as CFData, &error))
    }

    @Test func refusesRSAWithSHA1() async {
        #expect(await send(Client.sign(rsa.agentKey.publicKey, message: message, flags: 0)) == failure)
    }

    @Test func refusesKeysItDoesNotHave() async throws {
        let other = try SoftwareBackend.ecdsaKey(id: 9, comment: "elsewhere")
        #expect(await send(Client.sign(other.agentKey.publicKey, message: message)) == failure)
        #expect(await send(Client.removeIdentity(other.agentKey.publicKey)) == failure)
    }

    @Test func refusesPrivateKeys() async {
        #expect(await send(Data([17, 0, 0, 0, 0])) == failure)
        #expect(await send(Data([25, 0, 0, 0, 0])) == failure)
    }

    @Test func refusesMalformedRequests() async {
        #expect(await send(Data()) == failure)
        #expect(await send(Data([99])) == failure)
        #expect(await send(Client.requestIdentities() + Data([0])) == failure)
        #expect(await send(Data([13, 0, 0, 0])) == failure)
        #expect(await send(Data([27])) == failure)
    }

    @Test func removingAllHidesKeysUntilTheProviderIsAdded() async throws {
        #expect(await send(Client.removeAll()) == success)
        #expect(try Client.identities(in: await send(Client.requestIdentities())).isEmpty)
        #expect(await send(Client.sign(ecdsa.agentKey.publicKey, message: message)) == failure)

        #expect(await send(Client.addSmartcard("/usr/lib/other.so")) == failure)
        #expect(try Client.identities(in: await send(Client.requestIdentities())).isEmpty)

        #expect(await send(Client.addSmartcard("cayk", pin: "typed by mistake")) == success)
        #expect(try Client.identities(in: await send(Client.requestIdentities())).count == 2)
    }

    @Test func removingTheProviderHidesKeys() async throws {
        #expect(await send(Client.removeSmartcard("other")) == failure)
        #expect(await send(Client.removeSmartcard("cayk")) == success)
        #expect(try Client.identities(in: await send(Client.requestIdentities())).isEmpty)
    }

    @Test func removingOneKeyHidesOnlyThatKey() async throws {
        #expect(await send(Client.removeIdentity(ecdsa.agentKey.publicKey)) == success)
        let identities = try Client.identities(in: await send(Client.requestIdentities()))
        #expect(identities.map(\.key) == [rsa.agentKey.publicKey])
        #expect(await send(Client.sign(ecdsa.agentKey.publicKey, message: message)) == failure)
        #expect(await send(Client.addSmartcard("cayk")) == success)
        #expect(try Client.identities(in: await send(Client.requestIdentities())).count == 2)
    }

    @Test func confirmConstraintReachesTheBackend() async throws {
        #expect(await send(Client.addSmartcard("cayk", constraints: Client.confirmConstraint)) == success)
        _ = try Client.signature(in: await send(Client.sign(ecdsa.agentKey.publicKey, message: message)))
        #expect(backend.confirmations == [true])

        // Adding again without constraints clears them.
        #expect(await send(Client.addSmartcard("cayk")) == success)
        _ = try Client.signature(in: await send(Client.sign(ecdsa.agentKey.publicKey, message: message)))
        #expect(backend.confirmations == [true, false])
    }

    @Test func lifetimeConstraintExpiresKeys() async throws {
        let clock = Clock()
        let agent = Agent(backend: backend, now: { clock.now })
        #expect(await send(Client.addSmartcard("cayk", constraints: Client.lifetimeConstraint(seconds: 60)), to: agent) == success)
        #expect(try Client.identities(in: await send(Client.requestIdentities(), to: agent)).count == 2)

        clock.advance(by: 59)
        #expect(try Client.identities(in: await send(Client.requestIdentities(), to: agent)).count == 2)
        clock.advance(by: 2)
        #expect(try Client.identities(in: await send(Client.requestIdentities(), to: agent)).isEmpty)
        #expect(await send(Client.sign(ecdsa.agentKey.publicKey, message: message), to: agent) == failure)

        #expect(await send(Client.addSmartcard("cayk"), to: agent) == success)
        #expect(try Client.identities(in: await send(Client.requestIdentities(), to: agent)).count == 2)
    }

    @Test func unsupportedConstraintsFailTheRequest() async throws {
        #expect(await send(Client.removeAll()) == success)
        let constraints = Client.confirmConstraint + Client.extensionConstraint("restrict-destination-v00@openssh.com")
        #expect(await send(Client.addSmartcard("cayk", constraints: constraints)) == failure)
        #expect(try Client.identities(in: await send(Client.requestIdentities())).isEmpty)
        #expect(await send(Client.addSmartcard("cayk", constraints: Data([3, 0, 0, 0, 1]))) == failure)
        #expect(await send(Client.addSmartcard("cayk", constraints: Data([1, 0, 0, 0, 0]))) == failure)
    }

    @Test func lockingHidesKeysAndLocksTheBackend() async throws {
        #expect(await send(Client.lock("secret")) == success)
        #expect(backend.lockCount == 1)
        #expect(try Client.identities(in: await send(Client.requestIdentities())).isEmpty)
        #expect(await send(Client.sign(ecdsa.agentKey.publicKey, message: message)) == failure)
        #expect(await send(Client.addSmartcard("cayk")) == failure)
        #expect(await send(Client.lock("again")) == failure)
        #expect(await send(Client.extensionRequest("query")) == failure)

        #expect(await send(Client.unlock("wrong")) == failure)
        #expect(try Client.identities(in: await send(Client.requestIdentities())).isEmpty)
        #expect(await send(Client.unlock("secret")) == success)
        #expect(try Client.identities(in: await send(Client.requestIdentities())).count == 2)
        #expect(await send(Client.unlock("secret")) == failure)
    }

    @Test func answersTheQueryExtension() async throws {
        var reader = WireReader(await send(Client.extensionRequest("query")))
        #expect(try reader.byte() == 29)
        #expect(try reader.text() == "query")
        var names: [String] = []
        while !reader.isAtEnd { names.append(try reader.text()) }
        #expect(names == Agent.supportedExtensions)

        // A bind with nothing after the name cannot be parsed.
        #expect(await send(Client.extensionRequest("session-bind@openssh.com")) == Data([28]))
    }

    @Test func listsNothingWhileTheBackendIsUnavailable() async throws {
        backend.available = false
        #expect(try Client.identities(in: await send(Client.requestIdentities())).isEmpty)
        #expect(await send(Client.sign(ecdsa.agentKey.publicKey, message: message)) == failure)
        #expect(await send(Client.addSmartcard("cayk")) == failure)
        backend.available = true
        #expect(try Client.identities(in: await send(Client.requestIdentities())).count == 2)
    }
}

final class Clock: @unchecked Sendable {
    private let lock = NSLock()
    private var _now = Date(timeIntervalSinceReferenceDate: 1_000_000)

    var now: Date { lock.withLock { _now } }

    func advance(by seconds: TimeInterval) {
        lock.withLock { _now = _now.addingTimeInterval(seconds) }
    }
}
