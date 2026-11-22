import CryptoKit
import Foundation
import Testing

@testable import CaykAgent

@Suite struct SessionBindTests {
    let backend: SoftwareBackend
    let agent: Agent
    let hostA = Ed25519Key()
    let hostB = Ed25519Key()
    let sidA = Data(repeating: 1, count: 32)
    let sidB = Data(repeating: 2, count: 32)

    init() throws {
        backend = SoftwareBackend(keys: [try SoftwareBackend.ecdsaKey(id: 1, comment: "ec")])
        agent = Agent(backend: backend)
    }

    @Test func bindsOnceAndTheSameBindAgain() async {
        let connection = await Connection(agent)
        #expect(await connection.send(Client.bind(hostA, sessionID: sidA, forwarding: true)) == success)
        #expect(await connection.send(Client.bind(hostA, sessionID: sidA, forwarding: true)) == success)
        #expect(await connection.send(Client.bind(hostB, sessionID: sidA, forwarding: true)) == extensionFailure)
    }

    @Test func authenticationBindIsFinal() async {
        let connection = await Connection(agent)
        #expect(await connection.send(Client.bind(hostA, sessionID: sidA)) == success)
        #expect(await connection.send(Client.bind(hostB, sessionID: sidB, forwarding: true)) == extensionFailure)
        #expect(await connection.send(Client.bind(hostA, sessionID: sidA)) == extensionFailure)
    }

    @Test func rejectsBadBinds() async {
        let connection = await Connection(agent)
        let forged = Client.sessionBind(hostKey: hostA.publicKey, sessionID: sidA, signature: hostB.signature(over: sidA), forwarding: false)
        #expect(await connection.send(forged) == extensionFailure)
        let wrongData = Client.sessionBind(hostKey: hostA.publicKey, sessionID: sidA, signature: hostA.signature(over: sidB), forwarding: false)
        #expect(await connection.send(wrongData) == extensionFailure)
        let longSID = Data(repeating: 3, count: 129)
        #expect(await connection.send(Client.bind(hostA, sessionID: longSID)) == extensionFailure)
        #expect(await connection.send(Client.extensionRequest("session-bind@openssh.com")) == extensionFailure)
    }

    @Test func limitsBindings() async {
        let connection = await Connection(agent)
        for index in 0..<16 {
            #expect(await connection.send(Client.bind(hostA, sessionID: Data([UInt8(index)]), forwarding: true)) == success)
        }
        #expect(await connection.send(Client.bind(hostA, sessionID: Data([99]), forwarding: true)) == extensionFailure)
    }

    @Test func bindsWhileLocked() async {
        let connection = await Connection(agent)
        #expect(await connection.send(Client.lock("pw")) == success)
        #expect(await connection.send(Client.bind(hostA, sessionID: sidA)) == success)
        #expect(await connection.send(Client.extensionRequest("query")) == failure)
        #expect(await connection.send(Client.unlock("pw")) == success)
    }

    @Test func bindsWithACertificateHostKey() async throws {
        let ca = Ed25519Key()
        let certificate = try SSHPublicKey(blob: Certificates.make(for: hostA.publicKey, kind: .host, principals: ["a"], ca: ca))
        let connection = await Connection(agent)
        let bind = Client.sessionBind(hostKey: certificate, sessionID: sidA, signature: hostA.signature(over: sidA), forwarding: false)
        #expect(await connection.send(bind) == success)
    }

    @Test func queryListsSessionBind() async throws {
        var reader = WireReader(await Connection(agent).send(Client.extensionRequest("query")))
        #expect(try reader.byte() == 29)
        #expect(try reader.text() == "query")
        #expect(try reader.text() == "session-bind@openssh.com")
        #expect(reader.isAtEnd)
    }
}

@Suite struct DestinationConstraintTests {
    let backend: SoftwareBackend
    let agent: Agent
    let clock = Clock()
    let key: SSHPublicKey
    let hostA = Ed25519Key()
    let hostB = Ed25519Key()
    let sidA = Data(repeating: 1, count: 32)
    let sidB = Data(repeating: 2, count: 32)

    init() throws {
        let ecdsa = try SoftwareBackend.ecdsaKey(id: 1, comment: "ec")
        key = ecdsa.agentKey.publicKey
        backend = SoftwareBackend(keys: [ecdsa, try SoftwareBackend.rsaKey(id: 2, comment: "rsa")])
        let clock = clock
        agent = Agent(backend: backend, now: { clock.now })
    }

    var toA: Data { Client.hop(hostname: "a", keys: [(hostA.publicKey, false)]) }
    var toB: Data { Client.hop(hostname: "b", keys: [(hostB.publicKey, false)]) }

    func constrain(_ constraints: [Data]) async throws {
        let control = await Connection(agent)
        #expect(await control.send(Client.addSmartcard("cayk", constraints: Client.restrictDestination(constraints))) == success)
    }

    @Test func localUseListsButDoesNotSign() async throws {
        try await constrain([Client.destination(to: toA)])
        let connection = await Connection(agent)
        #expect(try await connection.identities().count == 2)
        #expect(await connection.send(Client.sign(key, message: Data("anything".utf8))) == failure)
        #expect(await connection.send(Client.sign(key, message: Client.userauthRequest(sessionID: sidA, user: "dino", key: key))) == failure)
    }

    @Test func signsOnlyUserauthRequestsForTheBoundSession() async throws {
        try await constrain([Client.destination(to: toA)])
        let connection = await Connection(agent)
        #expect(await connection.send(Client.bind(hostA, sessionID: sidA)) == success)
        #expect(try await connection.identities().count == 2)

        let good = Client.userauthRequest(sessionID: sidA, user: "dino", key: key)
        _ = try Client.signature(in: await connection.send(Client.sign(key, message: good)))
        let hostbound = Client.userauthRequest(sessionID: sidA, user: "dino", key: key, hostKey: hostA.publicKey)
        _ = try Client.signature(in: await connection.send(Client.sign(key, message: hostbound)))

        #expect(await connection.send(Client.sign(key, message: Data("anything".utf8))) == failure)
        let otherSession = Client.userauthRequest(sessionID: sidB, user: "dino", key: key)
        #expect(await connection.send(Client.sign(key, message: otherSession)) == failure)
        let otherHost = Client.userauthRequest(sessionID: sidA, user: "dino", key: key, hostKey: hostB.publicKey)
        #expect(await connection.send(Client.sign(key, message: otherHost)) == failure)
        let otherKey = Client.userauthRequest(sessionID: sidA, user: "dino", key: Ed25519Key().publicKey)
        #expect(await connection.send(Client.sign(key, message: otherKey)) == failure)
        let wrongAlgorithm = Client.userauthRequest(sessionID: sidA, user: "dino", key: key, algorithm: "ssh-ed25519")
        #expect(await connection.send(Client.sign(key, message: wrongAlgorithm)) == failure)
        let wrongService = Client.userauthRequest(sessionID: sidA, user: "dino", key: key, service: "ssh-userauth")
        #expect(await connection.send(Client.sign(key, message: wrongService)) == failure)
        let longUser = Client.userauthRequest(sessionID: sidA, user: String(repeating: "u", count: 257), key: key)
        #expect(await connection.send(Client.sign(key, message: longUser)) == failure)
        #expect(backend.requests.count == 2)
        #expect(
            backend.requests.last
                == SignRequest(
                    user: "dino",
                    destination: "a",
                    keyFingerprint: key.fingerprint,
                    hostKeyFingerprint: hostA.publicKey.fingerprint
                )
        )
        #expect(backend.requests.last?.requester == "to dino@a")
    }

    @Test func restrictsTheUser() async throws {
        try await constrain([Client.destination(to: Client.hop(user: "d*", hostname: "a", keys: [(hostA.publicKey, false)]))])
        let connection = await Connection(agent)
        #expect(await connection.send(Client.bind(hostA, sessionID: sidA)) == success)
        #expect(try await connection.identities().count == 2)
        _ = try Client.signature(in: await connection.send(Client.sign(key, message: Client.userauthRequest(sessionID: sidA, user: "dino", key: key))))
        #expect(await connection.send(Client.sign(key, message: Client.userauthRequest(sessionID: sidA, user: "root", key: key))) == failure)
    }

    @Test func hidesKeysAtOtherHosts() async throws {
        try await constrain([Client.destination(to: toA)])
        let connection = await Connection(agent)
        #expect(await connection.send(Client.bind(hostB, sessionID: sidB)) == success)
        #expect(try await connection.identities().isEmpty)
        #expect(await connection.send(Client.sign(key, message: Client.userauthRequest(sessionID: sidB, user: "dino", key: key))) == failure)
    }

    @Test func followsForwardingChains() async throws {
        let fromA = Client.hop(hostname: "a", keys: [(hostA.publicKey, false)])
        try await constrain([Client.destination(to: toA), Client.destination(from: fromA, to: toB)])
        let connection = await Connection(agent)
        #expect(await connection.send(Client.bind(hostA, sessionID: sidA, forwarding: true)) == success)
        #expect(try await connection.identities().count == 2)
        // The last binding is a forwarding, so nothing is signed through it.
        #expect(await connection.send(Client.sign(key, message: Client.userauthRequest(sessionID: sidA, user: "dino", key: key))) == failure)

        #expect(await connection.send(Client.bind(hostB, sessionID: sidB)) == success)
        #expect(try await connection.identities().count == 2)
        let request = Client.userauthRequest(sessionID: sidB, user: "dino", key: key, hostKey: hostB.publicKey)
        _ = try Client.signature(in: await connection.send(Client.sign(key, message: request)))
        #expect(
            backend.requests.last
                == SignRequest(
                    user: "dino",
                    destination: "b",
                    isForwarded: true,
                    keyFingerprint: key.fingerprint,
                    hostKeyFingerprint: hostB.publicKey.fingerprint
                )
        )
        // Beyond the first hop the request must carry the host key.
        #expect(await connection.send(Client.sign(key, message: Client.userauthRequest(sessionID: sidB, user: "dino", key: key))) == failure)
    }

    @Test func hidesKeysThatMayNotGoBeyondAForwardingHost() async throws {
        try await constrain([Client.destination(to: toA)])
        let connection = await Connection(agent)
        #expect(await connection.send(Client.bind(hostA, sessionID: sidA, forwarding: true)) == success)
        #expect(try await connection.identities().isEmpty)
        #expect(await connection.send(Client.bind(hostB, sessionID: sidB)) == success)
        #expect(try await connection.identities().isEmpty)
    }

    @Test func matchesHostCertificatesByCA() async throws {
        let ca = Ed25519Key()
        clock.advance(by: 1_000_000)
        let now = UInt64(clock.now.timeIntervalSince1970)
        try await constrain([Client.destination(to: Client.hop(hostname: "host.example", keys: [(ca.publicKey, true)]))])

        func bind(_ certificate: Data) async throws -> Bool {
            let hostKey = try SSHPublicKey(blob: certificate)
            let connection = await Connection(agent)
            let message = Client.sessionBind(hostKey: hostKey, sessionID: sidA, signature: hostA.signature(over: sidA), forwarding: false)
            #expect(await connection.send(message) == success)
            return try await connection.identities().count == 2
        }

        let valid = Certificates.make(
            for: hostA.publicKey, kind: .host, principals: ["*.example"], validAfter: now - 10, validBefore: now + 10,
            caKey: ca.publicKey, sign: ca.signature(over:)
        )
        #expect(try await bind(valid))
        #expect(try await bind(Certificates.make(for: hostA.publicKey, kind: .host, principals: ["other"], ca: ca)) == false)
        #expect(try await bind(Certificates.make(for: hostA.publicKey, kind: .user, principals: ["host.example"], ca: ca)) == false)
        let expired = Certificates.make(
            for: hostA.publicKey, kind: .host, principals: ["host.example"], validAfter: 0, validBefore: now - 1,
            caKey: ca.publicKey, sign: ca.signature(over:)
        )
        #expect(try await bind(expired) == false)
        let otherCA = Ed25519Key()
        let otherSigner = Certificates.make(for: hostA.publicKey, kind: .host, principals: ["host.example"], ca: otherCA)
        #expect(try await bind(otherSigner) == false)

        // A plain host key does not match a CA, and a certificate does not match a plain key.
        let plain = await Connection(agent)
        #expect(await plain.send(Client.bind(hostA, sessionID: sidA)) == success)
        #expect(try await plain.identities().isEmpty)
        try await constrain([Client.destination(to: Client.hop(hostname: "host.example", keys: [(ca.publicKey, false)]))])
        #expect(try await bind(valid) == false)
    }

    @Test func aFailedBindHidesConstrainedKeys() async throws {
        try await constrain([Client.destination(to: toA)])
        let connection = await Connection(agent)
        let forged = Client.sessionBind(hostKey: hostA.publicKey, sessionID: sidA, signature: hostB.signature(over: sidA), forwarding: false)
        #expect(await connection.send(forged) == extensionFailure)
        #expect(try await connection.identities().isEmpty)
        #expect(await connection.send(Client.sign(key, message: Client.userauthRequest(sessionID: sidA, user: "dino", key: key))) == failure)
    }

    @Test func unconstrainedKeysAreUnaffected() async throws {
        let connection = await Connection(agent)
        #expect(await connection.send(Client.bind(hostB, sessionID: sidB)) == success)
        #expect(try await connection.identities().count == 2)
        _ = try Client.signature(in: await connection.send(Client.sign(key, message: Data("anything".utf8))))
    }

    @Test func boundConnectionsCannotChangeTheProvider() async throws {
        let connection = await Connection(agent)
        #expect(await connection.send(Client.bind(hostA, sessionID: sidA, forwarding: true)) == success)
        #expect(await connection.send(Client.addSmartcard("cayk")) == failure)
        #expect(await connection.send(Client.removeSmartcard("cayk")) == failure)
        #expect(try await connection.identities().count == 2)
    }

    @Test func rejectsMalformedConstraints() async throws {
        let control = await Connection(agent)
        func refused(_ constraints: Data) async -> Bool {
            await control.send(Client.addSmartcard("cayk", constraints: constraints)) == failure
        }
        #expect(await refused(Client.restrictDestination([Client.destination(from: Client.hop(user: "u", hostname: "", keys: []), to: toA)])))
        #expect(await refused(Client.restrictDestination([Client.destination(from: Client.hop(hostname: "a", keys: []), to: toB)])))
        #expect(await refused(Client.restrictDestination([Client.destination(to: Client.hop(hostname: "a", keys: []))])))
        #expect(await refused(Client.restrictDestination([Client.destination(to: Client.hop(hostname: "", keys: [(hostA.publicKey, false)]))])))
        #expect(await refused(Client.restrictDestination([Client.destination(to: toA, reserved: Data([1]))])))
        #expect(await refused(Client.restrictDestination([Client.destination(to: Client.hop(hostname: "a", keys: [(hostA.publicKey, false)], reserved: Data([1])))])))
        #expect(await refused(Client.restrictDestination([Client.destination(to: toA)]) + Client.restrictDestination([Client.destination(to: toB)])))
        #expect(await refused(Client.restrictDestination([Client.destination(to: toA)]).dropLast()))
        // Nothing changed.
        #expect(await control.send(Client.sign(key, message: Data("anything".utf8))) != failure)
    }
}

@Suite struct AssociatedCertificateTests {
    let backend: SoftwareBackend
    let agent: Agent
    let ca = Ed25519Key()
    let ecdsa: SoftwareBackend.Key
    let certificate: Data

    init() throws {
        ecdsa = try SoftwareBackend.ecdsaKey(id: 1, comment: "ec")
        backend = SoftwareBackend(keys: [ecdsa, try SoftwareBackend.rsaKey(id: 2, comment: "rsa")])
        agent = Agent(backend: backend)
        certificate = Certificates.make(for: ecdsa.agentKey.publicKey, kind: .user, principals: ["dino"], ca: ca)
    }

    @Test func graftsCertificatesOntoKeys() async throws {
        let connection = await Connection(agent)
        #expect(await connection.send(Client.addSmartcard("cayk", constraints: Client.associatedCertificates([certificate]))) == success)
        let identities = try Client.identities(in: await connection.send(Client.requestIdentities()))
        #expect(identities.map(\.key.blob) == [ecdsa.agentKey.publicKey.blob, certificate, backend.keys[1].agentKey.publicKey.blob])
        #expect(identities[1].comment == "ec")

        let message = Data("sign me".utf8)
        let (type, blob) = try Client.signature(in: await connection.send(Client.sign(try SSHPublicKey(blob: certificate), message: message)))
        #expect(type == "ecdsa-sha2-nistp256")
        let raw = SSHSignature.rawECDSA(from: blob, coordinateLength: 32)!
        guard case .ecdsa(_, let point) = ecdsa.agentKey.publicKey else { return }
        let publicKey = try P256.Signing.PublicKey(x963Representation: point)
        #expect(publicKey.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: raw), for: SHA256.hash(data: message)))

        // Adding the provider again without certificates drops them.
        #expect(await connection.send(Client.addSmartcard("cayk")) == success)
        #expect(try await connection.identities().count == 2)
    }

    @Test func offersOnlyCertificatesWhenAsked() async throws {
        let connection = await Connection(agent)
        #expect(await connection.send(Client.addSmartcard("cayk", constraints: Client.associatedCertificates([certificate], only: true))) == success)
        #expect(try await connection.identities().map(\.blob) == [certificate])
        #expect(await connection.send(Client.sign(ecdsa.agentKey.publicKey, message: Data("x".utf8))) == failure)
    }

    @Test func ignoresCertificatesForOtherKeys() async throws {
        let other = Certificates.make(for: Ed25519Key().publicKey, kind: .user, principals: ["dino"], ca: ca)
        let connection = await Connection(agent)
        #expect(await connection.send(Client.addSmartcard("cayk", constraints: Client.associatedCertificates([other]))) == success)
        #expect(try await connection.identities().count == 2)
        #expect(await connection.send(Client.addSmartcard("cayk", constraints: Client.associatedCertificates([other], only: true))) == failure)
        // A plain key among the certificates is ignored, as ssh-agent ignores it.
        #expect(await connection.send(Client.addSmartcard("cayk", constraints: Client.associatedCertificates([ca.publicKey.blob, certificate]))) == success)
        #expect(try await connection.identities().count == 3)
    }

    @Test func removesACertificateOnItsOwn() async throws {
        let connection = await Connection(agent)
        #expect(await connection.send(Client.addSmartcard("cayk", constraints: Client.associatedCertificates([certificate]))) == success)
        let certificateKey = try SSHPublicKey(blob: certificate)
        #expect(await connection.send(Client.removeIdentity(certificateKey)) == success)
        #expect(try await connection.identities().count == 2)
        #expect(await connection.send(Client.removeIdentity(certificateKey)) == failure)
        // Removing the key keeps its certificate.
        #expect(await connection.send(Client.addSmartcard("cayk", constraints: Client.associatedCertificates([certificate]))) == success)
        #expect(await connection.send(Client.removeIdentity(ecdsa.agentKey.publicKey)) == success)
        #expect(try await connection.identities().count == 2)
        #expect(try await connection.identities().first == certificateKey)
    }
}
