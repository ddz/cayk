import CryptoKit
import Foundation
import Security

@testable import CaykAgent

let extensionFailure = Data([28])

func signatureBlob(type: String, _ signature: Data) -> Data {
    var writer = WireWriter()
    writer.text(type)
    writer.string(signature)
    return writer.data
}

/// A host or CA key in software.
struct Ed25519Key {
    let privateKey = Curve25519.Signing.PrivateKey()

    var publicKey: SSHPublicKey { .ed25519(privateKey.publicKey.rawRepresentation) }

    func signature(over data: Data) -> Data {
        signatureBlob(type: "ssh-ed25519", try! privateKey.signature(for: data))
    }
}

struct P256Key {
    let privateKey = P256.Signing.PrivateKey()

    var publicKey: SSHPublicKey { .ecdsa(curve: .p256, point: privateKey.publicKey.x963Representation) }

    func signature(over data: Data) -> Data {
        let raw = try! privateKey.signature(for: SHA256.hash(data: data)).rawRepresentation
        var inner = WireWriter()
        inner.mpint(raw.prefix(32))
        inner.mpint(raw.suffix(32))
        return signatureBlob(type: "ecdsa-sha2-nistp256", inner.data)
    }
}

struct RSAKey {
    let key: SoftwareBackend.Key

    init() throws {
        key = try SoftwareBackend.rsaKey(id: 200, comment: "rsa")
    }

    var publicKey: SSHPublicKey { key.agentKey.publicKey }

    /// `type` is `rsa-sha2-256`, `rsa-sha2-512` or `ssh-rsa`.
    func signature(over data: Data, type: String) -> Data {
        let algorithm: SecKeyAlgorithm =
            switch type {
            case "rsa-sha2-256": .rsaSignatureMessagePKCS1v15SHA256
            case "rsa-sha2-512": .rsaSignatureMessagePKCS1v15SHA512
            default: .rsaSignatureMessagePKCS1v15SHA1
            }
        return signatureBlob(type: type, SecKeyCreateSignature(key.privateKey, algorithm, data as CFData, nil)! as Data)
    }
}

/// Builds certificates the way `ssh-keygen -s` does.
enum Certificates {
    static func make(
        for key: SSHPublicKey,
        kind: SSHCertificate.Kind,
        keyID: String = "test",
        principals: [String],
        validAfter: UInt64 = 0,
        validBefore: UInt64 = .max,
        criticalOptions: Data = Data(),
        caKey: SSHPublicKey,
        sign: (Data) -> Data
    ) -> Data {
        var writer = WireWriter()
        writer.text(key.keyType + "-cert-v01@openssh.com")
        writer.string(Data(repeating: 7, count: 32))
        key.writeFields(to: &writer)
        writer.uint64(1)
        writer.uint32(kind.rawValue)
        writer.text(keyID)
        var list = WireWriter()
        for principal in principals {
            list.text(principal)
        }
        writer.string(list.data)
        writer.uint64(validAfter)
        writer.uint64(validBefore)
        writer.string(criticalOptions)
        writer.string(Data())
        writer.string(Data())
        writer.string(caKey.blob)
        let signature = sign(writer.data)
        writer.string(signature)
        return writer.data
    }

    static func make(for key: SSHPublicKey, kind: SSHCertificate.Kind, principals: [String], ca: Ed25519Key) -> Data {
        make(for: key, kind: kind, principals: principals, caKey: ca.publicKey, sign: ca.signature(over:))
    }
}

extension Client {
    static let origin = hop(hostname: "", keys: [])

    static func sessionBind(hostKey: SSHPublicKey, sessionID: Data, signature: Data, forwarding: Bool) -> Data {
        var writer = WireWriter()
        writer.byte(27)
        writer.text("session-bind@openssh.com")
        writer.string(hostKey.blob)
        writer.string(sessionID)
        writer.string(signature)
        writer.bool(forwarding)
        return writer.data
    }

    static func bind(_ host: Ed25519Key, sessionID: Data, forwarding: Bool = false) -> Data {
        sessionBind(hostKey: host.publicKey, sessionID: sessionID, signature: host.signature(over: sessionID), forwarding: forwarding)
    }

    static func hop(user: String = "", hostname: String, keys: [(SSHPublicKey, Bool)], reserved: Data = Data()) -> Data {
        var writer = WireWriter()
        writer.text(user)
        writer.text(hostname)
        writer.string(reserved)
        for (key, isCA) in keys {
            writer.string(key.blob)
            writer.bool(isCA)
        }
        return writer.data
    }

    static func destination(from: Data = origin, to: Data, reserved: Data = Data()) -> Data {
        var inner = WireWriter()
        inner.string(from)
        inner.string(to)
        inner.string(reserved)
        var writer = WireWriter()
        writer.string(inner.data)
        return writer.data
    }

    static func restrictDestination(_ constraints: [Data]) -> Data {
        var writer = WireWriter()
        writer.byte(255)
        writer.text("restrict-destination-v00@openssh.com")
        writer.string(constraints.reduce(Data(), +))
        return writer.data
    }

    static func associatedCertificates(_ certificates: [Data], only: Bool = false) -> Data {
        var list = WireWriter()
        for certificate in certificates {
            list.string(certificate)
        }
        var writer = WireWriter()
        writer.byte(255)
        writer.text("associated-certs-v00@openssh.com")
        writer.bool(only)
        writer.string(list.data)
        return writer.data
    }

    static func userauthRequest(
        sessionID: Data,
        user: String,
        key: SSHPublicKey,
        algorithm: String? = nil,
        hostKey: SSHPublicKey? = nil,
        service: String = "ssh-connection"
    ) -> Data {
        var writer = WireWriter()
        writer.string(sessionID)
        writer.byte(50)
        writer.text(user)
        writer.text(service)
        writer.text(hostKey == nil ? "publickey" : "publickey-hostbound-v00@openssh.com")
        writer.bool(true)
        writer.text(algorithm ?? key.keyType)
        writer.string(key.blob)
        if let hostKey {
            writer.string(hostKey.blob)
        }
        return writer.data
    }
}

/// One connection to an agent, kept open across requests.
struct Connection {
    let agent: Agent
    let session: AgentSessionID

    init(_ agent: Agent) async {
        self.agent = agent
        session = await agent.open()
    }

    func send(_ request: Data) async -> Data {
        await agent.handle(request, session: session)
    }

    func identities() async throws -> [SSHPublicKey] {
        try Client.identities(in: await send(Client.requestIdentities())).map(\.key)
    }
}
