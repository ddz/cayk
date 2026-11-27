import CryptoKit
import Foundation
import Testing

@testable import CaykAgent

@Suite struct CertificateTests {
    let ca = Ed25519Key()
    let host = Ed25519Key()

    @Test func parsesAndVerifiesACertificate() throws {
        let blob = Certificates.make(
            for: host.publicKey, kind: .host, keyID: "host cert", principals: ["host.example", "*.alt.example"],
            validAfter: 100, validBefore: 200, caKey: ca.publicKey, sign: ca.signature(over:)
        )
        let key = try SSHPublicKey(blob: blob)
        guard case .certificate(let certificate) = key else { Issue.record("not a certificate"); return }
        #expect(certificate.publicKey == host.publicKey)
        #expect(certificate.kind == .host)
        #expect(certificate.keyID == "host cert")
        #expect(certificate.principals == ["host.example", "*.alt.example"])
        #expect(certificate.validAfter == 100)
        #expect(certificate.validBefore == 200)
        #expect(certificate.signatureKey == ca.publicKey)
        #expect(certificate.signatureType == "ssh-ed25519")
        #expect(key.blob == blob)
        #expect(key.keyType == "ssh-ed25519-cert-v01@openssh.com")
        #expect(key.plain == host.publicKey)
        #expect(key.fingerprint == host.publicKey.fingerprint)
        #expect(key.isNamed(by: "ssh-ed25519-cert-v01@openssh.com"))
        #expect(!key.isNamed(by: "ssh-ed25519"))
        #expect(!host.publicKey.isNamed(by: "ssh-ed25519-cert-v01@openssh.com"))
    }

    @Test func checksHostCertificates() throws {
        let blob = Certificates.make(
            for: host.publicKey, kind: .host, principals: ["host.example", "*.alt.example"],
            validAfter: 100, validBefore: 200, caKey: ca.publicKey, sign: ca.signature(over:)
        )
        guard case .certificate(let certificate) = try SSHPublicKey(blob: blob) else { Issue.record("not a certificate"); return }
        let valid = Date(timeIntervalSince1970: 150)
        #expect(certificate.isValidHostCertificate(for: "host.example", at: valid))
        #expect(certificate.isValidHostCertificate(for: "a.alt.example", at: valid))
        #expect(!certificate.isValidHostCertificate(for: "other.example", at: valid))
        #expect(!certificate.isValidHostCertificate(for: "host.example", at: Date(timeIntervalSince1970: 99)))
        #expect(certificate.isValidHostCertificate(for: "host.example", at: Date(timeIntervalSince1970: 100)))
        #expect(!certificate.isValidHostCertificate(for: "host.example", at: Date(timeIntervalSince1970: 200)))

        let user = Certificates.make(for: host.publicKey, kind: .user, principals: ["host.example"], ca: ca)
        guard case .certificate(let userCertificate) = try SSHPublicKey(blob: user) else { return }
        #expect(!userCertificate.isValidHostCertificate(for: "host.example", at: valid))

        var options = WireWriter()
        options.text("force-command")
        options.string(Data())
        let critical = Certificates.make(
            for: host.publicKey, kind: .host, principals: ["host.example"], criticalOptions: options.data,
            caKey: ca.publicKey, sign: ca.signature(over:)
        )
        guard case .certificate(let criticalCertificate) = try SSHPublicKey(blob: critical) else { return }
        #expect(!criticalCertificate.isValidHostCertificate(for: "host.example", at: valid))
    }

    @Test func rejectsTamperedCertificates() {
        var blob = Certificates.make(for: host.publicKey, kind: .user, principals: ["dino"], ca: ca)
        // The key ID is well inside the signed part.
        let index = blob.firstRange(of: Data("test".utf8))!.lowerBound
        blob[index] = UInt8(ascii: "T")
        #expect(throws: SSHPublicKeyError.invalidCertificate("CA signature")) { try SSHPublicKey(blob: blob) }
    }

    @Test func rejectsSHA1CASignatures() throws {
        let rsaCA = try RSAKey()
        let sha1 = Certificates.make(
            for: host.publicKey, kind: .user, principals: ["dino"], caKey: rsaCA.publicKey,
            sign: { rsaCA.signature(over: $0, type: "ssh-rsa") }
        )
        #expect(throws: SSHPublicKeyError.invalidCertificate("CA signature algorithm")) { try SSHPublicKey(blob: sha1) }

        let sha256 = Certificates.make(
            for: host.publicKey, kind: .user, principals: ["dino"], caKey: rsaCA.publicKey,
            sign: { rsaCA.signature(over: $0, type: "rsa-sha2-256") }
        )
        guard case .certificate(let certificate) = try SSHPublicKey(blob: sha256) else { Issue.record("not a certificate"); return }
        #expect(certificate.signatureType == "rsa-sha2-256")
    }

    @Test func rejectsACertificateAsCA() throws {
        let caCertificate = Certificates.make(for: ca.publicKey, kind: .user, principals: ["ca"], ca: ca)
        let blob = Certificates.make(
            for: host.publicKey, kind: .user, principals: ["dino"], caKey: try SSHPublicKey(blob: caCertificate),
            sign: ca.signature(over:)
        )
        #expect(throws: SSHPublicKeyError.invalidCertificate("CA is a certificate")) { try SSHPublicKey(blob: blob) }
    }
}

@Suite struct SignatureVerificationTests {
    let data = Data("session identifier".utf8)

    @Test func verifiesEd25519() {
        let key = Ed25519Key()
        let signature = key.signature(over: data)
        #expect(SSHSignature.verify(signature, over: data, with: key.publicKey))
        #expect(!SSHSignature.verify(signature, over: data + Data([0]), with: key.publicKey))
        #expect(!SSHSignature.verify(signature, over: data, with: Ed25519Key().publicKey))
        #expect(SSHSignature.type(of: signature) == "ssh-ed25519")
    }

    @Test func verifiesECDSA() {
        let key = P256Key()
        let signature = key.signature(over: data)
        #expect(SSHSignature.verify(signature, over: data, with: key.publicKey))
        #expect(!SSHSignature.verify(signature, over: data + Data([0]), with: key.publicKey))
        #expect(!SSHSignature.verify(signature, over: data, with: P256Key().publicKey))
        #expect(!SSHSignature.verify(signature, over: data, with: Ed25519Key().publicKey))
    }

    @Test func verifiesRSA() throws {
        let key = try RSAKey()
        for type in ["rsa-sha2-256", "rsa-sha2-512"] {
            let signature = key.signature(over: data, type: type)
            #expect(SSHSignature.verify(signature, over: data, with: key.publicKey), "\(type)")
            #expect(!SSHSignature.verify(signature, over: data + Data([0]), with: key.publicKey), "\(type)")
        }
        let sha1 = key.signature(over: data, type: "ssh-rsa")
        #expect(!SSHSignature.verify(sha1, over: data, with: key.publicKey))
        #expect(SSHSignature.verify(sha1, over: data, with: key.publicKey, allowSHA1: true))
    }

    @Test func verifiesWithACertificatesKey() throws {
        let host = Ed25519Key()
        let certificate = try SSHPublicKey(blob: Certificates.make(for: host.publicKey, kind: .host, principals: ["h"], ca: Ed25519Key()))
        #expect(SSHSignature.verify(host.signature(over: data), over: data, with: certificate))
    }

    @Test func rejectsMalformedSignatures() {
        let key = Ed25519Key()
        #expect(!SSHSignature.verify(Data(), over: data, with: key.publicKey))
        #expect(!SSHSignature.verify(key.signature(over: data) + Data([0]), over: data, with: key.publicKey))
        #expect(!SSHSignature.verify(signatureBlob(type: "ssh-ed25519", Data(repeating: 0, count: 10)), over: data, with: key.publicKey))
    }
}

@Suite struct PatternTests {
    @Test(arguments: [
        ("host.example", "host.example", true),
        ("host.example", "*.example", true),
        ("host.example", "*", true),
        ("", "*", true),
        ("host.example", "h?st.*", true),
        ("host.example", "*.exampl", false),
        ("Host.example", "host.example", false),
        ("", "?", false),
        ("abc", "a*b*c", true),
        ("ac", "a*b*c", false),
    ])
    func matchesLikeOpenSSH(string: String, pattern: String, expected: Bool) {
        #expect(Pattern.matches(string, pattern: pattern) == expected)
    }
}
