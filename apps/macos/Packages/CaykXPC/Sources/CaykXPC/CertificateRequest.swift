import CryptoKit
import Foundation

/// Apple's App Attest evidence that `caykd` made a certificate request: the third file of a
/// ``CertificateRequest``. The field names are the file's, and follow the parameters of
/// `DCAppAttestService`. See `docs/user-certificate-request.md`.
public struct AppAttestation: Codable, Equatable, Sendable {
    /// The identifier of `caykd`'s App Attest key, as `generateKey` returned it: the base64 of
    /// the SHA-256 of its public key.
    public let keyId: String
    /// What `attestKey` returned for the key, once, when it was made.
    public let attestationObject: Data
    /// What `generateAssertion` returned for this request.
    public let assertionObject: Data

    public init(keyId: String, attestationObject: Data, assertionObject: Data) {
        self.keyId = keyId
        self.attestationObject = attestationObject
        self.assertionObject = assertionObject
    }

    /// The text whose SHA-256 is the client data hash of every key's attestation. A key is
    /// attested once, before any request exists, so there is nothing else to bind it to.
    public static let keyAttestationClientData = "cayk-appattest-key-v1"

    public static var keyAttestationClientDataHash: Data {
        Data(SHA256.hash(data: Data(keyAttestationClientData.utf8)))
    }

    /// The client data hash an assertion over a YubiKey's attestation signs: the SHA-256 of the
    /// attestation file, byte for byte as it is written.
    public static func clientDataHash(ofAttestation pem: String) -> Data {
        Data(SHA256.hash(data: Data(pem.utf8)))
    }

    /// The file: JSON with the binary fields in base64.
    public var fileContents: Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        // Encoding plain Codable values into JSON cannot fail.
        return try! encoder.encode(self) + Data("\n".utf8)
    }
}

/// What a certificate authority needs to certify a key on a YubiKey: three files that `caykd`
/// makes together, from one attestation.
public struct CertificateRequest: Codable, Equatable, Sendable {
    /// The key as a `.pub` file, which `ssh-keygen -s` signs.
    public let publicKey: String
    /// The slot's attestation certificate, then the certificate that signed it, as PEM.
    public let attestation: String
    /// App Attest's assertion over ``attestation``.
    public let appAttest: AppAttestation

    public init(publicKey: String, attestation: String, appAttest: AppAttestation) {
        self.publicKey = publicKey
        self.attestation = attestation
        self.appAttest = appAttest
    }

    /// What every file of a request for the key in `slot` is named after, "yubikey-12345678-9A".
    public static func name(serial: UInt, slot: UInt8) -> String {
        "yubikey-\(serial)-\(PIVSlots.number(slot))"
    }

    /// The request's files, by name.
    public func files(serial: UInt, slot: UInt8) -> [(name: String, contents: Data)] {
        let name = Self.name(serial: serial, slot: slot)
        return [
            ("\(name).pub", Data(publicKey.utf8)),
            ("\(name)-attestation.pem", Data(attestation.utf8)),
            ("\(name)-appattest.json", appAttest.fileContents),
        ]
    }

    /// The files in one zip archive. They are stored, not compressed, so the attestation in the
    /// archive is the bytes the assertion signed.
    public func archive(serial: UInt, slot: UInt8, modified: Date = .now) -> Data {
        var archive = ZipArchive(modified: modified)
        for file in files(serial: serial, slot: slot) {
            archive.add(file.contents, named: file.name)
        }
        return archive.data
    }
}
