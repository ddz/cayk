import CryptoKit
import Foundation
import Testing

@testable import CaykXPC

struct CertificateRequestTests {
    static let request = CertificateRequest(
        publicKey: "ecdsa-sha2-nistp256 AAAA Authentication 9A (YubiKey 12345678)\n",
        attestation: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        appAttest: AppAttestation(
            keyId: "a/b+c=",
            attestationObject: Data([0xFB, 0xFF, 0xBF]),
            assertionObject: Data([0x01, 0x02, 0x03])
        )
    )

    @Test func theFilesAreNamedAfterTheYubiKeyAndSlot() {
        let files = Self.request.files(serial: 12_345_678, slot: 0x9A)

        #expect(
            files.map(\.name) == [
                "yubikey-12345678-9A.pub",
                "yubikey-12345678-9A-attestation.pem",
                "yubikey-12345678-9A-appattest.json",
            ]
        )
        #expect(files[0].contents == Data(Self.request.publicKey.utf8))
        #expect(files[1].contents == Data(Self.request.attestation.utf8))
    }

    @Test func theAppAttestFileNamesItsFieldsAsAppleDoes() throws {
        let contents = Self.request.appAttest.fileContents

        let fields = try #require(try JSONSerialization.jsonObject(with: contents) as? [String: String])
        #expect(fields == ["keyId": "a/b+c=", "attestationObject": "+/+/", "assertionObject": "AQID"])
        #expect(!String(decoding: contents, as: UTF8.self).contains("\\/"), "base64 is written as it is")
        #expect(try JSONDecoder().decode(AppAttestation.self, from: contents) == Self.request.appAttest)
    }

    @Test func theAssertionIsOverTheAttestationFileAsWritten() {
        let pem = Self.request.attestation

        #expect(AppAttestation.clientDataHash(ofAttestation: pem) == Data(SHA256.hash(data: Data(pem.utf8))))
        #expect(
            AppAttestation.keyAttestationClientDataHash
                == Data(SHA256.hash(data: Data("cayk-appattest-key-v1".utf8)))
        )
    }

    @Test func aCRCIsWhatZipExpects() {
        // The check value every CRC-32 catalogue gives.
        #expect(ZipArchive.crc32(Data("123456789".utf8)) == 0xCBF4_3926)
        #expect(ZipArchive.crc32(Data()) == 0)
    }

    /// The system's unzip tests the archive and gives back each file byte for byte.
    @Test func theArchiveUnzipsToTheThreeFiles() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let archive = directory.appendingPathComponent("request.zip")
        try Self.request.archive(serial: 12_345_678, slot: 0x9A).write(to: archive)

        #expect(try Self.unzip(["-tqq", archive.path]).status == 0)
        for file in Self.request.files(serial: 12_345_678, slot: 0x9A) {
            let extracted = try Self.unzip(["-p", archive.path, file.name])
            #expect(extracted.status == 0)
            #expect(extracted.output == file.contents, "\(file.name)")
        }
    }

    private static func unzip(_ arguments: [String]) throws -> (status: Int32, output: Data) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/unzip")
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        try process.run()
        let output = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return (process.terminationStatus, output)
    }
}
