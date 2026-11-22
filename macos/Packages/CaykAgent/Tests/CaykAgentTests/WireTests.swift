import Foundation
import Testing

@testable import CaykAgent

@Suite struct WireTests {
    @Test func valuesRoundTrip() throws {
        var writer = WireWriter()
        writer.byte(7)
        writer.bool(true)
        writer.uint32(0x0102_0304)
        writer.string(Data([9, 8]))
        writer.text("héllo")
        writer.mpint(Data([0x80, 1]))
        writer.mpint(Data([0, 0, 0x7f]))
        writer.mpint(Data())

        var reader = WireReader(writer.data)
        #expect(try reader.byte() == 7)
        #expect(try reader.bool())
        #expect(try reader.uint32() == 0x0102_0304)
        #expect(try reader.string() == Data([9, 8]))
        #expect(try reader.text() == "héllo")
        #expect(try reader.mpint() == Data([0x80, 1]))
        #expect(try reader.mpint() == Data([0x7f]))
        #expect(try reader.mpint() == Data())
        #expect(reader.isAtEnd)
        try reader.finish()
    }

    @Test func mpintWithHighBitGetsALeadingZero() {
        var writer = WireWriter()
        writer.mpint(Data([0xff]))
        #expect(writer.data == Data([0, 0, 0, 2, 0, 0xff]))
    }

    @Test func negativeMPIntIsRefused() {
        var reader = WireReader(Data([0, 0, 0, 1, 0xff]))
        #expect(throws: WireError.malformed("negative mpint")) { try reader.mpint() }
    }

    @Test func truncatedStringIsRefused() {
        var reader = WireReader(Data([0, 0, 0, 5, 1, 2]))
        #expect(throws: WireError.truncated) { try reader.string() }
    }

    @Test func hugeLengthIsRefusedWithoutAllocating() {
        var reader = WireReader(Data([0xff, 0xff, 0xff, 0xff]))
        #expect(throws: WireError.truncated) { try reader.string() }
    }

    @Test func trailingDataIsDetected() {
        let reader = WireReader(Data([1]))
        #expect(throws: WireError.trailingData) { try reader.finish() }
    }

    @Test func sliceIndicesAreHandled() throws {
        let whole = Data([0xaa, 0, 0, 0, 1, 0xbb])
        var reader = WireReader(whole[1...])
        #expect(try reader.string() == Data([0xbb]))
    }
}

@Suite struct SSHPublicKeyTests {
    @Test func ecdsaBlobRoundTrips() throws {
        let point = Data([4] + (1...64).map(UInt8.init))
        let key = SSHPublicKey.ecdsa(curve: .p256, point: point)
        #expect(key.keyType == "ecdsa-sha2-nistp256")
        #expect(try SSHPublicKey(blob: key.blob) == key)
    }

    @Test func rsaBlobRoundTrips() throws {
        let key = SSHPublicKey.rsa(exponent: Data([1, 0, 1]), modulus: Data([0xc0] + [UInt8](repeating: 7, count: 255)))
        #expect(try SSHPublicKey(blob: key.blob) == key)
        // The modulus has its high bit set, so the blob carries a leading zero the key does not.
        #expect(key.blob.count == 4 + 7 + 4 + 3 + 4 + 257)
    }

    @Test func ed25519BlobRoundTrips() throws {
        let key = SSHPublicKey.ed25519(Data(repeating: 3, count: 32))
        #expect(try SSHPublicKey(blob: key.blob) == key)
    }

    @Test func unknownTypesAreRefused() {
        var writer = WireWriter()
        writer.text("sk-ssh-ed25519@openssh.com")
        #expect(throws: SSHPublicKeyError.unsupportedType("sk-ssh-ed25519@openssh.com")) {
            try SSHPublicKey(blob: writer.data)
        }
        var certificate = WireWriter()
        certificate.text("sk-ssh-ed25519-cert-v01@openssh.com")
        certificate.string(Data(repeating: 0, count: 32))
        // The certificate suffix is dropped before the base type is looked up.
        #expect(throws: SSHPublicKeyError.unsupportedType("sk-ssh-ed25519")) {
            try SSHPublicKey(blob: certificate.data)
        }
    }

    @Test func wrongCurveForPointIsRefused() {
        var writer = WireWriter()
        writer.text("ecdsa-sha2-nistp384")
        writer.text("nistp384")
        writer.string(Data([4] + [UInt8](repeating: 1, count: 64)))
        #expect(throws: SSHPublicKeyError.malformed("ECDSA point")) { try SSHPublicKey(blob: writer.data) }
    }

    @Test func trailingDataInBlobIsRefused() {
        let key = SSHPublicKey.ed25519(Data(repeating: 3, count: 32))
        #expect(throws: WireError.trailingData) { try SSHPublicKey(blob: key.blob + Data([0])) }
    }

    @Test func fingerprintMatchesSSHKeygen() throws {
        // ssh-keygen -l over the blob of a known key.
        let key = SSHPublicKey.ed25519(Data(repeating: 3, count: 32))
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("cayk-fp-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("key.pub")
        try key.authorizedKeysLine(comment: "test").write(to: file, atomically: true, encoding: .utf8)

        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
        process.arguments = ["-l", "-f", file.path]
        let pipe = Pipe()
        process.standardOutput = pipe
        try process.run()
        let output = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()

        #expect(process.terminationStatus == 0)
        #expect(output.contains(key.fingerprint), "\(output)")
    }
}
