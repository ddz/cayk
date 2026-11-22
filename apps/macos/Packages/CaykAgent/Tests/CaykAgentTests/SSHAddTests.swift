import Foundation
import os
import Testing

@testable import CaykAgent

/// Drives the server with the system's `ssh-add`, which asks for passphrases through an askpass
/// script so no terminal is needed.
final class ServedAgent {
    let backend: SoftwareBackend
    let keys: [SoftwareBackend.Key]
    let directory: URL
    private let socketPath: String
    private let askpass: URL
    private let listeningSocket: Int32
    private let server: AgentServer

    init() throws {
        keys = [
            try SoftwareBackend.ecdsaKey(id: 1, comment: "Authentication 9A (YubiKey 1)"),
            try SoftwareBackend.rsaKey(id: 2, comment: "Digital Signature 9C (YubiKey 1)"),
        ]
        backend = SoftwareBackend(keys: keys)

        directory = FileManager.default.temporaryDirectory.appendingPathComponent("cayk-agent-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        socketPath = directory.appendingPathComponent("agent.sock").path
        askpass = directory.appendingPathComponent("askpass.sh")
        try "#!/bin/sh\nprintf '%s\\n' \"$CAYK_TEST_PASSPHRASE\"\n".write(to: askpass, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: askpass.path)

        listeningSocket = try Self.listen(at: socketPath)
        server = AgentServer(
            agent: Agent(backend: backend),
            listeningSocket: listeningSocket,
            log: Logger(subsystem: "org.theta44.cayk.tests", category: "agent")
        )
        server.start()
    }

    deinit {
        server.stop()
        close(listeningSocket)
        try? FileManager.default.removeItem(at: directory)
    }

    func publicKeyFile(for key: SoftwareBackend.Key) throws -> String {
        let file = directory.appendingPathComponent("\(key.agentKey.id.map { String($0) }.joined()).pub")
        try key.agentKey.publicKey.authorizedKeysLine(comment: key.agentKey.comment)
            .write(to: file, atomically: true, encoding: .utf8)
        return file.path
    }

    @discardableResult
    func sshAdd(_ arguments: String..., passphrase: String = "") throws -> (status: Int32, output: String) {
        try run("ssh-add", arguments, passphrase: passphrase)
    }

    @discardableResult
    func sshKeygen(_ arguments: String...) throws -> (status: Int32, output: String) {
        try run("ssh-keygen", arguments, passphrase: "")
    }

    /// A key or certificate file's blob.
    func blob(inFile path: String) throws -> Data {
        let line = try String(contentsOfFile: path, encoding: .utf8)
        return Data(base64Encoded: String(line.split(separator: " ")[1]))!
    }

    private func run(_ tool: String, _ arguments: [String], passphrase: String) throws -> (status: Int32, output: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/\(tool)")
        process.arguments = arguments
        process.environment = [
            "SSH_AUTH_SOCK": socketPath,
            "SSH_ASKPASS": askpass.path,
            "SSH_ASKPASS_REQUIRE": "force",
            "CAYK_TEST_PASSPHRASE": passphrase,
            "HOME": directory.path,
            "PATH": "/usr/bin:/bin",
        ]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        let output = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        return (process.terminationStatus, "\(output)")
    }

    private static func listen(at path: String) throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        try #require(fd >= 0)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = path.utf8CString.map { UInt8(bitPattern: $0) }
        try #require(bytes.count <= MemoryLayout.size(ofValue: address.sun_path))
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        try #require(bound == 0, "bind: \(errno)")
        try #require(Darwin.listen(fd, 8) == 0)
        return fd
    }
}

@Suite struct SSHAddTests {
    let served: ServedAgent

    init() throws {
        served = try ServedAgent()
    }

    @Test func listsKeysWithFingerprintsAndComments() throws {
        let (status, output) = try served.sshAdd("-l")
        #expect(status == 0, "\(output)")
        for key in served.keys {
            #expect(output.contains(key.agentKey.publicKey.fingerprint), "\(output)")
            #expect(output.contains(key.agentKey.comment), "\(output)")
        }

        let (_, lines) = try served.sshAdd("-L")
        for key in served.keys {
            #expect(lines.contains(key.agentKey.publicKey.authorizedKeysLine(comment: key.agentKey.comment)), "\(lines)")
        }
    }

    @Test func signaturesVerifyForSSHAdd() throws {
        for key in served.keys {
            let (status, output) = try served.sshAdd("-T", try served.publicKeyFile(for: key))
            #expect(status == 0, "\(key.agentKey.comment): \(output)")
        }
        #expect(served.backend.confirmations == [false, false])
        // The server identified the process at the other end of the socket.
        let peer = try #require(served.backend.requests.last?.peer)
        #expect(peer.path == "/usr/bin/ssh-add")
        #expect(peer.signature == .signed(identifier: "com.apple.ssh-add", authority: "Apple"))
        #expect(served.backend.requests.last?.requester == "/usr/bin/ssh-add, signed by Apple as com.apple.ssh-add")
    }

    @Test func providerCanBeRemovedAndAddedBack() throws {
        #expect(try served.sshAdd("-D").status == 0)
        let (status, output) = try served.sshAdd("-l")
        #expect(status == 1)
        #expect(output.contains("The agent has no identities."), "\(output)")

        #expect(try served.sshAdd("-s", "/nonexistent/other.so").status != 0)
        #expect(try served.sshAdd("-l").status == 1)

        #expect(try served.sshAdd("-s", "cayk").status == 0)
        #expect(try served.sshAdd("-l").status == 0)

        #expect(try served.sshAdd("-e", "cayk").status == 0)
        #expect(try served.sshAdd("-l").status == 1)
    }

    @Test func constraintsFromSSHAddApply() throws {
        let (status, output) = try served.sshAdd("-s", "cayk", "-c", "-t", "3600")
        #expect(status == 0, "\(output)")
        #expect(try served.sshAdd("-T", try served.publicKeyFile(for: served.keys[0])).status == 0)
        #expect(served.backend.confirmations == [true])
    }

    @Test func certificatesFromSSHKeygenLoad() throws {
        let keyFile = try served.publicKeyFile(for: served.keys[0])
        let certificateFile = keyFile.replacingOccurrences(of: ".pub", with: "-cert.pub")
        for (type, name) in [("ed25519", "ca_ed25519"), ("ecdsa", "ca_ecdsa"), ("rsa", "ca_rsa")] {
            let ca = served.directory.appendingPathComponent(name).path
            #expect(try served.sshKeygen("-q", "-t", type, "-N", "", "-f", ca).status == 0)
            let (status, output) = try served.sshKeygen("-q", "-s", ca, "-I", "signed by \(type)", "-n", "dino", keyFile)
            #expect(status == 0, "\(output)")
            guard case .certificate(let certificate) = try SSHPublicKey(blob: try served.blob(inFile: certificateFile)) else {
                Issue.record("not a certificate")
                continue
            }
            #expect(certificate.publicKey == served.keys[0].agentKey.publicKey)
            #expect(certificate.keyID == "signed by \(type)")
            #expect(certificate.principals == ["dino"])
            #expect(certificate.kind == .user)
            #expect(certificate.signatureKey == (try SSHPublicKey(blob: try served.blob(inFile: ca + ".pub"))))
        }

        let (status, output) = try served.sshAdd("-s", "cayk", certificateFile)
        #expect(status == 0, "\(output)")
        let listed = try served.sshAdd("-l").output
        #expect(listed.split(separator: "\n").count == 3, "\(listed)")
        #expect(listed.contains("(ECDSA-CERT)"), "\(listed)")
        #expect(try served.sshAdd("-T", certificateFile).status == 0)
        #expect(try served.sshAdd("-T", keyFile).status == 0)

        #expect(try served.sshAdd("-s", "cayk", "-C", certificateFile).status == 0)
        let only = try served.sshAdd("-l").output
        #expect(only.split(separator: "\n").count == 1, "\(only)")
        #expect(only.contains("(ECDSA-CERT)"), "\(only)")
        #expect(try served.sshAdd("-T", keyFile).status != 0)
    }

    @Test func destinationConstraintsFromSSHAdd() throws {
        var knownHosts = ""
        for host in ["host1", "host2"] {
            let file = served.directory.appendingPathComponent("\(host)_key").path
            #expect(try served.sshKeygen("-q", "-t", "ed25519", "-N", "", "-f", file).status == 0)
            knownHosts += "\(host) " + (try String(contentsOfFile: file + ".pub", encoding: .utf8))
        }
        let knownHostsFile = served.directory.appendingPathComponent("known_hosts").path
        try knownHosts.write(toFile: knownHostsFile, atomically: true, encoding: .utf8)

        let (status, output) = try served.sshAdd("-s", "cayk", "-h", "host1", "-h", "host1>host2", "-H", knownHostsFile)
        #expect(status == 0, "\(output)")
        #expect(try served.sshAdd("-l").status == 0)
        // A constrained key signs only userauth requests on a bound connection, so a test
        // signature is refused.
        #expect(try served.sshAdd("-T", try served.publicKeyFile(for: served.keys[0])).status != 0)

        #expect(try served.sshAdd("-s", "cayk", "-h", "nowhere", "-H", knownHostsFile).status != 0)
    }

    @Test func lockAndUnlock() throws {
        #expect(try served.sshAdd("-x", passphrase: "secret").status == 0)
        #expect(served.backend.lockCount == 1)
        let (status, output) = try served.sshAdd("-l")
        #expect(status == 1)
        #expect(output.contains("The agent has no identities."), "\(output)")

        #expect(try served.sshAdd("-X", passphrase: "wrong").status != 0)
        #expect(try served.sshAdd("-X", passphrase: "secret").status == 0)
        #expect(try served.sshAdd("-l").status == 0)
    }
}
