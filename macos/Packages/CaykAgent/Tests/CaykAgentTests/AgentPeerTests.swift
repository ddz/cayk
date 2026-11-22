import Foundation
import Testing

@testable import CaykAgent

@Suite struct AgentPeerTests {
    /// Runs `executable` until the test ends and describes it, through the Security framework
    /// unless `describing` says otherwise.
    private func describe(
        _ executable: String,
        describing: (pid_t) -> AgentPeer = { AgentPeer(pid: $0) }
    ) throws -> AgentPeer {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = ["30"]
        try process.run()
        defer { process.terminate() }
        return describing(process.processIdentifier)
    }

    /// A copy of `/bin/sleep` signed ad hoc as `org.example.napper`, and the folder to delete.
    private func adHocSignedCopy() throws -> (path: String, directory: URL) {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("cayk-peer-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let copy = directory.appendingPathComponent("napper").path
        try FileManager.default.copyItem(atPath: "/bin/sleep", toPath: copy)

        let codesign = Process()
        codesign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        codesign.arguments = ["-f", "-s", "-", "-i", "org.example.napper", copy]
        try codesign.run()
        codesign.waitUntilExit()
        try #require(codesign.terminationStatus == 0)
        return (copy, directory)
    }

    @Test func describesAnAppleBinary() throws {
        let peer = try describe("/bin/sleep")
        #expect(peer.path == "/bin/sleep")
        #expect(peer.signature == .signed(identifier: "com.apple.sleep", authority: "Apple"))
        #expect(peer.description == "/bin/sleep, signed by Apple as com.apple.sleep")
    }

    @Test func describesAnAdHocSignedBinary() throws {
        let (copy, directory) = try adHocSignedCopy()
        defer { try? FileManager.default.removeItem(at: directory) }

        let peer = try describe(copy)
        // The path comes back with symbolic links resolved, as /var is one. Foundation hides the
        // /private prefix that realpath keeps.
        let resolved = String(cString: realpath(copy, nil))
        #expect(peer.path == resolved)
        #expect(peer.signature == .adHoc(identifier: "org.example.napper"))
        #expect(peer.description == "\(resolved), ad hoc signed as org.example.napper")
    }

    // The kernel's account is what `caykd` falls back on for a program its sandbox cannot read,
    // such as `/usr/libexec/ssh-apple-pkcs11`. The tests are not sandboxed, so they ask for it.

    @Test func theKernelDescribesAnAppleBinary() throws {
        let peer = try describe("/bin/sleep") { AgentPeer(kernelPID: $0) }
        #expect(peer.path == "/bin/sleep")
        #expect(peer.signature == .signed(identifier: "com.apple.sleep", authority: "Apple"))
        #expect(AgentPeer(kernelPID: 1) == AgentPeer(pid: 1))
    }

    @Test func theKernelDescribesAnAdHocSignedBinary() throws {
        let (copy, directory) = try adHocSignedCopy()
        defer { try? FileManager.default.removeItem(at: directory) }

        let peer = try describe(copy) { AgentPeer(kernelPID: $0) }
        #expect(peer.path == String(cString: realpath(copy, nil)))
        #expect(peer.signature == .adHoc(identifier: "org.example.napper"))
    }

    @Test func theKernelDescribesTheProcessAnAuditTokenNames() throws {
        var sockets: [Int32] = [0, 0]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0)
        defer { sockets.forEach { close($0) } }
        var token = audit_token_t()
        var length = socklen_t(MemoryLayout<audit_token_t>.size)
        try #require(getsockopt(sockets[0], SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) == 0)

        let byToken = AgentPeer(kernelPID: getpid(), token: token)
        #expect(byToken.path != nil)
        #expect(byToken.signature != .unsigned)
        #expect(byToken == AgentPeer(kernelPID: getpid()))
        // The token is this process's, so it describes no other.
        #expect(AgentPeer(kernelPID: 1, token: token).signature == .unsigned)
    }

    @Test func theKernelSaysNothingOfAProcessThatHasExited() throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/true")
        try process.run()
        process.waitUntilExit()
        let peer = AgentPeer(kernelPID: process.processIdentifier)
        #expect(peer.path == nil)
        #expect(peer.signature == .unsigned)
        #expect(AgentPeer(pid: process.processIdentifier) == peer)
    }

    @Test func ancestorsRunFromTheParentUpToLaunchd() throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sleep")
        process.arguments = ["30"]
        try process.run()
        defer { process.terminate() }
        let peer = AgentPeer(pid: process.processIdentifier)
        let ancestors = peer.ancestors()
        #expect(ancestors.first?.pid == getpid())
        #expect(ancestors.last?.pid == 1)
        #expect(ancestors.last?.signature == .signed(identifier: "com.apple.xpc.launchd", authority: "Apple"))
        #expect(peer.ancestors(limit: 1).map(\.pid) == [getpid()])
        #expect(AgentPeer.parent(of: 0) == nil || AgentPeer.parent(of: 0) == 0)
    }

    @Test func describesAnUnknownProcess() {
        let peer = AgentPeer(pid: 0, path: nil, signature: .unsigned)
        #expect(peer.description == "process 0, unsigned")
        #expect(SignRequest(peer: peer).requester == "process 0, unsigned")
        #expect(SignRequest().requester == "an unidentified process")
        #expect(SignRequest(peer: peer, destination: "host", isForwarded: true).requester == "process 0, unsigned, to host, forwarded from another host")
    }
}
