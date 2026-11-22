import Foundation
import Security
import Testing

@testable import CaykXPC

@Suite struct CodeSigningTests {
    @Test func requirementsCompile() throws {
        let requirements = [
            CodeSigning.requirement(identifier: Daemon.identifier, team: "ABCDE12345"),
            CodeSigning.appleRequirement(identifiers: Daemon.sshIdentifiers),
        ]
        for text in requirements {
            var requirement: SecRequirement?
            #expect(SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, "\(text)")
        }
    }

    @Test func appleSSHRequirementAcceptsTheSystemBinaries() throws {
        var requirement: SecRequirement?
        let text = CodeSigning.appleRequirement(identifiers: Daemon.sshIdentifiers)
        try #require(SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess)

        for path in ["/usr/libexec/ssh-apple-pkcs11", "/usr/bin/ssh-keygen", "/usr/libexec/ssh-pkcs11-helper"] {
            var code: SecStaticCode?
            try #require(SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess)
            #expect(SecStaticCodeCheckValidity(code!, [], requirement) == errSecSuccess, "\(path)")
        }
    }

    /// `ssh` itself never loads a provider, so it gets no access of its own.
    @Test(arguments: ["/usr/bin/ssh", "/bin/ls"])
    func appleSSHRequirementRejectsOtherAppleBinaries(path: String) throws {
        var requirement: SecRequirement?
        let text = CodeSigning.appleRequirement(identifiers: Daemon.sshIdentifiers)
        try #require(SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess)

        var code: SecStaticCode?
        try #require(SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess)
        #expect(SecStaticCodeCheckValidity(code!, [], requirement) != errSecSuccess)
    }

    @Test func sshIdentifiersHaveNoDuplicates() {
        #expect(Set(Daemon.sshIdentifiers).count == Daemon.sshIdentifiers.count)
    }
}

@Suite struct ReplyTests {
    @Test func valuesRoundTrip() throws {
        let key = SSHKey(id: Data([1, 2]), label: "Authentication", publicKey: .ec(point: Data([4, 5])))
        let data = Reply<[SSHKey]>.success([key]).encoded()
        #expect(try Reply<[SSHKey]>.decode(data) == [key])
    }

    @Test func errorsRoundTrip() throws {
        let data = Reply<[SSHKey]>.failure(.wrongPIN(retriesRemaining: 2)).encoded()
        #expect(throws: DaemonError.wrongPIN(retriesRemaining: 2)) {
            try Reply<[SSHKey]>.decode(data)
        }
    }

    @Test func optionalValuesRoundTrip() throws {
        let data = Reply<YubiKeyStatus?>.success(nil).encoded()
        #expect(try Reply<YubiKeyStatus?>.decode(data) == nil)
    }

    @Test func captureDescribesErrors() async {
        struct Failure: Error {}
        let reply = await Reply<Int>.capture({ _ in .noYubiKey }) { throw Failure() }
        guard case .failure(.noYubiKey) = reply else {
            Issue.record("expected the described error, got \(reply)")
            return
        }
    }
}

@Suite struct DisconnectSettingsTests {
    /// Settings saved before connecting replaced unlocking still load.
    @Test func settingsSavedUnderTheOldNamesStillDecode() throws {
        let saved = Data(#"{"lockAfterMinutes":5,"lockOnSleep":false}"#.utf8)
        let settings = try JSONDecoder().decode(DisconnectSettings.self, from: saved)
        #expect(settings == DisconnectSettings(disconnectAfterMinutes: 5, disconnectOnSleep: false))
    }
}

@Suite struct YubiKeyStatusTests {
    @Test(arguments: [
        YubiKeyStatus.Relationship.unknown, .paired, .owned(recoverable: true), .owned(recoverable: false), .needsRecovery,
        .ownershipLost,
    ])
    func statusesRoundTrip(relationship: YubiKeyStatus.Relationship) throws {
        let status = YubiKeyStatus(serial: 12_345_678, name: "YubiKey 5C Nano", relationship: relationship, verification: nil)
        let decoded = try Reply<YubiKeyStatus>.decode(Reply.success(status).encoded())
        #expect(decoded == status)
        #expect(decoded.isOwned == (relationship != .unknown && relationship != .paired))
    }
}

@Suite struct TouchRequestTests {
    private let ssh = RequesterProcess(pid: 48213, path: "/usr/bin/ssh", signature: .signed(identifier: "com.apple.ssh", authority: "Apple"))
    private let tool = RequesterProcess(pid: 48190, path: "/Users/me/Downloads/sync-tool", signature: .unsigned)
    private let terminal = RequesterProcess(
        pid: 3448,
        path: "/System/Applications/Utilities/Terminal.app",
        signature: .signed(identifier: "com.apple.Terminal", authority: "Apple")
    )
    private let launchd = RequesterProcess(pid: 1, path: "/sbin/launchd", signature: .signed(identifier: "com.apple.xpc.launchd", authority: "Apple"))

    @Test func touchStatesRoundTrip() throws {
        let context = SigningContext(
            processes: [ssh, tool, terminal, launchd],
            summary: "/usr/bin/ssh, signed by Apple as com.apple.ssh",
            user: "git",
            keyFingerprint: "SHA256:abc",
            hostKeyFingerprint: "SHA256:def"
        )
        let pending = PendingTouch(
            id: 7,
            serial: 12_345_678,
            yubiKeyName: "YubiKey 5C Nano",
            slot: 0x9a,
            slotName: "Authentication",
            keyType: "ECDSA P-256",
            context: context
        )
        for state in [TouchState(generation: 3, pending: pending), TouchState(generation: 4, pending: nil)] {
            #expect(try Reply<TouchState>.decode(Reply.success(state).encoded()) == state)
        }
    }

    @Test func processesAreNamedAsTheUserKnowsThem() {
        #expect(ssh.name == "ssh")
        #expect(terminal.name == "Terminal")
        #expect(RequesterProcess(pid: 9, path: nil, signature: .unsigned).name == "process 9")
        #expect(ssh.signer == "Signed by Apple")
        #expect(tool.signer == "Not signed")
        #expect(RequesterProcess(pid: 9, path: "/tmp/x", signature: .adHoc(identifier: "x")).signer == "Ad hoc signed")
    }

    @Test func theChainThatStartedTheRequesterLeavesOutLaunchd() {
        let context = SigningContext(processes: [ssh, tool, terminal, launchd])
        #expect(context.requester == ssh)
        #expect(context.startedBy == [terminal, tool])
        #expect(SigningContext(processes: [ssh, launchd]).startedBy.isEmpty)
    }

    @Test func theNearestProcessNobodyVouchesForIsFound() {
        #expect(SigningContext(processes: [ssh, tool, terminal, launchd]).unvouchedProcess == tool)
        #expect(SigningContext(processes: [tool, terminal]).unvouchedProcess == tool)
        #expect(SigningContext(processes: [ssh, terminal, launchd]).unvouchedProcess == nil)
    }
}

@Suite struct KeyTests {
    private static func data(hex: String) -> Data {
        var bytes = [UInt8]()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            bytes.append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
        return Data(bytes)
    }

    /// A P-256 key ssh-keygen made, with the line and fingerprint it printed.
    @Test func anECDSAKeyEncodesAsSSHKeygenDoes() throws {
        let point = Self.data(
            hex: "049d765011618ea76fcab152d2bd6f971922348e85865dc15d4afe972cabbcff3f"
                + "86b6667493067450fe7966ca23937a3c0266db7b4963dbd4b33acf5254bc3790"
        )
        let key = SSHKey.PublicKey.ec(point: point)

        #expect(
            key.authorizedKey(comment: "test")
                == "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJ12UBFhjqdvyrFS0r1vlxkiNI6Fhl3BXUr+lyyrvP8/hrZmdJMGdFD+eWbKI5N6PAJm23tJY9vUszrPUlS8N5A= test"
        )
        #expect(key.fingerprint == "SHA256:BGK0cECQljeQP4TQni0LxNzy+rJOSdKdlUINye1kbGY")
    }

    /// An RSA key ssh-keygen made. Its modulus has the high bit set, so SSH writes a zero before
    /// it, which the wire type's modulus leaves out.
    @Test func anRSAKeyEncodesAsSSHKeygenDoes() throws {
        let modulus = Self.data(
            hex: "e023370f9c587e78ecd407af1a4c73b4d60cc2e60ddae8ca70a4ab0dd4fb6ca168381e6e1a564207525d6006f5212987"
                + "e9490d8ded0e7a4b956555524b9cbb39d3137a3314fab7f0d5b8ce185433edd9e2fff4a332951826656859266e427dfe"
                + "e1a6b9194dc859528d997a3d190c1d28dcb2647c62bfb8bca0aaf2e244cc9463"
        )
        let key = SSHKey.PublicKey.rsa(modulus: modulus, exponent: Data([0x01, 0x00, 0x01]))

        #expect(
            key.authorizedKey(comment: "")
                == "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDgIzcPnFh+eOzUB68aTHO01gzC5g3a6MpwpKsN1PtsoWg4Hm4aVkIHUl1gBvUhKYfpSQ2N7Q56S5VlVVJLnLs50xN6MxT6t/DVuM4YVDPt2eL/9KMylRgmZWhZJm5Cff7hprkZTchZUo2Zej0ZDB0o3LJkfGK/uLygqvLiRMyUYw=="
        )
        #expect(key.fingerprint == "SHA256:J71w4x6/pSYKE0rOcLdst+cVWc8A3B1u8bD4WbnTRxw")
    }

    @Test func aPointOfNoKnownCurveHasNoSSHForm() {
        let key = SSHKey.PublicKey.ec(point: Data(repeating: 4, count: 33))
        #expect(key.sshBlob == nil)
        #expect(key.fingerprint == nil)
        #expect(key.authorizedKey(comment: "test") == nil)
    }

    @Test func slotsAreNamedAndNumberedAsThePIVStandardDoes() {
        #expect(PIVSlots.number(0x9A) == "9A")
        #expect(PIVSlots.name(0x9C) == "Digital Signature")
        #expect(PIVSlots.name(0x82) == "PIV Slot 82")
        #expect(PIVSlots.defaultComment(slot: 0x9A, serial: 12_345_678) == "Authentication 9A (YubiKey 12345678)")
        #expect(PIVSlots.defaultComment(slot: 0x8F, serial: 1) == "PIV Slot 8F (YubiKey 1)")
        #expect(PIVSlots.all.count == 24)
    }

    @Test func aRequestTakesItsSlotsDefaultRules() {
        let signature = KeyRequest(slot: PIVSlots.signature)
        #expect(signature.pinPolicy == .always && signature.touchPolicy == .always)
        let authentication = KeyRequest(slot: PIVSlots.authentication)
        #expect(authentication.pinPolicy == .once && authentication.touchPolicy == .cached)
        let card = KeyRequest(slot: PIVSlots.cardAuthentication)
        #expect(card.pinPolicy == .never && card.touchPolicy == .never)
        let chosen = KeyRequest(slot: PIVSlots.authentication, touchPolicy: .always)
        #expect(chosen.pinPolicy == .once && chosen.touchPolicy == .always)
    }

    @Test func aCommentIsMadeFitForOneLine() {
        let serial: UInt = 12_345_678
        func comment(_ text: String?) -> String? {
            KeySettings(comment: text).normalized(slot: 0x9A, serial: serial).comment
        }
        #expect(comment("  work laptop \n") == "work laptop")
        #expect(comment("a\nb\u{0}c") == "abc")
        #expect(comment("   ") == nil)
        #expect(comment(nil) == nil)
        #expect(comment("Authentication 9A (YubiKey 12345678)") == nil, "the default is kept by keeping nothing")
        #expect(comment(String(repeating: "x", count: 300))?.count == 100)
        #expect(!KeySettings(offersToSSH: false, comment: "x").normalized(slot: 0x9A, serial: serial).offersToSSH)
    }

    @Test func aSummaryFromAnOlderDaemonDecodes() throws {
        let old = Data(#"{"slot":154,"name":"Authentication","pinPolicy":"once","touchPolicy":"cached","isAttested":true,"isOffered":false}"#.utf8)
        let summary = try JSONDecoder().decode(SlotSummary.self, from: old)
        #expect(!summary.isOffered && !summary.isSupported)
        #expect(summary.algorithm == nil && summary.publicKey == nil && summary.comment.isEmpty)
    }

    @Test func aSummaryRoundTripsWithItsKey() throws {
        let summary = SlotSummary(
            slot: 0x9C,
            name: "Digital Signature",
            pinPolicy: .defaultPolicy,
            touchPolicy: .defaultPolicy,
            isAttested: true,
            isOffered: false,
            isSupported: true,
            algorithm: "ECDSA P-256",
            publicKey: .ec(point: Data(repeating: 4, count: 65)),
            comment: "work"
        )
        let decoded = try JSONDecoder().decode(SlotSummary.self, from: JSONEncoder().encode(summary))
        #expect(decoded == summary)
        // The PIV defaults: every use for digital signature, and no touch.
        #expect(decoded.effectivePINPolicy == .always && decoded.effectiveTouchPolicy == .never)
    }
}
