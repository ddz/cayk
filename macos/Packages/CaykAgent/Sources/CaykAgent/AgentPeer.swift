import Foundation
import Security

/// The process at the other end of an agent connection, as the user is told about it before
/// approving a signature.
public struct AgentPeer: Equatable, Sendable {
    public enum Signature: Equatable, Sendable {
        case unsigned
        /// Signed without a certificate, so the identifier is the developer's own claim.
        case adHoc(identifier: String)
        /// `authority` is Apple, or the subject of the leaf certificate, such as a Developer ID.
        /// Where the executable could not be read it is the kind of certificate and the team,
        /// as `Developer ID team ABCDE12345`.
        case signed(identifier: String, authority: String)
    }

    public let pid: pid_t
    /// Nil when the process could not be found, as when it has exited.
    public let path: String?
    public let signature: Signature

    public init(pid: pid_t, path: String?, signature: Signature) {
        self.pid = pid
        self.path = path
        self.signature = signature
    }

    /// Describes the process connected to `socket`, by the audit token the kernel reports for it,
    /// which names the exact process rather than a reusable pid.
    public init(socket: Int32) {
        var pid = pid_t()
        var pidLength = socklen_t(MemoryLayout<pid_t>.size)
        if getsockopt(socket, SOL_LOCAL, LOCAL_PEERPID, &pid, &pidLength) != 0 {
            pid = 0
        }
        var token = audit_token_t()
        var tokenLength = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(socket, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tokenLength) == 0 else {
            self.init(pid: pid, path: nil, signature: .unsigned)
            return
        }
        let tokenData = withUnsafeBytes(of: &token) { Data($0) }
        self.init(pid: pid, guestAttributes: [kSecGuestAttributeAudit: tokenData], token: token)
    }

    /// Describes a running process by its pid alone, which a test can use for a process it
    /// started.
    public init(pid: pid_t) {
        self.init(pid: pid, guestAttributes: [kSecGuestAttributePid: pid], token: nil)
    }

    /// Describes a process from what the kernel alone says of it, which is all there is when the
    /// executable cannot be read. `token` names the exact process, where there is one.
    init(kernelPID pid: pid_t, token: audit_token_t? = nil) {
        self.init(
            pid: pid,
            path: KernelCodeSignature.path(pid: pid, token: token),
            signature: KernelCodeSignature.signature(pid: pid, token: token)
        )
    }

    private init(pid: pid_t, guestAttributes: [CFString: Any], token: audit_token_t?) {
        var code: SecCode?
        var staticCode: SecStaticCode?
        guard SecCodeCopyGuestWithAttributes(nil, guestAttributes as CFDictionary, [], &code) == errSecSuccess, let code,
            SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode
        else {
            // Security has to open the executable, and the sandbox may not let it. The kernel
            // still knows the path and the signature it checked, though not the signer's name.
            self.init(kernelPID: pid, token: token)
            return
        }

        var url: CFURL?
        let path = SecCodeCopyPath(staticCode, [], &url) == errSecSuccess ? (url as URL?)?.path : nil

        var information: CFDictionary?
        guard SecCodeCheckValidity(code, [], nil) == errSecSuccess,
            SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &information)
                == errSecSuccess,
            let info = information as? [CFString: Any],
            let identifier = info[kSecCodeInfoIdentifier] as? String
        else {
            self.init(pid: pid, path: path, signature: .unsigned)
            return
        }

        let flags = info[kSecCodeInfoFlags] as? UInt32 ?? 0
        let certificates = info[kSecCodeInfoCertificates] as? [SecCertificate] ?? []
        // kSecCodeSignatureAdhoc, which Swift does not see.
        guard flags & 0x2 == 0, let leaf = certificates.first else {
            self.init(pid: pid, path: path, signature: .adHoc(identifier: identifier))
            return
        }

        var apple: SecRequirement?
        let authority: String
        if SecRequirementCreateWithString("anchor apple" as CFString, [], &apple) == errSecSuccess,
            SecCodeCheckValidity(code, [], apple) == errSecSuccess
        {
            authority = "Apple"
        } else {
            authority = SecCertificateCopySubjectSummary(leaf) as String? ?? "an unknown authority"
        }
        self.init(pid: pid, path: path, signature: .signed(identifier: identifier, authority: authority))
    }

    /// The processes that started this one: its parent first, then each parent's parent, up to
    /// launchd. They are read from parent process IDs now, not from the kernel's record of the
    /// connection, so a parent that has exited is missing and its child shows up under launchd.
    public func ancestors(limit: Int = 16) -> [AgentPeer] {
        var ancestors: [AgentPeer] = []
        var pid = pid
        while ancestors.count < limit, let parent = Self.parent(of: pid), parent > 0, parent != pid {
            ancestors.append(AgentPeer(pid: parent))
            pid = parent
        }
        return ancestors
    }

    /// The parent process ID of `pid`, or nil when there is no such process.
    static func parent(of pid: pid_t) -> pid_t? {
        var name = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.size
        guard sysctl(&name, UInt32(name.count), &info, &size, nil, 0) == 0, size > 0 else { return nil }
        return info.kp_eproc.e_ppid
    }

    /// The process as a Touch ID prompt names it, such as
    /// `/usr/bin/ssh, signed by Apple as com.apple.ssh`.
    public var description: String {
        let name = path ?? "process \(pid)"
        switch signature {
        case .unsigned: return "\(name), unsigned"
        case .adHoc(let identifier): return "\(name), ad hoc signed as \(identifier)"
        case .signed(let identifier, let authority): return "\(name), signed by \(authority) as \(identifier)"
        }
    }
}
