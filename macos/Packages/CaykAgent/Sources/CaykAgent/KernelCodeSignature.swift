import CCodeSigning
import Foundation

/// A running process's executable and code signature as the kernel has them, read without opening
/// the executable. The Security framework reads the file, which the App Sandbox denies for
/// `/usr/libexec`, Homebrew, Nix and most of the home folder, so it cannot describe a program
/// there from `caykd`; the kernel answers for any process of the same user.
///
/// It knows less than the certificate chain does: the signing identifier, the team, and what kind
/// of signature the system found when it let the program run, but not the signer's name.
enum KernelCodeSignature {
    /// The executable's path, or nil when the process is gone.
    static func path(pid: pid_t, token: audit_token_t?) -> String? {
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let length: Int32
        if var token {
            length = proc_pidpath_audittoken(&token, &buffer, UInt32(buffer.count))
        } else {
            length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        }
        guard length > 0 else { return nil }
        return String(decoding: buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    /// The signature, or `.unsigned` when the process is gone, has none, or no longer matches it.
    static func signature(pid: pid_t, token: audit_token_t?) -> AgentPeer.Signature {
        guard let flags = number(CAYK_CS_OPS_STATUS, pid: pid, token: token),
            flags & UInt32(CAYK_CS_VALID) != 0,
            let identifier = string(CAYK_CS_OPS_IDENTITY, pid: pid, token: token)
        else { return .unsigned }

        let category = number(CAYK_CS_OPS_VALIDATION_CATEGORY, pid: pid, token: token)
        if flags & UInt32(CAYK_CS_PLATFORM_BINARY) != 0 || category == UInt32(CAYK_CS_VALIDATION_CATEGORY_PLATFORM) {
            return .signed(identifier: identifier, authority: "Apple")
        }
        // A team identifier is whatever the signature claims unless the system checked the
        // certificate behind it, which only these categories say it did.
        let kinds: [Int: String] = [
            CAYK_CS_VALIDATION_CATEGORY_TESTFLIGHT: "TestFlight",
            CAYK_CS_VALIDATION_CATEGORY_DEVELOPMENT: "Apple Development",
            CAYK_CS_VALIDATION_CATEGORY_APP_STORE: "App Store",
            CAYK_CS_VALIDATION_CATEGORY_ENTERPRISE: "Enterprise",
            CAYK_CS_VALIDATION_CATEGORY_DEVELOPER_ID: "Developer ID",
        ]
        guard let category, let kind = kinds[Int(category)],
            let team = string(CAYK_CS_OPS_TEAMID, pid: pid, token: token),
            team.count == 10, team.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) })
        else { return .adHoc(identifier: identifier) }
        return .signed(identifier: identifier, authority: "\(kind) team \(team)")
    }

    private static func call(_ operation: Int, pid: pid_t, token: audit_token_t?, _ buffer: UnsafeMutableRawBufferPointer) -> Bool {
        if var token {
            return csops_audittoken(pid, UInt32(operation), buffer.baseAddress, buffer.count, &token) == 0
        }
        return csops(pid, UInt32(operation), buffer.baseAddress, buffer.count) == 0
    }

    private static func number(_ operation: Int, pid: pid_t, token: audit_token_t?) -> UInt32? {
        var value: UInt32 = 0
        return withUnsafeMutableBytes(of: &value) { call(operation, pid: pid, token: token, $0) } ? value : nil
    }

    /// The kernel answers with an 8-byte header, whose last four bytes are the whole length, big
    /// endian, and then the string and its terminator.
    private static func string(_ operation: Int, pid: pid_t, token: audit_token_t?) -> String? {
        let header = 8
        var bytes = [UInt8](repeating: 0, count: header + 1024)
        guard bytes.withUnsafeMutableBytes({ call(operation, pid: pid, token: token, $0) }) else { return nil }
        let length = bytes[4..<header].reduce(0) { $0 << 8 | Int($1) }
        guard length > header, length <= bytes.count else { return nil }
        let text = bytes[header..<length].prefix { $0 != 0 }
        guard !text.isEmpty, let string = String(bytes: text, encoding: .utf8) else { return nil }
        return string
    }
}
