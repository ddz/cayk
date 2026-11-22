import Foundation
import Security

/// Code signing requirements that `caykd` and its clients hold each other to.
public enum CodeSigning {
    /// The team that signed the running process.
    public static func currentTeamIdentifier() -> String? {
        var code: SecCode?
        var staticCode: SecStaticCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
            SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode
        else { return nil }
        return teamIdentifier(of: staticCode)
    }

    /// The team that signed the image containing `address`. A dylib passes `#dsohandle`, since the
    /// process that loaded it was signed by someone else.
    public static func teamIdentifier(ofImageContaining address: UnsafeRawPointer) -> String? {
        var info = Dl_info()
        var staticCode: SecStaticCode?
        guard dladdr(address, &info) != 0, let path = info.dli_fname,
            SecStaticCodeCreateWithPath(URL(fileURLWithPath: String(cString: path)) as CFURL, [], &staticCode)
                == errSecSuccess,
            let staticCode
        else { return nil }
        return teamIdentifier(of: staticCode)
    }

    /// Code with `identifier` signed by `team`, with either a development or a Developer ID
    /// certificate.
    public static func requirement(identifier: String, team: String) -> String {
        "anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"\(team)\""
    }

    /// Apple's own code with one of `identifiers`.
    public static func appleRequirement(identifiers: [String]) -> String {
        "anchor apple and (" + identifiers.map { "identifier \"\($0)\"" }.joined(separator: " or ") + ")"
    }

    private static func teamIdentifier(of code: SecStaticCode) -> String? {
        var information: CFDictionary?
        guard
            SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &information)
                == errSecSuccess,
            let team = (information as? [CFString: Any])?[kSecCodeInfoTeamIdentifier] as? String
        else { return nil }
        // Team identifiers are ten letters and digits. Anything else must not reach a requirement.
        guard team.count == 10, team.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) else { return nil }
        return team
    }
}
