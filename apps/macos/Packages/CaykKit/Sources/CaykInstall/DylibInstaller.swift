import Foundation

public enum DylibInstallState: Sendable {
    case notInstalled
    case current
    /// A different dylib is installed, typically one left by an earlier version of Cayk.
    case outdated
}

public enum DylibInstallError: Error, Equatable, LocalizedError {
    /// The user dismissed the authentication dialog.
    case canceled
    case failed(String)

    public var errorDescription: String? {
        switch self {
        case .canceled: "The install was canceled."
        case .failed(let message): message
        }
    }
}

/// Installs the PKCS#11 module where the macOS `ssh-agent` will load it.
public struct DylibInstaller: Sendable {
    private static let prompt = "Cayk wants to install its SSH module so the macOS ssh-agent can use it."
    private static let canceledCode = "-128"

    /// The module in the app bundle, which `ssh -I` and `ssh-keygen -D` load as it is.
    public let source: URL
    private let team: String
    /// Where the module is installed, which the macOS `ssh-agent` loads providers from.
    public let destination: String

    public init(source: URL, team: String, destination: String = "/usr/local/lib/cayk-pkcs11.dylib") {
        self.source = source
        self.team = team
        self.destination = destination
    }

    public func state() -> DylibInstallState {
        guard FileManager.default.fileExists(atPath: destination) else { return .notInstalled }
        let installed = URL(fileURLWithPath: destination)
        return (try? Data(contentsOf: installed)) == (try? Data(contentsOf: source)) ? .current : .outdated
    }

    /// Shows the system's authentication dialog, which accepts any administrator's name and
    /// password, then installs the module as root.
    ///
    /// This must run outside the App Sandbox. Authorization is denied without showing the dialog
    /// for a sandboxed app, and also for an unsandboxed XPC service embedded in one.
    public func install() async throws {
        let script = Self.script(source: source.path, destination: destination, team: team)
        let appleScript = Self.appleScript(running: script, prompt: Self.prompt)
        try await Task.detached { try Self.run(appleScript) }.value
    }

    private static func run(_ appleScript: String) throws {
        let process = Process()
        let errors = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = ["-e", appleScript]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = errors
        try process.run()
        let output = errors.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()

        guard process.terminationStatus != 0 else { return }
        throw failure(fromOSAScript: String(decoding: output, as: UTF8.self))
    }

    /// Shell commands that run as root.
    ///
    /// `source` is writable by the user, and the destination directory may be too. The copy is
    /// therefore made into a directory only root can reach and verified there, so the file that
    /// passes the check is the file that gets installed.
    static func script(source: String, destination: String, team: String) -> String {
        let requirement = "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
        let directory = (destination as NSString).deletingLastPathComponent
        return """
            set -eu
            d=$(/usr/bin/mktemp -d /var/root/.cayk-install.XXXXXX)
            trap '/bin/rm -rf "$d"' EXIT
            /usr/bin/install -o root -g wheel -m 755 \(shellQuoted(source)) "$d/lib"
            /usr/bin/codesign --verify --strict -R=\(shellQuoted(requirement)) "$d/lib"
            /bin/mkdir -p \(shellQuoted(directory))
            /bin/mv -f "$d/lib" \(shellQuoted(destination))
            """
    }

    static func appleScript(running script: String, prompt: String) -> String {
        "do shell script \(appleScriptQuoted(script)) with prompt \(appleScriptQuoted(prompt)) "
            + "with administrator privileges"
    }

    /// Reads `osascript`'s error line, such as `0:96: execution error: Message (-128)`.
    static func failure(fromOSAScript output: String) -> DylibInstallError {
        var text = output.trimmingCharacters(in: .whitespacesAndNewlines)
        if let marker = text.range(of: "execution error: ") {
            text = String(text[marker.upperBound...])
        }
        if text.hasSuffix(")"), let open = text.range(of: " (", options: .backwards) {
            if text[open.upperBound...].dropLast() == canceledCode { return .canceled }
            text = String(text[..<open.lowerBound])
        }
        return .failed(text.isEmpty ? "The install failed." : text)
    }

    static func shellQuoted(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    static func appleScriptQuoted(_ value: String) -> String {
        let escaped =
            value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "\"\(escaped)\""
    }
}
