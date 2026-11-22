import Foundation
import Testing

@testable import CaykInstall

@Suite struct DylibInstallerTests {
    @Test func shellQuotingSurvivesAWorkingShell() throws {
        let path = "/tmp/it's a \"path\" $(touch /tmp/no) `x`"
        let shell = Process()
        let output = Pipe()
        shell.executableURL = URL(fileURLWithPath: "/bin/sh")
        shell.arguments = ["-c", "printf %s \(DylibInstaller.shellQuoted(path))"]
        shell.standardOutput = output
        try shell.run()
        shell.waitUntilExit()

        let printed = output.fileHandleForReading.readDataToEndOfFile()
        #expect(String(decoding: printed, as: UTF8.self) == path)
    }

    @Test func appleScriptQuotingEscapesQuotesAndBackslashes() {
        #expect(DylibInstaller.appleScriptQuoted(#"a"b\c"#) == #""a\"b\\c""#)
    }

    @Test func scriptVerifiesTheRootOwnedCopyBeforeInstallingIt() throws {
        let script = DylibInstaller.script(source: "/s p/x", destination: "/d/x", team: "TEAM")
        let lines = script.split(separator: "\n").map(String.init)

        let copy = try #require(lines.firstIndex { $0.contains("/usr/bin/install") })
        let verify = try #require(lines.firstIndex { $0.contains("/usr/bin/codesign") })
        let move = try #require(lines.firstIndex { $0.contains("/bin/mv") })
        #expect(copy < verify && verify < move)
        #expect(lines[0] == "set -eu")
        #expect(lines[verify].contains(#"certificate leaf[subject.OU] = "TEAM""#))
        #expect(lines[verify].hasSuffix(#""$d/lib""#))
        #expect(lines[copy].contains("'/s p/x'"))
        #expect(lines[move].hasSuffix("'/d/x'"))
    }

    @Test func readsCancellationFromOSAScript() {
        let failure = DylibInstaller.failure(fromOSAScript: "0:96: execution error: User canceled. (-128)\n")
        #expect(failure == .canceled)
    }

    @Test func keepsTheMessageOfOtherFailures() {
        let failure = DylibInstaller.failure(fromOSAScript: "0:96: execution error: It broke. (-60005)\n")
        #expect(failure == .failed("It broke."))
    }

    @Test func keepsTextOSAScriptDidNotFormat() {
        #expect(DylibInstaller.failure(fromOSAScript: "something odd\n") == .failed("something odd"))
        #expect(DylibInstaller.failure(fromOSAScript: "") == .failed("The install failed."))
    }

    @Test func comparesTheInstalledFileWithTheSource() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let source = directory.appendingPathComponent("source")
        let installed = directory.appendingPathComponent("installed")
        try Data("new".utf8).write(to: source)
        let installer = DylibInstaller(source: source, team: "TEAM", destination: installed.path)

        #expect(installer.state() == .notInstalled)
        try Data("old".utf8).write(to: installed)
        #expect(installer.state() == .outdated)
        try Data("new".utf8).write(to: installed)
        #expect(installer.state() == .current)
    }

    @Test func appleScriptRequestsAdministratorPrivileges() {
        let source = DylibInstaller.appleScript(running: "true", prompt: "Why")
        #expect(source == #"do shell script "true" with prompt "Why" with administrator privileges"#)
    }
}
