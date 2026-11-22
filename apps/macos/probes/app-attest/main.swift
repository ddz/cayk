// Throwaway probe: does App Attest work in the context this process was started in?
//
// Prints one "key: value" line per step to standard output and ends with "done: <result>".
// Arguments: a context label (free text, echoed back), then optionally --attest to go past key
// generation and call Apple's servers for an attestation and make one assertion.

import CryptoKit
import DeviceCheck
import Foundation

func say(_ key: String, _ value: Any) {
    print("\(key): \(value)")
    fflush(stdout)
}

func finish(_ result: String, code: Int32) -> Never {
    say("done", result)
    exit(code)
}

func describe(_ error: Error) -> String {
    let e = error as NSError
    return "\(e.domain) code \(e.code) \(e.localizedDescription)"
}

let arguments = CommandLine.arguments.dropFirst()
let environment = ProcessInfo.processInfo.environment
// A job that SMAppService registers names its program with BundleProgram, so it takes the same
// settings from its environment: PROBE_CONTEXT, PROBE_ATTEST and PROBE_RETRY.
let label = arguments.first { !$0.hasPrefix("-") } ?? environment["PROBE_CONTEXT"] ?? "unlabelled"
let attest = arguments.contains("--attest") || environment["PROBE_ATTEST"] != nil
let retry = environment["PROBE_RETRY"] != nil

say("context", label)
say("bundle", Bundle.main.bundleIdentifier ?? "none")
say("executable", Bundle.main.executablePath ?? "none")
say("parent pid", getppid())
say("launchd job", environment["XPC_SERVICE_NAME"] ?? "none")
say("sandbox container", environment["APP_SANDBOX_CONTAINER_ID"] ?? "none")
say("os", ProcessInfo.processInfo.operatingSystemVersionString)

// A call that never answers must not leave a launchd job running.
DispatchQueue.global().asyncAfter(deadline: .now() + 60) {
    finish("timed out after 60 seconds", code: 3)
}

let service = DCAppAttestService.shared
say("isSupported", service.isSupported)

// A freshly built bundle reports no support for its first second or two.
if retry {
    var waited = 0
    while !service.isSupported && waited < 20 {
        try? await Task.sleep(nanoseconds: 500_000_000)
        waited += 1
    }
    say("isSupported after waiting", "\(service.isSupported), \(Double(waited) / 2) seconds")
}

// Go on even when isSupported is false: the error from generateKey says more than the flag.
let keyID: String
do {
    keyID = try await service.generateKey()
    say("generateKey", "ok, key id of \(keyID.count) characters")
} catch {
    say("generateKey", "failed: \(describe(error))")
    finish("no key", code: 1)
}

guard attest else {
    finish("key generated, attestation not requested", code: 0)
}

// No server is involved, so any 32 bytes stand in for the hash of its challenge.
let challengeHash = Data(SHA256.hash(data: Data(UUID().uuidString.utf8)))
do {
    let attestation = try await service.attestKey(keyID, clientDataHash: challengeHash)
    say("attestKey", "ok, \(attestation.count) bytes")
    // The environment shows in the authenticator data: "appattest" followed by seven zero bytes
    // is production, "appattestdevelop" is the sandbox.
    for marker in ["appattestdevelop", "appattest"] where attestation.range(of: Data(marker.utf8)) != nil {
        say("aaguid", marker == "appattest" ? "appattest (production)" : "appattestdevelop (sandbox)")
        break
    }
    // The authenticator data starts with the SHA-256 of the app identity the key is bound to.
    if let task = SecTaskCreateFromSelf(nil),
        let appID = SecTaskCopyValueForEntitlement(task, "com.apple.application-identifier" as CFString, nil)
            as? String
    {
        let hash = Data(SHA256.hash(data: Data(appID.utf8)))
        say("rpIdHash", attestation.range(of: hash) != nil ? "matches \(appID)" : "does not match \(appID)")
    }
} catch {
    say("attestKey", "failed: \(describe(error))")
    finish("key generated, attestation failed", code: 1)
}

do {
    let assertion = try await service.generateAssertion(keyID, clientDataHash: challengeHash)
    say("generateAssertion", "ok, \(assertion.count) bytes")
} catch {
    say("generateAssertion", "failed: \(describe(error))")
    finish("attested, assertion failed", code: 1)
}

finish("attested and asserted", code: 0)
