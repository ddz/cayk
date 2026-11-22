// Throwaway host for the probe: registers or unregisters the launchd agent in its own bundle with
// SMAppService, as Cayk does for caykd.

import Foundation
import ServiceManagement

let service = SMAppService.agent(plistName: "org.theta44.cayk.attestprobe.smagent.plist")

func name(_ status: SMAppService.Status) -> String {
    switch status {
    case .notRegistered: return "not registered"
    case .enabled: return "enabled"
    case .requiresApproval: return "requires approval"
    case .notFound: return "not found"
    @unknown default: return "unknown (\(status.rawValue))"
    }
}

do {
    switch CommandLine.arguments.dropFirst().first {
    case "register": try service.register()
    case "unregister": try service.unregister()
    default: break
    }
    print("status: \(name(service.status))")
} catch {
    let e = error as NSError
    print("failed: \(e.domain) code \(e.code) \(e.localizedDescription)")
    print("status: \(name(service.status))")
    exit(1)
}
