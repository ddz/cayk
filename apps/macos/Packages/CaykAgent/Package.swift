// swift-tools-version: 6.1

import PackageDescription

let package = Package(
    name: "CaykAgent",
    platforms: [.macOS("27.0")],
    products: [
        // The SSH agent protocol and its socket server. No YubiKit, XPC or keychain: keys come
        // from an `AgentBackend`.
        .library(name: "CaykAgent", targets: ["CaykAgent"])
    ],
    targets: [
        // Declarations of the kernel's code signing calls, which the SDK leaves out.
        .target(name: "CCodeSigning"),
        .target(name: "CaykAgent", dependencies: ["CCodeSigning"]),
        .testTarget(name: "CaykAgentTests", dependencies: ["CaykAgent"]),
    ]
)
