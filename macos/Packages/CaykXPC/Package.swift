// swift-tools-version: 6.1

import PackageDescription

let package = Package(
    name: "CaykXPC",
    platforms: [.macOS("27.0")],
    products: [
        .library(name: "CaykXPC", targets: ["CaykXPC"])
    ],
    targets: [
        .target(name: "CaykXPC"),
        .testTarget(name: "CaykXPCTests", dependencies: ["CaykXPC"]),
    ]
)
