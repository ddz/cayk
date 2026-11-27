// swift-tools-version: 6.1

import PackageDescription

let package = Package(
    name: "CaykPKCS11Core",
    platforms: [.macOS("27.0")],
    products: [
        .library(name: "CaykPKCS11Core", targets: ["CaykPKCS11Core"])
    ],
    dependencies: [
        .package(path: "../CaykXPC")
    ],
    targets: [
        .target(name: "CPKCS11"),
        .target(
            name: "CaykPKCS11Core",
            dependencies: ["CPKCS11", .product(name: "CaykXPC", package: "CaykXPC")]
        ),
        .testTarget(name: "CaykPKCS11CoreTests", dependencies: ["CaykPKCS11Core", "CPKCS11"]),
    ]
)
