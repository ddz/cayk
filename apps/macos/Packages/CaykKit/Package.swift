// swift-tools-version: 6.1

import PackageDescription

let package = Package(
    name: "CaykKit",
    platforms: [.macOS("27.0")],
    products: [
        // Everything that talks to a YubiKey. Only caykd links it.
        .library(name: "CaykKit", targets: ["CaykKit"]),
        // The menu bar app's installer, kept apart so the app does not link YubiKit.
        .library(name: "CaykInstall", targets: ["CaykInstall"]),
    ],
    dependencies: [
        .package(url: "https://github.com/Yubico/yubikit-swift", from: "1.4.0"),
        .package(path: "../CaykXPC"),
    ],
    targets: [
        .target(
            name: "CaykKit",
            dependencies: [
                .product(name: "YubiKit", package: "yubikit-swift"),
                .product(name: "CaykXPC", package: "CaykXPC"),
            ],
            // The pinned certificates, compiled in. Each is a link to the file in the
            // repository's data folder, which the certificate authority in ca/ reads too.
            resources: [.embedInCode("Pinned")]
        ),
        .target(name: "CaykInstall"),
        .testTarget(name: "CaykKitTests", dependencies: ["CaykKit"]),
        .testTarget(name: "CaykInstallTests", dependencies: ["CaykInstall"]),
    ]
)
