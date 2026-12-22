// swift-tools-version:6.2
import PackageDescription

// iOS 26 / macOS 26 is the floor because every key in the keyring carries
// an ML-KEM-768 half (CryptoKit's `MLKEM768`, new in the 26 SDKs) and all
// encryption is P-256 + ML-KEM-768 hybrid. There is no classical-only
// path to fall back to on older OS versions.
let package = Package(
    name: "SwiftKeyring",
    platforms: [
        .iOS(.v26),
        .macOS(.v26)
    ],
    products: [
        .library(
            name: "SwiftKeyring",
            targets: ["SwiftKeyring"]
        )
    ],
    targets: [
        .target(
            name: "SwiftKeyring",
            dependencies: []
        ),
        .testTarget(
            name: "SwiftKeyringTests",
            dependencies: ["SwiftKeyring"]
        )
    ],
    // Tools 6.2 is needed for the `.v26` platform constants; the language
    // mode stays Swift 5 so this bump doesn't also switch on Swift 6
    // strict-concurrency checking across the package.
    swiftLanguageModes: [.v5]
)
