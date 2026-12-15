// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "Warden",
    platforms: [.macOS(.v14)],
    targets: [
        .target(name: "WardenCore"),
        .executableTarget(name: "Warden", dependencies: ["WardenCore"]),
        .testTarget(name: "WardenCoreTests", dependencies: ["WardenCore"]),
    ],
    swiftLanguageModes: [.v5]
)
