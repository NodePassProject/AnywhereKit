// swift-tools-version: 6.4

import PackageDescription

let sharedSettings: [SwiftSetting] = [
    .enableUpcomingFeature("MemberImportVisibility"),
    .enableUpcomingFeature("InferIsolatedConformances"),
    .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
]

let package = Package(
    name: "AnywhereKit",
    defaultLocalization: "en",
    platforms: [
        .iOS(.v26),
        .macOS(.v26),
        .tvOS(.v26),
    ],
    products: [
        .library(name: "AnywhereCore", targets: ["AnywhereCore"]),
        .library(name: "AnywhereEngine", targets: ["AnywhereEngine"]),
        .library(name: "AnywhereData", targets: ["AnywhereData"]),
    ],
    dependencies: [
        .package(url: "https://github.com/hiDandelion/AnywhereRules.git", .upToNextMinor(from: "1.0.0")),
    ],
    targets: [
        .target(
            name: "AnywhereCore",
            dependencies: [
                "AnywhereQUIC",
                "BLAKE",
            ],
            resources: [.process("Resources")],
            swiftSettings: sharedSettings + [.defaultIsolation(nil)]
        ),
        .target(
            name: "AnywhereEngine",
            dependencies: [
                "AnywhereCore",
                "AnywhereIP",
                "AnywhereQUIC",
            ],
            swiftSettings: sharedSettings + [.defaultIsolation(nil)]
        ),
        .target(
            name: "AnywhereData",
            dependencies: [
                "AnywhereCore",
                .product(name: "AnywhereRules", package: "AnywhereRules"),
                "YAML",
            ],
            resources: [.process("Resources")],
            swiftSettings: sharedSettings + [.defaultIsolation(MainActor.self)]
        ),
        .target(name: "AnywhereIP"),
        .target(name: "AnywhereQUIC"),
        .target(name: "BLAKE"),
        .target(name: "YAML"),
    ],
    swiftLanguageModes: [.v6]
)
