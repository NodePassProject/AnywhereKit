// swift-tools-version: 6.4

import PackageDescription

let sharedSettings: [SwiftSetting] = [
    .enableUpcomingFeature("MemberImportVisibility"),
    .enableUpcomingFeature("InferIsolatedConformances"),
    .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
]

let testSettings: [SwiftSetting] = sharedSettings + [.defaultIsolation(nil)]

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
        .library(name: "AnywhereTLS", targets: ["AnywhereTLS"]),
    ],
    dependencies: [
        .package(url: "https://github.com/hiDandelion/AnywhereRules.git", .upToNextMinor(from: "1.0.0")),
    ],
    targets: [
        .target(
            name: "AnywhereCore",
            dependencies: [
                "AnywhereBase",
                "AnywhereRuntime",
                "AnywhereTLS",
                "AnywhereQUIC",
                "BLAKE",
            ],
            resources: [.process("Resources")],
            swiftSettings: sharedSettings + [.defaultIsolation(nil)]
        ),
        .target(
            name: "AnywhereEngine",
            dependencies: [
                "AnywhereBase",
                "AnywhereRuntime",
                "AnywhereTLS",
                "AnywhereCore",
                "AnywhereIP",
                "AnywhereQUIC",
            ],
            swiftSettings: sharedSettings + [.defaultIsolation(nil)]
        ),
        .target(
            name: "AnywhereData",
            dependencies: [
                "AnywhereRuntime",
                "AnywhereTLS",
                "AnywhereCore",
                .product(name: "AnywhereRules", package: "AnywhereRules"),
                "YAML",
            ],
            resources: [.process("Resources")],
            swiftSettings: sharedSettings + [.defaultIsolation(MainActor.self)]
        ),
        .target(
            name: "AnywhereBase",
            swiftSettings: sharedSettings + [.defaultIsolation(nil)]
        ),
        .target(
            name: "AnywhereRuntime",
            dependencies: ["AnywhereBase"],
            swiftSettings: sharedSettings + [.defaultIsolation(nil)]
        ),
        .target(
            name: "AnywhereTLS",
            dependencies: ["AnywhereBase"],
            swiftSettings: sharedSettings + [.defaultIsolation(nil)]
        ),
        .target(name: "AnywhereIP"),
        .target(name: "AnywhereQUIC"),
        .target(name: "BLAKE"),
        .target(name: "YAML"),

        .target(name: "TestSupport", path: "Tests/TestSupport"),
        .target(
            name: "TestbedSupport",
            dependencies: ["TestSupport"],
            path: "Tests/TestbedSupport",
            swiftSettings: testSettings
        ),
        .target(
            name: "SandboxSupport",
            dependencies: ["AnywhereCore"],
            path: "Tests/SandboxSupport",
            swiftSettings: testSettings
        ),
        .testTarget(
            name: "AnywhereIPTests",
            dependencies: ["AnywhereIP", "TestSupport"],
            swiftSettings: testSettings
        ),
        .testTarget(
            name: "AnywhereCoreTests",
            dependencies: ["AnywhereCore", "TestSupport", "SandboxSupport"],
            swiftSettings: testSettings
        ),
        .testTarget(
            name: "AnywhereTLSTests",
            dependencies: ["AnywhereTLS", "AnywhereBase", "TestSupport", "TestbedSupport"],
            swiftSettings: testSettings
        ),
        .testTarget(
            name: "AnywhereQUICTests",
            dependencies: ["AnywhereCore", "TestSupport", "SandboxSupport", "TestbedSupport"],
            swiftSettings: testSettings
        ),
        .testTarget(
            name: "AnywhereEngineTests",
            dependencies: ["AnywhereEngine", "AnywhereData", "AnywhereCore", "TestSupport", "SandboxSupport"],
            swiftSettings: testSettings
        ),
        .testTarget(
            name: "AnywhereDataTests",
            dependencies: ["AnywhereData", "AnywhereCore", "TestSupport"],
            swiftSettings: testSettings
        ),
        .testTarget(
            name: "BLAKETests",
            dependencies: ["BLAKE", "TestSupport"],
            swiftSettings: testSettings
        ),
        .testTarget(
            name: "YAMLTests",
            dependencies: ["YAML", "TestSupport"],
            swiftSettings: testSettings
        ),
    ],
    swiftLanguageModes: [.v6]
)
