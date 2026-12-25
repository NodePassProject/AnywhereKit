# AnywhereKit

The shared Swift sources of [Anywhere](https://github.com/NodePassProject/Anywhere): every model,
the protocol stack, the packet-tunnel engine and the app-side data layer, packaged so that the
iOS/iPadOS/tvOS app and the macOS app build the same code.

| Product | Contents | Used by |
| --- | --- | --- |
| `AnywhereCore` | `AWCore` settings store, models, DNS, routing matcher, TLS/QUIC/protocol stack, MITM models and X.509 | every app and extension target |
| `AnywhereEngine` | `TunnelStack`, `PacketTunnelProvider`, MITM session and script engine | packet tunnel extensions (subclass `PacketTunnelProvider` for the principal class) |
| `AnywhereData` | SwiftData stores, CloudKit sync, operations, services, view models, rule-set parsers | app targets |

## Internal modules

The libraries the package builds on are targets of this package, with their sources under
`Sources/`; they are not exported as products.

| Module | Contents | Used by |
| --- | --- | --- |
| `AnywhereIP` | userspace TCP/IP stack | `AnywhereEngine` |
| `AnywhereQUIC` | QUIC transport | `AnywhereCore`, `AnywhereEngine` |
| `BLAKE` | BLAKE2 and BLAKE3 hashing | `AnywhereCore` |
| `YAML` | YAML parser | `AnywhereData` |

## Dependencies

The only external dependency is a remote package resolved by version:

| Package | Used by |
| --- | --- |
| [AnywhereRules](https://github.com/hiDandelion/AnywhereRules) | `AnywhereData` |

The iOS/iPadOS/tvOS project and the macOS project both depend on this package by version.

## Access control

Declarations are `package`, not `public`. Every target that consumes the package sets the
"Package Access Identifier" build setting (`SWIFT_PACKAGE_NAME = anywherekit`) so it belongs to
the same package and sees them. Structs created from another module need an explicit
`package init(...)`; the implicit memberwise initializer stays internal.

## Process environment

`AWCore` reads everything through `AWCore.environment`: a `SettingsStore`, the directory for the
routing / MITM payloads, and a `ChangeChannel`. Processes that share the App Group with the packet
tunnel need no setup; the default `.appGroup` is the group's `UserDefaults` suite and container with
Darwin notifications. A process with a store of its own calls `AWCore.bootstrap(_:)` before its first
`AWCore` access (the macOS system extension uses a `PropertyListStore` in its root container and an
`InProcessChangeChannel`). Changes are posted with `AWNotificationCenter.post(_:)` and observed with
`AWNotificationCenter.observe(_:)`; `AWCore.settingsSnapshot()` / `applySettingsSnapshot(_:)`
replicate the store between processes that cannot share one.

## Build settings carried by the manifest

Swift 6 language mode, `MemberImportVisibility`, `InferIsolatedConformances`,
`NonisolatedNonsendingByDefault`; `AnywhereData` compiles with `MainActor` default isolation,
`AnywhereCore` and `AnywhereEngine` with `nonisolated` default isolation. `String(localized:)`
looks strings up in `Bundle.main`, so the string catalog stays in the app targets.
