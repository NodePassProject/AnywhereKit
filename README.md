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
| `AnywhereRuntime` | monotonic clock, deadline scheduler, executor and timer bridges | `AnywhereCore`, `AnywhereEngine`, `AnywhereData` |
| `BLAKE` | BLAKE2 and BLAKE3 hashing | `AnywhereCore` |
| `YAML` | YAML parser | `AnywhereData` |

## Dependencies

The only external dependency is a remote package resolved by version:

| Package | Used by |
| --- | --- |
| [AnywhereRules](https://github.com/hiDandelion/AnywhereRules) | `AnywhereData` |

The iOS/iPadOS/tvOS project and the macOS project both depend on this package by version.

## Tests

`swift test` runs every suite on macOS. Nothing needs the network or the App Group. The suites of
`AnywhereTLSTests` and `AnywhereQUICTests` need the `anywhere-testbed` executable and are skipped,
with the reason, when it is not found.

Each suite carries one tag that says how much a failure matters:

| Tag | A failure means | Suites |
| --- | --- | --- |
| `critical` | traffic stops or takes the wrong route | `TCPConversationTests`, `PacketIntakeTests`, `RouteMatcherTests`, `RoutingTests`, `SyntheticAddressPoolTests`, `DNSMessageTests`, `DNSPacketTests`, `TLSHandshakeTests`, `TLSStreamTests`, `QUICHandshakeTests`, `QUICStreamTests` |
| `important` | the user's configuration is lost or misread, or one feature stops working | `LegacySettingsMigrationTests`, `RuleSetParserTests`, `ADATAExchangeTests`, `TLSSessionTests`, `QUICSessionTests` |
| `supporting` | a self-contained building block is wrong, or the tests and the testbed no longer agree on what the testbed offers | `BLAKETests`, `YAMLTests`, `TLSContractTests`, `QUICContractTests` |

The tests check behavior against something independent of the code under test: a scripted TCP peer
with its own packet codec and checksum, a linear-scan route matcher, the system's X.509 verifier,
published hash vectors, the reader on the other side of each payload the app writes for the
tunnel, a second sync store that receives what the first one exported to an `.adata` file, and the
rustls and quinn servers of anywhere-testbed.

### Testbed

`AnywhereTLSTests` and `AnywhereQUICTests` connect over loopback to anywhere-testbed. `TestbedSupport`
looks for the executable at the path in `ANYWHERE_TESTBED`, then at
`../anywhere-testbed/target/release/anywhere-testbed`; build it with `cargo build --release` in that
checkout. Each of the two test targets starts it once and it exits with them.

`TestbedSupport` mirrors each service in a `TestbedDialect`: its listeners, its commands with their
arguments and the fields of its `info` reply. Tests name a command by its case, not by a string. The
testbed lists the same things in its manifest, and `TLSContractTests` and `QUICContractTests` fail
when the two differ, naming every listener, certificate, command, argument and field that one side
has and the other lacks. When the testbed gains something, it is either put to use or added to the
dialect's `unused`, which holds what the tests leave alone on purpose:

| Unused | Because |
| --- | --- |
| the `ed25519` certificate | no ClientHello under test lists Ed25519, so the testbed cannot serve it |
| `close` and `abort` of the TLS service | `TLSRecordConnection` ends its stream the same way with and without `close_notify`, so there is nothing to tell apart |
| `remote` of `info` | nothing the client does depends on the address the server saw |

### TLS

`AnywhereTLSTests` drives `TLSClient` and `TLSRecordConnection` against the TLS service, with a
`TLSEnvironment` that verifies the chain through the system against the testbed's certificate.

| Suite | Checks |
| --- | --- |
| `TLSHandshakeTests` | every fingerprint and the plain ClientHello on TLS 1.3 and 1.2, HelloRetryRequest, a server without hybrid key exchange that prefers AES-256-GCM-SHA384, an RSA certificate, and that a rejected certificate fails the handshake; the client and the server must report the same session |
| `TLSStreamTests` | a megabyte in each direction against the testbed's pattern and digest, records and segments split at arbitrary points, and that a corrupted record is an error |
| `TLSSessionTests` | a server below the minimum version, the server's alert on a refusal, a key update, and cancelling a handshake that gets no answer |

### QUIC

`AnywhereQUICTests` drives the `QUICConnection` of `AnywhereCore` against the QUIC service, and with
it everything a QUIC proxy protocol stands on: `AnywhereQUIC`, the handshake of `QUICTLSHandler`, the
certificate policy, the UDP carrier and the timers. The testbed's P-256 certificate is pinned in the
sandbox and its RSA certificate is left untrusted. The connection grants 64 KiB per stream and
128 KiB in all, so that no megabyte arrives without the windows moving.

| Suite | Checks |
| --- | --- |
| `QUICHandshakeTests` | the server sees the server name and protocol the client asked for, with and without a Retry, and an untrusted certificate fails the handshake |
| `QUICStreamTests` | a megabyte in each direction against the testbed's pattern and digest, also over a link that drops, duplicates and delays packets and into the 8 KiB windows of a narrow server; eight streams at once; and a stream beyond the server's limit, which opens once another has closed |
| `QUICSessionTests` | a connection that offers a session ticket, a key update, unidirectional streams, datagrams, and how a reset, a `STOP_SENDING` and a close by the server are reported |

Not covered: the proxy protocols and what they add to a connection under `Networking/Protocols`,
subscription and proxy parsing, the sync store and what it merges between devices, CloudKit, the
MITM payload and its certificates, the sniffer, the certificate policy beyond the pin and the
rejection that the QUIC tests pass through, the packet tunnel provider, and the view models. In
`AnywhereTLS`: REALITY and `TLSClientCustomization`, Encrypted Client Hello, `TLSServer`, how closely
a fingerprint matches its browser, a server that signs with a key other than its certificate's, and
a connection closed without `close_notify`. In QUIC: connection migration, the idle, keep-alive and
handshake timeouts, the keying material exporter, a pinned server key, packet obfuscation, a
connection carried by another proxy, the congestion controllers other than CUBIC, and whether the
server accepted the ticket it was offered, which the testbed does not report.

A suite that reads `AWCore` calls `Sandbox.install()` first, which bootstraps it with a property
list and a data directory in the temporary directory. `MITMRewritePolicy.load(ruleSets:)` and
`SyncStore.quarantine(_:_:)` write to the App Group container whatever the environment is, so no
test calls them.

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
