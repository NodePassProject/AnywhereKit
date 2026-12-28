//
//  SampleData.swift
//  Anywhere
//
//  Created by NodePassProject on 8/23/26.
//

#if DEBUG

import AnywhereTLS
import AnywhereCore
import Foundation

package nonisolated enum SampleData {

    package static let subscriptionId = UUID()

    private static let dummyReality = XraySecurityLayer.reality(
        RealityConfiguration(serverName: "example.com", publicKey: Data(repeating: 0, count: 32), shortId: Data())
    )
    private static let dummyTLS = XraySecurityLayer.tls(
        TLSConfiguration(serverName: "example.com", fingerprint: .default)
    )

    private static func sampleVLESS(
        flow: String? = nil,
        transport: XrayTransportLayer = .raw,
        security: XraySecurityLayer
    ) -> Outbound {
        .vless(
            VLESSConfiguration(
                uuid: UUID(),
                encryption: "none",
                flow: flow,
                transport: transport,
                security: security
            )
        )
    }

    // MARK: - Proxies

    package static let proxies: [Proxy] = [
        Proxy(
            name: "🇺🇸 New York",
            serverAddress: "us-ny.example.com",
            serverPort: 443,
            outbound: sampleVLESS(flow: "xtls-rprx-vision", security: dummyReality)
        ),
        Proxy(
            name: "🇺🇸 Los Angeles",
            serverAddress: "us-la.example.com",
            serverPort: 443,
            outbound: sampleVLESS(flow: "xtls-rprx-vision", security: dummyReality)
        ),
        Proxy(
            name: "🇯🇵 Tokyo",
            serverAddress: "jp-tok.example.net",
            serverPort: 443,
            outbound: sampleVLESS(
                transport: .ws(WebSocketConfiguration(host: "jp-tok.example.net", path: "/")),
                security: dummyTLS
            )
        ),
        Proxy(
            name: "🇩🇪 Frankfurt",
            serverAddress: "de-fra.example.net",
            serverPort: 443,
            outbound: sampleVLESS(
                transport: .httpUpgrade(HTTPUpgradeConfiguration(host: "de-fra.example.net", path: "/")),
                security: dummyTLS
            )
        ),
        Proxy(
            name: "🇫🇷 Paris",
            serverAddress: "fr-par.example.net",
            serverPort: 443,
            outbound: sampleVLESS(
                transport: .xhttp(XHTTPConfiguration(host: "fr-par.example.net", path: "/")),
                security: dummyReality
            )
        ),
    ]

    // MARK: - Subscription

    package static let subscription = Subscription(
        id: subscriptionId,
        name: "Subscription",
        url: "https://example.com/subscribe"
    )

    // MARK: - Latency Results

    package static let latencyResults: [UUID: LatencyResult] = [
        proxies[0].id: .success(85),
        proxies[1].id: .success(142),
        proxies[2].id: .success(210),
        proxies[3].id: .success(450),
        proxies[4].id: .success(620),
    ]

    // MARK: - Chains

    package static let chains: [Chain] = [
        Chain(name: "Relay", proxyIds: [proxies[0].id, proxies[2].id]),
        Chain(name: "Triple Hop", proxyIds: [proxies[1].id, proxies[3].id, proxies[4].id]),
    ]

    package static let chainLatencyResults: [UUID: LatencyResult] = [
        chains[0].id: .success(295),
        chains[1].id: .success(580),
    ]

    // MARK: - Connection Stats

    package static let routes: [RouteTrafficEntry] = [
        RouteTrafficEntry(target: .proxy(proxies[0].id), bytesIn: 1_600_000_000, bytesOut: 280_000_000),
        RouteTrafficEntry(target: .proxy(proxies[2].id), bytesIn: 620_000_000, bytesOut: 94_000_000),
        RouteTrafficEntry(target: .proxy(proxies[3].id), bytesIn: 180_000_000, bytesOut: 26_000_000),
        RouteTrafficEntry(target: .direct, bytesIn: 240_000_000, bytesOut: 40_000_000),
    ]

    package static let stats = StatsResponse(
        bytesIn: routes.reduce(0) { $0 + $1.bytesIn },
        bytesOut: routes.reduce(0) { $0 + $1.bytesOut },
        routes: routes,
        tcpConnectionCount: 5,
        udpConnectionCount: 64,
        memoryBytes: 31_000_000,
        wakeSeconds: 3 * 3600 + 24 * 60,
        sleepSeconds: 47 * 60,
        dialMs: 62,
        handshakeMs: 200,
        avgDialMs: 50,
        avgHandshakeMs: 150
    )

    package static let uploadBytesPerSecond: Int64 = 1_200_000
    package static let downloadBytesPerSecond: Int64 = 5_100_000

    // MARK: - Convenience

    package static var standaloneProxies: [Proxy] {
        proxies.filter { $0.subscriptionId == nil }
    }

    package static var subscriptionProxies: [Proxy] {
        proxies.filter { $0.subscriptionId == subscriptionId }
    }
}

#endif
