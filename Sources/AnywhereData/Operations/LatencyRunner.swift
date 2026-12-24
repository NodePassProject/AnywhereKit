//
//  LatencyRunner.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct LatencyRunner {
    package let latency: LatencyCenter
    package let tunnel: TunnelController
    package let proxyStore: ProxyStore
    package let chainStore: ChainStore

    package func test(_ proxy: Proxy) {
        latency.testLatency(for: proxy, transport: tunnel, isLive: liveProxy)
    }

    package func testAll(_ targets: [Proxy]) {
        latency.testLatencies(for: targets, transport: tunnel, isLive: liveProxy)
    }

    package func testChain(_ chain: Chain) {
        latency.testChainLatency(
            for: chain,
            proxies: proxyStore.proxies,
            transport: tunnel,
            isLiveChain: liveChain
        )
    }

    package func testChains(_ chains: [Chain]) {
        latency.testAllChainLatencies(
            chains: chains,
            proxies: proxyStore.proxies,
            transport: tunnel,
            isLiveChain: liveChain,
            isResolvableChain: resolvableChain
        )
    }

    // MARK: - Liveness

    private var liveProxy: @MainActor @Sendable (UUID) -> Bool {
        { [weak proxyStore] id in
            proxyStore?.proxies.contains { $0.id == id } ?? false
        }
    }

    private var liveChain: @MainActor @Sendable (UUID) -> Bool {
        { [weak chainStore] id in
            chainStore?.chains.contains { $0.id == id } ?? false
        }
    }

    private var resolvableChain: @MainActor @Sendable (UUID) -> Bool {
        { [weak chainStore, weak proxyStore] id in
            guard let chain = chainStore?.chains.first(where: { $0.id == id }),
                  let proxies = proxyStore?.proxies else { return false }
            return chain.resolveComposite(from: proxies) != nil
        }
    }
}
