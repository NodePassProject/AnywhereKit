//
//  SubscriptionOperations.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct SubscriptionOperations {
    package let store: SubscriptionStore
    package let proxyStore: ProxyStore
    package let reaction: StoreMutationReaction

    @discardableResult
    package func add(_ subscription: Subscription, result: SubscriptionFetcher.Result) -> [Proxy] {
        var subscription = subscription
        subscription.proxyDNS = result.proxyDNS
        store.add(subscription)
        let tagged = Self.identified(result.proxies, stableKeys: result.stableKeys, replacing: [], in: subscription.id)
        let stored = proxyStore.replaceProxies(for: subscription.id, with: tagged)
        reaction.run()
        return stored
    }
    
    package func delete(_ subscription: Subscription) {
        proxyStore.deleteProxies(for: subscription.id)
        store.delete(subscription)
        reaction.run()
    }

    package func rename(_ subscription: Subscription, to newName: String) {
        store.rename(subscription, to: newName)
    }

    package func setProxyDNS(_ proxyDNS: ProxyDNS?, for subscription: Subscription) {
        store.setProxyDNS(proxyDNS, for: subscription)
        reaction.run()
    }

    package func move(fromOffsets source: IndexSet, toOffset destination: Int) {
        store.move(fromOffsets: source, toOffset: destination)
    }
    
    package func refresh(_ subscription: Subscription) async throws {
        let subscriptionId = subscription.id
        let url = store.subscriptions.first { $0.id == subscriptionId }?.url ?? subscription.url
        let result = try await SubscriptionFetcher.fetch(url: url)

        guard let current = store.subscriptions.first(where: { $0.id == subscriptionId }) else { return }

        let newProxies = Self.identified(
            result.proxies, stableKeys: result.stableKeys,
            replacing: proxyStore.proxies(for: current), in: subscriptionId
        )

        proxyStore.replaceProxies(for: subscriptionId, with: newProxies)
        store.applyRefreshResult(result, to: subscriptionId)
        reaction.run()
    }

    package nonisolated static func identified(
        _ proxies: [Proxy],
        stableKeys: [UUID: String],
        replacing old: [Proxy],
        in subscriptionId: UUID
    ) -> [Proxy] {
        let stableIDs = AJSONParser.stableIDs(for: stableKeys, in: subscriptionId)
        let ids = StableIdentity.assign(
            to: proxies.map { StableIdentity.Incoming(name: $0.name, fixedID: stableIDs[$0.id]) },
            existing: old.map { ($0.name, $0.id) },
            namespace: UUID(namespace: subscriptionId, name: "proxies")
        )
        return zip(proxies, ids).map { proxy, id in
            Proxy(
                id: id, name: proxy.name,
                serverAddress: proxy.serverAddress, serverPort: proxy.serverPort,
                subscriptionId: subscriptionId,
                outbound: proxy.outbound
            )
        }
    }
}
