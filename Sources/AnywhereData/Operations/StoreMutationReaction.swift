//
//  StoreMutationReaction.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct StoreMutationReaction {
    package let proxyStore: ProxyStore
    package let subscriptionStore: SubscriptionStore
    package let chainStore: ChainStore
    package let routingRuleSetStore: RoutingRuleSetStore
    package let moduleStore: ModuleStore
    package let selection: ProxySelection
    package let latency: LatencyCenter
    package let appState: AppState
    package let routingExportScheduler: RoutingExportScheduler
    package let mitmExportScheduler: MITMExportScheduler

    package func run(cloudFetchCompleted: Bool = false) {
        let unknownSubscriptions: OrphanedProxyCleanup.UnknownSubscriptionPolicy =
            if !AWCore.getICloudSyncEnabled() {
                .remove
            } else if cloudFetchCompleted {
                .removeStale
            } else {
                .keep
            }
        OrphanedProxyCleanup(proxyStore: proxyStore, subscriptionStore: subscriptionStore)
            .run(unknownSubscriptions: unknownSubscriptions)

        let proxies = proxyStore.proxies
        let chains = chainStore.chains

        selection.revalidate(proxies: proxies, chains: chains)

        latency.pruneLatencyState(liveProxyIds: Set(proxies.map(\.id)))
        latency.pruneChainLatencyState(liveChainIds: Set(chains.map(\.id)))

        clearOrphanedAssignments(cloudFetchCompleted: cloudFetchCompleted)

        exportSubscriptionProxyDNS()
        routingExportScheduler.schedule()
        mitmExportScheduler.schedule()
    }

    private func clearOrphanedAssignments(cloudFetchCompleted: Bool) {
        guard proxyStore.isLoaded else { return }
        let available = Set(proxyStore.proxies.map(\.id)).union(chainStore.chains.map(\.id))
        let deleted = proxyStore.deletedIds.union(chainStore.deletedIds)
        let missingMeansGone = !AWCore.getICloudSyncEnabled() || cloudFetchCompleted
        let isOrphan: (String) -> Bool = { target in
            guard let id = UUID(uuidString: target) else { return missingMeansGone }
            if available.contains(id) { return false }
            return missingMeansGone || deleted.contains(id)
        }
        var affected = routingRuleSetStore.clearOrphanedAssignments(where: isOrphan)
        affected += moduleStore.clearOrphanedAssignments(where: isOrphan)
        if !affected.isEmpty { appState.orphanedRuleSetNames = affected }
    }

    private func exportSubscriptionProxyDNS() {
        let proxyDNS = subscriptionStore.subscriptions.reduce(into: [:]) { $0[$1.id] = $1.proxyDNS }
        guard proxyDNS != AWCore.getSubscriptionProxyDNS() else { return }
        AWCore.setSubscriptionProxyDNS(proxyDNS)
        AWNotificationCenter.post(.tunnelSettings)
    }
}
