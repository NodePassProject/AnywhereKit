//
//  Operations.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import Observation
import AnywhereCore

@MainActor
@Observable
package final class Operations {
    @ObservationIgnored private let container: AppContainer

    package init(container: AppContainer) {
        self.container = container
    }

    package var proxies: ProxyOperations {
        ProxyOperations(store: container.proxyStore, reaction: container.mutationReaction)
    }

    package var chains: ChainOperations {
        ChainOperations(store: container.chainStore, reaction: container.mutationReaction)
    }

    package var subscriptions: SubscriptionOperations {
        SubscriptionOperations(
            store: container.subscriptionStore,
            proxyStore: container.proxyStore,
            reaction: container.mutationReaction
        )
    }

    package var groups: GroupOperations {
        GroupOperations(store: container.groupStore)
    }

    package var certificates: CertificateOperations {
        CertificateOperations(store: container.certificateStore)
    }

    package var routingRuleSets: RoutingRuleSetOperations {
        RoutingRuleSetOperations(
            routingRuleSetStore: container.routingRuleSetStore,
            routingExportScheduler: container.routingExportScheduler
        )
    }

    package var mitmRuleSets: MITMRuleSetOperations {
        MITMRuleSetOperations(
            mitmRuleSetStore: container.mitmRuleSetStore,
            mitmExportScheduler: container.mitmExportScheduler
        )
    }

    package var modules: ModuleOperations {
        ModuleOperations(
            moduleStore: container.moduleStore,
            routingExportScheduler: container.routingExportScheduler,
            mitmExportScheduler: container.mitmExportScheduler
        )
    }

    package var selection: SelectionOperations {
        SelectionOperations(proxySelection: container.selection)
    }

    package var tunnel: TunnelOperations {
        TunnelOperations(tunnel: container.tunnel, selection: container.selection)
    }

    package var latency: LatencyRunner {
        LatencyRunner(
            latency: container.latency,
            tunnel: container.tunnel,
            proxyStore: container.proxyStore,
            chainStore: container.chainStore
        )
    }
    
    package var adata: ADATAOperations {
        ADATAOperations(
            exchange: ADATAExchange(syncStore: container.syncStore, settings: AWCore.syncedSettings),
            container: container,
            operations: self
        )
    }

    package func reload(_ keys: Set<SyncStore.Key>) async {
        if keys.contains(.settings) {
            container.settingsSync.synchronize()
        }
        let stores: [(SyncStore.Key, any Reloadable)] = [
            (.groups, container.groupStore),
            (.subscriptions, container.subscriptionStore),
            (.chains, container.chainStore),
            (.proxies, container.proxyStore),
            (.customRuleSets, container.routingRuleSetStore),
            (.mitm, container.mitmRuleSetStore),
            (.modules, container.moduleStore),
        ]
        let affected = stores.filter { keys.contains($0.0) }.map(\.1)
        guard !affected.isEmpty else { return }
        await ReloadOperation(stores: affected, reaction: container.mutationReaction).run()
    }

    package func cloudFetchDidComplete() async {
        await container.subscriptionStore.reload()
        await container.proxyStore.reload()
        container.mutationReaction.run(cloudFetchCompleted: true)
    }
}
