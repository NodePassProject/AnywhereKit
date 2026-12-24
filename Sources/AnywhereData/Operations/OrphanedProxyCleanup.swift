//
//  OrphanedProxyCleanup.swift
//  Anywhere
//
//  Created by NodePassProject on 11/16/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct OrphanedProxyCleanup {
    package enum UnknownSubscriptionPolicy {
        case keep
        case removeStale
        case remove
    }

    package let proxyStore: ProxyStore
    package let subscriptionStore: SubscriptionStore

    package func run(unknownSubscriptions: UnknownSubscriptionPolicy, now: Date = .now) {
        let liveIds = Set(subscriptionStore.subscriptions.map(\.id))
        let subscriptionDeletionDates = subscriptionStore.deletionDates
        let canJudgeUnknown = !subscriptionStore.hasUnreadableItems
        let staleBefore = now.addingTimeInterval(-Tombstone.lifetime)

        var deletionDates: [UUID: Date] = [:]
        for proxy in proxyStore.proxies {
            guard let subscriptionId = proxy.subscriptionId, !liveIds.contains(subscriptionId) else { continue }
            if let deletedAt = subscriptionDeletionDates[subscriptionId] {
                if proxy.updatedAt <= deletedAt {
                    deletionDates[proxy.id] = deletedAt
                }
                continue
            }
            guard canJudgeUnknown else { continue }
            switch unknownSubscriptions {
            case .keep:
                break
            case .removeStale:
                if proxy.updatedAt < staleBefore {
                    deletionDates[proxy.id] = now
                }
            case .remove:
                deletionDates[proxy.id] = now
            }
        }
        proxyStore.deleteProxies(deletedAt: deletionDates)
    }
}
