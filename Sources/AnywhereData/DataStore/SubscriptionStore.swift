//
//  SubscriptionStore.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation
import Observation
import SwiftUI
import AnywhereCore

@MainActor
@Observable
package class SubscriptionStore {
    package var subscriptions: [Subscription] { collection.items }

    package var hasUnreadableItems: Bool { collection.hasUnreadableItems }

    @ObservationIgnored private let collection: SyncedCollection<Subscription>

    package init(syncStore: SyncStore) {
        collection = SyncedCollection(.subscriptions, in: syncStore)
    }

    package func reload() async {
        await collection.reload()
    }

    // MARK: - CRUD

    package func add(_ subscription: Subscription) {
        collection.insert(subscription)
    }

    private func mutate(id: UUID, _ apply: (inout Subscription) -> Void) {
        collection.update(id: id) { subscription in
            apply(&subscription)
            return true
        }
    }

    package func delete(_ subscription: Subscription) {
        collection.remove(subscription.id)
    }

    package func move(fromOffsets source: IndexSet, toOffset destination: Int) {
        collection.reorder { $0.move(fromOffsets: source, toOffset: destination) }
    }
}

nonisolated extension Subscription: SyncedItem {
    package func tombstone(deletedAt: Date) -> Subscription {
        var tombstone = Subscription(id: id, name: name, url: "", updatedAt: updatedAt)
        tombstone.deletedAt = deletedAt
        return tombstone
    }
}

extension SubscriptionStore {
    package var deletionDates: [UUID: Date] {
        Dictionary(
            collection.tombstones.compactMap { tombstone in tombstone.deletedAt.map { (tombstone.id, $0) } },
            uniquingKeysWith: max
        )
    }

    package func subscription(for proxy: Proxy) -> Subscription? {
        guard let subId = proxy.subscriptionId else { return nil }
        return subscriptions.first { $0.id == subId }
    }

    package func rename(_ subscription: Subscription, to newName: String) {
        mutate(id: subscription.id) {
            $0.name = newName
            $0.isNameCustomized = true
        }
    }

    package func setProxyDNS(_ proxyDNS: ProxyDNS?, for subscription: Subscription) {
        mutate(id: subscription.id) {
            $0.proxyDNS = proxyDNS
            $0.isProxyDNSCustomized = true
        }
    }
    
    package func applyRefreshResult(_ result: SubscriptionFetcher.Result, to subscriptionId: UUID) {
        mutate(id: subscriptionId) { record in
            record.lastUpdate = Date()
            record.upload = result.upload ?? record.upload
            record.download = result.download ?? record.download
            record.total = result.total ?? record.total
            record.expire = result.expire ?? record.expire
            record.iconLight = result.iconLight
            record.iconDark = result.iconDark
            if let name = result.name, !record.isNameCustomized {
                record.name = name
            }
            if !record.isProxyDNSCustomized {
                record.proxyDNS = result.proxyDNS
            }
        }
    }
}
