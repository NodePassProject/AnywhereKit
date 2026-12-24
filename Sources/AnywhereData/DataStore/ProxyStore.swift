//
//  ProxyStore.swift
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
package class ProxyStore {
    package var proxies: [Proxy] { collection.items }

    package var isLoaded: Bool { collection.isLoaded }

    package var deletedIds: Set<UUID> { Set(collection.tombstones.map(\.id)) }

    @ObservationIgnored private let collection: SyncedCollection<Proxy>

    package init(syncStore: SyncStore) {
        collection = SyncedCollection(.proxies, in: syncStore, loadsImmediately: false)
    }

    package func loadInitial() async {
        await collection.loadInitial()
    }

    package func reload() async {
        await collection.reload()
    }

    // MARK: - CRUD

    package func add(_ proxy: Proxy) {
        collection.insert(proxy)
    }

    package func update(_ proxy: Proxy) {
        collection.update(proxy)
    }

    package func upsert(_ incoming: [Proxy]) {
        for proxy in incoming {
            guard let existing = proxies.first(where: { $0.id == proxy.id }) else {
                collection.insert(proxy)
                continue
            }
            guard existing.subscriptionId != proxy.subscriptionId || !existing.contentEquals(proxy) else { continue }
            collection.update(proxy)
        }
    }

    package func delete(_ proxy: Proxy) {
        collection.remove(proxy.id)
    }

    package func deleteProxies(for subscriptionId: UUID) {
        collection.remove(Set(proxies.filter { $0.subscriptionId == subscriptionId }.map(\.id)))
    }

    package func deleteProxies(deletedAt deletionDates: [UUID: Date]) {
        collection.remove(Set(deletionDates.keys), deletedAt: deletionDates)
    }

    @discardableResult
    package func replaceProxies(for subscriptionId: UUID, with newProxies: [Proxy]) -> [Proxy] {
        let previousById = Dictionary(
            proxies.filter { $0.subscriptionId == subscriptionId }.map { ($0.id, $0) },
            uniquingKeysWith: { first, _ in first }
        )
        let tombstonesById = Dictionary(
            collection.tombstones.map { ($0.id, $0) },
            uniquingKeysWith: { first, _ in first }
        )
        let stamped = newProxies.map { proxy in
            var copy = proxy
            if let previous = previousById[proxy.id], previous.contentEquals(proxy) {
                copy.updatedAt = previous.updatedAt
            } else {
                copy.updatedAt = SyncStamp.after(previousById[proxy.id] ?? tombstonesById[proxy.id])
            }
            return copy
        }

        collection.replaceAll(with: proxies.filter { $0.subscriptionId != subscriptionId } + stamped)
        return stamped
    }

    package func moveProxies(withIds ids: [UUID], fromOffsets source: IndexSet, toOffset destination: Int) {
        let idSet = Set(ids)
        collection.reorder {
            $0.moveSubsequence(where: { idSet.contains($0.id) }, fromOffsets: source, toOffset: destination)
        }
    }

    package func reorderProxies(for subscriptionId: UUID, to orderedIds: [UUID]) {
        let indices = proxies.indices.filter { proxies[$0].subscriptionId == subscriptionId }
        let byId = Dictionary(indices.map { (proxies[$0].id, proxies[$0]) }, uniquingKeysWith: { first, _ in first })
        let reordered = orderedIds.compactMap { byId[$0] }
        guard reordered.count == indices.count else { return }
        guard reordered.map(\.id) != indices.map({ proxies[$0].id }) else { return }
        collection.reorder { proxies in
            for (offset, index) in indices.enumerated() {
                proxies[index] = reordered[offset]
            }
        }
    }
}

nonisolated extension Proxy: SyncedItem {
    package func tombstone(deletedAt: Date) -> Proxy {
        var tombstone = Proxy(
            id: id,
            name: name,
            serverAddress: "",
            serverPort: 0,
            outbound: .socks5(SOCKS5Configuration()),
            updatedAt: updatedAt
        )
        tombstone.deletedAt = deletedAt
        return tombstone
    }
}

extension ProxyStore {
    package var hasProxies: Bool { !proxies.isEmpty }

    package func proxies(for subscription: Subscription) -> [Proxy] {
        proxies.filter { $0.subscriptionId == subscription.id }
    }
}
