//
//  SyncedCollection.swift
//  Anywhere
//
//  Created by NodePassProject on 12/24/26.
//

import Foundation
import Observation
import AnywhereCore

package nonisolated protocol SyncedItem: Codable, Identifiable, SoftDeletable where ID == UUID {
    var updatedAt: Date { get set }

    func tombstone(deletedAt: Date) -> Self
}

@MainActor
@Observable
package final class SyncedCollection<Item: SyncedItem> {
    package private(set) var items: [Item] = []
    package private(set) var tombstones: [Item] = []

    package private(set) var isLoaded = false
    package private(set) var hasUnreadableItems = false

    @ObservationIgnored private let key: SyncStore.Key
    @ObservationIgnored private let syncStore: SyncStore
    @ObservationIgnored private var loadedPayloads: [Data]?
    @ObservationIgnored private var mutationEpoch = 0
    @ObservationIgnored private var saveTask: Task<Void, Never>?
    @ObservationIgnored private var isSaveScheduled = false

    package init(_ key: SyncStore.Key, in syncStore: SyncStore, loadsImmediately: Bool = true) {
        self.key = key
        self.syncStore = syncStore
        if loadsImmediately {
            apply(Self.read(key, from: syncStore))
        }
    }

    // MARK: - Loading

    package func loadInitial() async {
        await load(priority: .userInitiated, skippingUnchanged: false)
    }

    @discardableResult
    package func reload() async -> Bool {
        await load(priority: .utility, skippingUnchanged: true)
    }

    private func load(priority: TaskPriority, skippingUnchanged: Bool) async -> Bool {
        while true {
            let previous = skippingUnchanged ? loadedPayloads : nil
            let epoch = mutationEpoch
            await saveTask?.value
            guard epoch == mutationEpoch else { continue }
            let contents = await Task.detached(priority: priority) { [key, syncStore] () -> Contents? in
                let contents = Self.read(key, from: syncStore)
                return contents.payloads == previous ? nil : contents
            }.value
            guard let contents else { return false }
            guard epoch == mutationEpoch else { continue }
            apply(contents)
            return true
        }
    }

    private struct Contents: Sendable {
        let payloads: [Data]
        let live: [Item]
        let tombstones: [Item]
        let hasUnreadableItems: Bool
    }

    nonisolated private static func read(_ key: SyncStore.Key, from syncStore: SyncStore) -> Contents {
        let payloads = syncStore.loadItems(key)
        let decoded = SyncCodec.decodeItems(Item.self, key: key, payloads: payloads)
        let split = Tombstone.split(decoded)
        return Contents(
            payloads: payloads, live: split.live, tombstones: split.tombstones,
            hasUnreadableItems: decoded.count != payloads.count
        )
    }

    private func apply(_ contents: Contents) {
        loadedPayloads = contents.payloads
        items = contents.live
        tombstones = contents.tombstones
        hasUnreadableItems = contents.hasUnreadableItems
        isLoaded = true
    }

    // MARK: - Changes

    package func insert(_ item: Item) {
        var stamped = item
        stamped.updatedAt = SyncStamp.after(tombstones.first { $0.id == item.id })
        tombstones.removeAll { $0.id == item.id }
        items.append(stamped)
        scheduleSave()
    }

    @discardableResult
    package func update(_ item: Item) -> Item? {
        update(id: item.id) { current in
            current = item
            return true
        }
    }

    @discardableResult
    package func update(id: UUID, _ change: (inout Item) -> Bool) -> Item? {
        guard let index = items.firstIndex(where: { $0.id == id }) else { return nil }
        var item = items[index]
        guard change(&item) else { return items[index] }
        item.updatedAt = SyncStamp.after(items[index])
        items[index] = item
        scheduleSave()
        return item
    }

    package func remove(_ ids: Set<UUID>, deletedAt: [UUID: Date] = [:]) {
        guard items.contains(where: { ids.contains($0.id) }) else { return }
        replaceAll(with: items.filter { !ids.contains($0.id) }, deletedAt: deletedAt)
    }

    package func remove(_ id: UUID) {
        remove([id])
    }

    package func replaceAll(with newItems: [Item], deletedAt: [UUID: Date] = [:]) {
        let kept = Set(newItems.map(\.id))
        let removed = items.filter { !kept.contains($0.id) }
        let replaced = kept.union(removed.map(\.id))
        let now = Date.now
        tombstones.removeAll { replaced.contains($0.id) }
        tombstones += removed.map { $0.tombstone(deletedAt: deletedAt[$0.id] ?? now) }
        items = newItems
        scheduleSave()
    }

    package func reorder(_ rearrange: (inout [Item]) -> Void) {
        rearrange(&items)
        scheduleSave()
    }

    // MARK: - Saving

    private func scheduleSave() {
        mutationEpoch += 1
        guard !isSaveScheduled else { return }
        isSaveScheduled = true
        let previous = saveTask
        saveTask = Task {
            await previous?.value
            isSaveScheduled = false
            let live = items
            let all = live + tombstones
            await Task.detached { [key, syncStore] in
                syncStore.save(key, items: SyncCodec.encodeItems(all), order: SyncCodec.order(of: live))
            }.value
        }
    }
}
