//
//  ChainStore.swift
//  Anywhere
//
//  Created by NodePassProject on 3/8/26.
//

import Foundation
import Observation
import SwiftUI
import AnywhereCore

@MainActor
@Observable
package class ChainStore {
    package var chains: [Chain] { collection.items }

    package var deletedIds: Set<UUID> { Set(collection.tombstones.map(\.id)) }

    @ObservationIgnored private let collection: SyncedCollection<Chain>

    package init(syncStore: SyncStore) {
        collection = SyncedCollection(.chains, in: syncStore)
    }

    // MARK: - CRUD

    package func add(_ chain: Chain) {
        collection.insert(chain)
    }

    package func update(_ chain: Chain) {
        collection.update(chain)
    }

    package func delete(_ chain: Chain) {
        collection.remove(chain.id)
    }

    package func moveChains(withIds ids: [UUID], fromOffsets source: IndexSet, toOffset destination: Int) {
        let idSet = Set(ids)
        collection.reorder {
            $0.moveSubsequence(where: { idSet.contains($0.id) }, fromOffsets: source, toOffset: destination)
        }
    }

    package func reload() async {
        await collection.reload()
    }
}

nonisolated extension Chain: SyncedItem {
    package func tombstone(deletedAt: Date) -> Chain {
        var tombstone = self
        tombstone.deletedAt = deletedAt
        tombstone.proxyIds = []
        return tombstone
    }
}
