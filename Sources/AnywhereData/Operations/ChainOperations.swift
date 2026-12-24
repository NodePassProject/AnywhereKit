//
//  ChainOperations.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct ChainOperations {
    package let store: ChainStore
    package let reaction: StoreMutationReaction

    package func add(_ chain: Chain) {
        store.add(chain)
        reaction.run()
    }

    package func update(_ chain: Chain) {
        store.update(chain)
        reaction.run()
    }

    package func delete(_ chain: Chain) {
        store.delete(chain)
        reaction.run()
    }

    package func move(withIds ids: [UUID], fromOffsets source: IndexSet, toOffset destination: Int) {
        store.moveChains(withIds: ids, fromOffsets: source, toOffset: destination)
        reaction.run()
    }
}
