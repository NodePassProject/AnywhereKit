//
//  ProxyOperations.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct ProxyOperations {
    package let store: ProxyStore
    package let reaction: StoreMutationReaction

    package func add(_ proxy: Proxy) {
        store.add(proxy)
        reaction.run()
    }

    package func update(_ proxy: Proxy) {
        store.update(proxy)
        reaction.run()
    }

    package func importStandalone(_ document: AJSONParser.ParseResult) -> [Proxy] {
        let stableIDs = AJSONParser.stableIDs(for: document.stableKeys, in: AJSONParser.fileNamespace)
        let imported = document.proxies.map { proxy in
            Proxy(
                id: stableIDs[proxy.id] ?? proxy.id, name: proxy.name,
                serverAddress: proxy.serverAddress, serverPort: proxy.serverPort,
                outbound: proxy.outbound
            )
        }
        store.upsert(imported)
        reaction.run()
        return imported
    }

    package func delete(_ proxy: Proxy) {
        store.delete(proxy)
        reaction.run()
    }

    package func move(withIds ids: [UUID], fromOffsets source: IndexSet, toOffset destination: Int) {
        store.moveProxies(withIds: ids, fromOffsets: source, toOffset: destination)
        reaction.run()
    }

    package func reorder(for subscriptionId: UUID, to orderedIds: [UUID]) {
        store.reorderProxies(for: subscriptionId, to: orderedIds)
        reaction.run()
    }
}
