//
//  Chain.swift
//  Anywhere
//
//  Created by NodePassProject on 3/8/26.
//

import Foundation
import AnywhereCore

package nonisolated struct Chain: Identifiable, Codable, Hashable, SoftDeletable {
    package let id: UUID
    package var name: String
    package var proxyIds: [UUID]
    package var updatedAt: Date
    package var deletedAt: Date? = nil

    package init(id: UUID = UUID(), name: String, proxyIds: [UUID] = [], updatedAt: Date = .now) {
        self.id = id
        self.name = name
        self.proxyIds = proxyIds
        self.updatedAt = updatedAt
    }
    
    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        name = try container.decode(String.self, forKey: .name)
        proxyIds = try container.decode([UUID].self, forKey: .proxyIds)
        deletedAt = try container.decodeIfPresent(Date.self, forKey: .deletedAt)
        updatedAt = try container.decodeIfPresent(Date.self, forKey: .updatedAt) ?? deletedAt ?? .distantPast
    }
    
    package func resolveProxies(from pool: [Proxy]) -> [Proxy] {
        proxyIds.compactMap { id in pool.first(where: { $0.id == id }) }
    }
    
    package func resolveComposite(from pool: [Proxy]) -> Proxy? {
        let proxies = resolveProxies(from: pool)
        guard proxies.count == proxyIds.count, proxies.count >= 2 else { return nil }
        let exit = proxies.last!
        return Proxy(
            id: id,
            name: name,
            serverAddress: exit.serverAddress,
            serverPort: exit.serverPort,
            outbound: exit.outbound,
            chain: Array(proxies.dropLast()),
            updatedAt: proxies.reduce(updatedAt) { max($0, $1.updatedAt) }
        )
    }
    
    package func listDisplayInfo(proxies: [Proxy]) -> (names: [String], isValid: Bool, entry: String?, exit: String?) {
        let hops = resolveProxies(from: proxies)
        let isValid = hops.count == proxyIds.count && hops.count >= 2
        let entry = hops.count >= 2 ? hops.first?.serverAddress : nil
        let exit = hops.count >= 2 ? hops.last?.serverAddress : nil
        return (hops.map(\.name), isValid, entry, exit)
    }
}
