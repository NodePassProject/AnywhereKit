//
//  StableIdentity.swift
//  Anywhere
//
//  Created by NodePassProject on 12/24/26.
//

import Foundation
import AnywhereCore

package nonisolated enum StableIdentity {
    package struct Incoming {
        package let name: String
        package let fixedID: UUID?

        package init(name: String, fixedID: UUID? = nil) {
            self.name = name
            self.fixedID = fixedID
        }
    }

    package static func assign(
        to incoming: [Incoming],
        existing: [(name: String, id: UUID)],
        namespace: UUID
    ) -> [UUID] {
        let fixed = Set(incoming.compactMap(\.fixedID))
        var predecessors: [String: [UUID]] = [:]
        for item in existing where !fixed.contains(item.id) {
            predecessors[item.name, default: []].append(item.id)
        }

        var taken: [String: Int] = [:]
        var ids = incoming.map { item -> UUID? in
            if let fixedID = item.fixedID { return fixedID }
            let position = taken[item.name, default: 0]
            guard let candidates = predecessors[item.name], position < candidates.count else { return nil }
            taken[item.name] = position + 1
            return candidates[position]
        }

        var used = Set(ids.compactMap { $0 })
        var ordinals: [String: Int] = [:]
        for index in ids.indices where ids[index] == nil {
            let name = incoming[index].name
            var ordinal = ordinals[name, default: 0]
            var id = derivedID(in: namespace, name: name, ordinal: ordinal)
            while !used.insert(id).inserted {
                ordinal += 1
                id = derivedID(in: namespace, name: name, ordinal: ordinal)
            }
            ordinals[name] = ordinal + 1
            ids[index] = id
        }
        return ids.compactMap { $0 }
    }

    package static func derivedID(in namespace: UUID, name: String, ordinal: Int) -> UUID {
        UUID(namespace: namespace, name: "\(ordinal):\(name)")
    }
}
