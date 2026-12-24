//
//  GroupOperations.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct GroupOperations {
    package let store: GroupStore

    package func add(_ group: Group) { store.add(group) }
    package func update(_ group: Group) { store.update(group) }
    package func delete(_ group: Group) { store.delete(group) }

    package func move(_ kind: Group.Kind, fromOffsets source: IndexSet, toOffset destination: Int) {
        store.move(kind, fromOffsets: source, toOffset: destination)
    }

    package func addMember(_ memberId: UUID, to groupId: UUID) {
        store.addMember(memberId, to: groupId)
    }

    package func removeMember(_ memberId: UUID, from groupId: UUID) {
        store.removeMember(memberId, from: groupId)
    }

    package func moveMembers(of groupId: UUID, withIds ids: [UUID], fromOffsets source: IndexSet, toOffset destination: Int) {
        store.moveMembers(of: groupId, withIds: ids, fromOffsets: source, toOffset: destination)
    }
}
