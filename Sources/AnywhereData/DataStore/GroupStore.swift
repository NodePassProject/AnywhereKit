//
//  GroupStore.swift
//  Anywhere
//
//  Created by NodePassProject on 8/8/26.
//

import Foundation
import Observation
import SwiftUI
import AnywhereCore

@MainActor
@Observable
package class GroupStore {
    package var groups: [Group] { collection.items }

    @ObservationIgnored private let collection: SyncedCollection<Group>

    package init(syncStore: SyncStore) {
        collection = SyncedCollection(.groups, in: syncStore)
    }

    // MARK: - CRUD

    package func add(_ group: Group) {
        collection.insert(group)
    }

    package func update(_ group: Group) {
        collection.update(group)
    }

    package func delete(_ group: Group) {
        collection.remove(group.id)
    }

    package func move(_ kind: Group.Kind, fromOffsets source: IndexSet, toOffset destination: Int) {
        collection.reorder {
            $0.moveSubsequence(where: { $0.kind == kind }, fromOffsets: source, toOffset: destination)
        }
    }

    package func reload() async {
        await collection.reload()
    }

    // MARK: - Membership

    package func groups(of kind: Group.Kind) -> [Group] {
        groups.filter { $0.kind == kind }
    }

    package func group(containing memberId: UUID, kind: Group.Kind) -> Group? {
        groups.first { $0.kind == kind && $0.memberIds.contains(memberId) }
    }

    package func addMember(_ memberId: UUID, to groupId: UUID) {
        collection.update(id: groupId) { group in
            guard !group.memberIds.contains(memberId) else { return false }
            group.memberIds.append(memberId)
            return true
        }
    }

    package func removeMember(_ memberId: UUID, from groupId: UUID) {
        collection.update(id: groupId) { group in
            guard group.memberIds.contains(memberId) else { return false }
            group.memberIds.removeAll { $0 == memberId }
            return true
        }
    }

    package func moveMembers(of groupId: UUID, withIds ids: [UUID], fromOffsets source: IndexSet, toOffset destination: Int) {
        let idSet = Set(ids)
        collection.update(id: groupId) { group in
            group.memberIds.moveSubsequence(where: { idSet.contains($0) }, fromOffsets: source, toOffset: destination)
            return true
        }
    }
}

nonisolated extension Group: SyncedItem {
    package func tombstone(deletedAt: Date) -> Group {
        var tombstone = self
        tombstone.deletedAt = deletedAt
        tombstone.memberIds = []
        return tombstone
    }
}
