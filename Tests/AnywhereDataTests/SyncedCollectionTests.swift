//
//  SyncedCollectionTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Testing
import TestSupport
import AnywhereCore
import AnywhereData

@MainActor
@Suite(.tags(.important))
struct SyncedCollectionTests {
    private let store = SyncStore.ephemeral()
    private let groups: SyncedCollection<Group>

    init() {
        groups = SyncedCollection(.groups, in: store)
    }

    private func reopened(_ store: SyncStore) -> SyncedCollection<Group> {
        SyncedCollection(.groups, in: store)
    }

    @Test
    func editsAreStoredAndReadBackInOrder() async {
        let home = Group(name: "Home", kind: .servers)
        let work = Group(name: "Work", kind: .servers)
        let travel = Group(name: "Travel", kind: .chains)

        groups.insert(home)
        groups.insert(work)
        groups.insert(travel)
        groups.update(id: work.id) { group in
            group.name = "Office"
            return true
        }
        groups.reorder { $0.swapAt(0, 2) }
        groups.remove(home.id)
        await groups.reload()

        let stored = reopened(store)
        #expect(stored.items.map(\.name) == ["Travel", "Office"])
        #expect(stored.items.map(\.id) == [travel.id, work.id])
        #expect(stored.tombstones.map(\.id) == [home.id])
    }

    @Test
    func removalOnOneDeviceRemovesItemOnAnother() async {
        let remoteStore = SyncStore.ephemeral()
        let group = Group(name: "Home", kind: .servers)

        groups.insert(group)
        await groups.reload()
        store.deliverPendingChanges(to: remoteStore)
        #expect(reopened(remoteStore).items.map(\.id) == [group.id])

        groups.remove(group.id)
        await groups.reload()
        store.deliverPendingChanges(to: remoteStore)

        let remote = reopened(remoteStore)
        #expect(remote.items.isEmpty)
        #expect(remote.tombstones.map(\.id) == [group.id])
    }

    @Test
    func itemAddedBackAfterRemovalOutlivesItsTombstone() async {
        let remoteStore = SyncStore.ephemeral()
        let group = Group(name: "Home", kind: .servers)

        groups.insert(group)
        groups.remove(group.id)
        await groups.reload()
        store.deliverPendingChanges(to: remoteStore)
        groups.insert(group)
        await groups.reload()
        store.deliverPendingChanges(to: remoteStore)

        for stored in [reopened(store), reopened(remoteStore)] {
            #expect(stored.items.map(\.id) == [group.id])
            #expect(stored.tombstones.isEmpty)
        }
    }
}
