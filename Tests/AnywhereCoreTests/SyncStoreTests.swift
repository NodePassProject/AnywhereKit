//
//  SyncStoreTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Synchronization
import Testing
import TestSupport
import AnywhereCore

@Suite(.tags(.important))
struct SyncStoreTests {
    private static let epoch = Date(timeIntervalSinceReferenceDate: 820_000_000)
    private static let key = SyncStore.Key.groups

    private let store = SyncStore.ephemeral()

    private static func item(_ id: String, _ text: String, at offset: TimeInterval, deleted: Bool = false) -> SyncPayloadItem {
        let stamp = epoch.addingTimeInterval(offset)
        return SyncPayloadItem(id: id, payload: Data(text.utf8), updatedAt: stamp, deletedAt: deleted ? stamp : nil)
    }

    private static func remote(_ item: SyncPayloadItem, systemFields: String = "server") -> SyncStore.RemoteItem {
        SyncStore.RemoteItem(
            ref: ref(item.id), payload: item.payload, updatedAt: item.updatedAt,
            deletedAt: item.deletedAt, systemFields: Data(systemFields.utf8)
        )
    }

    private static func ref(_ id: String) -> SyncItemRef {
        SyncItemRef(key: key, itemID: id)
    }

    private func texts() -> [String] {
        store.loadItems(Self.key).map { String(decoding: $0, as: UTF8.self) }
    }

    private func markUploaded(_ ids: String...) {
        let snapshots = store.snapshots(for: ids.map(Self.ref))
        store.recordUploadOutcomes(snapshots.map { ref, snapshot in
            (ref, .saved(systemFields: Data("server".utf8), version: snapshot.version))
        })
    }

    private final class ChangeLog: Sendable {
        private let changes = Mutex<[SyncChange]>([])

        var count: Int { changes.withLock { $0.count } }

        func append(_ delivered: [SyncChange]) {
            changes.withLock { $0 += delivered }
        }
    }

    private func recordChanges() -> ChangeLog {
        let log = ChangeLog()
        store.setChangeObserver(log.append)
        return log
    }

    // MARK: - Local writes

    @Test
    func keepsNewestWriteAndSavedOrder() {
        store.save(Self.key, items: [Self.item("a", "a1", at: 10), Self.item("b", "b1", at: 10), Self.item("c", "c1", at: 10)], order: ["c", "a", "b"])
        store.save(Self.key, items: [Self.item("a", "a2", at: 20), Self.item("b", "b0", at: 5)], order: ["c", "a", "b"])

        #expect(texts() == ["c1", "a2", "b1"])
    }

    @Test
    func queuesEveryLocalChangeForUpload() {
        let changes = recordChanges()

        store.save(Self.key, items: [Self.item("a", "a1", at: 10)], order: ["a"])

        #expect(Set(store.refsNeedingUpload()) == [Self.ref("a"), Self.ref("#order")])
        #expect(changes.count == 2)
    }

    @Test
    func editMadeDuringUploadStaysQueued() throws {
        store.save(Self.key, items: [Self.item("a", "a1", at: 10)], order: [])
        let uploaded = try #require(store.snapshots(for: [Self.ref("a")])[Self.ref("a")])
        store.save(Self.key, items: [Self.item("a", "a2", at: 20)], order: [])

        store.recordUploadOutcomes([(Self.ref("a"), .saved(systemFields: Data("server".utf8), version: uploaded.version))])
        #expect(store.refsNeedingUpload() == [Self.ref("a")])

        markUploaded("a")
        #expect(store.refsNeedingUpload().isEmpty)
    }

    // MARK: - Remote changes

    @Test(arguments: [
        [item("a", "older", at: 10), item("a", "newer", at: 20)],
        [item("a", "edited", at: 10), item("a", "", at: 10, deleted: true)],
        [item("a", "short", at: 10), item("a", "longer", at: 10)],
        [item("a", "same-a", at: 10), item("a", "same-b", at: 10)],
        [item("a", "live", at: 10), item("a", "", at: 5, deleted: true)],
    ])
    func replicasConvergeWhateverTheDeliveryOrder(_ versions: [SyncPayloadItem]) throws {
        let other = SyncStore.ephemeral()

        for version in versions {
            _ = store.applyRemote(saves: [Self.remote(version)], deletes: [])
        }
        for version in versions.reversed() {
            _ = other.applyRemote(saves: [Self.remote(version)], deletes: [])
        }

        let mine = try #require(store.snapshots(for: [Self.ref("a")])[Self.ref("a")])
        let theirs = try #require(other.snapshots(for: [Self.ref("a")])[Self.ref("a")])
        #expect(mine.payload == theirs.payload)
        #expect(mine.version == theirs.version)
    }

    @Test
    func newerRemoteCopyReplacesLocalOne() {
        store.save(Self.key, items: [Self.item("a", "local", at: 10)], order: [])

        let changed = store.applyRemote(saves: [Self.remote(Self.item("a", "remote", at: 20))], deletes: [])

        #expect(changed == [Self.key])
        #expect(texts() == ["remote"])
        #expect(!store.refsNeedingUpload().contains(Self.ref("a")))
    }

    @Test
    func staleRemoteCopyIsOverruledAndUploadedAgain() {
        store.save(Self.key, items: [Self.item("a", "local", at: 20)], order: [])
        markUploaded("a")
        let changes = recordChanges()

        let changed = store.applyRemote(saves: [Self.remote(Self.item("a", "remote", at: 10))], deletes: [])

        #expect(changed.isEmpty)
        #expect(texts() == ["local"])
        #expect(store.refsNeedingUpload() == [Self.ref("a")])
        #expect(changes.count == 1)
    }

    @Test
    func remoteDeletionRemovesTombstoneButRestoresLiveItem() {
        let now = Self.epoch.addingTimeInterval(60)
        store.save(Self.key, items: [Self.item("live", "kept", at: 10), Self.item("gone", "", at: 10, deleted: true)], order: [])
        markUploaded("live", "gone")

        let changed = store.applyRemote(saves: [], deletes: [Self.ref("live"), Self.ref("gone")], now: now)

        #expect(changed == [Self.key])
        #expect(texts() == ["kept"])
        #expect(store.refsNeedingUpload() == [Self.ref("live")])
        #expect(store.snapshots(for: [Self.ref("gone")]).isEmpty)
    }

    // MARK: - Tombstones

    @Test
    func reconcilePurgesOnlyExpiredTombstonesThatWereUploaded() {
        let expired = -Tombstone.lifetime - 60
        store.save(Self.key, items: [
            Self.item("uploaded", "", at: expired, deleted: true),
            Self.item("unsent", "", at: expired, deleted: true),
            Self.item("recent", "", at: -60, deleted: true),
            Self.item("live", "live", at: expired),
        ], order: [])
        markUploaded("uploaded", "recent", "live")
        let changes = recordChanges()

        store.reconcile(keepingUnsent: true, now: Self.epoch)

        let remaining = Set(store.allItemRefs().map(\.itemID))
        #expect(remaining == ["unsent", "recent", "live"])
        #expect(changes.count == 1)
    }
}
