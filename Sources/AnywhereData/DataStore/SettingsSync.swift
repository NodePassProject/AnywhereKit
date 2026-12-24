//
//  SettingsSync.swift
//  Anywhere
//
//  Created by NodePassProject on 12/24/26.
//

import Foundation
import AnywhereCore

nonisolated private let logger = AnywhereLogger(category: "SettingsSync")

@MainActor
package final class SettingsSync {
    private let settings: SyncedSettings
    private let syncStore: SyncStore
    private var isScheduled = false

    package var onRemoteChange: ((Set<SyncedSettings.Setting>) -> Void)?

    package init(settings: SyncedSettings = AWCore.syncedSettings, syncStore: SyncStore) {
        self.settings = settings
        self.syncStore = syncStore
    }

    package func start() {
        settings.setChangeObserver { [weak self] in
            Task { @MainActor in self?.scheduleSynchronize() }
        }
    }

    private func scheduleSynchronize() {
        guard !isScheduled else { return }
        isScheduled = true
        Task {
            isScheduled = false
            synchronize()
        }
    }

    package func synchronize() {
        let record = storedRecord()
        let local = Dictionary(settings.items().map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var stored = Dictionary((record?.items ?? []).map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })

        var outgoing: [SyncedSettingItem] = []
        var incoming: [SyncedSettingItem] = []
        for id in Set(local.keys).union(stored.keys) {
            switch (local[id], stored[id]) {
            case (let item?, nil):
                outgoing.append(item)
            case (nil, let item?):
                incoming.append(item)
            case (let mine?, let theirs?):
                if mine.updatedAt > theirs.updatedAt {
                    outgoing.append(mine)
                } else if theirs.updatedAt > mine.updatedAt || theirs.value != mine.value {
                    incoming.append(theirs)
                }
            case (nil, nil):
                break
            }
        }

        let changed = incoming.isEmpty ? [] : settings.apply(incoming)
        if !outgoing.isEmpty {
            for item in outgoing {
                stored[item.id] = item
            }
            save(Record(
                updatedAt: SyncStamp.after(record?.updatedAt),
                items: stored.values.sorted { $0.id < $1.id }
            ))
        }
        if !changed.isEmpty {
            onRemoteChange?(changed)
        }
    }

    // MARK: - Stored copy

    private struct Record: Codable {
        var updatedAt: Date
        var items: [SyncedSettingItem]
    }

    private static let recordRef = SyncItemRef(key: .settings, itemID: "all")

    private func storedRecord() -> Record? {
        guard let payload = syncStore.snapshots(for: [Self.recordRef])[Self.recordRef]?.payload else { return nil }
        return try? JSONDecoder().decode(Record.self, from: payload)
    }

    private func save(_ record: Record) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        do {
            let item = SyncPayloadItem(
                id: Self.recordRef.itemID, payload: try encoder.encode(record), updatedAt: record.updatedAt
            )
            syncStore.save(.settings, items: [item], order: [])
        } catch {
            logger.report(.sync, "Encode failed", error: error)
        }
    }
}
