//
//  SyncStore.swift
//  Anywhere
//
//  Created by NodePassProject on 8/13/26.
//

import Foundation
import Synchronization
import CryptoKit
import SwiftData

nonisolated private let logger = AnywhereLogger(category: "SyncStore")

@Model
package nonisolated final class SyncItem {
    package var collection: String = ""
    package var itemID: String = ""
    @Attribute(.externalStorage) package var payload: Data = Data()
    package var updatedAt: Date = Date()
    package var deletedAt: Date?
    package var systemFields: Data?
    package var needsUpload: Bool = false

    package init(
        collection: String, itemID: String, payload: Data, updatedAt: Date,
        deletedAt: Date? = nil, systemFields: Data? = nil, needsUpload: Bool = false
    ) {
        self.collection = collection
        self.itemID = itemID
        self.payload = payload
        self.updatedAt = updatedAt
        self.deletedAt = deletedAt
        self.systemFields = systemFields
        self.needsUpload = needsUpload
    }
}

package nonisolated struct SyncPayloadItem: Sendable, Equatable {
    package let id: String
    package let payload: Data
    package let updatedAt: Date
    package let deletedAt: Date?

    package init(id: String, payload: Data, updatedAt: Date, deletedAt: Date? = nil) {
        self.id = id
        self.payload = payload
        self.updatedAt = updatedAt
        self.deletedAt = deletedAt
    }
}

package nonisolated struct SyncItemRef: Hashable, Sendable {
    package let key: SyncStore.Key
    package let itemID: String

    package init(key: SyncStore.Key, itemID: String) {
        self.key = key
        self.itemID = itemID
    }
}

nonisolated extension SyncItemRef {
    private static let recordNameSeparator: Character = ":"

    package var recordName: String {
        "\(key.rawValue)\(Self.recordNameSeparator)\(itemID)"
    }

    package init?(recordName: String) {
        guard let separator = recordName.firstIndex(of: Self.recordNameSeparator),
              let key = SyncStore.Key(rawValue: String(recordName[..<separator])) else { return nil }
        let itemID = String(recordName[recordName.index(after: separator)...])
        guard !itemID.isEmpty else { return nil }
        self.init(key: key, itemID: itemID)
    }
}

package nonisolated enum SyncChange: Sendable {
    case save(SyncItemRef)
    case delete(SyncItemRef)
}

package nonisolated final class SyncStore: Sendable {
    package static let shared = SyncStore()

    package enum Key: String, CaseIterable {
        // The raw value is the stored collection name and the CloudKit record-name prefix.
        // It stays "configurations" so devices on an older version keep syncing proxies.
        case proxies = "configurations"
        case chains
        case groups
        case subscriptions
        case customRuleSets
        case mitm
        case modules
        case settings
    }

    package struct ItemVersion: Sendable, Equatable {
        package let updatedAt: Date
        package let isDeleted: Bool

        package init(updatedAt: Date, isDeleted: Bool) {
            self.updatedAt = updatedAt
            self.isDeleted = isDeleted
        }
    }

    package enum UploadOutcome: Sendable {
        case saved(systemFields: Data, version: ItemVersion?)
        case retry(systemFields: Data?)
    }

    package struct ItemSnapshot: Sendable {
        package let payload: Data
        package let updatedAt: Date
        package let deletedAt: Date?
        package let systemFields: Data?

        package var version: ItemVersion {
            ItemVersion(updatedAt: updatedAt, isDeleted: deletedAt != nil)
        }

        package init(payload: Data, updatedAt: Date, deletedAt: Date?, systemFields: Data?) {
            self.payload = payload
            self.updatedAt = updatedAt
            self.deletedAt = deletedAt
            self.systemFields = systemFields
        }
    }

    package struct RemoteItem: Sendable {
        package let ref: SyncItemRef
        package let payload: Data
        package let updatedAt: Date
        package let deletedAt: Date?
        package let systemFields: Data

        package init(ref: SyncItemRef, payload: Data, updatedAt: Date, deletedAt: Date?, systemFields: Data) {
            self.ref = ref
            self.payload = payload
            self.updatedAt = updatedAt
            self.deletedAt = deletedAt
            self.systemFields = systemFields
        }
    }
    
    package static let maxSyncedPayloadBytes = 900_000

    /// Names what this build can read from iCloud. A build skips records it cannot read and its change
    /// token moves past them, so sync state saved under another format is discarded and the zone is
    /// fetched again from the start. Adding a `Key` changes it; raise the leading number when the
    /// layout of a record changes.
    package static let recordFormat = "1:" + Key.allCases.map(\.rawValue).sorted().joined(separator: ",")

    /// The format of builds that did not record one.
    package static let originalRecordFormat = "1:chains,configurations,customRuleSets,groups,mitm,modules,subscriptions"

    private let store: Mutex<ModelContainer?>

    private static let orderItemID = "#order"

    private let changeObserver = Mutex<ChangeObserver?>(nil)

    private init(container: ModelContainer?) {
        store = Mutex(container)
    }

    private convenience init() {
        self.init(container: Self.makeContainer())
    }

    package static func ephemeral() -> SyncStore {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("SyncStore-\(UUID().uuidString).store")
        let config = ModelConfiguration(url: url, cloudKitDatabase: .none)
        let container = try? ModelContainer(for: Self.schema, configurations: config)
        return SyncStore(container: container)
    }

    private static let schema = Schema([SyncItem.self])

    private static func makeContainer() -> ModelContainer? {
        do {
            return try ModelContainer(for: schema, configurations: makeConfiguration())
        } catch {
            logger.report(.sync, "Store open failed", error: error)
            return nil
        }
    }

    #if os(tvOS)
    private static func makeConfiguration() throws -> ModelConfiguration {
        ModelConfiguration(
            groupContainer: .identifier(AWCore.Identifier.appGroupSuite),
            cloudKitDatabase: .none
        )
    }
    #else
    package static let storeURL = URL.applicationSupportDirectory.appendingPathComponent("default.store")

    private static func makeConfiguration() throws -> ModelConfiguration {
        try FileManager.default.createDirectory(
            at: storeURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        return ModelConfiguration(url: storeURL, cloudKitDatabase: .none)
    }
    #endif

    // MARK: - Change observation

    private struct ChangeObserver: Sendable {
        let deliver: @Sendable ([SyncChange]) -> Void
    }

    package func setChangeObserver(_ observer: (@Sendable ([SyncChange]) -> Void)?) {
        let box = observer.map { ChangeObserver(deliver: $0) }
        changeObserver.withLock { $0 = box }
    }

    private func notify(_ changes: [SyncChange]) {
        guard !changes.isEmpty else { return }
        changeObserver.withLock { $0 }?.deliver(changes)
    }

    // MARK: - Quarantine

    package static func quarantine(_ key: Key, _ data: Data) {
        guard !data.isEmpty else { return }
        let digest = SHA256.hash(data: data).prefix(8).map { String(format: "%02x", $0) }.joined()
        let directory = AWCore.Environment.appGroupDataDirectory.appendingPathComponent("SyncQuarantine", isDirectory: true)
        let file = directory.appendingPathComponent("\(key.rawValue)-\(digest).json")
        guard !FileManager.default.fileExists(atPath: file.path) else { return }
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            try data.write(to: file)
            logger.error(.sync, "Undecodable \(key.rawValue) payload \(file.lastPathComponent)")
        } catch {
            logger.report(.sync, "Quarantine write failed", error: error)
        }
    }

    // MARK: - Items

    package func loadItems(_ key: Key) -> [Data] {
        store.withLock { container in
            guard let container else { return [] }
            let context = ModelContext(container)
            return Self.orderedWinners(key, in: context).map(\.payload)
        }
    }

    package func save(_ key: Key, items: [SyncPayloadItem], order: [String]) {
        for item in items where item.payload.count > Self.maxSyncedPayloadBytes {
            logger.warning(.sync, "Payload too large", subject: "\(key.rawValue) \(item.id)")
        }
        let changes = store.withLock { container -> [SyncChange] in
            guard let container else { return [] }
            let context = ModelContext(container)
            let rows = Self.fetchItems(key, in: context)
            let changedIDs = Self.upsert(key, items: items, rows: rows, in: context)
            let orderChanged = Self.updateOrder(key, order, rows: rows, in: context)
            guard !changedIDs.isEmpty || orderChanged else { return [] }
            do {
                try context.save()
            } catch {
                logger.report(.sync, "Save failed", subject: key.rawValue, error: error)
                return []
            }
            var changes = changedIDs.map { SyncChange.save(SyncItemRef(key: key, itemID: $0)) }
            if orderChanged { changes.append(.save(SyncItemRef(key: key, itemID: Self.orderItemID))) }
            return changes
        }
        notify(changes)
    }

    package func reconcile(keepingUnsent: Bool, now: Date = .now) {
        let deletions = store.withLock { container -> [SyncChange] in
            guard let container else { return [] }
            let context = ModelContext(container)
            let cutoff = now.addingTimeInterval(-Tombstone.lifetime)
            var deletions: [SyncChange] = []
            var changed = false
            for key in Key.allCases {
                let winners = Self.winners(of: Self.fetchItems(key, in: context)) { loser in
                    context.delete(loser)
                    changed = true
                }
                for row in winners.values where row.itemID != Self.orderItemID {
                    if let deletedAt = row.deletedAt, deletedAt < cutoff {
                        if keepingUnsent, row.systemFields == nil || row.needsUpload { continue }
                        context.delete(row)
                        deletions.append(.delete(SyncItemRef(key: key, itemID: row.itemID)))
                        changed = true
                    }
                }
            }
            guard changed else { return [] }
            do {
                try context.save()
            } catch {
                logger.report(.sync, "Reconcile failed", error: error)
                return []
            }
            return deletions
        }
        notify(deletions)
    }

    // MARK: - Cloud bridge

    package func allItemRefs() -> [SyncItemRef] {
        store.withLock { container in
            guard let container else { return [] }
            let context = ModelContext(container)
            var descriptor = FetchDescriptor<SyncItem>()
            descriptor.propertiesToFetch = [\.collection, \.itemID]
            let rows = (try? context.fetch(descriptor)) ?? []
            var refs: Set<SyncItemRef> = []
            for row in rows {
                guard let key = Key(rawValue: row.collection) else { continue }
                refs.insert(SyncItemRef(key: key, itemID: row.itemID))
            }
            return Array(refs)
        }
    }
    
    package func refsNeedingUpload() -> [SyncItemRef] {
        store.withLock { container in
            guard let container else { return [] }
            let context = ModelContext(container)
            var descriptor = FetchDescriptor<SyncItem>(predicate: #Predicate { $0.systemFields == nil || $0.needsUpload })
            descriptor.propertiesToFetch = [\.collection, \.itemID]
            let rows = (try? context.fetch(descriptor)) ?? []
            var refs: Set<SyncItemRef> = []
            for row in rows {
                guard let key = Key(rawValue: row.collection) else { continue }
                refs.insert(SyncItemRef(key: key, itemID: row.itemID))
            }
            return Array(refs)
        }
    }

    package func snapshots(for refs: [SyncItemRef]) -> [SyncItemRef: ItemSnapshot] {
        guard !refs.isEmpty else { return [:] }
        return store.withLock { container in
            guard let container else { return [:] }
            let context = ModelContext(container)
            var result: [SyncItemRef: ItemSnapshot] = [:]
            for key in Set(refs.map(\.key)) {
                let winners = Self.winners(of: Self.fetchItems(key, in: context))
                for ref in refs where ref.key == key {
                    guard let row = winners[ref.itemID] else { continue }
                    result[ref] = ItemSnapshot(
                        payload: row.payload,
                        updatedAt: row.updatedAt,
                        deletedAt: row.deletedAt,
                        systemFields: row.systemFields
                    )
                }
            }
            return result
        }
    }

    package func recordUploadOutcomes(_ outcomes: [(ref: SyncItemRef, outcome: UploadOutcome)]) {
        guard !outcomes.isEmpty else { return }
        store.withLock { container in
            guard let container else { return }
            let context = ModelContext(container)
            for key in Set(outcomes.map(\.ref.key)) {
                let winners = Self.winners(of: Self.fetchItems(key, in: context))
                for (ref, outcome) in outcomes where ref.key == key {
                    guard let row = winners[ref.itemID] else { continue }
                    switch outcome {
                    case .saved(let systemFields, let version):
                        row.systemFields = systemFields
                        if version == Self.version(of: row) { row.needsUpload = false }
                    case .retry(let systemFields):
                        row.systemFields = systemFields
                        row.needsUpload = true
                    }
                }
            }
            guard context.hasChanges else { return }
            do {
                try context.save()
            } catch {
                logger.report(.sync, "Upload outcome save failed", error: error)
            }
        }
    }

    package func clearAllSystemFields() {
        store.withLock { container in
            guard let container else { return }
            let context = ModelContext(container)
            var changed = false
            for key in Key.allCases {
                for row in Self.fetchItems(key, in: context) where row.systemFields != nil {
                    row.systemFields = nil
                    changed = true
                }
            }
            guard changed else { return }
            try? context.save()
        }
    }

    package func applyRemote(saves: [RemoteItem], deletes: [SyncItemRef], now: Date = .now) -> Set<Key> {
        var changedKeys: Set<Key> = []
        var reuploads: [SyncChange] = []
        store.withLock { container in
            guard let container else { return }
            let context = ModelContext(container)
            let staleBefore = now.addingTimeInterval(-Tombstone.lifetime)
            var dirty = false
            let saveGroups = Dictionary(grouping: saves, by: { $0.ref.key })
            let deleteGroups = Dictionary(grouping: deletes, by: { $0.key })
            for key in Set(saveGroups.keys).union(deleteGroups.keys) {
                var rows = Self.winners(of: Self.fetchItems(key, in: context)) { loser in
                    context.delete(loser)
                    dirty = true
                }
                for item in saveGroups[key] ?? [] {
                    guard let row = rows[item.ref.itemID] else {
                        let inserted = SyncItem(
                            collection: key.rawValue,
                            itemID: item.ref.itemID,
                            payload: item.payload,
                            updatedAt: item.updatedAt,
                            deletedAt: item.deletedAt,
                            systemFields: item.systemFields
                        )
                        context.insert(inserted)
                        rows[item.ref.itemID] = inserted
                        changedKeys.insert(key)
                        dirty = true
                        continue
                    }
                    if Self.prevails(
                        stamp: item.updatedAt, deleted: item.deletedAt != nil, payload: item.payload,
                        overStamp: row.updatedAt, deleted: row.deletedAt != nil, payload: row.payload
                    ) {
                        row.payload = item.payload
                        row.updatedAt = item.updatedAt
                        row.deletedAt = item.deletedAt
                        row.systemFields = item.systemFields
                        row.needsUpload = false
                        changedKeys.insert(key)
                        dirty = true
                    } else {
                        let localPrevails = Self.prevails(
                            stamp: row.updatedAt, deleted: row.deletedAt != nil, payload: row.payload,
                            overStamp: item.updatedAt, deleted: item.deletedAt != nil, payload: item.payload
                        )
                        if row.systemFields != item.systemFields || row.needsUpload != localPrevails {
                            row.systemFields = item.systemFields
                            row.needsUpload = localPrevails
                            dirty = true
                        }
                        if localPrevails {
                            reuploads.append(.save(item.ref))
                        }
                    }
                }
                for ref in deleteGroups[key] ?? [] {
                    guard let row = rows[ref.itemID] else { continue }
                    let deletedElsewhere = ref.itemID != Self.orderItemID && row.updatedAt < staleBefore
                    if row.deletedAt != nil || deletedElsewhere {
                        context.delete(row)
                        rows[ref.itemID] = nil
                        changedKeys.insert(key)
                    } else {
                        row.systemFields = nil
                        row.needsUpload = true
                        reuploads.append(.save(ref))
                    }
                    dirty = true
                }
            }
            guard dirty else { return }
            do {
                try context.save()
            } catch {
                logger.report(.sync, "Remote changes save failed", error: error)
                changedKeys = []
                reuploads = saves.map { .save($0.ref) }
            }
        }
        notify(reuploads)
        return changedKeys
    }

    // MARK: - Item internals

    private static func version(of row: SyncItem) -> ItemVersion {
        ItemVersion(updatedAt: row.updatedAt, isDeleted: row.deletedAt != nil)
    }

    private static func fetchItems(_ key: Key, in context: ModelContext) -> [SyncItem] {
        let raw = key.rawValue
        let predicate = #Predicate<SyncItem> { $0.collection == raw }
        return (try? context.fetch(FetchDescriptor<SyncItem>(predicate: predicate))) ?? []
    }
    
    private static func winners(of rows: [SyncItem], onLoser: ((SyncItem) -> Void)? = nil) -> [String: SyncItem] {
        var winners: [String: SyncItem] = [:]
        for row in rows {
            guard let incumbent = winners[row.itemID] else {
                winners[row.itemID] = row
                continue
            }
            let loser: SyncItem
            if prevails(
                stamp: row.updatedAt, deleted: row.deletedAt != nil, payload: row.payload,
                overStamp: incumbent.updatedAt, deleted: incumbent.deletedAt != nil, payload: incumbent.payload
            ) {
                winners[row.itemID] = row
                loser = incumbent
            } else {
                loser = row
            }
            onLoser?(loser)
        }
        return winners
    }

    private static func prevails(
        stamp: Date, deleted: Bool, payload: @autoclosure () -> Data,
        overStamp incumbentStamp: Date, deleted incumbentDeleted: Bool, payload incumbentPayload: @autoclosure () -> Data
    ) -> Bool {
        if stamp != incumbentStamp { return stamp > incumbentStamp }
        switch (deleted, incumbentDeleted) {
        case (true, false): return true
        case (false, true): return false
        default: break
        }
        let challenger = payload(), incumbent = incumbentPayload()
        guard challenger != incumbent else { return false }
        if challenger.count != incumbent.count {
            return incumbent.count < challenger.count
        }
        return incumbent.lexicographicallyPrecedes(challenger)
    }

    private static func upsert(_ key: Key, items: [SyncPayloadItem], rows: [SyncItem], in context: ModelContext) -> [String] {
        guard !items.isEmpty else { return [] }
        let incumbents = winners(of: rows.filter { $0.itemID != orderItemID })
        var changed: [String] = []
        for item in items where item.id != orderItemID {
            guard let row = incumbents[item.id] else {
                context.insert(
                    SyncItem(
                        collection: key.rawValue,
                        itemID: item.id,
                        payload: item.payload,
                        updatedAt: item.updatedAt,
                        deletedAt: item.deletedAt,
                        needsUpload: true
                    )
                )
                changed.append(item.id)
                continue
            }
            if row.updatedAt == item.updatedAt, (row.deletedAt != nil) == (item.deletedAt != nil) { continue }
            guard prevails(
                stamp: item.updatedAt, deleted: item.deletedAt != nil, payload: item.payload,
                overStamp: row.updatedAt, deleted: row.deletedAt != nil, payload: row.payload
            ) else { continue }
            row.payload = item.payload
            row.updatedAt = item.updatedAt
            row.deletedAt = item.deletedAt
            row.needsUpload = true
            changed.append(item.id)
        }
        return changed
    }

    private static func updateOrder(_ key: Key, _ order: [String], rows: [SyncItem], in context: ModelContext) -> Bool {
        let row = winners(of: rows.filter { $0.itemID == orderItemID })[orderItemID]
        let payload = (try? JSONEncoder().encode(order)) ?? Data("[]".utf8)
        if let row {
            guard row.payload != payload else { return false }
            row.updatedAt = SyncStamp.after(row.updatedAt)
            row.payload = payload
            row.needsUpload = true
            return true
        }
        guard !order.isEmpty else { return false }
        context.insert(
            SyncItem(
                collection: key.rawValue,
                itemID: Self.orderItemID,
                payload: payload,
                updatedAt: .now,
                needsUpload: true
            )
        )
        return true
    }

    private static func orderedWinners(_ key: Key, in context: ModelContext) -> [SyncItem] {
        var itemRows = winners(of: fetchItems(key, in: context))
        let orderRow = itemRows.removeValue(forKey: orderItemID)
        let order = orderRow.flatMap { try? JSONDecoder().decode([String].self, from: $0.payload) } ?? []
        let position = Dictionary(order.enumerated().map { ($1, $0) }, uniquingKeysWith: { first, _ in first })
        return itemRows.values.sorted { a, b in
            switch (position[a.itemID], position[b.itemID]) {
            case let (first?, second?): return first < second
            case (.some, .none): return true
            case (.none, .some): return false
            case (.none, .none):
                if a.updatedAt != b.updatedAt { return a.updatedAt < b.updatedAt }
                return a.itemID < b.itemID
            }
        }
    }
}

// MARK: - Payload codec

package nonisolated enum SyncCodec {
    package static func encodeItems<T: Codable & Identifiable & SoftDeletable>(_ items: [T]) -> [SyncPayloadItem] where T.ID == UUID {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return items.compactMap { item in
            do {
                let payload = try encoder.encode(item)
                return SyncPayloadItem(id: item.id.uuidString, payload: payload, updatedAt: item.syncStamp, deletedAt: item.deletedAt)
            } catch {
                logger.report(.sync, "Encode failed", subject: "\(T.self) \(item.id)", error: error)
                return nil
            }
        }
    }

    package static func decodeItems<T: Decodable>(_ type: T.Type, key: SyncStore.Key, payloads: [Data]) -> [T] {
        let decoder = JSONDecoder()
        return payloads.compactMap { payload in
            if let item = try? decoder.decode(T.self, from: payload) { return item }
            SyncStore.quarantine(key, payload)
            return nil
        }
    }

    package static func order<T: Identifiable>(of live: [T]) -> [String] where T.ID == UUID {
        live.map { $0.id.uuidString }
    }
}
