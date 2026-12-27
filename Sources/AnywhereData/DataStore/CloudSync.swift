//
//  CloudSync.swift
//  Anywhere
//
//  Created by NodePassProject on 8/25/26.
//

import Foundation
import CloudKit
import AnywhereRuntime
import AnywhereCore

nonisolated private let logger = AnywhereLogger(category: "CloudSync")

package actor CloudSync {
    package static let shared = CloudSync()

    private static let zoneName = "AnywhereSync"
    private static let recordType: CKRecord.RecordType = "SyncItem"

    private static var zoneID: CKRecordZone.ID {
        CKRecordZone.ID(zoneName: zoneName, ownerName: CKCurrentUserDefaultName)
    }

    private enum Field {
        static let payload = "payload"
        static let updatedAt = "updatedAt"
        static let deletedAt = "deletedAt"
    }

    private let store: SyncStore
    private var engine: CKSyncEngine?
    private var sentVersions: [CKRecord.ID: SyncStore.ItemVersion] = [:]
    private var pendingReloadKeys: Set<SyncStore.Key> = []
    private var reloadTask: Task<Void, Never>?
    private var onRemoteChange: (@MainActor (Set<SyncStore.Key>) async -> Void)?
    private var onFetchCompleted: (@MainActor () async -> Void)?
    private var zoneFetchFailed = false

    private init(store: SyncStore = .shared) {
        self.store = store
    }

    // MARK: - Lifecycle

    package func start(
        onRemoteChange: @escaping @MainActor (Set<SyncStore.Key>) async -> Void,
        onFetchCompleted: @escaping @MainActor () async -> Void
    ) {
        self.onRemoteChange = onRemoteChange
        self.onFetchCompleted = onFetchCompleted
        store.setChangeObserver { changes in
            Task { await CloudSync.shared.noteLocalChanges(changes) }
        }
        syncEnabledDidChange()
        Task.detached(priority: .utility) { [store] in
            store.reconcile(keepingUnsent: AWCore.getICloudSyncEnabled())
        }
    }
    
    package func syncEnabledDidChange() {
        if AWCore.getICloudSyncEnabled() {
            guard engine == nil else { return }
            startEngine()
        } else {
            engine = nil
            sentVersions = [:]
            Self.deleteStateFile()
        }
    }

    private func startEngine() {
        let state = Self.loadState()
        let configuration = CKSyncEngine.Configuration(
            database: CKContainer(identifier: AWCore.Identifier.iCloudContainer).privateCloudDatabase,
            stateSerialization: state,
            delegate: self
        )
        let engine = CKSyncEngine(configuration)
        self.engine = engine
        if state == nil {
            requeueAllItems()
        } else {
            let refs = store.refsNeedingUpload()
            if !refs.isEmpty {
                engine.state.add(pendingRecordZoneChanges: refs.map { .saveRecord(Self.recordID(for: $0)) })
            }
        }
        Task { await fetchEverything(using: engine) }
    }

    private func fetchEverything(using engine: CKSyncEngine) async {
        zoneFetchFailed = false
        do {
            try await engine.fetchChanges()
        } catch {
            logger.report(.sync, "Fetch failed", error: error)
            return
        }
        guard engine === self.engine, !zoneFetchFailed else { return }
        await flushReload()
        guard engine === self.engine else { return }
        await onFetchCompleted?()
    }

    private func handleDidFetchRecordZoneChanges(_ event: CKSyncEngine.Event.DidFetchRecordZoneChanges) {
        if event.zoneID == Self.zoneID, event.error != nil {
            zoneFetchFailed = true
        }
    }

    private func requeueAllItems() {
        guard let engine else { return }
        engine.state.add(pendingDatabaseChanges: [.saveZone(CKRecordZone(zoneID: Self.zoneID))])
        engine.state.add(pendingRecordZoneChanges: store.allItemRefs().map { .saveRecord(Self.recordID(for: $0)) })
    }

    private func noteLocalChanges(_ changes: [SyncChange]) {
        guard let engine else { return }
        engine.state.add(pendingRecordZoneChanges: changes.map { change in
            switch change {
            case .save(let ref): .saveRecord(Self.recordID(for: ref))
            case .delete(let ref): .deleteRecord(Self.recordID(for: ref))
            }
        })
    }

    // MARK: - Event handling

    private func handleAccountChange(_ event: CKSyncEngine.Event.AccountChange) {
        switch event.changeType {
        case .signIn, .switchAccounts:
            store.clearAllSystemFields()
            requeueAllItems()
        case .signOut:
            store.clearAllSystemFields()
        @unknown default:
            break
        }
    }

    private func handleFetchedDatabaseChanges(_ event: CKSyncEngine.Event.FetchedDatabaseChanges) {
        let deletions = event.deletions.filter { $0.zoneID == Self.zoneID }
        guard !deletions.isEmpty else { return }
        store.clearAllSystemFields()
        if deletions.contains(where: { $0.reason == .purged }) {
            AWCore.setICloudSyncEnabled(false)
            syncEnabledDidChange()
            return
        }
        requeueAllItems()
    }

    private func handleFetchedRecordZoneChanges(_ event: CKSyncEngine.Event.FetchedRecordZoneChanges) {
        var saves: [SyncStore.RemoteItem] = []
        var deletes: [SyncItemRef] = []
        for modification in event.modifications {
            guard let item = Self.remoteItem(from: modification.record) else {
                logger.error(.sync, "Unreadable record", subject: modification.record.recordID.recordName)
                continue
            }
            saves.append(item)
        }
        for deletion in event.deletions {
            guard let ref = Self.itemRef(for: deletion.recordID) else { continue }
            deletes.append(ref)
        }
        guard !saves.isEmpty || !deletes.isEmpty else { return }
        scheduleReload(store.applyRemote(saves: saves, deletes: deletes))
    }

    private func handleSentRecordZoneChanges(_ event: CKSyncEngine.Event.SentRecordZoneChanges, engine: CKSyncEngine) {
        var outcomes: [(ref: SyncItemRef, outcome: SyncStore.UploadOutcome)] = []
        for record in event.savedRecords {
            let version = sentVersions.removeValue(forKey: record.recordID)
            guard let ref = Self.itemRef(for: record.recordID) else { continue }
            outcomes.append((ref, .saved(systemFields: Self.encodeSystemFields(of: record), version: version)))
        }
        var conflicts: [SyncStore.RemoteItem] = []
        for failure in event.failedRecordSaves {
            let recordID = failure.record.recordID
            sentVersions[recordID] = nil
            guard let ref = Self.itemRef(for: recordID) else { continue }
            switch failure.error.code {
            case .serverRecordChanged:
                guard let server = failure.error.serverRecord else { continue }
                if let item = Self.remoteItem(from: server) {
                    conflicts.append(item)
                } else {
                    outcomes.append((ref, .retry(systemFields: Self.encodeSystemFields(of: server))))
                    engine.state.add(pendingRecordZoneChanges: [.saveRecord(recordID)])
                }
            case .zoneNotFound:
                engine.state.add(pendingDatabaseChanges: [.saveZone(CKRecordZone(zoneID: Self.zoneID))])
                outcomes.append((ref, .retry(systemFields: nil)))
                engine.state.add(pendingRecordZoneChanges: [.saveRecord(recordID)])
            case .unknownItem:
                outcomes.append((ref, .retry(systemFields: nil)))
                engine.state.add(pendingRecordZoneChanges: [.saveRecord(recordID)])
            case .quotaExceeded:
                logger.error(.sync, "iCloud quota exceeded")
                engine.state.add(pendingRecordZoneChanges: [.saveRecord(recordID)])
            default:
                if !Self.isTransient(failure.error) {
                    logger.report(.sync, "Save failed", subject: recordID.recordName, error: failure.error)
                }
            }
        }
        store.recordUploadOutcomes(outcomes)
        for (recordID, error) in event.failedRecordDeletes where error.code != .unknownItem && !Self.isTransient(error) {
            logger.report(.sync, "Delete failed", subject: recordID.recordName, error: error)
        }
        guard !conflicts.isEmpty else { return }
        scheduleReload(store.applyRemote(saves: conflicts, deletes: []))
    }

    private static func isTransient(_ error: CKError) -> Bool {
        switch error.code {
        case .networkFailure, .networkUnavailable, .zoneBusy, .serviceUnavailable,
             .notAuthenticated, .accountTemporarilyUnavailable, .serverResponseLost, .changeTokenExpired:
            true
        default:
            false
        }
    }

    // MARK: - Reload coalescing

    private func scheduleReload(_ keys: Set<SyncStore.Key>) {
        guard !keys.isEmpty else { return }
        pendingReloadKeys.formUnion(keys)
        guard reloadTask == nil else { return }
        reloadTask = Task {
            try? await Task.sleep(for: .seconds(1), precision: .relaxed)
            await flushReload()
        }
    }

    private func flushReload() async {
        reloadTask = nil
        let keys = pendingReloadKeys
        pendingReloadKeys = []
        guard !keys.isEmpty else { return }
        await onRemoteChange?(keys)
    }

    // MARK: - Record mapping

    private static func recordID(for ref: SyncItemRef) -> CKRecord.ID {
        CKRecord.ID(recordName: ref.recordName, zoneID: zoneID)
    }

    private static func itemRef(for recordID: CKRecord.ID) -> SyncItemRef? {
        SyncItemRef(recordName: recordID.recordName)
    }

    private static func makeRecord(id recordID: CKRecord.ID, snapshot: SyncStore.ItemSnapshot) -> CKRecord {
        let record = decodeSystemFields(snapshot.systemFields) ?? CKRecord(recordType: recordType, recordID: recordID)
        record.encryptedValues[Field.payload] = snapshot.payload
        record.encryptedValues[Field.updatedAt] = snapshot.updatedAt
        record.encryptedValues[Field.deletedAt] = snapshot.deletedAt
        return record
    }

    private static func remoteItem(from record: CKRecord) -> SyncStore.RemoteItem? {
        guard let ref = itemRef(for: record.recordID),
              let payload = record.encryptedValues[Field.payload] as? Data,
              let updatedAt = record.encryptedValues[Field.updatedAt] as? Date else { return nil }
        return SyncStore.RemoteItem(
            ref: ref, payload: payload, updatedAt: updatedAt,
            deletedAt: record.encryptedValues[Field.deletedAt] as? Date,
            systemFields: encodeSystemFields(of: record)
        )
    }

    private static func encodeSystemFields(of record: CKRecord) -> Data {
        let coder = NSKeyedArchiver(requiringSecureCoding: true)
        record.encodeSystemFields(with: coder)
        coder.finishEncoding()
        return coder.encodedData
    }

    private static func decodeSystemFields(_ data: Data?) -> CKRecord? {
        guard let data, let coder = try? NSKeyedUnarchiver(forReadingFrom: data) else { return nil }
        defer { coder.finishDecoding() }
        return CKRecord(coder: coder)
    }

    // MARK: - Engine state persistence

    private static var stateFileURL: URL? {
        #if os(tvOS)
        let directory = AWCore.Environment.appGroupDataDirectory.appendingPathComponent("CloudSync", isDirectory: true)
        #else
        guard let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: AWCore.Identifier.appGroupSuite
        ) else { return nil }
        let directory = container.appendingPathComponent("Library/Application Support/CloudSync", isDirectory: true)
        #endif
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory.appendingPathComponent("engine-state.data")
    }

    private struct PersistedState: Codable {
        let format: String
        let engine: CKSyncEngine.State.Serialization
    }

    private static func loadState() -> CKSyncEngine.State.Serialization? {
        guard let url = stateFileURL, let data = try? Data(contentsOf: url) else { return nil }
        let decoder = JSONDecoder()
        let persisted: PersistedState
        if let current = try? decoder.decode(PersistedState.self, from: data) {
            persisted = current
        } else if let engine = try? decoder.decode(CKSyncEngine.State.Serialization.self, from: data) {
            persisted = PersistedState(format: SyncStore.originalRecordFormat, engine: engine)
        } else {
            return nil
        }
        guard persisted.format == SyncStore.recordFormat else {
            logger.info(.sync, "Record format changed, fetching everything again")
            deleteStateFile()
            return nil
        }
        return persisted.engine
    }

    private static func saveState(_ state: CKSyncEngine.State.Serialization) {
        guard let url = stateFileURL else { return }
        do {
            let persisted = PersistedState(format: SyncStore.recordFormat, engine: state)
            try JSONEncoder().encode(persisted).write(to: url, options: .atomic)
        } catch {
            logger.report(.sync, "Engine state save failed", error: error)
        }
    }

    private static func deleteStateFile() {
        guard let url = stateFileURL else { return }
        try? FileManager.default.removeItem(at: url)
    }
}

// MARK: - CKSyncEngineDelegate

extension CloudSync: CKSyncEngineDelegate {
    package func handleEvent(_ event: CKSyncEngine.Event, syncEngine: CKSyncEngine) async {
        guard syncEngine === engine else { return }
        switch event {
        case .stateUpdate(let update):
            Self.saveState(update.stateSerialization)
        case .accountChange(let change):
            handleAccountChange(change)
        case .fetchedDatabaseChanges(let changes):
            handleFetchedDatabaseChanges(changes)
        case .fetchedRecordZoneChanges(let changes):
            handleFetchedRecordZoneChanges(changes)
        case .sentRecordZoneChanges(let sent):
            handleSentRecordZoneChanges(sent, engine: syncEngine)
        case .didFetchRecordZoneChanges(let fetched):
            handleDidFetchRecordZoneChanges(fetched)
        case .sentDatabaseChanges,
             .willFetchChanges, .didFetchChanges,
             .willFetchRecordZoneChanges,
             .willSendChanges, .didSendChanges:
            break
        @unknown default:
            break
        }
    }

    package func nextRecordZoneChangeBatch(_ context: CKSyncEngine.SendChangesContext, syncEngine: CKSyncEngine) async -> CKSyncEngine.RecordZoneChangeBatch? {
        guard syncEngine === engine else { return nil }
        let scope = context.options.scope
        let pending = syncEngine.state.pendingRecordZoneChanges.filter { scope.contains($0) }
        guard !pending.isEmpty else { return nil }
        let saveRefs = pending.compactMap { change -> (CKRecord.ID, SyncItemRef)? in
            guard case .saveRecord(let recordID) = change, let ref = Self.itemRef(for: recordID) else { return nil }
            return (recordID, ref)
        }
        let refByRecordID = Dictionary(saveRefs, uniquingKeysWith: { first, _ in first })
        let snapshots = store.snapshots(for: saveRefs.map(\.1))
        for (recordID, ref) in saveRefs {
            sentVersions[recordID] = snapshots[ref]?.version
        }
        return await CKSyncEngine.RecordZoneChangeBatch(pendingChanges: pending) { recordID in
            guard let ref = refByRecordID[recordID], let snapshot = snapshots[ref] else {
                syncEngine.state.remove(pendingRecordZoneChanges: [.saveRecord(recordID)])
                return nil
            }
            guard snapshot.payload.count <= SyncStore.maxSyncedPayloadBytes else {
                syncEngine.state.remove(pendingRecordZoneChanges: [.saveRecord(recordID)])
                return nil
            }
            return Self.makeRecord(id: recordID, snapshot: snapshot)
        }
    }
}
