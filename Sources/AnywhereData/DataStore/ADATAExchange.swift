//
//  ADATAExchange.swift
//  Anywhere
//
//  Created by NodePassProject on 1/1/27.
//

import Foundation
import AnywhereCore

package nonisolated enum ADATAImportMode: Sendable {
    case merge
    case restore
}

package nonisolated enum ADATACategory: String, CaseIterable, Sendable {
    case proxies
    case chains
    case groups
    case subscriptions
    case routingRuleSets
    case mitmRuleSets
    case modules
    case settings
}

package nonisolated struct ADATAImportCounts: Equatable, Sendable {
    package var added = 0
    package var updated = 0
    package var removed = 0
    package var unchanged = 0
    package var skipped = 0
    package var invalid = 0

    package init(added: Int = 0, updated: Int = 0, removed: Int = 0, unchanged: Int = 0, skipped: Int = 0, invalid: Int = 0) {
        self.added = added
        self.updated = updated
        self.removed = removed
        self.unchanged = unchanged
        self.skipped = skipped
        self.invalid = invalid
    }

    package var changes: Int { added + updated + removed }
}

package nonisolated struct ADATAImportSummary: Equatable, Sendable {
    package var counts: [ADATACategory: ADATAImportCounts] = [:]

    package var categories: [ADATACategory] {
        ADATACategory.allCases.filter { counts[$0] != nil }
    }

    package var hasChanges: Bool {
        counts.values.contains { $0.changes > 0 }
    }
}

package nonisolated struct ADATAImportResult: Sendable {
    package let summary: ADATAImportSummary
    package let changedKeys: Set<SyncStore.Key>
    package let changedSettings: Set<SyncedSettings.Setting>
    package let wroteSettings: Bool
}

package nonisolated struct ADATAExchange: Sendable {
    private let syncStore: SyncStore
    private let settings: SyncedSettings

    package init(syncStore: SyncStore, settings: SyncedSettings) {
        self.syncStore = syncStore
        self.settings = settings
    }

    // MARK: - Export

    package func export(now: Date = .now) -> ADATADocument {
        var document = ADATADocument()
        document.exportedAt = now
        document.proxies = ADATAList(live(.proxies, now: now))
        document.chains = ADATAList(live(.chains, now: now))
        document.groups = ADATAList(live(.groups, now: now))
        document.subscriptions = ADATAList(live(.subscriptions, now: now))
        document.routingRuleSets = ADATAList(live(.customRuleSets, now: now))
        document.mitmRuleSets = ADATAList(live(.mitm, now: now))
        document.modules = ADATAList(live(.modules, now: now))
        document.settings = ADATAList(settings.items().sorted { $0.id < $1.id }.map {
            ADATASetting(id: $0.id, value: $0.value, updatedAt: $0.updatedAt)
        })
        return document
    }

    private func live<Item: SyncedItem>(_ key: SyncStore.Key, now: Date) -> [Item] {
        stored(key, now: now).live
    }

    private func stored<Item: SyncedItem>(_ key: SyncStore.Key, now: Date) -> (live: [Item], tombstones: [Item]) {
        let decoder = JSONDecoder()
        let items = syncStore.loadItems(key).compactMap { try? decoder.decode(Item.self, from: $0) }
        return Tombstone.split(items, now: now)
    }

    // MARK: - Import

    package func preview(_ document: ADATADocument, mode: ADATAImportMode, now: Date = .now) -> ADATAImportSummary {
        plan(document, mode: mode, now: now).summary
    }

    @discardableResult
    package func apply(_ document: ADATADocument, mode: ADATAImportMode, now: Date = .now) -> ADATAImportResult {
        let plan = plan(document, mode: mode, now: now)
        var changedKeys: Set<SyncStore.Key> = []
        for write in plan.writes {
            syncStore.save(write.key, items: write.items, order: write.order)
            changedKeys.insert(write.key)
        }
        let changedSettings = plan.settings.isEmpty ? [] : settings.apply(plan.settings)
        return ADATAImportResult(
            summary: plan.summary,
            changedKeys: changedKeys,
            changedSettings: changedSettings,
            wroteSettings: !plan.settings.isEmpty
        )
    }

    // MARK: - Planning

    private struct Write {
        let key: SyncStore.Key
        let items: [SyncPayloadItem]
        let order: [String]
    }

    private struct Plan {
        var summary = ADATAImportSummary()
        var writes: [Write] = []
        var settings: [SyncedSettingItem] = []
    }

    private struct CollectionPlan<Item: SyncedItem> {
        var counts = ADATAImportCounts()
        var changed: [Item] = []
        var removed: [Item] = []
        var order: [UUID] = []
        var orderChanged = false
    }

    private func plan(_ document: ADATADocument, mode: ADATAImportMode, now: Date) -> Plan {
        var plan = Plan()
        var clearedAssignments: [String] = []

        collect(document.proxies, .proxies, .proxies, mode, now, into: &plan)
        collect(document.chains, .chains, .chains, mode, now, into: &plan)
        collect(document.groups, .groups, .groups, mode, now, into: &plan)
        collect(document.subscriptions, .subscriptions, .subscriptions, mode, now, into: &plan)
        let ruleSets = collect(document.routingRuleSets, .routingRuleSets, .customRuleSets, mode, now, into: &plan) {
            $0.rules.count <= CustomRoutingRuleSet.maxRuleCount
        }
        clearedAssignments += ruleSets.map { SyncedSettings.id(.ruleSetAssignments, entry: $0.id.uuidString) }
        collect(document.mitmRuleSets, .mitmRuleSets, .mitm, mode, now, into: &plan) {
            $0.rules.count <= MITMRuleSet.maxRuleCount && $0.parameters.count <= MITMRuleSet.maxParameterCount
        }
        let modules = collect(document.modules, .modules, .modules, mode, now, into: &plan, accepting: Self.isWithinLimits)
        clearedAssignments += modules.flatMap(\.routingRuleSets).map {
            SyncedSettings.id(.moduleRuleSetAssignments, entry: $0.id.uuidString)
        }

        planSettings(document.settings, clearing: clearedAssignments, mode: mode, now: now, into: &plan)
        return plan
    }

    @discardableResult
    private func collect<Item: SyncedItem>(
        _ list: ADATAList<Item>?,
        _ category: ADATACategory,
        _ key: SyncStore.Key,
        _ mode: ADATAImportMode,
        _ now: Date,
        into plan: inout Plan,
        accepting isAcceptable: (Item) -> Bool = { _ in true }
    ) -> [Item] {
        guard let list else { return [] }
        let collection = planCollection(list, key: key, mode: mode, now: now, accepting: isAcceptable)
        plan.summary.counts[category] = collection.counts
        if !collection.changed.isEmpty || collection.orderChanged {
            plan.writes.append(Write(
                key: key,
                items: SyncCodec.encodeItems(collection.changed),
                order: collection.order.map(\.uuidString)
            ))
        }
        return collection.removed
    }

    private func planCollection<Item: SyncedItem>(
        _ list: ADATAList<Item>,
        key: SyncStore.Key,
        mode: ADATAImportMode,
        now: Date,
        accepting isAcceptable: (Item) -> Bool
    ) -> CollectionPlan<Item> {
        let (live, tombstones): ([Item], [Item]) = stored(key, now: now)
        let liveByID = Dictionary(live.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let tombstoneByID = Dictionary(tombstones.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]

        var plan = CollectionPlan<Item>()
        plan.counts.invalid = list.rejectedCount
        var named = Set(list.rejectedIDs.compactMap(UUID.init(uuidString:)))
        var added: [UUID] = []
        var fileOrder: [UUID] = []

        for incoming in list.items {
            guard named.insert(incoming.id).inserted, incoming.deletedAt == nil, isAcceptable(incoming) else {
                plan.counts.invalid += 1
                continue
            }
            let stamp: Date? = incoming.updatedAt == .distantPast ? nil : incoming.updatedAt

            if let current = liveByID[incoming.id] {
                fileOrder.append(incoming.id)
                var candidate = incoming
                candidate.updatedAt = current.updatedAt
                if (try? encoder.encode(candidate)) == (try? encoder.encode(current)) {
                    plan.counts.unchanged += 1
                    continue
                }
                if mode == .merge, let stamp, stamp <= current.syncStamp {
                    plan.counts.skipped += 1
                    continue
                }
                candidate.updatedAt = Self.stamp(stamp, after: current.syncStamp, now: now)
                plan.changed.append(candidate)
                plan.counts.updated += 1
            } else if let tombstone = tombstoneByID[incoming.id] {
                if mode == .merge, let stamp, stamp <= tombstone.syncStamp {
                    plan.counts.skipped += 1
                    continue
                }
                var candidate = incoming
                candidate.updatedAt = Self.stamp(stamp, after: tombstone.syncStamp, now: now)
                plan.changed.append(candidate)
                fileOrder.append(incoming.id)
                added.append(incoming.id)
                plan.counts.added += 1
            } else {
                var candidate = incoming
                candidate.updatedAt = stamp ?? now
                plan.changed.append(candidate)
                fileOrder.append(incoming.id)
                added.append(incoming.id)
                plan.counts.added += 1
            }
        }

        let existingOrder = live.map(\.id)
        switch mode {
        case .merge:
            plan.order = existingOrder + added
        case .restore:
            for current in live where !named.contains(current.id) {
                let deletedAt = max(now, current.syncStamp.addingTimeInterval(0.001))
                plan.changed.append(current.tombstone(deletedAt: deletedAt))
                plan.removed.append(current)
                plan.counts.removed += 1
            }
            let listed = Set(fileOrder)
            plan.order = fileOrder + existingOrder.filter { named.contains($0) && !listed.contains($0) }
        }
        plan.orderChanged = plan.order != existingOrder
        return plan
    }

    private func planSettings(
        _ list: ADATAList<ADATASetting>?,
        clearing clearedIDs: [String],
        mode: ADATAImportMode,
        now: Date,
        into plan: inout Plan
    ) {
        var cleared: [SyncedSettingItem] = []
        for id in clearedIDs {
            guard let current = settings.item(id: id), current.value != .null else { continue }
            cleared.append(SyncedSettingItem(
                id: id, value: .null, updatedAt: Self.stamp(nil, after: current.updatedAt, now: now)
            ))
        }
        let clearedSet = Set(cleared.map(\.id))

        var counts = ADATAImportCounts()
        var items: [SyncedSettingItem] = []
        if let list {
            counts.invalid = list.rejectedCount
            var seen: Set<String> = []
            for entry in list.items {
                guard let value = SyncedSettings.canonicalValue(entry.value, for: entry.id),
                      let current = settings.item(id: entry.id),
                      seen.insert(entry.id).inserted else {
                    counts.invalid += 1
                    continue
                }
                if clearedSet.contains(entry.id) {
                    counts.skipped += 1
                    continue
                }
                if value == current.value {
                    counts.unchanged += 1
                    continue
                }
                if mode == .merge, let stamp = entry.updatedAt, stamp < current.updatedAt {
                    counts.skipped += 1
                    continue
                }
                items.append(SyncedSettingItem(
                    id: entry.id,
                    value: entry.value,
                    updatedAt: Self.stamp(entry.updatedAt, after: current.updatedAt, now: now)
                ))
                counts.updated += 1
            }
            plan.summary.counts[.settings] = counts
        }
        plan.settings = items + cleared
    }

    private static func isWithinLimits(_ module: Module) -> Bool {
        do throws(ModuleImportError) {
            try module.validateLimits()
            return true
        } catch {
            if case .empty = error { return true }
            return false
        }
    }

    private static func stamp(_ explicit: Date?, after previous: Date, now: Date) -> Date {
        if let explicit, explicit > previous { return explicit }
        return max(now, previous.addingTimeInterval(0.001))
    }
}
