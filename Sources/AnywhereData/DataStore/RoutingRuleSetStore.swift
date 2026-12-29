//
//  RoutingRuleSetStore.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation
import Observation
import SwiftUI
import AnywhereCore

package nonisolated struct RoutingRuleSet: Identifiable, Equatable {
    package let id: String   // built-in: name, custom: UUID string
    package let name: String
    package var assignedProxyId: String?  // nil = default, "PROXY" = default proxy, "DIRECT" = bypass, "REJECT" = block, UUID string = proxy
    package var isCustom: Bool = false
}

package nonisolated struct CustomRoutingRuleSet: Codable, Identifiable, Equatable, SoftDeletable {
    package static let maxRuleCount = 200000

    package let id: UUID
    package var name: String
    package var rules: [RoutingRule]
    package var subscriptionURL: URL?
    package var iconLight: Data?
    package var iconDark: Data?
    package var updatedAt: Date
    package var deletedAt: Date? = nil

    package init(name: String, rules: [RoutingRule] = [], subscriptionURL: URL? = nil, iconLight: Data? = nil, iconDark: Data? = nil) {
        self.id = UUID()
        self.name = name
        self.rules = rules
        self.subscriptionURL = subscriptionURL
        self.iconLight = iconLight
        self.iconDark = iconDark
        self.updatedAt = .now
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, rules, subscriptionURL, iconLight, iconDark, deletedAt, updatedAt
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decode(UUID.self, forKey: .id)
        self.name = try container.decode(String.self, forKey: .name)
        self.rules = try container.decodeSkippingInvalid([RoutingRule].self, forKey: .rules)
        self.subscriptionURL = try container.decodeIfPresent(URL.self, forKey: .subscriptionURL)
        self.iconLight = try container.decodeIfPresent(Data.self, forKey: .iconLight)
        self.iconDark = try container.decodeIfPresent(Data.self, forKey: .iconDark)
        self.deletedAt = try container.decodeIfPresent(Date.self, forKey: .deletedAt)
        self.updatedAt = try container.decodeIfPresent(Date.self, forKey: .updatedAt) ?? deletedAt ?? .distantPast
    }

    package func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(name, forKey: .name)
        try container.encode(rules, forKey: .rules)
        try container.encodeIfPresent(subscriptionURL, forKey: .subscriptionURL)
        try container.encodeIfPresent(iconLight, forKey: .iconLight)
        try container.encodeIfPresent(iconDark, forKey: .iconDark)
        try container.encode(updatedAt, forKey: .updatedAt)
        try container.encodeIfPresent(deletedAt, forKey: .deletedAt)
    }

    package static func validSubscriptionURL(from rawValue: String) -> URL? {
        let trimmed = rawValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(preservingEscapes: trimmed),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              url.path.lowercased().hasSuffix(".arrs") else { return nil }
        return url
    }
}

@MainActor
@Observable
package class RoutingRuleSetStore {
    package private(set) var ruleSets: [RoutingRuleSet] = []
    package var customRuleSets: [CustomRoutingRuleSet] { collection.items }

    package var bypassCountryCode: String {
        didSet {
            guard bypassCountryCode != oldValue else { return }
            AWCore.setBypassCountryCode(bypassCountryCode)
        }
    }

    package var adBlockRuleSet: RoutingRuleSet? {
        ruleSets.first(where: { $0.id == "ADBlock" })
    }
    package var builtInServiceRuleSets: [RoutingRuleSet] {
        ruleSets.filter { $0.id != "ADBlock" }
    }

    nonisolated private static let builtIn: [String] = {
        serviceCatalog.supportedServices + ["ADBlock"]
    }()

    nonisolated private static let serviceCatalog = ServiceCatalog.load()

    @ObservationIgnored private let collection: SyncedCollection<CustomRoutingRuleSet>

    package init(syncStore: SyncStore) {
        collection = SyncedCollection(.customRuleSets, in: syncStore)
        bypassCountryCode = AWCore.getBypassCountryCode()
        rebuildRuleSets()
    }
    
    package func reload() async {
        guard await collection.reload() else { return }
        rebuildRuleSets()
    }

    package func reloadSettings() {
        bypassCountryCode = AWCore.getBypassCountryCode()
        rebuildRuleSets()
    }

    private func rebuildRuleSets() {
        let assignmentsDict = AWCore.getRoutingRuleSetAssignments()

        var sets = Self.builtIn.map { name in
            RoutingRuleSet(id: name, name: name, assignedProxyId: assignmentsDict[name])
        }
        
        let insertionIndex = sets.firstIndex(where: { $0.id == "ADBlock" }) ?? sets.endIndex
        for (offset, custom) in customRuleSets.enumerated() {
            let id = custom.id.uuidString
            sets.insert(RoutingRuleSet(
                id: id,
                name: custom.name,
                assignedProxyId: assignmentsDict[id],
                isCustom: true
            ), at: insertionIndex + offset)
        }

        ruleSets = sets
    }

    // MARK: - Assignment

    package func updateAssignment(_ ruleSet: RoutingRuleSet, proxyId: String?) {
        guard let index = ruleSets.firstIndex(where: { $0.id == ruleSet.id }) else { return }
        guard ruleSets[index].assignedProxyId != proxyId else { return }
        ruleSets[index].assignedProxyId = proxyId
        storeAssignments([ruleSet.id: proxyId])
    }

    package func resetAssignments() {
        var cleared: [String: String?] = [:]
        for index in ruleSets.indices where ruleSets[index].id != "ADBlock" && ruleSets[index].assignedProxyId != nil {
            ruleSets[index].assignedProxyId = nil
            cleared[ruleSets[index].id] = .some(nil)
        }
        storeAssignments(cleared)
    }

    package func clearOrphanedAssignments(where isOrphan: (String) -> Bool) -> [String] {
        var affected: [String] = []
        var cleared: [String: String?] = [:]
        for (index, ruleSet) in ruleSets.enumerated() {
            guard let assignedId = ruleSet.assignedProxyId,
                  assignedId != "PROXY",
                  assignedId != "DIRECT",
                  assignedId != "REJECT",
                  isOrphan(assignedId) else { continue }
            ruleSets[index].assignedProxyId = nil
            cleared[ruleSet.id] = .some(nil)
            affected.append(ruleSet.name)
        }
        storeAssignments(cleared)
        return affected
    }

    // MARK: - Custom Rule Set CRUD

    package func addCustomRuleSet(name: String) -> CustomRoutingRuleSet {
        let ruleSet = CustomRoutingRuleSet(name: name)
        addCustomRuleSet(ruleSet)
        return ruleSet
    }
    
    package func addCustomRuleSet(_ ruleSet: CustomRoutingRuleSet, initialAssignment: String? = nil) {
        collection.insert(ruleSet)
        if let initialAssignment {
            storeAssignments([ruleSet.id.uuidString: initialAssignment])
        }
        rebuildRuleSets()
    }

    package func removeCustomRuleSet(_ id: UUID) {
        collection.remove(id)

        storeAssignments([id.uuidString: nil])
        rebuildRuleSets()
    }

    package func updateCustomRuleSet(_ id: UUID, name: String? = nil, rules: [RoutingRule]? = nil, icons: (light: Data?, dark: Data?)? = nil) {
        let updated = collection.update(id: id) { ruleSet in
            if let name { ruleSet.name = name }
            if let rules { ruleSet.rules = rules }
            if let icons {
                ruleSet.iconLight = icons.light
                ruleSet.iconDark = icons.dark
            }
            return true
        }
        guard updated != nil else { return }
        rebuildRuleSets()
    }
    
    package func reorderCustomRuleSets(_ ordered: [CustomRoutingRuleSet]) {
        guard Set(ordered.map(\.id)) == Set(customRuleSets.map(\.id)) else { return }
        let position = Dictionary(ordered.enumerated().map { ($1.id, $0) }, uniquingKeysWith: { first, _ in first })
        collection.reorder { ruleSets in
            ruleSets.sort { position[$0.id, default: .max] < position[$1.id, default: .max] }
        }
        rebuildRuleSets()
    }

    package func removeCustomRuleSets(atOffsets offsets: IndexSet) {
        let ids = offsets.map { customRuleSets[$0].id }
        for id in ids {
            removeCustomRuleSet(id)
        }
    }

    package func moveCustomRuleSets(fromOffsets source: IndexSet, toOffset destination: Int) {
        collection.reorder { $0.move(fromOffsets: source, toOffset: destination) }
        rebuildRuleSets()
    }
    
    package func customRuleSet(for id: UUID) -> CustomRoutingRuleSet? {
        customRuleSets.first { $0.id == id }
    }

    // MARK: - Rules
    
    package nonisolated static func loadRules(for name: String) -> [RoutingRule] {
        if name != "ADBlock" {
            return serviceCatalog.rules(for: name)
        }
        return RoutingRulesDatabase.shared.loadRules(for: name)
    }

    // MARK: - Persistence

    private func storeAssignments(_ changes: [String: String?]) {
        guard !changes.isEmpty else { return }
        var assignments = AWCore.getRoutingRuleSetAssignments()
        for (ruleSetId, target) in changes {
            assignments[ruleSetId] = target
        }
        AWCore.setRoutingRuleSetAssignments(assignments)
    }
}

nonisolated extension CustomRoutingRuleSet: SyncedItem {
    package func tombstone(deletedAt: Date) -> CustomRoutingRuleSet {
        var tombstone = self
        tombstone.deletedAt = deletedAt
        tombstone.rules = []
        tombstone.iconLight = nil
        tombstone.iconDark = nil
        return tombstone
    }
}
