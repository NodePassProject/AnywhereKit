//
//  MITMRuleSetStore.swift
//  Anywhere
//
//  Created by NodePassProject on 5/3/26.
//

import Foundation
import Observation
import SwiftUI
import AnywhereCore

@MainActor
@Observable
package final class MITMRuleSetStore {
    package private(set) var isEnabled: Bool
    package var ruleSets: [MITMRuleSet] { collection.items }

    @ObservationIgnored private let collection: SyncedCollection<MITMRuleSet>

    package init(syncStore: SyncStore) {
        collection = SyncedCollection(.mitm, in: syncStore)
        isEnabled = AWCore.getMITMEnabled()
    }

    package func reload() async {
        await collection.reload()
    }

    // MARK: - Master toggle

    package func setEnabled(_ enabled: Bool) {
        guard self.isEnabled != enabled else { return }
        self.isEnabled = enabled
        AWCore.setMITMEnabled(enabled)
    }

    // MARK: - Rule set CRUD

    package func addRuleSet(_ ruleSet: MITMRuleSet) {
        collection.insert(ruleSet)
    }

    package func updateRuleSet(_ id: UUID, domainSuffixes: [String], rules: [MITMRule]) {
        collection.update(id: id) { ruleSet in
            guard ruleSet.domainSuffixes != domainSuffixes || ruleSet.rules != rules else { return false }
            ruleSet.domainSuffixes = domainSuffixes
            ruleSet.rules = rules
            return true
        }
    }

    package func setRuleSet(_ id: UUID, enabled: Bool) {
        collection.update(id: id) { ruleSet in
            guard ruleSet.enabled != enabled else { return false }
            ruleSet.enabled = enabled
            return true
        }
    }

    package func setParameterValue(_ id: UUID, name: String, value: String) {
        collection.update(id: id) { ruleSet in
            guard let definition = ruleSet.parameters.first(where: { $0.name == name }) else { return false }
            if definition.defaultValue == value {
                guard ruleSet.parameterValues[name] != nil else { return false }
                ruleSet.parameterValues.removeValue(forKey: name)
            } else {
                guard ruleSet.parameterValues[name] != value else { return false }
                ruleSet.parameterValues[name] = value
            }
            return true
        }
    }

    package func removeRuleSets(atOffsets offsets: IndexSet) {
        collection.remove(Set(offsets.map { ruleSets[$0].id }))
    }

    package func removeRuleSet(id: UUID) {
        collection.remove(id)
    }

    package func moveRuleSets(fromOffsets source: IndexSet, toOffset destination: Int) {
        collection.reorder { $0.move(fromOffsets: source, toOffset: destination) }
    }

    // MARK: - Per-set rule CRUD

    package func ruleSet(id: UUID) -> MITMRuleSet? {
        ruleSets.first(where: { $0.id == id })
    }

    package func addRule(_ rule: MITMRule, toRuleSet ruleSetID: UUID) {
        collection.update(id: ruleSetID) { ruleSet in
            guard ruleSet.rules.count < MITMRuleSet.maxRuleCount else { return false }
            ruleSet.rules.append(rule)
            return true
        }
    }

    package func updateRule(_ rule: MITMRule, inRuleSet ruleSetID: UUID) {
        collection.update(id: ruleSetID) { ruleSet in
            guard let ruleIndex = ruleSet.rules.firstIndex(where: { $0.id == rule.id }) else { return false }
            ruleSet.rules[ruleIndex] = rule
            return true
        }
    }

    package func removeRules(atOffsets offsets: IndexSet, inRuleSet ruleSetID: UUID) {
        collection.update(id: ruleSetID) { ruleSet in
            ruleSet.rules.remove(atOffsets: offsets)
            return true
        }
    }

    package func moveRules(
        fromOffsets source: IndexSet,
        toOffset destination: Int,
        inRuleSet ruleSetID: UUID
    ) {
        collection.update(id: ruleSetID) { ruleSet in
            ruleSet.rules.move(fromOffsets: source, toOffset: destination)
            return true
        }
    }

    // MARK: - Subscription

    @discardableResult
    package func applyRefreshedContent(
        domainSuffixes: [String],
        rules: [MITMRule],
        parameters: [MITMParameter],
        iconLight: Data?,
        iconDark: Data?,
        to id: UUID
    ) -> MITMRuleSet? {
        collection.update(id: id) { ruleSet in
            ruleSet.domainSuffixes = domainSuffixes
            ruleSet.rules = rules
            ruleSet.parameters = parameters
            ruleSet.iconLight = iconLight
            ruleSet.iconDark = iconDark
            ruleSet.parameterValues = Self.mergedParameterValues(
                definitions: parameters,
                previousValues: ruleSet.parameterValues
            )
            return true
        }
    }

    package static func mergedParameterValues(
        definitions: [MITMParameter],
        previousValues: [String: String]
    ) -> [String: String] {
        var merged: [String: String] = [:]
        for definition in definitions {
            guard let value = previousValues[definition.name],
                  definition.accepts(value) else { continue }
            merged[definition.name] = value
        }
        return merged
    }

}

nonisolated extension MITMRuleSet: SyncedItem {
    package func tombstone(deletedAt: Date) -> MITMRuleSet {
        var tombstone = self
        tombstone.deletedAt = deletedAt
        tombstone.domainSuffixes = []
        tombstone.rules = []
        tombstone.parameters = []
        tombstone.parameterValues = [:]
        tombstone.iconLight = nil
        tombstone.iconDark = nil
        return tombstone
    }
}

package nonisolated enum MITMRuleSetRefreshError: LocalizedError {
    case missingSubscriptionURL
    case invalidStatusCode(Int)
    case undecodableBody
    case tooManyRules
    case ruleSetRemoved

    package var errorDescription: String? {
        switch self {
        case .missingSubscriptionURL:
            return "This rule set has no subscription URL."
        case .invalidStatusCode(let code):
            return "HTTP \(code)"
        case .undecodableBody:
            return String(localized: "Unknown content.", bundle: .module)
        case .tooManyRules:
            return String(localized: "Rule set is too large.", bundle: .module)
        case .ruleSetRemoved:
            return String(localized: "Rule set was removed.", bundle: .module)
        }
    }
}
