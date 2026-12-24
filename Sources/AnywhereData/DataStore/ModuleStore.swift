//
//  ModuleStore.swift
//  Anywhere
//
//  Created by NodePassProject on 10/9/26.
//

import Foundation
import Observation
import SwiftUI
import AnywhereCore

@MainActor
@Observable
package final class ModuleStore {
    package var modules: [Module] { collection.items }

    package private(set) var routingRuleSetAssignments: [String: String]

    @ObservationIgnored private let collection: SyncedCollection<Module>

    package init(syncStore: SyncStore) {
        collection = SyncedCollection(.modules, in: syncStore)
        routingRuleSetAssignments = [:]
        reloadAssignments()
    }

    package func reload() async {
        guard await collection.reload() else { return }
        reloadAssignments()
    }

    // MARK: - Lookup

    package func module(id: UUID) -> Module? {
        modules.first { $0.id == id }
    }

    package func routingRuleSet(_ ruleSetId: UUID, in moduleId: UUID) -> ModuleRoutingRuleSet? {
        module(id: moduleId)?.routingRuleSet(id: ruleSetId)
    }

    package func mitmRuleSet(_ ruleSetId: UUID, in moduleId: UUID) -> ModuleMITMRuleSet? {
        module(id: moduleId)?.mitmRuleSet(id: ruleSetId)
    }

    // MARK: - Module CRUD

    package func add(_ module: Module, routingSeeds: [UUID: String] = [:]) {
        collection.insert(module)

        var seeded: [String: String?] = [:]
        for (ruleSetId, assignment) in routingSeeds where module.routingRuleSet(id: ruleSetId) != nil {
            seeded[ruleSetId.uuidString] = assignment
        }
        storeAssignments(seeded)
    }

    package func remove(id: UUID) {
        guard let module = modules.first(where: { $0.id == id }) else { return }
        collection.remove(id)
        storeAssignments(Self.cleared(module.routingRuleSets.map(\.id)))
    }

    package func remove(atOffsets offsets: IndexSet) {
        let ids = offsets.map { modules[$0].id }
        for id in ids {
            remove(id: id)
        }
    }

    package func move(fromOffsets source: IndexSet, toOffset destination: Int) {
        collection.reorder { $0.move(fromOffsets: source, toOffset: destination) }
    }

    package func rename(id: UUID, name: String) {
        mutate(id: id) { module in
            guard module.name != name else { return false }
            module.name = name
            return true
        }
    }

    package func setEnabled(id: UUID, enabled: Bool) {
        mutate(id: id) { module in
            guard module.enabled != enabled else { return false }
            module.enabled = enabled
            return true
        }
    }
    
    @discardableResult
    private func mutate(id: UUID, _ apply: (inout Module) -> Bool) -> Module? {
        collection.update(id: id, apply)
    }

    // MARK: - Routing rule sets

    package func addRoutingRuleSet(_ ruleSet: ModuleRoutingRuleSet, to moduleId: UUID) {
        mutate(id: moduleId) { module in
            guard module.ruleSetCount < Module.maxRuleSetCount else { return false }
            module.routingRuleSets.append(ruleSet)
            return true
        }
    }

    package func updateRoutingRuleSet(_ ruleSetId: UUID, in moduleId: UUID, name: String? = nil, rules: [RoutingRule]? = nil) {
        mutate(id: moduleId) { module in
            guard let index = module.routingRuleSets.firstIndex(where: { $0.id == ruleSetId }) else { return false }
            var changed = false
            if let name, module.routingRuleSets[index].name != name {
                module.routingRuleSets[index].name = name
                changed = true
            }
            if let rules, module.routingRuleSets[index].rules != rules {
                module.routingRuleSets[index].rules = rules
                changed = true
            }
            return changed
        }
    }

    package func removeRoutingRuleSets(atOffsets offsets: IndexSet, in moduleId: UUID) {
        guard !offsets.isEmpty, let module = module(id: moduleId) else { return }
        let removed = offsets.map { module.routingRuleSets[$0].id }
        mutate(id: moduleId) { module in
            module.routingRuleSets.remove(atOffsets: offsets)
            return true
        }
        storeAssignments(Self.cleared(removed))
    }

    package func moveRoutingRuleSets(fromOffsets source: IndexSet, toOffset destination: Int, in moduleId: UUID) {
        mutate(id: moduleId) { module in
            module.routingRuleSets.move(fromOffsets: source, toOffset: destination)
            return true
        }
    }

    // MARK: - MITM rule sets

    package func addMITMRuleSet(_ ruleSet: ModuleMITMRuleSet, to moduleId: UUID) {
        mutate(id: moduleId) { module in
            guard module.ruleSetCount < Module.maxRuleSetCount else { return false }
            module.mitmRuleSets.append(ruleSet)
            return true
        }
    }

    package func updateMITMRuleSet(_ ruleSetId: UUID, in moduleId: UUID, domainSuffixes: [String], rules: [MITMRule]) {
        mutate(id: moduleId) { module in
            guard let index = module.mitmRuleSets.firstIndex(where: { $0.id == ruleSetId }) else { return false }
            guard module.mitmRuleSets[index].domainSuffixes != domainSuffixes
                    || module.mitmRuleSets[index].rules != rules else { return false }
            module.mitmRuleSets[index].domainSuffixes = domainSuffixes
            module.mitmRuleSets[index].rules = rules
            return true
        }
    }

    package func setMITMRuleSet(_ ruleSetId: UUID, in moduleId: UUID, enabled: Bool) {
        mutate(id: moduleId) { module in
            guard let index = module.mitmRuleSets.firstIndex(where: { $0.id == ruleSetId }),
                  module.mitmRuleSets[index].enabled != enabled else { return false }
            module.mitmRuleSets[index].enabled = enabled
            return true
        }
    }
    
    package func setMITMParameterValue(in moduleId: UUID, name: String, value: String) {
        mutate(id: moduleId) { module in
            var changed = false
            for index in module.mitmRuleSets.indices {
                guard let definition = module.mitmRuleSets[index].parameters.first(where: { $0.name == name })
                else { continue }
                if definition.defaultValue == value {
                    guard module.mitmRuleSets[index].parameterValues[name] != nil else { continue }
                    module.mitmRuleSets[index].parameterValues.removeValue(forKey: name)
                } else {
                    guard module.mitmRuleSets[index].parameterValues[name] != value else { continue }
                    module.mitmRuleSets[index].parameterValues[name] = value
                }
                changed = true
            }
            return changed
        }
    }

    package func removeMITMRuleSets(atOffsets offsets: IndexSet, in moduleId: UUID) {
        guard !offsets.isEmpty else { return }
        mutate(id: moduleId) { module in
            module.mitmRuleSets.remove(atOffsets: offsets)
            return true
        }
    }

    package func moveMITMRuleSets(fromOffsets source: IndexSet, toOffset destination: Int, in moduleId: UUID) {
        mutate(id: moduleId) { module in
            module.mitmRuleSets.move(fromOffsets: source, toOffset: destination)
            return true
        }
    }

    // MARK: - Routing assignments

    package func routingAssignment(for ruleSetId: UUID) -> String? {
        routingRuleSetAssignments[ruleSetId.uuidString]
    }

    package func setAssignment(_ proxyId: String?, for ruleSetId: UUID) {
        storeAssignments([ruleSetId.uuidString: proxyId])
    }

    package func clearOrphanedAssignments(where isOrphan: (String) -> Bool) -> [String] {
        var cleared: [String: String?] = [:]
        var affected: [String] = []
        for module in modules {
            for ruleSet in module.routingRuleSets {
                let key = ruleSet.id.uuidString
                guard let assigned = routingRuleSetAssignments[key],
                      assigned != "PROXY",
                      assigned != "DIRECT",
                      assigned != "REJECT",
                      isOrphan(assigned) else { continue }
                cleared[key] = .some(nil)
                affected.append(module.qualifiedName(for: ruleSet.name))
            }
        }
        storeAssignments(cleared)
        return affected
    }

    package func reloadAssignments() {
        let live = Set(modules.flatMap { module in module.routingRuleSets.map { $0.id.uuidString } })
        let next = AWCore.getModuleRoutingRuleSetAssignments().filter { live.contains($0.key) }
        guard next != routingRuleSetAssignments else { return }
        routingRuleSetAssignments = next
    }

    private func storeAssignments(_ changes: [String: String?]) {
        if !changes.isEmpty {
            var assignments = AWCore.getModuleRoutingRuleSetAssignments()
            for (ruleSetId, target) in changes {
                assignments[ruleSetId] = target
            }
            AWCore.setModuleRoutingRuleSetAssignments(assignments)
        }
        reloadAssignments()
    }

    private static func cleared(_ ruleSetIds: [UUID]) -> [String: String?] {
        Dictionary(ruleSetIds.map { ($0.uuidString, String?.none) }, uniquingKeysWith: { first, _ in first })
    }

    // MARK: - Subscription
    
    @discardableResult
    package func applyRefreshedContent(_ content: ModuleContent, to id: UUID) -> Module? {
        guard let index = modules.firstIndex(where: { $0.id == id }) else { return nil }
        let previous = modules[index]

        let routingIDs = StableIdentity.assign(
            to: content.routingRuleSets.map { StableIdentity.Incoming(name: $0.name) },
            existing: previous.routingRuleSets.map { ($0.name, $0.id) },
            namespace: UUID(namespace: id, name: "routing")
        )
        let previousRoutingIDs = Set(previous.routingRuleSets.map(\.id))
        var seeds: [UUID: String] = [:]
        let routingRuleSets = zip(content.routingRuleSets, routingIDs).map { incoming, ruleSetId -> ModuleRoutingRuleSet in
            var merged = incoming
            merged.id = ruleSetId
            if !previousRoutingIDs.contains(ruleSetId), let seed = content.routingSeeds[incoming.id] {
                seeds[ruleSetId] = seed
            }
            return merged
        }

        let mitmIDs = StableIdentity.assign(
            to: content.mitmRuleSets.map { StableIdentity.Incoming(name: $0.name) },
            existing: previous.mitmRuleSets.map { ($0.name, $0.id) },
            namespace: UUID(namespace: id, name: "mitm")
        )
        let previousMITM = Dictionary(previous.mitmRuleSets.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let mitmRuleSets = zip(content.mitmRuleSets, mitmIDs).map { incoming, ruleSetId -> ModuleMITMRuleSet in
            var merged = incoming
            merged.id = ruleSetId
            if let old = previousMITM[ruleSetId] {
                merged.enabled = old.enabled
                merged.parameterValues = MITMRuleSetStore.mergedParameterValues(
                    definitions: incoming.parameters,
                    previousValues: old.parameterValues
                )
            }
            return merged
        }

        var module = previous
        module.description = content.description
        module.iconLight = content.iconLight
        module.iconDark = content.iconDark
        module.routingRuleSets = routingRuleSets
        module.mitmRuleSets = mitmRuleSets
        guard module != previous else { return previous }
        let updated = collection.update(module)

        var seeded: [String: String?] = [:]
        for (ruleSetId, assignment) in seeds {
            seeded[ruleSetId.uuidString] = assignment
        }
        storeAssignments(seeded)
        return updated
    }

    // MARK: - Export
    
    package var exportedMITMRuleSets: [MITMRuleSet] {
        modules.filter(\.enabled).flatMap { module in
            module.mitmRuleSets.map { ruleSet in
                ruleSet.asMITMRuleSet(name: module.qualifiedName(for: ruleSet.name))
            }
        }
    }
}

nonisolated extension Module: SyncedItem {
    package func tombstone(deletedAt: Date) -> Module {
        var tombstone = Module(id: id, name: name, updatedAt: updatedAt)
        tombstone.deletedAt = deletedAt
        return tombstone
    }
}
