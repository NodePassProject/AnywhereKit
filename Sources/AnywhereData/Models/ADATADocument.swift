//
//  ADATADocument.swift
//  Anywhere
//
//  Created by NodePassProject on 1/1/27.
//

import Foundation
import AnywhereCore

package nonisolated enum ADATAError: LocalizedError, Equatable {
    case unreadable(detail: String)
    case unsupportedVersion(Int)

    package var errorDescription: String? {
        switch self {
        case .unreadable(let detail):
            String(localized: "Invalid Anywhere Data File: \(detail)", bundle: .module)
        case .unsupportedVersion:
            String(localized: "This file was made by a newer version of Anywhere. Update Anywhere to import it.", bundle: .module)
        }
    }
}

package nonisolated struct ADATASetting: Codable, Equatable, Sendable {
    package var id: String
    package var value: SettingValue
    package var updatedAt: Date?

    package init(id: String, value: SettingValue, updatedAt: Date? = nil) {
        self.id = id
        self.value = value
        self.updatedAt = updatedAt
    }
}

package nonisolated struct ADATAList<Element: Codable & Sendable>: Codable, Sendable {
    package var items: [Element]
    package var rejectedCount: Int
    package var rejectedIDs: [String]

    package init(_ items: [Element]) {
        self.items = items
        rejectedCount = 0
        rejectedIDs = []
    }

    private struct Probe: Decodable {
        let id: String?
    }

    private enum Entry: Decodable {
        case accepted(Element)
        case rejected(id: String?)

        init(from decoder: Decoder) throws {
            if let element = try? Element(from: decoder) {
                self = .accepted(element)
            } else {
                self = .rejected(id: (try? Probe(from: decoder))?.id)
            }
        }
    }

    package init(from decoder: Decoder) throws {
        let entries = try decoder.singleValueContainer().decode([Entry].self)
        var items: [Element] = []
        var rejectedIDs: [String] = []
        for entry in entries {
            switch entry {
            case .accepted(let element): items.append(element)
            case .rejected(let id): id.map { rejectedIDs.append($0) }
            }
        }
        self.items = items
        self.rejectedCount = entries.count - items.count
        self.rejectedIDs = rejectedIDs
    }

    package func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(items)
    }
}

package nonisolated struct ADATADocument: Codable, Sendable {
    package static let version = 1
    package static let fileExtension = "adata"

    package var exportedAt: Date?
    package var proxies: ADATAList<Proxy>?
    package var chains: ADATAList<Chain>?
    package var groups: ADATAList<Group>?
    package var subscriptions: ADATAList<Subscription>?
    package var routingRuleSets: ADATAList<CustomRoutingRuleSet>?
    package var mitmRuleSets: ADATAList<MITMRuleSet>?
    package var modules: ADATAList<Module>?
    package var settings: ADATAList<ADATASetting>?

    package init() {}

    private enum CodingKeys: String, CodingKey {
        case adata, exportedAt
        case proxies, chains, groups, subscriptions, routingRuleSets, mitmRuleSets, modules, settings
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        guard let version = try? container.decode(Int.self, forKey: .adata) else {
            throw ADATAError.unreadable(detail: "missing 'adata' version")
        }
        guard version >= 1 else {
            throw ADATAError.unreadable(detail: "version \(version) is not valid")
        }
        guard version <= Self.version else {
            throw ADATAError.unsupportedVersion(version)
        }
        exportedAt = try? container.decodeIfPresent(Date.self, forKey: .exportedAt)
        proxies = try container.decodeIfPresent(ADATAList<Proxy>.self, forKey: .proxies)
        chains = try container.decodeIfPresent(ADATAList<Chain>.self, forKey: .chains)
        groups = try container.decodeIfPresent(ADATAList<Group>.self, forKey: .groups)
        subscriptions = try container.decodeIfPresent(ADATAList<Subscription>.self, forKey: .subscriptions)
        routingRuleSets = try container.decodeIfPresent(ADATAList<CustomRoutingRuleSet>.self, forKey: .routingRuleSets)
        mitmRuleSets = try container.decodeIfPresent(ADATAList<MITMRuleSet>.self, forKey: .mitmRuleSets)
        modules = try container.decodeIfPresent(ADATAList<Module>.self, forKey: .modules)
        settings = try container.decodeIfPresent(ADATAList<ADATASetting>.self, forKey: .settings)
    }

    package func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(Self.version, forKey: .adata)
        try container.encodeIfPresent(exportedAt, forKey: .exportedAt)
        try container.encodeIfPresent(proxies, forKey: .proxies)
        try container.encodeIfPresent(chains, forKey: .chains)
        try container.encodeIfPresent(groups, forKey: .groups)
        try container.encodeIfPresent(subscriptions, forKey: .subscriptions)
        try container.encodeIfPresent(routingRuleSets, forKey: .routingRuleSets)
        try container.encodeIfPresent(mitmRuleSets, forKey: .mitmRuleSets)
        try container.encodeIfPresent(modules, forKey: .modules)
        try container.encodeIfPresent(settings, forKey: .settings)
    }

    // MARK: - File

    package static func decode(_ data: Data) throws(ADATAError) -> ADATADocument {
        let decoder = JSONDecoder()
        decoder.allowsJSON5 = true
        do {
            return try decoder.decode(ADATADocument.self, from: data)
        } catch let error as ADATAError {
            throw error
        } catch {
            throw .unreadable(detail: describe(error))
        }
    }

    package func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }

    private static func describe(_ error: any Error) -> String {
        guard let error = error as? DecodingError else { return error.localizedDescription }
        let context: DecodingError.Context
        switch error {
        case .dataCorrupted(let found), .keyNotFound(_, let found),
             .typeMismatch(_, let found), .valueNotFound(_, let found):
            context = found
        @unknown default:
            return error.localizedDescription
        }
        if let underlying = context.underlyingError as NSError?,
           let detail = underlying.userInfo[NSDebugDescriptionErrorKey] as? String {
            return detail
        }
        let path = context.codingPath.map(\.stringValue).joined(separator: ".")
        return path.isEmpty ? context.debugDescription : "\(path): \(context.debugDescription)"
    }
}
