//
//  MITMRule.swift
//  Anywhere
//
//  Created by NodePassProject on 5/3/26.
//

import Foundation

package nonisolated enum MITMPhase: String, Codable, CaseIterable, Identifiable {
    case httpRequest
    case httpResponse

    package var id: String { rawValue }
}

extension MITMPhase: CustomStringConvertible {
    package var description: String {
        switch self {
        case .httpRequest:
            String(localized: "Request", bundle: .module)
        case .httpResponse:
            String(localized: "Response", bundle: .module)
        }
    }
}

package nonisolated enum MITMJSONOperation: Equatable {
    case add(path: String, value: String)
    case replace(path: String, value: String)
    case delete(path: String)
    case replaceRecursive(key: String, value: String)
    case deleteRecursive(key: String)
    case removeWhereKeyExists(path: String, key: String)
    case removeWhereFieldIn(path: String, field: String, values: String)
}

extension MITMJSONOperation: CustomStringConvertible {
    package var action: String {
        switch self {
        case .add:                  return "add"
        case .replace:              return "replace"
        case .delete:               return "delete"
        case .replaceRecursive:     return "replace-recursive"
        case .deleteRecursive:      return "delete-recursive"
        case .removeWhereKeyExists: return "remove-where-key-exists"
        case .removeWhereFieldIn:   return "remove-where-field-in"
        }
    }

    package var description: String {
        switch self {
        case .add(let path, _),
             .replace(let path, _),
             .delete(let path),
             .removeWhereKeyExists(let path, _),
             .removeWhereFieldIn(let path, _, _):
            return "\(action) \(path)"
        case .replaceRecursive(let key, _),
             .deleteRecursive(let key):
            return "\(action) \(key)"
        }
    }
}

extension MITMJSONOperation: Codable {
    private enum Action: String, Codable {
        case add
        case replace
        case delete
        case replaceRecursive
        case deleteRecursive
        case removeWhereKeyExists
        case removeWhereFieldIn
    }

    private enum CodingKeys: String, CodingKey {
        case action
        case path
        case key
        case field
        case value
        case values
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        switch try container.decode(Action.self, forKey: .action) {
        case .add:
            self = .add(
                path: try container.decode(String.self, forKey: .path),
                value: try container.decode(String.self, forKey: .value)
            )
        case .replace:
            self = .replace(
                path: try container.decode(String.self, forKey: .path),
                value: try container.decode(String.self, forKey: .value)
            )
        case .delete:
            self = .delete(path: try container.decode(String.self, forKey: .path))
        case .replaceRecursive:
            self = .replaceRecursive(
                key: try container.decode(String.self, forKey: .key),
                value: try container.decode(String.self, forKey: .value)
            )
        case .deleteRecursive:
            self = .deleteRecursive(key: try container.decode(String.self, forKey: .key))
        case .removeWhereKeyExists:
            self = .removeWhereKeyExists(
                path: try container.decode(String.self, forKey: .path),
                key: try container.decode(String.self, forKey: .key)
            )
        case .removeWhereFieldIn:
            self = .removeWhereFieldIn(
                path: try container.decode(String.self, forKey: .path),
                field: try container.decode(String.self, forKey: .field),
                values: try container.decode(String.self, forKey: .values)
            )
        }
    }

    package func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .add(let path, let value):
            try container.encode(Action.add, forKey: .action)
            try container.encode(path, forKey: .path)
            try container.encode(value, forKey: .value)
        case .replace(let path, let value):
            try container.encode(Action.replace, forKey: .action)
            try container.encode(path, forKey: .path)
            try container.encode(value, forKey: .value)
        case .delete(let path):
            try container.encode(Action.delete, forKey: .action)
            try container.encode(path, forKey: .path)
        case .replaceRecursive(let key, let value):
            try container.encode(Action.replaceRecursive, forKey: .action)
            try container.encode(key, forKey: .key)
            try container.encode(value, forKey: .value)
        case .deleteRecursive(let key):
            try container.encode(Action.deleteRecursive, forKey: .action)
            try container.encode(key, forKey: .key)
        case .removeWhereKeyExists(let path, let key):
            try container.encode(Action.removeWhereKeyExists, forKey: .action)
            try container.encode(path, forKey: .path)
            try container.encode(key, forKey: .key)
        case .removeWhereFieldIn(let path, let field, let values):
            try container.encode(Action.removeWhereFieldIn, forKey: .action)
            try container.encode(path, forKey: .path)
            try container.encode(field, forKey: .field)
            try container.encode(values, forKey: .values)
        }
    }
}

package nonisolated enum MITMOperation: Equatable {
    case rewrite(MITMRewriteAction)
    case headerAdd(name: String, value: String)
    case headerDelete(name: String)
    case headerReplace(name: String, value: String)
    case script(scriptBase64: String)
    case streamScript(scriptBase64: String)
    case bodyReplace(search: String, replacement: String)
    case bodyJSON(MITMJSONOperation)
    case disconnect
}

extension MITMOperation: CustomStringConvertible {
    package var description: String {
        switch self {
        case .rewrite:
            String(localized: "Rewrite", bundle: .module)
        case .headerAdd:
            String(localized: "Header Add", bundle: .module)
        case .headerDelete:
            String(localized: "Header Delete", bundle: .module)
        case .headerReplace:
            String(localized: "Header Replace", bundle: .module)
        case .script:
            String(localized: "Script", bundle: .module)
        case .streamScript:
            String(localized: "Stream Script", bundle: .module)
        case .bodyReplace:
            String(localized: "Body Replace", bundle: .module)
        case .bodyJSON:
            String(localized: "Body JSON", bundle: .module)
        case .disconnect:
            String(localized: "Disconnect", bundle: .module)
        }
    }
}

extension MITMOperation: Codable {
    private enum Kind: String, Codable {
        case rewrite
        case headerAdd
        case headerDelete
        case headerReplace
        case script
        case streamScript
        case bodyReplace
        case bodyJSON
        case disconnect
    }

    private enum CodingKeys: String, CodingKey {
        case kind
        case name
        case value
        case replacement
        case search
        case script
        case json
        case rewrite
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try container.decode(Kind.self, forKey: .kind)
        switch kind {
        case .rewrite:
            self = .rewrite(try container.decode(MITMRewriteAction.self, forKey: .rewrite))
        case .headerAdd:
            self = .headerAdd(
                name: try container.decode(String.self, forKey: .name),
                value: try container.decode(String.self, forKey: .value)
            )
        case .headerDelete:
            self = .headerDelete(name: try container.decode(String.self, forKey: .name))
        case .headerReplace:
            self = .headerReplace(
                name: try container.decode(String.self, forKey: .name),
                value: try container.decode(String.self, forKey: .value)
            )
        case .script:
            self = .script(scriptBase64: try container.decode(String.self, forKey: .script))
        case .streamScript:
            self = .streamScript(scriptBase64: try container.decode(String.self, forKey: .script))
        case .bodyReplace:
            self = .bodyReplace(
                search: try container.decode(String.self, forKey: .search),
                replacement: try container.decode(String.self, forKey: .replacement)
            )
        case .bodyJSON:
            self = .bodyJSON(try container.decode(MITMJSONOperation.self, forKey: .json))
        case .disconnect:
            self = .disconnect
        }
    }

    package func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .rewrite(let action):
            try container.encode(Kind.rewrite, forKey: .kind)
            try container.encode(action, forKey: .rewrite)
        case .headerAdd(let name, let value):
            try container.encode(Kind.headerAdd, forKey: .kind)
            try container.encode(name, forKey: .name)
            try container.encode(value, forKey: .value)
        case .headerDelete(let name):
            try container.encode(Kind.headerDelete, forKey: .kind)
            try container.encode(name, forKey: .name)
        case .headerReplace(let name, let value):
            try container.encode(Kind.headerReplace, forKey: .kind)
            try container.encode(name, forKey: .name)
            try container.encode(value, forKey: .value)
        case .script(let scriptBase64):
            try container.encode(Kind.script, forKey: .kind)
            try container.encode(scriptBase64, forKey: .script)
        case .streamScript(let scriptBase64):
            try container.encode(Kind.streamScript, forKey: .kind)
            try container.encode(scriptBase64, forKey: .script)
        case .bodyReplace(let search, let replacement):
            try container.encode(Kind.bodyReplace, forKey: .kind)
            try container.encode(search, forKey: .search)
            try container.encode(replacement, forKey: .replacement)
        case .bodyJSON(let operation):
            try container.encode(Kind.bodyJSON, forKey: .kind)
            try container.encode(operation, forKey: .json)
        case .disconnect:
            try container.encode(Kind.disconnect, forKey: .kind)
        }
    }
}

package nonisolated struct MITMRule: Codable, Equatable, Identifiable {
    package var id = UUID()
    package var phase: MITMPhase
    package var urlPattern: String
    package var operation: MITMOperation

    package init(
        id: UUID = UUID(),
        phase: MITMPhase,
        urlPattern: String,
        operation: MITMOperation
    ) {
        self.id = id
        self.phase = phase
        self.urlPattern = urlPattern
        self.operation = operation
    }

    private enum CodingKeys: String, CodingKey {
        case phase
        case urlPattern
        case operation
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = UUID()
        self.phase = try container.decode(MITMPhase.self, forKey: .phase)
        self.urlPattern = try container.decode(String.self, forKey: .urlPattern)
        self.operation = try container.decode(MITMOperation.self, forKey: .operation)
    }

    package func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(phase, forKey: .phase)
        try container.encode(urlPattern, forKey: .urlPattern)
        try container.encode(operation, forKey: .operation)
    }
}

extension MITMRule {
    package var summaryTitle: String {
        "\(phase.description) \(operation.description)"
    }

    package var summarySubtitle: String {
        switch operation {
        case .rewrite(let action):
            switch action {
            case .transparent(let url), .redirect302(let url):
                return url
            case .text200:
                return String(localized: "200 Text", bundle: .module)
            case .gif200:
                return String(localized: "200 GIF", bundle: .module)
            case .data200:
                return String(localized: "200 Data", bundle: .module)
            case .json200:
                return String(localized: "200 JSON", bundle: .module)
            case .empty200:
                return String(localized: "200 Empty", bundle: .module)
            case .empty404:
                return String(localized: "404 Empty", bundle: .module)
            }
        case .headerAdd(let name, _):
            return name
        case .headerDelete(let name):
            return name
        case .headerReplace(let name, _):
            return name
        case .script(let scriptBase64),
             .streamScript(let scriptBase64):
            let bytes = Data(base64Encoded: scriptBase64)?.count ?? 0
            return String(localized: "\(bytes) byte(s)", bundle: .module)
        case .bodyReplace(let search, _):
            return search
        case .bodyJSON(let operation):
            return operation.description
        case .disconnect:
            return urlPattern
        }
    }
}

package nonisolated enum MITMRewriteAction: Equatable {
    case transparent(url: String)
    case redirect302(url: String)
    case text200(content: String)
    case gif200
    case data200(base64: String)
    case json200(content: String)
    case empty200
    case empty404
}

extension MITMRewriteAction: Codable {
    private enum Kind: String, Codable {
        case transparent
        case redirect302
        case text200
        case gif200
        case data200
        case json200
        case empty200
        case empty404
    }

    private enum CodingKeys: String, CodingKey {
        case kind
        case url
        case content
        case base64
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let rawKind = try container.decode(String.self, forKey: .kind)
        guard let kind = Kind(rawValue: rawKind) ?? LegacyKind(rawValue: rawKind)?.current else {
            throw DecodingError.dataCorruptedError(forKey: .kind, in: container, debugDescription: "Unknown rewrite kind \(rawKind)")
        }
        switch kind {
        case .transparent:
            self = .transparent(url: try container.decode(String.self, forKey: .url))
        case .redirect302:
            self = .redirect302(url: try container.decode(String.self, forKey: .url))
        case .text200:
            self = .text200(content: try container.decode(String.self, forKey: .content))
        case .gif200:
            self = .gif200
        case .data200:
            self = .data200(base64: try container.decode(String.self, forKey: .base64))
        case .json200:
            self = .json200(content: try container.decode(String.self, forKey: .content))
        case .empty200:
            self = .empty200
        case .empty404:
            self = .empty404
        }
    }

    package func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .transparent(let url):
            try container.encode(Kind.transparent, forKey: .kind)
            try container.encode(url, forKey: .url)
        case .redirect302(let url):
            try container.encode(Kind.redirect302, forKey: .kind)
            try container.encode(url, forKey: .url)
        case .text200(let content):
            try container.encode(Self.storedKind(.text200), forKey: .kind)
            try container.encode(content, forKey: .content)
        case .gif200:
            try container.encode(Self.storedKind(.gif200), forKey: .kind)
        case .data200(let base64):
            try container.encode(Self.storedKind(.data200), forKey: .kind)
            try container.encode(base64, forKey: .base64)
        case .json200(let content):
            try container.encode(Kind.json200, forKey: .kind)
            try container.encode(content, forKey: .content)
        case .empty200:
            try container.encode(Kind.empty200, forKey: .kind)
        case .empty404:
            try container.encode(Kind.empty404, forKey: .kind)
        }
    }
}

// MARK: - Legacy rewrite kinds

// Migration (2027-01): the three response kinds were stored as "reject200Text",
// "reject200Gif" and "reject200Data" until this change and are named "text200",
// "gif200" and "data200" from here on. Everything that still knows the old names
// is in this extension, so dropping them later is deleting it and its uses in the
// Codable conformance above.
//
// Step 1 (now): read both names, keep writing the old ones. A build that predates
// this change skips a rule whose kind it cannot decode, and a set is re-encoded
// whole on every edit and synced to the user's other devices, so writing the new
// names now would make these rules disappear there.
// Step 2 (once no supported build predates step 1): set writesLegacyKinds to false.
// Step 3 (once no stored data can hold the old names): delete this extension.
extension MITMRewriteAction {
    private static let writesLegacyKinds = true

    private enum LegacyKind: String {
        case reject200Text
        case reject200Gif
        case reject200Data

        var current: Kind {
            switch self {
            case .reject200Text: .text200
            case .reject200Gif: .gif200
            case .reject200Data: .data200
            }
        }

        init?(_ kind: Kind) {
            switch kind {
            case .text200: self = .reject200Text
            case .gif200: self = .reject200Gif
            case .data200: self = .reject200Data
            default: return nil
            }
        }
    }

    private static func storedKind(_ kind: Kind) -> String {
        guard writesLegacyKinds, let legacy = LegacyKind(kind) else { return kind.rawValue }
        return legacy.rawValue
    }
}

package nonisolated struct MITMParameter: Codable, Equatable, Identifiable {
    package enum InputType: Int, Codable { case input = 0, picker = 1 }
    package enum DataType: Int, Codable { case string = 0 }

    package var type: InputType
    package var dataType: DataType
    package var name: String
    package var defaultValue: String
    package var options: [String]
    package var label: String?
    package var description: String?

    package var id: String { name }

    package init(
        type: InputType,
        dataType: DataType = .string,
        name: String,
        defaultValue: String,
        options: [String] = [],
        label: String? = nil,
        description: String? = nil
    ) {
        self.type = type
        self.dataType = dataType
        self.name = name
        self.defaultValue = defaultValue
        self.options = options
        self.label = label
        self.description = description
    }

    package func accepts(_ value: String) -> Bool {
        switch type {
        case .picker: return options.contains(value)
        case .input:  return true
        }
    }

    package func effectiveValue(_ override: String?) -> String {
        guard let override, accepts(override) else { return defaultValue }
        return override
    }
}

package nonisolated struct MITMRuleSet: Codable, Equatable, Identifiable, SoftDeletable {
    package static let maxRuleCount = 10000
    package static let maxParameterCount = 256

    package var id = UUID()
    package var name: String
    package var enabled: Bool
    package var domainSuffixes: [String]
    package var rules: [MITMRule]
    package var parameters: [MITMParameter]
    package var parameterValues: [String: String]
    package var subscriptionURL: URL?
    package var iconLight: Data?
    package var iconDark: Data?
    package var updatedAt: Date
    package var deletedAt: Date? = nil

    package init(
        id: UUID = UUID(),
        name: String,
        enabled: Bool = true,
        domainSuffixes: [String] = [],
        rules: [MITMRule] = [],
        parameters: [MITMParameter] = [],
        parameterValues: [String: String] = [:],
        subscriptionURL: URL? = nil,
        iconLight: Data? = nil,
        iconDark: Data? = nil,
        updatedAt: Date = .now
    ) {
        self.id = id
        self.name = name
        self.enabled = enabled
        self.domainSuffixes = domainSuffixes
        self.rules = rules
        self.parameters = parameters
        self.parameterValues = parameterValues
        self.subscriptionURL = subscriptionURL
        self.iconLight = iconLight
        self.iconDark = iconDark
        self.updatedAt = updatedAt
    }

    package func resolvedParameters() -> [(name: String, value: String)] {
        parameters.map { ($0.name, $0.effectiveValue(parameterValues[$0.name])) }
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case name
        case enabled
        case domainSuffix       // legacy: single-suffix shape predating named sets
        case domainSuffixes
        case rules
        case parameters
        case parameterValues
        case subscriptionURL
        case iconLight
        case iconDark
        case updatedAt
        case deletedAt
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        let legacySuffix = try container.decodeIfPresent(String.self, forKey: .domainSuffix)
        if let suffixes = try container.decodeIfPresent([String].self, forKey: .domainSuffixes) {
            self.domainSuffixes = suffixes
        } else if let legacySuffix {
            self.domainSuffixes = [legacySuffix]
        } else {
            self.domainSuffixes = []
        }
        self.name = try container.decodeIfPresent(String.self, forKey: .name) ?? legacySuffix ?? ""
        self.enabled = try container.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        self.rules = try container.decodeSkippingInvalid([MITMRule].self, forKey: .rules)
        self.parameters = (try? container.decodeSkippingInvalid([MITMParameter].self, forKey: .parameters)) ?? []
        self.parameterValues = (try? container.decodeIfPresent([String: String].self, forKey: .parameterValues)) ?? [:]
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
        try container.encode(enabled, forKey: .enabled)
        try container.encode(domainSuffixes, forKey: .domainSuffixes)
        try container.encode(rules, forKey: .rules)
        if !parameters.isEmpty { try container.encode(parameters, forKey: .parameters) }
        if !parameterValues.isEmpty { try container.encode(parameterValues, forKey: .parameterValues) }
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
              url.path.lowercased().hasSuffix(".amrs") else { return nil }
        return url
    }
}

package nonisolated struct MITMSnapshot: Codable, Equatable {
    package var ruleSets: [MITMRuleSet]

    package var liveRuleSets: [MITMRuleSet] { ruleSets.filter { $0.deletedAt == nil } }

    package init(ruleSets: [MITMRuleSet]) {
        self.ruleSets = ruleSets
    }

    private enum CodingKeys: String, CodingKey {
        case ruleSets
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.ruleSets = try container.decodeSkippingInvalid([MITMRuleSet].self, forKey: .ruleSets)
    }

    package func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(ruleSets, forKey: .ruleSets)
    }

    @discardableResult
    package func exportBinaryToAppGroup() -> Bool {
        let data = MITMBinaryWriter.encode(enabled: AWCore.getMITMEnabled(), ruleSets: liveRuleSets)
        guard data != AWCore.getMITMData() else { return false }
        AWCore.setMITMData(data)
        return true
    }
}

// MARK: - Binary serialization

/// On-disk layout of the MITM payload the host writes and the Network Extension
/// reads, mirroring the routing payload (see `RoutingBinaryFormat`): a compact
/// binary the NE mmaps, so it never opens the SwiftData store to read rules.
///
/// All integers little-endian; strings are length-prefixed UTF-8 (`str16` =
/// UInt16 length + bytes, `str32` = UInt32 length + bytes). Layout:
/// ```
/// magic     "AMR1"        4 bytes
/// version   UInt8         format version (= 2)
/// enabled   UInt8         master MITM toggle (0/1)
/// setCount  UInt32        number of (live) rule sets
/// sets      setCount × Set
///
/// Set:
///   id          [16]      raw UUID bytes
///   name        str16
///   enabled     UInt8
///   suffixCount UInt16
///   suffixes    suffixCount × str16
///   ruleCount   UInt32
///   rules       ruleCount × Rule
///   paramCount  UInt16     (v2+) resolved parameters; absent in v1
///   params      paramCount × (name str16, value str16)
///
/// Rule:
///   phase      UInt8      0 httpRequest · 1 httpResponse
///   urlPattern str32
///   opKind     UInt8      operation discriminator (OperationKind)
///   …operation-specific fields…
/// ```
/// Only the *resolved* `name → value` map ships — the parameter definitions
/// (type/options/default) stay app-side. `subscriptionURL`/`deletedAt` are
/// intentionally omitted — they're sync-only and the data path never reads them.
/// The reader accepts v1 (no parameter section) so an old payload still decodes.
package nonisolated enum MITMBinaryFormat {
    package static let magic: [UInt8] = [0x41, 0x4D, 0x52, 0x31]  // "AMR1"
    package static let version: UInt8 = 2

    package enum Phase: UInt8 { case httpRequest = 0, httpResponse = 1 }

    package enum OperationKind: UInt8 {
        case rewrite = 0, headerAdd = 1, headerDelete = 2, headerReplace = 3
        case script = 4, streamScript = 5, bodyReplace = 6, bodyJSON = 7
        case disconnect = 8
    }

    package enum RewriteKind: UInt8 {
        case transparent = 0, redirect302 = 1, text200 = 2, gif200 = 3, data200 = 4
        case json200 = 5, empty200 = 6, empty404 = 7
    }

    package enum JSONAction: UInt8 {
        case add = 0, replace = 1, delete = 2, replaceRecursive = 3
        case deleteRecursive = 4, removeWhereKeyExists = 5, removeWhereFieldIn = 6
    }

    package static func phaseByte(_ phase: MITMPhase) -> UInt8 {
        switch phase {
        case .httpRequest: return Phase.httpRequest.rawValue
        case .httpResponse: return Phase.httpResponse.rawValue
        }
    }
}

package nonisolated struct MITMBinaryWriter {
    private var bytes: [UInt8] = []

    package static func encode(enabled: Bool, ruleSets: [MITMRuleSet]) -> Data {
        var writer = MITMBinaryWriter()
        writer.append(MITMBinaryFormat.magic)
        writer.bytes.append(MITMBinaryFormat.version)
        writer.bytes.append(enabled ? 1 : 0)
        writer.appendUInt32(UInt32(ruleSets.count))
        for set in ruleSets { writer.encodeSet(set) }
        return Data(writer.bytes)
    }

    private mutating func encodeSet(_ set: MITMRuleSet) {
        append(withUnsafeBytes(of: set.id.uuid) { Array($0) })
        appendString16(set.name)
        bytes.append(set.enabled ? 1 : 0)
        let suffixes = set.domainSuffixes.prefix(Int(UInt16.max))
        appendUInt16(UInt16(suffixes.count))
        for suffix in suffixes { appendString16(suffix) }
        appendUInt32(UInt32(set.rules.count))
        for rule in set.rules { encodeRule(rule) }
        // v2: resolved parameters (name → effective value).
        let parameters = set.resolvedParameters().prefix(Int(UInt16.max))
        appendUInt16(UInt16(parameters.count))
        for parameter in parameters {
            appendString16(parameter.name)
            appendString16(parameter.value)
        }
    }

    private mutating func encodeRule(_ rule: MITMRule) {
        bytes.append(MITMBinaryFormat.phaseByte(rule.phase))
        appendString32(rule.urlPattern)
        encodeOperation(rule.operation)
    }

    private mutating func encodeOperation(_ operation: MITMOperation) {
        switch operation {
        case .rewrite(let action):
            bytes.append(MITMBinaryFormat.OperationKind.rewrite.rawValue)
            encodeRewrite(action)
        case .headerAdd(let name, let value):
            bytes.append(MITMBinaryFormat.OperationKind.headerAdd.rawValue)
            appendString16(name)
            appendString32(value)
        case .headerDelete(let name):
            bytes.append(MITMBinaryFormat.OperationKind.headerDelete.rawValue)
            appendString16(name)
        case .headerReplace(let name, let value):
            bytes.append(MITMBinaryFormat.OperationKind.headerReplace.rawValue)
            appendString16(name)
            appendString32(value)
        case .script(let scriptBase64):
            bytes.append(MITMBinaryFormat.OperationKind.script.rawValue)
            appendString32(scriptBase64)
        case .streamScript(let scriptBase64):
            bytes.append(MITMBinaryFormat.OperationKind.streamScript.rawValue)
            appendString32(scriptBase64)
        case .bodyReplace(let search, let replacement):
            bytes.append(MITMBinaryFormat.OperationKind.bodyReplace.rawValue)
            appendString32(search)
            appendString32(replacement)
        case .bodyJSON(let json):
            bytes.append(MITMBinaryFormat.OperationKind.bodyJSON.rawValue)
            encodeJSON(json)
        case .disconnect:
            bytes.append(MITMBinaryFormat.OperationKind.disconnect.rawValue)
        }
    }

    private mutating func encodeRewrite(_ action: MITMRewriteAction) {
        switch action {
        case .transparent(let url):
            bytes.append(MITMBinaryFormat.RewriteKind.transparent.rawValue)
            appendString32(url)
        case .redirect302(let url):
            bytes.append(MITMBinaryFormat.RewriteKind.redirect302.rawValue)
            appendString32(url)
        case .text200(let content):
            bytes.append(MITMBinaryFormat.RewriteKind.text200.rawValue)
            appendString32(content)
        case .gif200:
            bytes.append(MITMBinaryFormat.RewriteKind.gif200.rawValue)
        case .data200(let base64):
            bytes.append(MITMBinaryFormat.RewriteKind.data200.rawValue)
            appendString32(base64)
        case .json200(let content):
            bytes.append(MITMBinaryFormat.RewriteKind.json200.rawValue)
            appendString32(content)
        case .empty200:
            bytes.append(MITMBinaryFormat.RewriteKind.empty200.rawValue)
        case .empty404:
            bytes.append(MITMBinaryFormat.RewriteKind.empty404.rawValue)
        }
    }

    private mutating func encodeJSON(_ operation: MITMJSONOperation) {
        switch operation {
        case .add(let path, let value):
            bytes.append(MITMBinaryFormat.JSONAction.add.rawValue)
            appendString32(path)
            appendString32(value)
        case .replace(let path, let value):
            bytes.append(MITMBinaryFormat.JSONAction.replace.rawValue)
            appendString32(path)
            appendString32(value)
        case .delete(let path):
            bytes.append(MITMBinaryFormat.JSONAction.delete.rawValue)
            appendString32(path)
        case .replaceRecursive(let key, let value):
            bytes.append(MITMBinaryFormat.JSONAction.replaceRecursive.rawValue)
            appendString32(key)
            appendString32(value)
        case .deleteRecursive(let key):
            bytes.append(MITMBinaryFormat.JSONAction.deleteRecursive.rawValue)
            appendString32(key)
        case .removeWhereKeyExists(let path, let key):
            bytes.append(MITMBinaryFormat.JSONAction.removeWhereKeyExists.rawValue)
            appendString32(path)
            appendString32(key)
        case .removeWhereFieldIn(let path, let field, let values):
            bytes.append(MITMBinaryFormat.JSONAction.removeWhereFieldIn.rawValue)
            appendString32(path)
            appendString32(field)
            appendString32(values)
        }
    }

    // MARK: Primitives

    private mutating func appendUInt16(_ value: UInt16) {
        bytes.append(UInt8(truncatingIfNeeded: value))
        bytes.append(UInt8(truncatingIfNeeded: value >> 8))
    }

    private mutating func appendUInt32(_ value: UInt32) {
        bytes.append(UInt8(truncatingIfNeeded: value))
        bytes.append(UInt8(truncatingIfNeeded: value >> 8))
        bytes.append(UInt8(truncatingIfNeeded: value >> 16))
        bytes.append(UInt8(truncatingIfNeeded: value >> 24))
    }

    private mutating func append(_ slice: [UInt8]) { bytes.append(contentsOf: slice) }

    private mutating func appendString16(_ string: String) {
        var utf8 = Array(string.utf8)
        if utf8.count > Int(UInt16.max) { utf8 = Array(utf8.prefix(Int(UInt16.max))) }
        appendUInt16(UInt16(utf8.count))
        bytes.append(contentsOf: utf8)
    }

    private mutating func appendString32(_ string: String) {
        let utf8 = Array(string.utf8)
        appendUInt32(UInt32(utf8.count))
        bytes.append(contentsOf: utf8)
    }
}
