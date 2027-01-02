//
//  SyncedSettings.swift
//  Anywhere
//
//  Created by NodePassProject on 12/24/26.
//

import Foundation
import Synchronization

package nonisolated enum SettingValue: Codable, Equatable, Sendable {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([SettingValue])
    case object([String: SettingValue])

    package init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let value = try? container.decode(Bool.self) {
            self = .bool(value)
        } else if let value = try? container.decode(Double.self) {
            self = .number(value)
        } else if let value = try? container.decode(String.self) {
            self = .string(value)
        } else if let value = try? container.decode([SettingValue].self) {
            self = .array(value)
        } else {
            self = .object(try container.decode([String: SettingValue].self))
        }
    }

    package func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null: try container.encodeNil()
        case .bool(let value): try container.encode(value)
        case .number(let value): try container.encode(value)
        case .string(let value): try container.encode(value)
        case .array(let value): try container.encode(value)
        case .object(let value): try container.encode(value)
        }
    }
}

package nonisolated struct SyncedSettingItem: Codable, Equatable, Identifiable, Sendable {
    package let id: String
    package var value: SettingValue
    package var updatedAt: Date

    package init(id: String, value: SettingValue, updatedAt: Date) {
        self.id = id
        self.value = value
        self.updatedAt = updatedAt
    }
}

package nonisolated final class SyncedSettings: Sendable {
    package enum Setting: String, CaseIterable, Sendable {
        case allowInsecure
        case blockUDP
        case blockWebRTC
        case bypassCountryCode
        case cellularProxyMode
        case echDNSDoHURL
        case echDNSMode
        case echDNSUDPServer
        case fallbackDNSMode
        case fallbackDNSServer
        case hostMappings
        case moduleRuleSetAssignments
        case preventDNSLeak
        case proxyDNSDoHURL
        case proxyDNSMode
        case proxyDNSUDPServer
        case quicPolicy
        case requestDNSDoHURL
        case requestDNSMode
        case requestDNSUDPServer
        case ruleSetAssignments
        case ssidProxyModes
        case syntheticAddressExcludedDomainSuffixes
        case trustedCertificateSHA256s

        enum Kind {
            case bool
            case string
            case strings
            case json
            case records
            case stringMap
        }

        var kind: Kind {
            switch self {
            case .allowInsecure, .blockUDP, .blockWebRTC, .preventDNSLeak:
                .bool
            case .bypassCountryCode, .cellularProxyMode, .quicPolicy,
                 .echDNSDoHURL, .echDNSMode, .echDNSUDPServer,
                 .fallbackDNSMode, .fallbackDNSServer,
                 .proxyDNSDoHURL, .proxyDNSMode, .proxyDNSUDPServer,
                 .requestDNSDoHURL, .requestDNSMode, .requestDNSUDPServer:
                .string
            case .syntheticAddressExcludedDomainSuffixes, .trustedCertificateSHA256s:
                .strings
            case .hostMappings:
                .json
            case .ssidProxyModes:
                .records
            case .moduleRuleSetAssignments, .ruleSetAssignments:
                .stringMap
            }
        }

        package var registeredDefault: SettingValue? {
            switch self {
            case .blockWebRTC: .bool(true)
            case .bypassCountryCode: .string("")
            case .echDNSDoHURL, .proxyDNSDoHURL, .requestDNSDoHURL: .string(DNSUpstream.defaultDoHURL)
            case .echDNSUDPServer, .proxyDNSUDPServer, .requestDNSUDPServer, .fallbackDNSServer: .string(DNSUpstream.defaultUDPServer)
            case .quicPolicy: .string(QUICPolicy.automatic.rawValue)
            case .syntheticAddressExcludedDomainSuffixes, .trustedCertificateSHA256s: .array([])
            default: nil
            }
        }

        var defaultValue: SettingValue {
            if let registeredDefault { return registeredDefault }
            return switch kind {
            case .bool: .bool(false)
            case .string, .json: .null
            case .strings, .records: .array([])
            case .stringMap: .object([:])
            }
        }

        package var change: AWCore.Change? {
            switch self {
            case .allowInsecure, .trustedCertificateSHA256s: .certificatePolicy
            case .bypassCountryCode, .moduleRuleSetAssignments, .ruleSetAssignments: nil
            default: .tunnelSettings
            }
        }
    }

    package static let untimed = Date(timeIntervalSinceReferenceDate: 0)

    private static let stampsKey = "syncedSettingStamps"
    private static let entrySeparator: Character = "/"

    private let store: any SettingsStore
    private let writing = Mutex(())
    private let changeObserver = Mutex<(@Sendable () -> Void)?>(nil)

    package init(store: any SettingsStore) {
        self.store = store
    }

    package static var registrationDefaults: [String: Any] {
        Setting.allCases.reduce(into: [:]) { defaults, setting in
            defaults[setting.rawValue] = setting.registeredDefault.flatMap { propertyList(for: $0, as: setting.kind) }
        }
    }

    package func setChangeObserver(_ observer: (@Sendable () -> Void)?) {
        changeObserver.withLock { $0 = observer }
    }

    // MARK: - Local changes

    package func set(_ propertyList: Any?, for setting: Setting) {
        let changed = writing.withLock { _ -> Bool in
            let previous = value(of: setting)
            let next = propertyList.flatMap { Self.value(for: $0, as: setting.kind) } ?? setting.defaultValue
            if next != previous {
                var stamps = stamps()
                stamps[setting.rawValue] = SyncStamp.after(stamps[setting.rawValue])
                store.set(stamps, forKey: Self.stampsKey)
            }
            store.set(propertyList, forKey: setting.rawValue)
            return next != previous
        }
        if changed { notifyObserver() }
    }

    package func set(_ map: [String: String], for setting: Setting) {
        let changed = writing.withLock { _ -> Bool in
            let previous = stringMap(setting)
            let changedEntries = Set(previous.keys).union(map.keys).filter { previous[$0] != map[$0] }
            if !changedEntries.isEmpty {
                var stamps = stamps()
                for entry in changedEntries {
                    let id = Self.id(setting, entry: entry)
                    stamps[id] = SyncStamp.after(stamps[id] ?? (previous[entry] == nil ? nil : Self.untimed))
                }
                store.set(stamps, forKey: Self.stampsKey)
            }
            store.set(map, forKey: setting.rawValue)
            return !changedEntries.isEmpty
        }
        if changed { notifyObserver() }
    }

    private func notifyObserver() {
        changeObserver.withLock { $0 }?()
    }

    // MARK: - Exchange

    package func items() -> [SyncedSettingItem] {
        let stamps = stamps()
        var items: [SyncedSettingItem] = []
        for setting in Setting.allCases {
            guard setting.kind == .stringMap else {
                let value = value(of: setting)
                if let stamp = stamps[setting.rawValue] {
                    items.append(SyncedSettingItem(id: setting.rawValue, value: value, updatedAt: stamp))
                } else if value != setting.defaultValue {
                    items.append(SyncedSettingItem(id: setting.rawValue, value: value, updatedAt: Self.untimed))
                }
                continue
            }
            let map = stringMap(setting)
            let prefix = Self.id(setting, entry: "")
            var ids = Set(map.keys.map { prefix + $0 })
            ids.formUnion(stamps.keys.filter { $0.hasPrefix(prefix) })
            for id in ids {
                let value = map[String(id.dropFirst(prefix.count))].map(SettingValue.string) ?? .null
                if let stamp = stamps[id] {
                    items.append(SyncedSettingItem(id: id, value: value, updatedAt: stamp))
                } else {
                    items.append(SyncedSettingItem(id: id, value: value, updatedAt: Self.untimed))
                }
            }
        }
        return items
    }

    @discardableResult
    package func apply(_ items: [SyncedSettingItem]) -> Set<Setting> {
        writing.withLock { _ in
            var stamps = stamps()
            var values: [Setting: Any?] = [:]
            var maps: [Setting: [String: String]] = [:]
            var changed: Set<Setting> = []
            for item in items {
                guard let (setting, entry) = Self.parse(item.id) else { continue }
                if let entry {
                    guard setting.kind == .stringMap else { continue }
                    var map = maps[setting] ?? stringMap(setting)
                    switch item.value {
                    case .string(let target): map[entry] = target
                    case .null: map[entry] = nil
                    default: continue
                    }
                    if map != (maps[setting] ?? stringMap(setting)) { changed.insert(setting) }
                    maps[setting] = map
                } else {
                    guard setting.kind != .stringMap else { continue }
                    let propertyList: Any?
                    if item.value == .null {
                        propertyList = nil
                    } else if let converted = Self.propertyList(for: item.value, as: setting.kind) {
                        propertyList = converted
                    } else {
                        continue
                    }
                    let next = item.value == .null ? setting.defaultValue : item.value
                    if next != value(of: setting) { changed.insert(setting) }
                    values[setting] = .some(propertyList)
                }
                stamps[item.id] = item.updatedAt
            }
            store.set(stamps, forKey: Self.stampsKey)
            for (setting, propertyList) in values {
                store.set(propertyList, forKey: setting.rawValue)
            }
            for (setting, map) in maps {
                store.set(map, forKey: setting.rawValue)
            }
            return changed
        }
    }

    // MARK: - Single items

    package func item(id: String) -> SyncedSettingItem? {
        guard let (setting, entry) = Self.parse(id) else { return nil }
        let stamp = stamps()[id] ?? Self.untimed
        if let entry {
            guard setting.kind == .stringMap else { return nil }
            let value = stringMap(setting)[entry].map(SettingValue.string) ?? .null
            return SyncedSettingItem(id: id, value: value, updatedAt: stamp)
        }
        guard setting.kind != .stringMap else { return nil }
        return SyncedSettingItem(id: id, value: value(of: setting), updatedAt: stamp)
    }

    package static func canonicalValue(_ value: SettingValue, for id: String) -> SettingValue? {
        guard let (setting, entry) = parse(id) else { return nil }
        if entry != nil {
            guard setting.kind == .stringMap else { return nil }
            switch value {
            case .string, .null: return value
            default: return nil
            }
        }
        guard setting.kind != .stringMap else { return nil }
        if value == .null { return setting.defaultValue }
        return propertyList(for: value, as: setting.kind) == nil ? nil : value
    }

    // MARK: - Reading

    private func stamps() -> [String: Date] {
        store.object(forKey: Self.stampsKey) as? [String: Date] ?? [:]
    }

    private func stringMap(_ setting: Setting) -> [String: String] {
        store.dictionary(forKey: setting.rawValue) as? [String: String] ?? [:]
    }

    private func value(of setting: Setting) -> SettingValue {
        guard let stored = store.object(forKey: setting.rawValue) else { return setting.defaultValue }
        return Self.value(for: stored, as: setting.kind) ?? setting.defaultValue
    }

    // MARK: - Conversion

    package static func id(_ setting: Setting, entry: String) -> String {
        "\(setting.rawValue)\(entrySeparator)\(entry)"
    }

    private static func parse(_ id: String) -> (Setting, entry: String?)? {
        guard let separator = id.firstIndex(of: entrySeparator) else {
            return Setting(rawValue: id).map { ($0, nil) }
        }
        let entry = String(id[id.index(after: separator)...])
        guard let setting = Setting(rawValue: String(id[..<separator])), !entry.isEmpty else { return nil }
        return (setting, entry)
    }

    private static func value(for propertyList: Any, as kind: Setting.Kind) -> SettingValue? {
        switch kind {
        case .bool:
            ((propertyList as? Bool) ?? (propertyList as? NSNumber)?.boolValue).map(SettingValue.bool)
        case .string:
            (propertyList as? String).map(SettingValue.string)
        case .strings:
            (propertyList as? [String]).map { .array($0.map(SettingValue.string)) }
        case .json:
            (propertyList as? Data).flatMap { try? JSONDecoder().decode(SettingValue.self, from: $0) }
        case .records:
            (propertyList as? [[String: String]]).map { .array($0.map { .object($0.mapValues(SettingValue.string)) }) }
        case .stringMap:
            (propertyList as? [String: String]).map { .object($0.mapValues(SettingValue.string)) }
        }
    }

    private static func propertyList(for value: SettingValue, as kind: Setting.Kind) -> Any? {
        switch (kind, value) {
        case (.bool, .bool(let value)):
            return value
        case (.string, .string(let value)):
            return value
        case (.strings, .array(let values)):
            let strings = values.compactMap { if case .string(let string) = $0 { string } else { nil } }
            return strings.count == values.count ? strings : nil
        case (.json, _):
            return try? JSONEncoder().encode(value)
        case (.records, .array(let values)):
            let records = values.compactMap { value -> [String: String]? in
                guard case .object(let fields) = value else { return nil }
                let strings = fields.compactMapValues { if case .string(let string) = $0 { string } else { nil } }
                return strings.count == fields.count ? strings : nil
            }
            return records.count == values.count ? records : nil
        default:
            return nil
        }
    }
}
