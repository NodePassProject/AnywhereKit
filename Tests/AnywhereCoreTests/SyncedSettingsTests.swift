//
//  SyncedSettingsTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Testing
import TestSupport
import AnywhereCore

@Suite(.tags(.important))
struct SyncedSettingsTests {
    private final class Device {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("SyncedSettings-\(UUID().uuidString).plist")
        private(set) lazy var store = PropertyListStore(url: url)
        private(set) lazy var settings = SyncedSettings(store: store)

        var values: [String: SettingValue] {
            Dictionary(uniqueKeysWithValues: settings.items().map { ($0.id, $0.value) })
        }

        func reopened() -> SyncedSettings {
            SyncedSettings(store: PropertyListStore(url: url))
        }

        deinit {
            try? FileManager.default.removeItem(at: url)
        }
    }

    @Test
    func everyKindOfValueReachesAnotherDevice() throws {
        let sender = Device(), receiver = Device()
        sender.settings.set(true, for: .allowInsecure)
        sender.settings.set("blocked", for: .quicPolicy)
        sender.settings.set(["aa", "bb"], for: .trustedCertificateSHA256s)
        sender.settings.set(try JSONEncoder().encode([["host": "nas.example", "address": "192.0.2.4"]]), for: .hostMappings)
        sender.settings.set([["ssid": "Home", "proxyMode": "direct"]], for: .ssidProxyModes)
        sender.settings.set(["rule-set": "DIRECT"], for: .ruleSetAssignments)

        let changed = receiver.settings.apply(sender.settings.items())

        #expect(changed == [.allowInsecure, .quicPolicy, .trustedCertificateSHA256s, .hostMappings, .ssidProxyModes, .ruleSetAssignments])
        #expect(receiver.values == sender.values)
        #expect(receiver.store.bool(forKey: "allowInsecure"))
        #expect(receiver.store.dictionary(forKey: "ruleSetAssignments") as? [String: String] == ["rule-set": "DIRECT"])
    }

    @Test
    func mapEntriesChangedOnDifferentDevicesBothSurvive() {
        let first = Device(), second = Device()
        first.settings.set(["shared": "DIRECT", "first": "REJECT"], for: .ruleSetAssignments)
        second.settings.apply(first.settings.items())

        first.settings.set(["shared": "DIRECT"], for: .ruleSetAssignments)
        second.settings.set(["shared": "DIRECT", "first": "REJECT", "second": "PROXY"], for: .ruleSetAssignments)
        let fromFirst = first.settings.items(), fromSecond = second.settings.items()
        second.settings.apply(fromFirst.filter { $0.id == "ruleSetAssignments/first" })
        first.settings.apply(fromSecond.filter { $0.id == "ruleSetAssignments/second" })

        let expected = ["shared": "DIRECT", "second": "PROXY"]
        #expect(first.store.dictionary(forKey: "ruleSetAssignments") as? [String: String] == expected)
        #expect(second.store.dictionary(forKey: "ruleSetAssignments") as? [String: String] == expected)
    }

    @Test
    func ignoresItemsItCannotInterpret() {
        let device = Device()
        device.settings.set("automatic", for: .quicPolicy)
        let before = device.values
        let stamp = Date(timeIntervalSinceReferenceDate: 820_000_000)

        let changed = device.settings.apply([
            SyncedSettingItem(id: "settingFromNewerVersion", value: .bool(true), updatedAt: stamp),
            SyncedSettingItem(id: "allowInsecure", value: .string("yes"), updatedAt: stamp),
            SyncedSettingItem(id: "quicPolicy/entry", value: .string("blocked"), updatedAt: stamp),
            SyncedSettingItem(id: "ruleSetAssignments", value: .object(["a": .string("DIRECT")]), updatedAt: stamp),
        ])

        #expect(changed.isEmpty)
        #expect(device.values == before)
    }

    @Test
    func valuesAndStampsSurviveReopeningTheStore() {
        let device = Device()
        device.settings.set(true, for: .blockUDP)
        device.settings.set(["rule-set": "REJECT"], for: .ruleSetAssignments)

        #expect(device.reopened().items() == device.settings.items())
    }
}
