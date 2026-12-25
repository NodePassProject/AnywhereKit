//
//  SettingsSyncTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Testing
import TestSupport
import AnywhereCore
import AnywhereData

@MainActor
@Suite(.tags(.important))
struct SettingsSyncTests {
    @MainActor
    private final class Device {
        private let url = FileManager.default.temporaryDirectory.appendingPathComponent("SettingsSync-\(UUID().uuidString).plist")
        let preferences: PropertyListStore
        let settings: SyncedSettings
        let syncStore = SyncStore.ephemeral()
        let sync: SettingsSync
        private(set) var remoteChanges: Set<SyncedSettings.Setting> = []

        init() {
            preferences = PropertyListStore(url: url)
            settings = SyncedSettings(store: preferences)
            sync = SettingsSync(settings: settings, syncStore: syncStore)
            sync.onRemoteChange = { [unowned self] in remoteChanges.formUnion($0) }
        }

        func synchronize(with other: Device) {
            sync.synchronize()
            syncStore.deliverPendingChanges(to: other.syncStore)
            other.sync.synchronize()
            other.syncStore.deliverPendingChanges(to: syncStore)
            sync.synchronize()
        }

        isolated deinit {
            try? FileManager.default.removeItem(at: url)
        }
    }

    @Test
    func settingsChangedOnDifferentDevicesBothSurvive() {
        let phone = Device(), desktop = Device()
        phone.settings.set(true, for: .blockUDP)
        desktop.settings.set(true, for: .allowInsecure)

        phone.synchronize(with: desktop)

        for device in [phone, desktop] {
            #expect(device.preferences.bool(forKey: "blockUDP"))
            #expect(device.preferences.bool(forKey: "allowInsecure"))
        }
        #expect(phone.remoteChanges == [.allowInsecure])
        #expect(desktop.remoteChanges == [.blockUDP])
    }

    @Test
    func laterChangeToSameSettingWinsOnBothDevices() async throws {
        let phone = Device(), desktop = Device()
        phone.settings.set("blocked", for: .quicPolicy)
        try await Task.sleep(for: .milliseconds(5))
        desktop.settings.set("unblocked", for: .quicPolicy)

        phone.synchronize(with: desktop)

        #expect(phone.preferences.string(forKey: "quicPolicy") == "unblocked")
        #expect(desktop.preferences.string(forKey: "quicPolicy") == "unblocked")
    }
}
