//
//  LegacySettingsMigrationTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Testing
import TestSupport
import SandboxSupport
import AnywhereCore

@Suite(.tags(.important))
struct LegacySettingsMigrationTests {
    init() {
        Sandbox.install()
    }

    @Test
    func settingsSavedUnderLegacyKeysAreCarriedOver() {
        #expect(AWCore.getSelectedProxyId()?.uuidString == Sandbox.legacySelectedProxyID)
        #expect(AWCore.getSSIDProxyModes() == [SSIDProxyMode(ssid: "Home", proxyMode: .direct)])
        #expect(AWCore.environment.settings.object(forKey: "selectedConfigurationId") == nil)
        #expect(AWCore.environment.settings.object(forKey: "trustedSSIDs") == nil)
    }
}
