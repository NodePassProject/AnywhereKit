//
//  Sandbox.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import AnywhereCore

package enum Sandbox {
    package static let directory: URL = {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("AnywhereKitTests-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }()

    package static let legacySelectedProxyID = UUID().uuidString

    private static let installation: Void = {
        let settings = PropertyListStore(url: directory.appendingPathComponent("Settings.plist"))
        settings.set(legacySelectedProxyID, forKey: "selectedConfigurationId")
        settings.set(["Home"], forKey: "trustedSSIDs")
        AWCore.bootstrap(
            AWCore.Environment(settings: settings, dataDirectory: directory, changes: .inProcess)
        )
        _ = AWCore.environment
    }()

    package static func install() {
        installation
    }
}
