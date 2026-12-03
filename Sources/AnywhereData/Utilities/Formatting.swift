//
//  Formatting.swift
//  Anywhere
//
//  Created by NodePassProject on 9/23/26.
//

import Foundation
import AnywhereCore

package nonisolated enum Formatting {
    private static let byteCountStyle = ByteCountFormatStyle(style: .binary, spellsOutZero: false)

    package static func formatBytes(_ bytes: Int64) -> String {
        bytes.formatted(byteCountStyle)
    }

    package static func formatBytesPerSecond(_ bytesPerSecond: Int64?) -> String {
        guard let bytesPerSecond else { return "—" }
        return String(localized: "\(formatBytes(bytesPerSecond))/s", bundle: .module)
    }

    package static func formatBitsPerSecond(_ bitsPerSecond: Double) -> String {
        let units = ["bps", "Kbps", "Mbps", "Gbps"]
        var value = max(bitsPerSecond, 0)
        var unit = 0
        while value >= 999.5, unit < units.count - 1 {
            value /= 1000
            unit += 1
        }
        let fractionDigits = unit == 0 || value >= 100 ? 0 : (value >= 10 ? 1 : 2)
        let number = value.formatted(.number.precision(.fractionLength(0...fractionDigits)).grouping(.never))
        return "\(number) \(units[unit])"
    }

    package static func formatMilliseconds(_ ms: Int?) -> String {
        guard let ms else { return "—" }
        return String(localized: "\(ms) ms", bundle: .module)
    }

    package static func formatDuration(_ seconds: TimeInterval) -> String {
        Duration.seconds(seconds).formatted(
            .units(allowed: [.hours, .minutes, .seconds], width: .narrow, maximumUnitCount: 2)
        )
    }
}
