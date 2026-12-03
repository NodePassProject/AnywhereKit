//
//  ThroughputTest.swift
//  Anywhere
//
//  Created by NodePassProject on 12/3/26.
//

import Foundation
import AnywhereCore

package nonisolated struct ThroughputTestConfiguration: Equatable, Sendable {
    package enum Transport: CaseIterable, Sendable {
        case tcp
        case udp
    }

    package enum Direction: CaseIterable, Sendable {
        case upload
        case download
    }

    package static let durations = [5, 10, 30, 60]
    package static let streamCounts = [1, 2, 4, 8]
    package static let bitrates: [Int?] = [100_000_000, 500_000_000, 1_000_000_000, 2_000_000_000, nil]
    package static let packetSizes = [1472, 4036]

    package var transport = Transport.tcp
    package var direction = Direction.download
    package var duration = 10
    package var streams = 8
    package var bitrate: Int?
    package var packetSize = 4036

    package init() {}
}

package nonisolated struct ThroughputTestResult: Equatable, Sendable {
    package let configuration: ThroughputTestConfiguration
    package let bitsPerSecond: Double
    package let packetLoss: Double?
    package let packetSize: Int?

    package init(
        configuration: ThroughputTestConfiguration,
        bitsPerSecond: Double,
        packetLoss: Double? = nil,
        packetSize: Int? = nil
    ) {
        self.configuration = configuration
        self.bitsPerSecond = bitsPerSecond
        self.packetLoss = packetLoss
        self.packetSize = packetSize
    }
}
