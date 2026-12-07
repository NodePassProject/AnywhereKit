//
//  DatagramReceiveCoalescing.swift
//  Anywhere
//
//  Created by NodePassProject on 12/7/26.
//

import Foundation

package nonisolated struct DatagramReceiveCoalescing: Sendable {
    package static let bulkDatagram = 1024

    private static let burstGap: UInt64 = 250_000
    private static let initialInterval: UInt64 = 250_000
    private static let minimumInterval: UInt64 = 62_500
    private static let maximumInterval: UInt64 = 1_000_000
    private static let sparsePoll = 4
    private static let densePoll = 16
    private static let productiveEpisode = 2
    private static let minimumPenalty: UInt64 = 4_000_000
    private static let maximumPenalty: UInt64 = 1_000_000_000

    package var budget: UInt64
    private var lastWakeAt: UInt64 = 0
    private var interval: UInt64 = 0
    private var productivePolls = 0
    private var penalty: UInt64 = 0
    private var suppressedUntil: UInt64 = 0

    package init(budget: UInt64 = 0) {
        self.budget = budget
    }

    package var isPolling: Bool { interval != 0 }

    private var limit: UInt64 { min(budget, Self.maximumInterval) }

    package mutating func afterReadable(bulk: Int, at now: UInt64) -> UInt64? {
        let burst = bulk >= 2 || (bulk == 1 && now &- lastWakeAt < Self.burstGap)
        lastWakeAt = now
        guard burst, interval == 0, limit >= Self.minimumInterval, now >= suppressedUntil else { return nil }
        interval = min(Self.initialInterval, limit)
        productivePolls = 0
        return interval
    }

    package mutating func afterPoll(received: Int, at now: UInt64) -> UInt64? {
        lastWakeAt = now
        if received >= 2 { productivePolls += 1 }
        interval = Self.nextInterval(after: received, current: interval, limit: limit)
        guard interval != 0 else {
            endEpisode(at: now)
            return nil
        }
        return interval
    }

    package mutating func stop() {
        interval = 0
    }

    private mutating func endEpisode(at now: UInt64) {
        guard productivePolls < Self.productiveEpisode else {
            penalty = 0
            return
        }
        penalty = min(max(penalty * 2, Self.minimumPenalty), Self.maximumPenalty)
        suppressedUntil = now &+ penalty
    }

    private static func nextInterval(after received: Int, current: UInt64, limit: UInt64) -> UInt64 {
        guard received > 0, limit >= minimumInterval else { return 0 }
        var interval = current
        if received >= densePoll {
            interval = max(interval / 2, minimumInterval)
        } else if received < sparsePoll {
            guard received >= 2 || interval < limit else { return 0 }
            interval *= 2
        }
        return min(interval, limit)
    }
}
