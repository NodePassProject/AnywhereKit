//
//  TunnelStack+ThroughputTest.swift
//  Anywhere
//
//  Created by NodePassProject on 12/3/26.
//

import Foundation
import Synchronization
import AnywhereRuntime
import AnywhereIP
import AnywhereCore

extension TunnelStack {
    package nonisolated enum ThroughputTest {
        package static let address = SourcePolicy.ipv4Address(TunnelAddress.throughputTest)
        package static let host = "127.0.0.1"
        package static let maximumDuration: TimeInterval = 120

        package static func serves(_ destination: IPAddress) -> Bool {
            destination == address
        }
    }

    package nonisolated func armThroughputTest(for duration: TimeInterval) {
        let duration = min(max(duration, 0), ThroughputTest.maximumDuration)
        throughputTestDeadline.store(MonotonicClock.now + duration, ordering: .relaxed)
    }

    package nonisolated func disarmThroughputTest() {
        throughputTestDeadline.store(-.infinity, ordering: .relaxed)
    }

    package nonisolated func admitsThroughputTest(from source: RequestSource) -> Bool {
        !source.isRemote && MonotonicClock.now < throughputTestDeadline.load(ordering: .relaxed)
    }
}
