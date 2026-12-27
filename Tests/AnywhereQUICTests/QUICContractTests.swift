//
//  QUICContractTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Testing
import TestSupport
import TestbedSupport

@Suite(.tags(.supporting), .enabled(if: Testbed.isAvailable, Testbed.unavailableReason))
struct QUICContractTests {
    @Test
    func testbedOffersWhatTheTestsKnow() throws {
        let disagreements = try Testbed.shared().quic.disagreements

        #expect(disagreements.isEmpty, "\(disagreements.joined(separator: "\n"))")
    }
}
