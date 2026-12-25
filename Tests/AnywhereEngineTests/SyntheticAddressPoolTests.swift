//
//  SyntheticAddressPoolTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Testing
import TestSupport
@testable import AnywhereEngine

@Suite(.tags(.critical))
struct SyntheticAddressPoolTests {
    private let pool = SyntheticAddressPool()

    private func address(for domain: String) -> String {
        let bytes = SyntheticAddressPool.ipv4Bytes(offset: pool.allocate(domain: domain, verdict: nil, verdictVersion: 0))
        return "\(bytes.0).\(bytes.1).\(bytes.2).\(bytes.3)"
    }

    @Test
    func domainKeepsItsAddressAndAddressResolvesBack() {
        let first = address(for: "one.example")
        let second = address(for: "two.example")

        #expect(first != second)
        #expect(address(for: "one.example") == first)
        #expect(SyntheticAddressPool.isSyntheticAddress(first))
        #expect(pool.lookup(ip: first)?.domain == "one.example")
        #expect(pool.lookup(ip: second)?.domain == "two.example")
    }

    @Test(arguments: ["198.18.0.0", "198.18.0.2", "198.19.255.255", "198.20.0.1", "8.8.8.8", "198.18.0", "198.18.0.1.1", "198.18.0.x", ""])
    func addressNobodyWasGivenResolvesToNothing(_ address: String) {
        _ = self.address(for: "one.example")

        #expect(pool.lookup(ip: address) == nil)
    }

    @Test
    func fullPoolReassignsLeastRecentlyUsedAddress() {
        let capacity = 16_384
        let addresses = (0..<capacity).map { address(for: "host\($0).example") }
        #expect(Set(addresses).count == capacity)
        #expect(pool.lookup(ip: addresses[0])?.domain == "host0.example")

        let reassigned = address(for: "newcomer.example")

        #expect(reassigned == addresses[1])
        #expect(pool.lookup(ip: reassigned)?.domain == "newcomer.example")
        #expect(pool.lookup(ip: addresses[0])?.domain == "host0.example")
        #expect(pool.count == capacity)
        #expect(address(for: "host1.example") != reassigned)
    }

    @Test
    func rejectMarkFollowsDomainUntilCleared() {
        let offset = pool.allocate(domain: "ads.example", verdict: nil, verdictVersion: 0)
        let bytes = SyntheticAddressPool.ipv4Bytes(offset: offset)
        let address = UInt32(bytes.0) << 24 | UInt32(bytes.1) << 16 | UInt32(bytes.2) << 8 | UInt32(bytes.3)
        #expect(!pool.isRejectMarked(ipv4: address))

        pool.markRejected(domain: "ads.example")
        #expect(pool.isRejectMarked(ipv4: address))
        #expect(pool.lookup(ip: "\(bytes.0).\(bytes.1).\(bytes.2).\(bytes.3)")?.shouldReject == true)

        pool.clearRejectMarks()
        #expect(!pool.isRejectMarked(ipv4: address))
    }
}
