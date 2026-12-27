//
//  QUICStreamTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import CryptoKit
import Foundation
import Testing
import TestSupport
import TestbedSupport

@Suite(.tags(.critical), .enabled(if: Testbed.isAvailable, Testbed.unavailableReason), .timeLimit(.minutes(1)))
struct QUICStreamTests {
    private static let bulkLength = 1 << 20
    private static let seed: UInt64 = 0x414E_5957_4845_5245

    private let testbed: Testbed.QUIC

    init() throws {
        testbed = try Testbed.trustedQUIC()
    }

    // MARK: - Bulk Data

    @Test(arguments: [Testbed.QUICListener.plain, .lossy])
    func downloadArrivesIntact(listener: Testbed.QUICListener) async throws {
        let client = try await testbed.connect(to: listener)
        defer { client.close() }
        let received = try await client.request(.source(length: Self.bulkLength, seed: Self.seed))

        #expect(received == Testbed.pattern(length: Self.bulkLength, seed: Self.seed))
    }

    @Test(arguments: [Testbed.QUICListener.plain, .lossy, .narrow])
    func uploadArrivesIntact(listener: Testbed.QUICListener) async throws {
        let payload = Testbed.pattern(length: Self.bulkLength, seed: Self.seed)
        let client = try await testbed.connect(to: listener)
        defer { client.close() }
        let report = try await client.request(.sink, body: payload)

        #expect(String(decoding: report, as: UTF8.self) == "\(payload.count) \(SHA256.hash(data: payload).hex)\n")
    }

    // MARK: - Multiplexing

    @Test
    func concurrentStreamsKeepTheirDataApart() async throws {
        let length = 1 << 17
        let client = try await testbed.connect(to: .plain)
        defer { client.close() }

        try await withThrowingTaskGroup { group in
            for seed in 1...8 as ClosedRange<UInt64> {
                group.addTask { (seed, try await client.request(.source(length: length, seed: seed))) }
            }
            for try await (seed, received) in group {
                #expect(received == Testbed.pattern(length: length, seed: seed), "stream of seed \(seed)")
            }
        }
    }

    @Test
    func streamBeyondTheLimitOfTheServerOpensOnceAnotherCloses() async throws {
        let payload = Testbed.pattern(length: 1 << 10, seed: Self.seed)
        let client = try await testbed.connect(to: .narrow)
        defer { client.close() }

        let first = try client.openStream()
        _ = try client.openStream()
        #expect(throws: QUICClient.Failure.noStreamCredit) {
            _ = try client.openStream()
        }

        #expect(try await first.exchange(.echo, body: payload) == payload)

        let third = try await client.openStreamOnceCredited()
        #expect(try await third.exchange(.echo, body: payload) == payload)
    }
}
