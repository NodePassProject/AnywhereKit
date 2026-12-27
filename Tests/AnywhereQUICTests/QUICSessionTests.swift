//
//  QUICSessionTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import CryptoKit
import Foundation
import Testing
import TestSupport
import TestbedSupport
import AnywhereCore

@Suite(.tags(.important), .enabled(if: Testbed.isAvailable, Testbed.unavailableReason), .timeLimit(.minutes(1)))
struct QUICSessionTests {
    private static let seed: UInt64 = 0x414E_5957_4845_5245

    private let testbed: Testbed.QUIC

    init() throws {
        testbed = try Testbed.trustedQUIC()
    }

    // MARK: - Resumption

    @Test
    func connectionOfferingASessionTicketCompletes() async throws {
        let serverName = try testbed.certificate(of: Testbed.trustedIdentity).serverName
        let first = try await testbed.connect(to: .plain)
        _ = try await first.info()
        first.close()
        try #require(QUICSessionTicketCache.lookup(serverName: serverName, alpn: [testbed.applicationProtocol]) != nil)

        let second = try await testbed.connect(to: .plain)
        defer { second.close() }

        #expect(try await second.info().serverName == serverName)
    }

    // MARK: - Key Update

    @Test
    func keyUpdateKeepsBothDirectionsWorking() async throws {
        let length = 1 << 16
        let payload = Testbed.pattern(length: length, seed: Self.seed)
        let client = try await testbed.connect(to: .plain)
        defer { client.close() }

        #expect(try await client.request(.rekey).isEmpty)

        #expect(try await client.request(.source(length: length, seed: Self.seed)) == payload)
        let report = try await client.request(.sink, body: payload)
        #expect(String(decoding: report, as: UTF8.self) == "\(length) \(SHA256.hash(data: payload).hex)\n")
    }

    // MARK: - Unidirectional Streams

    @Test
    func unidirectionalStreamsCarryDataInBothDirections() async throws {
        let payload = Testbed.pattern(length: 1 << 16, seed: Self.seed)
        let client = try await testbed.connect(to: .plain)
        defer { client.close() }

        #expect(try await client.request(.echo, body: payload, bidirectional: false) == payload)
    }

    // MARK: - Datagrams

    @Test
    func datagramsComeBackUnchanged() async throws {
        let sent = [1, 512, 1024].map { Testbed.pattern(length: $0, seed: Self.seed) }
        let client = try await testbed.connect(to: .plain, datagrams: true)
        defer { client.close() }

        try await client.send(sent)
        var received: Set<Data> = []
        for await datagram in client.datagrams {
            received.insert(datagram)
            if received.count == sent.count { break }
        }

        #expect(received == Set(sent))
    }

    // MARK: - Termination

    @Test
    func resetByTheServerIsReportedWithItsCode() async throws {
        let code: UInt64 = 0x51
        let client = try await testbed.connect(to: .plain)
        defer { client.close() }
        let stream = try client.openStream()
        try await stream.write(Testbed.QUIC.Command.reset(code: code).line, fin: true)

        let error = try await #require(throws: AnywhereError.self) {
            _ = try await stream.readToEnd()
        }
        #expect(error.quicFailure == .streamReset(applicationCode: code))
    }

    @Test
    func stopSendingFailsTheWriterWithTheCodeOfTheServer() async throws {
        let code: UInt64 = 0x52
        let client = try await testbed.connect(to: .plain)
        defer { client.close() }
        let stream = try client.openStream()
        try await stream.write(Testbed.QUIC.Command.stop(code: code).line)

        #expect(await stream.sendingStopped()?.quicFailure == .streamReset(applicationCode: code))
        await #expect(throws: AnywhereError.self) {
            try await stream.write(Data("late".utf8))
        }
    }

    @Test(arguments: [(UInt64(0), true), (0x53, false)])
    func closeByTheServerIsReported(code: UInt64, graceful: Bool) async throws {
        let client = try await testbed.connect(to: .plain)
        defer { client.close() }
        let stream = try client.openStream()
        try await stream.write(Testbed.QUIC.Command.close(code: code, reason: "bye").line)

        #expect(await client.closure()?.quicFailure == .closed(graceful: graceful))
    }
}
