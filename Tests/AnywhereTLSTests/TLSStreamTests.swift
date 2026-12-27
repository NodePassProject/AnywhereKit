//
//  TLSStreamTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import CryptoKit
import Foundation
import Testing
import TestSupport
import TestbedSupport
import AnywhereTLS

@Suite(.tags(.critical), .enabled(if: Testbed.isAvailable, Testbed.unavailableReason), .timeLimit(.minutes(1)))
struct TLSStreamTests {
    private static let bulkLength = 1 << 20
    private static let seed: UInt64 = 0x414E_5957_4845_5245

    private let testbed: Testbed.TLS

    init() throws {
        testbed = try Testbed.shared().tls
    }

    // MARK: - Bulk Data

    @Test(arguments: [Testbed.TLSListener.tls13, .tls12])
    func downloadArrivesIntact(listener: Testbed.TLSListener) async throws {
        let connection = try await testbed.connect(to: listener)
        let received = try await connection.request(.source(length: Self.bulkLength, seed: Self.seed))

        #expect(received == Testbed.pattern(length: Self.bulkLength, seed: Self.seed))
    }

    @Test(arguments: [Testbed.TLSListener.tls13, .tls12])
    func uploadArrivesIntact(listener: Testbed.TLSListener) async throws {
        let payload = Testbed.pattern(length: Self.bulkLength, seed: Self.seed)
        let connection = try await testbed.connect(to: listener)
        let report = try await connection.request(.sink(length: payload.count), body: payload)

        #expect(String(decoding: report, as: UTF8.self) == "\(payload.count) \(SHA256.hash(data: payload).hex)\n")
    }

    // MARK: - Reassembly

    @Test(arguments: [Testbed.TLSListener.fragmented, .choppy], [TLSVersion.tls13, .tls12])
    func splitRecordsAndSegmentsAreReassembled(listener: Testbed.TLSListener, version: TLSVersion) async throws {
        let length = 1 << 16
        let connection = try await testbed.connect(to: listener, maxVersion: version)
        #expect(connection.tlsVersion == version.rawValue)
        let received = try await connection.request(.source(length: length, seed: Self.seed))

        #expect(received == Testbed.pattern(length: length, seed: Self.seed))
    }

    // MARK: - Integrity

    @Test(arguments: [Testbed.TLSListener.tls13, .tls12])
    func corruptedRecordIsRejected(listener: Testbed.TLSListener) async throws {
        let payload = Testbed.pattern(length: 1 << 10, seed: Self.seed)
        let transport = CorruptingTransport(try await testbed.dial(listener))
        let connection = try await testbed.handshake(over: transport)
        defer { connection.cancel() }

        transport.corruptNextChunk()
        try await connection.send(Testbed.TLS.Command.echo.line + payload)

        await #expect(throws: TLSError.record(.authenticationFailed)) {
            _ = try await connection.receive(count: payload.count)
        }
    }
}
