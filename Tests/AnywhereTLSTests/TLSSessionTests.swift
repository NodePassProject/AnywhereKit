//
//  TLSSessionTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation
import Testing
import TestSupport
import TestbedSupport
import AnywhereTLS

@Suite(.tags(.important), .enabled(if: Testbed.isAvailable, Testbed.unavailableReason), .timeLimit(.minutes(1)))
struct TLSSessionTests {
    private let testbed: Testbed.TLS

    init() throws {
        testbed = try Testbed.shared().tls
    }

    // MARK: - Refusals

    @Test
    func serverBelowTheMinimumVersionIsRefused() async throws {
        let configuration = try testbed.configuration(minVersion: .tls13)

        let error = try await #require(throws: TLSError.self) {
            _ = try await testbed.handshake(over: try await testbed.dial(.tls12), configuration: configuration)
        }
        #expect(error.alert == .protocolVersion)
    }

    @Test
    func refusalIsReportedWithTheAlertOfTheServer() async throws {
        let configuration = try testbed.configuration(alpn: ["h2"])

        await #expect(throws: TLSError.peerAlert(.noApplicationProtocol)) {
            _ = try await testbed.handshake(over: try await testbed.dial(.plain), configuration: configuration)
        }
    }

    // MARK: - Key Update

    @Test
    func keyUpdateKeepsBothDirectionsWorking() async throws {
        let first = Testbed.pattern(length: 1 << 10, seed: 1)
        let second = Testbed.pattern(length: 1 << 10, seed: 2)
        let connection = try await testbed.connect(to: .tls13)
        defer { connection.cancel() }

        try await connection.send(Testbed.TLS.Command.rekey.line + first)
        #expect(try await connection.receive(count: first.count) == first)

        try await connection.send(second)
        #expect(try await connection.receive(count: second.count) == second)
    }

    // MARK: - Cancellation

    @Test
    func cancellingAnUnansweredHandshakeEndsIt() async throws {
        let transport = SilentTransport()
        let client = TLSClient(
            configuration: try testbed.configuration(),
            customization: nil,
            environment: try testbed.environment(trusting: .p256)
        )
        let handshake = Task { try await client.handshake(over: transport) }

        await transport.untilAwaitingPeer()
        client.cancel()

        await #expect(throws: (any Error).self) {
            _ = try await handshake.value
        }
        #expect(transport.isCancelled)
    }
}
