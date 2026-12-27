//
//  QUICHandshakeTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation
import Testing
import TestSupport
import TestbedSupport
import AnywhereCore
import AnywhereTLS

@Suite(.tags(.critical), .enabled(if: Testbed.isAvailable, Testbed.unavailableReason), .timeLimit(.minutes(1)))
struct QUICHandshakeTests {
    private let testbed: Testbed.QUIC

    init() throws {
        testbed = try Testbed.trustedQUIC()
    }

    // MARK: - Agreement

    @Test(arguments: [Testbed.QUICListener.plain, .retry])
    func serverSeesTheSessionTheClientAskedFor(listener: Testbed.QUICListener) async throws {
        let client = try await testbed.connect(to: listener)
        defer { client.close() }
        let info = try await client.info()

        #expect(info.serverName == (try testbed.certificate(of: Testbed.trustedIdentity).serverName))
        #expect(info.applicationProtocol == testbed.applicationProtocol)
        #expect(info.validated == (listener == .retry))
    }

    // MARK: - Authentication

    @Test
    func untrustedCertificateFailsTheHandshake() async throws {
        let error = try await #require(throws: AnywhereError.self) {
            try await testbed.connect(to: .plain, as: Testbed.untrustedIdentity).close()
        }

        guard case .tls(.certificateValidationFailed(.untrusted)) = error else {
            Issue.record("the handshake failed for another reason: \(error)")
            return
        }
    }
}
