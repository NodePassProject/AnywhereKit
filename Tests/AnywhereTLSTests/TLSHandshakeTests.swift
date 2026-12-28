//
//  TLSHandshakeTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation
import Testing
import TestSupport
import TestbedSupport
import AnywhereTLS

@Suite(.tags(.critical), .enabled(if: Testbed.isAvailable, Testbed.unavailableReason), .timeLimit(.minutes(1)))
struct TLSHandshakeTests {
    private let testbed: Testbed.TLS

    init() throws {
        testbed = try Testbed.shared().tls
    }

    private func expectAgreement(
        between connection: TLSRecordConnection,
        and info: Testbed.TLS.Info,
        on identity: Testbed.Identity = .p256,
        sourceLocation: SourceLocation = #_sourceLocation
    ) throws {
        #expect(info.tlsVersion?.rawValue == connection.tlsVersion, sourceLocation: sourceLocation)
        #expect(info.cipherSuite == connection.cipherSuite, sourceLocation: sourceLocation)
        #expect(info.applicationProtocol == testbed.applicationProtocol, sourceLocation: sourceLocation)
        #expect(connection.negotiatedALPN == testbed.applicationProtocol, sourceLocation: sourceLocation)
        #expect(info.serverName == (try testbed.certificate(of: identity).serverName), sourceLocation: sourceLocation)
    }

    // MARK: - Fingerprints

    @Test(arguments: TLSFingerprint.allCases + [.plain], [TLSVersion.tls13, .tls12])
    func everyFingerprintCompletesTheHandshake(fingerprint: TLSFingerprint, version: TLSVersion) async throws {
        let connection = try await testbed.connect(to: version == .tls13 ? .tls13 : .tls12, fingerprint: fingerprint)
        let info = try await connection.info()

        #expect(info.tlsVersion == version)
        #expect(info.group == (version == .tls13 && fingerprint != .plain ? TLSNamedGroup.x25519MLKEM768 : TLSNamedGroup.x25519))
        #expect(info.handshake == .full)
        try expectAgreement(between: connection, and: info)
    }

    @Test(arguments: TLSFingerprint.allCases + [.plain])
    func helloRetryRequestIsAnswered(fingerprint: TLSFingerprint) async throws {
        let connection = try await testbed.connect(to: .retry, fingerprint: fingerprint)
        let info = try await connection.info()

        #expect(info.handshake == .retried)
        #expect(info.group == TLSNamedGroup.secp384)
        try expectAgreement(between: connection, and: info)
    }

    // MARK: - Server Parameters

    @Test(arguments: [
        (TLSVersion.tls13, TLSCipherSuite.TLS_AES_256_GCM_SHA384),
        (TLSVersion.tls12, TLSCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384),
    ])
    func serverWithoutHybridKeyExchangeAndWithItsOwnCipherSuiteOrderIsSupported(
        version: TLSVersion,
        cipherSuite: UInt16
    ) async throws {
        let connection = try await testbed.connect(to: .classic, maxVersion: version)
        let info = try await connection.info()

        #expect(info.tlsVersion == version)
        #expect(info.group == TLSNamedGroup.x25519)
        #expect(info.cipherSuite == cipherSuite)
        #expect(info.handshake == .full)
        try expectAgreement(between: connection, and: info)
    }

    @Test(arguments: [Testbed.TLSListener.tls13, .tls12])
    func rsaCertificateIsAccepted(listener: Testbed.TLSListener) async throws {
        let connection = try await testbed.connect(to: listener, as: .rsa)
        let info = try await connection.info()

        try expectAgreement(between: connection, and: info, on: .rsa)
    }

    // MARK: - Authentication

    @Test(arguments: [Testbed.TLSListener.tls13, .tls12])
    func rejectedCertificateFailsTheHandshake(listener: Testbed.TLSListener) async throws {
        let reason = "rejected by the test"
        let environment = TLSEnvironment.verifying { _, _ in .rejected(reason: reason) }

        await #expect(throws: TLSError.certificateValidationFailed(.untrusted(detail: reason))) {
            _ = try await testbed.handshake(over: try await testbed.dial(listener), environment: environment)
        }
    }
}
