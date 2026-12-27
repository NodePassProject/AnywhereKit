//
//  Testbed+QUIC.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import CryptoKit
import Foundation
import AnywhereCore
import SandboxSupport
import TestSupport
import TestbedSupport

// MARK: - Trust

extension Testbed {
    static let trustedIdentity = Identity.p256
    static let untrustedIdentity = Identity.rsa

    static func trustedQUIC() throws -> QUIC {
        try trusted.get()
    }

    private static let trusted = Result {
        Sandbox.install()
        let quic = try shared().quic
        let certificate = try quic.certificate(of: trustedIdentity)
        AWCore.setTrustedCertificateFingerprints([SHA256.hash(data: certificate.der).hex])
        CertificatePolicy.reload()
        return quic
    }
}

// MARK: - Connecting

extension Testbed.QUIC {
    func connect(
        to listener: Listener,
        as identity: Testbed.Identity = Testbed.trustedIdentity,
        datagrams: Bool = false
    ) async throws -> QUICClient {
        let connection = QUICConnection(
            host: address,
            port: try port(of: listener),
            resolution: .system,
            serverName: try certificate(of: identity).serverName,
            alpn: [applicationProtocol],
            datagramsEnabled: datagrams,
            tuning: .testbed
        )
        let client = QUICClient(connection)
        try await connection.connect()
        return client
    }
}

extension QUICTuning {
    static var testbed: QUICTuning {
        var tuning = QUICTuning.http3
        tuning.initialMaxData = 128 << 10
        tuning.initialMaxStreamDataBidiLocal = 64 << 10
        tuning.initialMaxStreamDataBidiRemote = 64 << 10
        tuning.initialMaxStreamDataUni = 64 << 10
        tuning.maxWindow = 512 << 10
        tuning.maxStreamWindow = 256 << 10
        return tuning
    }
}
