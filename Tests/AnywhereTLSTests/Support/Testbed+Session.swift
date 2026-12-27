//
//  Testbed+Session.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation
import Security
import AnywhereBase
import AnywhereTLS
import TestbedSupport

// MARK: - Connecting

extension Testbed.TLS {
    func configuration(
        for identity: Testbed.Identity = .p256,
        fingerprint: TLSFingerprint = .default,
        minVersion: TLSVersion? = nil,
        maxVersion: TLSVersion? = nil,
        alpn: [String]? = nil
    ) throws -> TLSConfiguration {
        TLSConfiguration(
            serverName: try certificate(of: identity).serverName,
            alpn: alpn ?? [applicationProtocol],
            minVersion: minVersion,
            maxVersion: maxVersion,
            fingerprint: fingerprint
        )
    }

    func dial(_ listener: Listener) async throws -> LoopbackTransport {
        try await LoopbackTransport.connect(port: try port(of: listener))
    }

    func handshake(
        over transport: any ByteTransport,
        configuration: TLSConfiguration? = nil,
        environment: TLSEnvironment? = nil
    ) async throws -> TLSRecordConnection {
        let client = TLSClient(
            configuration: try configuration ?? self.configuration(),
            customization: nil,
            environment: try environment ?? self.environment(trusting: .p256)
        )
        return try await client.handshake(over: transport)
    }

    func connect(
        to listener: Listener,
        as identity: Testbed.Identity = .p256,
        fingerprint: TLSFingerprint = .default,
        maxVersion: TLSVersion? = nil
    ) async throws -> TLSRecordConnection {
        try await handshake(
            over: try await dial(listener),
            configuration: try configuration(for: identity, fingerprint: fingerprint, maxVersion: maxVersion),
            environment: try environment(trusting: identity)
        )
    }
}

// MARK: - Trust

extension Testbed.TLS {
    func environment(trusting identity: Testbed.Identity) throws -> TLSEnvironment {
        let anchor = try certificate(of: identity).der
        return .verifying { chain, serverName in
            guard let anchor = SecCertificateCreateWithData(nil, anchor as CFData) else {
                return .rejected(reason: "anchor cannot be parsed")
            }
            var trust: SecTrust?
            guard SecTrustCreateWithCertificates(chain as CFArray, SecPolicyCreateSSL(true, serverName as CFString), &trust) == errSecSuccess,
                  let trust,
                  SecTrustSetAnchorCertificates(trust, [anchor] as CFArray) == errSecSuccess,
                  SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess else {
                return .rejected(reason: "trust cannot be set up")
            }
            var error: CFError?
            guard SecTrustEvaluateWithError(trust, &error) else {
                return .rejected(reason: error.map { CFErrorCopyDescription($0) as String } ?? "not trusted")
            }
            return .trusted
        }
    }
}

extension TLSEnvironment {
    static func verifying(
        _ verify: @escaping @Sendable (_ chain: [SecCertificate], _ serverName: String) -> TLSCertificateVerdict
    ) -> TLSEnvironment {
        TLSEnvironment(
            verifyCertificateChain: { chain, serverName in verify(chain, serverName) },
            allowsInsecure: { false },
            resolveECHConfigList: { _ in nil }
        )
    }
}

// MARK: - Commands

extension Testbed.TLSDialect.Info {
    var tlsVersion: TLSVersion? {
        switch version {
        case "1.3": .tls13
        case "1.2": .tls12
        default: nil
        }
    }
}

extension TLSRecordConnection {
    func request(_ command: Testbed.TLS.Command, body: Data = Data()) async throws -> Data {
        defer { cancel() }
        try await send(command.line + body)
        var reply = Data()
        while let data = try await receive() {
            reply.append(data)
        }
        return reply
    }

    func receive(count: Int) async throws -> Data {
        var received = Data()
        while received.count < count, let data = try await receive() {
            received.append(data)
        }
        return received
    }

    func info() async throws -> Testbed.TLS.Info {
        try JSONDecoder().decode(Testbed.TLS.Info.self, from: try await request(.info))
    }
}
