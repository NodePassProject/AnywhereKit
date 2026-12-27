//
//  TLSClient+Dialing.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation
import AnywhereBase
import AnywhereRuntime
import AnywhereTLS

extension TLSClient {
    private static let handshakeDeadline: Duration = .seconds(30)

    // MARK: - Connecting

    package func connect(host: String, port: UInt16, resolution: DialResolution) async throws -> TLSRecordConnection {
        let transport = TCPTransport(host: host, port: port, resolution: resolution)
        return try await withHandshakeDeadline(endpoint: "\(host):\(port)") {
            try await self.handshake(over: transport) { clientHello in
                try await transport.connect(initialData: clientHello)
            }
        }
    }

    package func connect(overTunnel tunnel: ProxyConnection) async throws -> TLSRecordConnection {
        try await connect(transport: TunneledTransport(tunnel: tunnel))
    }

    package func connect(transport: any ByteTransport) async throws -> TLSRecordConnection {
        try await withHandshakeDeadline(endpoint: nil) {
            try await self.handshake(over: transport)
        }
    }

    // MARK: - Deadline

    private func withHandshakeDeadline(
        endpoint: String?,
        _ handshake: @escaping @Sendable () async throws -> TLSRecordConnection
    ) async throws -> TLSRecordConnection {
        do {
            return try await withDialDeadline(Self.handshakeDeadline, onExpiry: {
                self.cancel()
            }, error: {
                TLSError.timedOut
            }, discardingLateResult: { record in
                record.cancel()
            }, operation: handshake)
        } catch {
            if let customization {
                throw customization.describeFailure(error, endpoint)
            }
            throw error.traced(.tls, "handshake", subject: endpoint)
        }
    }
}
