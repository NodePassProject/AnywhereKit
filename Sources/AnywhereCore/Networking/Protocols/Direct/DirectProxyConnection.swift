//
//  DirectProxyConnection.swift
//  Anywhere
//
//  Created by NodePassProject on 7/15/26.
//

import Foundation
import AnywhereBase

package nonisolated final class DirectProxyConnection: ProxyConnection, Sendable {

    private let transport: any ByteTransport
    package let vectoredTransport: (any VectoredByteTransport)?

    package init(transport: any ByteTransport) {
        self.transport = transport
        vectoredTransport = transport as? any VectoredByteTransport
    }

    package var isConnected: Bool { transport.isReady }

    package func sendRaw(_ data: Data) async throws {
        try await transport.send(data)
    }

    package func send(_ regions: ByteRegions) async throws {
        try await transport.send(regions)
    }

    package func receiveRaw() async throws -> Data? {
        switch try await transport.receive() {
        case .bytes(let data): return data
        case .end: return nil
        }
    }

    package var canFinishSending: Bool { transport.canFinishSending }

    package func finishSending() {
        transport.finishSending()
    }

    package func cancel() {
        transport.cancel()
    }
}
