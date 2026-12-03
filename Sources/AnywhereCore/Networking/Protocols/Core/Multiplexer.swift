//
//  Multiplexer.swift
//  Anywhere
//
//  Created by NodePassProject on 6/15/26.
//

import Foundation

// MARK: - Multiplexer

package nonisolated protocol Multiplexer: AnyObject {
    var isClosed: Bool { get }
    var activeStreamCount: Int { get }
    func close(error: Error?)
}

// MARK: - MultiplexerStreamSink

package protocol MultiplexerStreamSink: AnyObject {
    nonisolated func deliverData(_ data: Data)
    nonisolated func deliverClose(error: Error?)
}

// MARK: - UDP Multiplexer

package nonisolated protocol UDPMultiplexerPool: Sendable {
    func acquireUDPStream(host: String, port: UInt16, sourceAddress: String) async throws -> any UDPMultiplexerStream
    func closeAll()
}

package nonisolated protocol UDPMultiplexerStream: Sendable {
    nonisolated var closed: Bool { get }
    func send(data: Data) async throws
    func send(datagrams: [Data]) async throws
    func receive() async throws -> Data?
    nonisolated func close()
}

nonisolated extension UDPMultiplexerStream {
    package func send(datagrams: [Data]) async throws {
        for datagram in datagrams {
            try await send(data: datagram)
        }
    }
}
