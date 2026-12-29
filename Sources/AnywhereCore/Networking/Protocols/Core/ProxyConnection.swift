//
//  ProxyConnection.swift
//  Anywhere
//
//  Created by NodePassProject on 1/26/26.
//

import Foundation
import AnywhereBase
import AnywhereTLS

package nonisolated protocol ProxyConnection: AnyObject, Sendable {
    nonisolated var outerTLSVersion: TLSVersion? { get }
    nonisolated var deliversDatagrams: Bool { get }
    nonisolated var isConnected: Bool { get }
    nonisolated var vectoredTransport: (any VectoredByteTransport)? { get }
    
    func send(_ data: Data) async throws
    func send(_ regions: ByteRegions) async throws
    func send(datagrams: [Data]) async throws
    func receive() async throws -> Data?
    func receiveDatagrams(upTo limit: Int) async throws -> [Data]?
    
    func sendRaw(_ data: Data) async throws
    func receiveRaw() async throws -> Data?
    func sendDirectRaw(_ data: Data) async throws
    func sendDirectRaw(_ regions: ByteRegions) async throws
    func receiveDirectRaw() async throws -> Data?
    
    nonisolated var canFinishSending: Bool { get }
    nonisolated func finishSending()
    nonisolated func cancel()
    nonisolated func abort()
}

// MARK: - Defaults

nonisolated extension ProxyConnection {
    package var outerTLSVersion: TLSVersion? { nil }

    package var deliversDatagrams: Bool { false }

    package var vectoredTransport: (any VectoredByteTransport)? { nil }
    
    package func send(_ data: Data) async throws {
        try await sendRaw(data)
    }

    package func send(_ regions: ByteRegions) async throws {
        try await send(regions.joined())
    }

    package func send(datagrams: [Data]) async throws {
        for datagram in datagrams {
            try await send(datagram)
        }
    }

    package func receive() async throws -> Data? {
        try await receiveRaw()
    }

    package func receiveDatagrams(upTo limit: Int) async throws -> [Data]? {
        guard let datagram = try await receiveRaw() else { return nil }
        return [datagram]
    }

    package func sendDirectRaw(_ data: Data) async throws {
        try await sendRaw(data)
    }

    package func sendDirectRaw(_ regions: ByteRegions) async throws {
        try await sendDirectRaw(regions.joined())
    }

    package func receiveDirectRaw() async throws -> Data? {
        try await receiveRaw()
    }

    package var canFinishSending: Bool { false }

    package func finishSending() {}

    package func abort() {
        cancel()
    }
}
