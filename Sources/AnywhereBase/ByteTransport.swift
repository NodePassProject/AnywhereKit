//
//  ByteTransport.swift
//  Anywhere
//
//  Created by NodePassProject on 7/17/26.
//

import Foundation

package nonisolated enum TransportChunk: Sendable {
    case bytes(Data)
    case end
}

package nonisolated protocol ByteTransport: AnyObject, Sendable {
    nonisolated var isReady: Bool { get }

    nonisolated func send(_ data: consuming Data) async throws
    nonisolated func send(_ regions: ByteRegions) async throws
    nonisolated func receive() async throws -> TransportChunk
    nonisolated var canFinishSending: Bool { get }
    nonisolated func finishSending()
    nonisolated func cancel()
}

nonisolated extension ByteTransport {
    package func send(_ regions: ByteRegions) async throws {
        try await send(regions.joined())
    }

    package var canFinishSending: Bool { false }

    package func finishSending() {}
}

package nonisolated struct ByteRegions: @unchecked Sendable {
    package let vectors: [iovec]
    package let byteCount: Int
    private let owner: any Sendable

    package init(vectors: [iovec], owner: any Sendable) {
        self.vectors = vectors
        self.owner = owner
        byteCount = vectors.reduce(0) { $0 + $1.iov_len }
    }

    private static let wrapThreshold = 1024

    package func joined() -> Data {
        if vectors.count == 1, byteCount >= Self.wrapThreshold, let base = vectors[0].iov_base {
            let owner = owner
            return Data(bytesNoCopy: base, count: byteCount, deallocator: .custom { _, _ in
                withExtendedLifetime(owner) {}
            })
        }
        var data = Data(capacity: byteCount)
        for vector in vectors where vector.iov_len > 0 {
            data.append(vector.iov_base!.assumingMemoryBound(to: UInt8.self), count: vector.iov_len)
        }
        return withExtendedLifetime(owner) { data }
    }
}

package nonisolated protocol VectoredByteTransport: ByteTransport {
    nonisolated func readable() async throws -> Int
    nonisolated func read(into vectors: UnsafeMutableBufferPointer<iovec>) throws -> Int
}

package nonisolated protocol DatagramTransport: AnyObject, Sendable {
    nonisolated var isReady: Bool { get }

    nonisolated func send(_ datagram: Data) async throws
    nonisolated func receive() async throws -> Data
    nonisolated func cancel()
}
