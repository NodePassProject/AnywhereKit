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

    nonisolated func send(_ data: Data) async throws
    nonisolated func receive() async throws -> TransportChunk
    nonisolated func cancel()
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
}

package nonisolated protocol VectoredByteTransport: ByteTransport {
    nonisolated func send(_ regions: ByteRegions) async throws
    nonisolated func readable() async throws -> Int
    nonisolated func read(into vectors: UnsafeMutableBufferPointer<iovec>) throws -> Int
}

package nonisolated protocol DatagramTransport: AnyObject, Sendable {
    nonisolated var isReady: Bool { get }

    nonisolated func send(_ datagram: Data) async throws
    nonisolated func receive() async throws -> Data
    nonisolated func cancel()
}
