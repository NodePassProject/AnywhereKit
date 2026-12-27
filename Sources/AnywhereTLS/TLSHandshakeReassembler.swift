//
//  TLSHandshakeReassembler.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation

// MARK: - TLSHandshakeMessage

package nonisolated struct TLSHandshakeMessage: Sendable {
    package static let headerLength = 4

    package let type: UInt8
    package let raw: Data

    package var body: Data {
        raw.subdata(in: (raw.startIndex + Self.headerLength)..<raw.endIndex)
    }
}

// MARK: - TLSHandshakeReassembler

package nonisolated struct TLSHandshakeReassembler: Sendable {
    private let maxMessageLength: Int
    private var buffer = Data()

    package init(maxMessageLength: Int) {
        self.maxMessageLength = maxMessageLength
    }

    package var isEmpty: Bool { buffer.isEmpty }

    package mutating func append(_ fragment: Data) throws(TLSError) {
        guard !fragment.isEmpty else {
            throw .peerViolation(.unexpectedMessage, reason: "zero-length handshake fragment")
        }
        buffer.append(fragment)
    }

    package mutating func next() throws(TLSError) -> TLSHandshakeMessage? {
        guard buffer.count >= TLSHandshakeMessage.headerLength else { return nil }
        let start = buffer.startIndex
        let type = buffer[start]
        let length = Int(buffer[start + 1]) << 16 | Int(buffer[start + 2]) << 8 | Int(buffer[start + 3])
        guard length <= maxMessageLength else {
            throw .peerViolation(.illegalParameter, reason: "handshake message too long (type \(type), \(length) bytes)")
        }
        let end = start + TLSHandshakeMessage.headerLength + length
        guard buffer.endIndex >= end else { return nil }
        let message = TLSHandshakeMessage(type: type, raw: buffer.subdata(in: start..<end))
        buffer = end == buffer.endIndex ? Data() : buffer.subdata(in: end..<buffer.endIndex)
        return message
    }
}
