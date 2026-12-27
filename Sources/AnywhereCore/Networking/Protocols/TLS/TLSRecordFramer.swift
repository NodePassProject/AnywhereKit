//
//  TLSRecordFramer.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation

// MARK: - TLSRecord

package nonisolated struct TLSRecord: Sendable {
    package let contentType: UInt8
    package let header: Data
    package let payload: Data
}

// MARK: - TLSRecordFramer

package nonisolated struct TLSRecordFramer: Sendable {
    package static let headerLength = 5
    package static let maxPayloadLength = 16384 + 256

    private var buffer = Data()

    package init() {}

    package mutating func append(_ data: Data) {
        buffer.append(data)
    }

    package mutating func next() throws(TLSError) -> TLSRecord? {
        guard buffer.count >= Self.headerLength else { return nil }
        let start = buffer.startIndex
        let contentType = buffer[start]
        switch contentType {
        case TLSContentType.changeCipherSpec, TLSContentType.alert,
             TLSContentType.handshake, TLSContentType.applicationData:
            break
        default:
            throw .peerViolation(.unexpectedMessage, reason: "unexpected content type \(contentType)")
        }
        let length = Int(buffer[start + 3]) << 8 | Int(buffer[start + 4])
        guard length <= Self.maxPayloadLength else {
            throw .peerViolation(.recordOverflow, reason: "record length \(length) out of bounds")
        }
        let payloadStart = start + Self.headerLength
        let end = payloadStart + length
        guard buffer.endIndex >= end else { return nil }
        let record = TLSRecord(
            contentType: contentType,
            header: buffer.subdata(in: start..<payloadStart),
            payload: buffer.subdata(in: payloadStart..<end)
        )
        buffer = end == buffer.endIndex ? Data() : buffer.subdata(in: end..<buffer.endIndex)
        return record
    }

    package mutating func takeRemainder() -> Data {
        let remainder = buffer
        buffer = Data()
        return remainder
    }
}
