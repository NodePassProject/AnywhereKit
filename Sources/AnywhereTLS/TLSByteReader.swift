//
//  TLSByteReader.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation

package nonisolated struct TLSByteReader {
    private let bytes: [UInt8]
    private var offset: Int = 0

    package init(_ data: Data) { self.bytes = [UInt8](data) }
    package init(_ bytes: [UInt8]) { self.bytes = bytes }

    package var isEmpty: Bool { offset >= bytes.count }
    package var remaining: Int { bytes.count - offset }

    package mutating func readUInt8() -> UInt8? {
        guard offset + 1 <= bytes.count else { return nil }
        defer { offset += 1 }
        return bytes[offset]
    }

    package mutating func readUInt16() -> UInt16? {
        guard offset + 2 <= bytes.count else { return nil }
        defer { offset += 2 }
        return UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
    }

    package mutating func readBytes(_ count: Int) -> Data? {
        guard count >= 0, offset + count <= bytes.count else { return nil }
        defer { offset += count }
        return Data(bytes[offset..<(offset + count)])
    }

    package mutating func readUInt8LengthPrefixed() -> Data? {
        guard let length = readUInt8() else { return nil }
        return readBytes(Int(length))
    }

    package mutating func readUInt16LengthPrefixed() -> Data? {
        guard let length = readUInt16() else { return nil }
        return readBytes(Int(length))
    }

    package mutating func readUInt24() -> Int? {
        guard offset + 3 <= bytes.count else { return nil }
        defer { offset += 3 }
        return Int(bytes[offset]) << 16 | Int(bytes[offset + 1]) << 8 | Int(bytes[offset + 2])
    }

    package mutating func readUInt24LengthPrefixed() -> Data? {
        guard let length = readUInt24() else { return nil }
        return readBytes(length)
    }

    @discardableResult
    package mutating func skip(_ count: Int) -> Bool {
        guard count >= 0, offset + count <= bytes.count else { return false }
        offset += count
        return true
    }
}
