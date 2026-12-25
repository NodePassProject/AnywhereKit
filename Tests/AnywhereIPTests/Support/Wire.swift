//
//  Wire.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
@testable import AnywhereIP

enum IPFamily: CaseIterable, Sendable {
    case v4
    case v6
}

struct Flow: Sendable {
    let client: IPEndpoint
    let server: IPEndpoint

    init(_ family: IPFamily, clientPort: UInt16 = 50_000, serverPort: UInt16 = 443) {
        switch family {
        case .v4:
            client = IPEndpoint(address: .v4(0x0A00_0002), port: clientPort)
            server = IPEndpoint(address: .v4(0xC633_6407), port: serverPort)
        case .v6:
            client = IPEndpoint(address: .v6(.init(high: 0xFD00_0000_0000_0000, low: 2)), port: clientPort)
            server = IPEndpoint(address: .v6(.init(high: 0x2001_0DB8_0000_0000, low: 1)), port: serverPort)
        }
    }
}

struct TCPFlags: OptionSet, Sendable {
    let rawValue: UInt8

    static let fin = TCPFlags(rawValue: 0x01)
    static let syn = TCPFlags(rawValue: 0x02)
    static let rst = TCPFlags(rawValue: 0x04)
    static let psh = TCPFlags(rawValue: 0x08)
    static let ack = TCPFlags(rawValue: 0x10)
}

struct TCPSegment: Sendable {
    var source: IPEndpoint
    var destination: IPEndpoint
    var sequenceNumber: UInt32
    var acknowledgmentNumber: UInt32 = 0
    var flags: TCPFlags
    var window: UInt16 = .max
    var options: [UInt8] = []
    var payload: [UInt8] = []

    var sequenceLength: UInt32 {
        UInt32(payload.count) + (flags.contains(.syn) ? 1 : 0) + (flags.contains(.fin) ? 1 : 0)
    }
}

struct UDPDatagram: Sendable, Equatable {
    var source: IPEndpoint
    var destination: IPEndpoint
    var payload: [UInt8]
}

enum WireError: Error {
    case malformed(String)
    case badChecksum(String)
}

enum Wire {
    static let tcp: UInt8 = 6
    static let udp: UInt8 = 17

    // MARK: - Encoding

    static func encode(_ segment: TCPSegment) -> Data {
        var options = segment.options
        while !options.count.isMultiple(of: 4) { options.append(0) }
        var transport: [UInt8] = []
        transport.append(bigEndian: segment.source.port)
        transport.append(bigEndian: segment.destination.port)
        transport.append(bigEndian: segment.sequenceNumber)
        transport.append(bigEndian: segment.acknowledgmentNumber)
        transport.append(UInt8((20 + options.count) / 4) << 4)
        transport.append(segment.flags.rawValue)
        transport.append(bigEndian: segment.window)
        transport.append(contentsOf: [0, 0, 0, 0])
        transport.append(contentsOf: options)
        transport.append(contentsOf: segment.payload)
        let sum = checksum(transport, pseudoHeaderFrom: segment.source.address, to: segment.destination.address, protocol: tcp)
        transport[16] = UInt8(sum >> 8)
        transport[17] = UInt8(sum & 0xFF)
        return packet(from: segment.source.address, to: segment.destination.address, protocol: tcp, transport: transport)
    }

    static func encode(_ datagram: UDPDatagram) -> Data {
        var transport: [UInt8] = []
        transport.append(bigEndian: datagram.source.port)
        transport.append(bigEndian: datagram.destination.port)
        transport.append(bigEndian: UInt16(8 + datagram.payload.count))
        transport.append(contentsOf: [0, 0])
        transport.append(contentsOf: datagram.payload)
        let sum = checksum(transport, pseudoHeaderFrom: datagram.source.address, to: datagram.destination.address, protocol: udp)
        transport[6] = UInt8(sum >> 8)
        transport[7] = UInt8(sum & 0xFF)
        return packet(from: datagram.source.address, to: datagram.destination.address, protocol: udp, transport: transport)
    }

    private static func packet(from source: IPAddress, to destination: IPAddress, protocol: UInt8, transport: [UInt8]) -> Data {
        var bytes: [UInt8] = []
        if source.isIPv6 {
            bytes.append(contentsOf: [0x60, 0, 0, 0])
            bytes.append(bigEndian: UInt16(transport.count))
            bytes.append(contentsOf: [`protocol`, 64])
            bytes.append(contentsOf: source.bytes + destination.bytes)
        } else {
            bytes.append(contentsOf: [0x45, 0])
            bytes.append(bigEndian: UInt16(20 + transport.count))
            bytes.append(contentsOf: [0, 0, 0x40, 0, 64, `protocol`, 0, 0])
            bytes.append(contentsOf: source.bytes + destination.bytes)
            let sum = checksum(bytes)
            bytes[10] = UInt8(sum >> 8)
            bytes[11] = UInt8(sum & 0xFF)
        }
        return Data(bytes + transport)
    }

    // MARK: - Decoding

    static func decodeTCP(_ packet: Data) throws -> TCPSegment {
        let (source, destination, transport) = try transport(of: packet, expecting: tcp)
        guard transport.count >= 20 else { throw WireError.malformed("TCP header is truncated") }
        let dataOffset = Int(transport[12] >> 4) * 4
        guard dataOffset >= 20, dataOffset <= transport.count else { throw WireError.malformed("TCP data offset is out of range") }
        guard checksum(transport, pseudoHeaderFrom: source, to: destination, protocol: tcp) == 0 else {
            throw WireError.badChecksum("TCP checksum does not verify")
        }
        return TCPSegment(
            source: IPEndpoint(address: source, port: transport.uint16(at: 0)),
            destination: IPEndpoint(address: destination, port: transport.uint16(at: 2)),
            sequenceNumber: transport.uint32(at: 4),
            acknowledgmentNumber: transport.uint32(at: 8),
            flags: TCPFlags(rawValue: transport[13] & 0x3F),
            window: transport.uint16(at: 14),
            options: Array(transport[20..<dataOffset]),
            payload: Array(transport[dataOffset...])
        )
    }

    static func decodeUDP(_ packet: Data) throws -> UDPDatagram {
        let (source, destination, transport) = try transport(of: packet, expecting: udp)
        guard transport.count >= 8, Int(transport.uint16(at: 4)) == transport.count else {
            throw WireError.malformed("UDP length does not match the packet")
        }
        let isChecksumOmitted = !source.isIPv6 && transport.uint16(at: 6) == 0
        guard isChecksumOmitted || checksum(transport, pseudoHeaderFrom: source, to: destination, protocol: udp) == 0 else {
            throw WireError.badChecksum("UDP checksum does not verify")
        }
        return UDPDatagram(
            source: IPEndpoint(address: source, port: transport.uint16(at: 0)),
            destination: IPEndpoint(address: destination, port: transport.uint16(at: 2)),
            payload: Array(transport[8...])
        )
    }

    private static func transport(
        of packet: Data, expecting protocol: UInt8
    ) throws -> (source: IPAddress, destination: IPAddress, transport: [UInt8]) {
        let bytes = [UInt8](packet)
        guard let first = bytes.first else { throw WireError.malformed("Packet is empty") }
        switch first >> 4 {
        case 4:
            guard bytes.count >= 20, first == 0x45, Int(bytes.uint16(at: 2)) == bytes.count, bytes[9] == `protocol` else {
                throw WireError.malformed("IPv4 header does not describe the packet")
            }
            guard checksum(Array(bytes[..<20])) == 0 else { throw WireError.badChecksum("IPv4 header checksum does not verify") }
            return (address(bytes[12..<16]), address(bytes[16..<20]), Array(bytes[20...]))
        case 6:
            guard bytes.count >= 40, Int(bytes.uint16(at: 4)) == bytes.count - 40, bytes[6] == `protocol` else {
                throw WireError.malformed("IPv6 header does not describe the packet")
            }
            return (address(bytes[8..<24]), address(bytes[24..<40]), Array(bytes[40...]))
        default:
            throw WireError.malformed("Unknown IP version")
        }
    }

    private static func address(_ bytes: ArraySlice<UInt8>) -> IPAddress {
        Array(bytes).withUnsafeBytes { IPAddress(bytes: $0.baseAddress.unsafelyUnwrapped, isIPv6: bytes.count == 16) }
    }

    // MARK: - Checksum

    static func checksum(_ bytes: [UInt8], pseudoHeaderFrom source: IPAddress, to destination: IPAddress, protocol: UInt8) -> UInt16 {
        var pseudoHeader = source.bytes + destination.bytes
        if source.isIPv6 {
            pseudoHeader.append(bigEndian: UInt32(bytes.count))
            pseudoHeader.append(contentsOf: [0, 0, 0, `protocol`])
        } else {
            pseudoHeader.append(contentsOf: [0, `protocol`])
            pseudoHeader.append(bigEndian: UInt16(bytes.count))
        }
        return checksum(pseudoHeader + bytes)
    }

    static func checksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var index = 0
        while index + 1 < bytes.count {
            sum += UInt32(bytes[index]) << 8 | UInt32(bytes[index + 1])
            index += 2
        }
        if index < bytes.count { sum += UInt32(bytes[index]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        return ~UInt16(truncatingIfNeeded: sum)
    }
}

extension IPAddress {
    var bytes: [UInt8] {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        bytes.withUnsafeMutableBytes { write(to: $0.baseAddress.unsafelyUnwrapped) }
        return bytes
    }
}

extension Array where Element == UInt8 {
    mutating func append<Value: FixedWidthInteger>(bigEndian value: Value) {
        Swift.withUnsafeBytes(of: value.bigEndian) { append(contentsOf: $0) }
    }

    func uint16(at offset: Int) -> UInt16 {
        UInt16(self[offset]) << 8 | UInt16(self[offset + 1])
    }

    func uint32(at offset: Int) -> UInt32 {
        UInt32(uint16(at: offset)) << 16 | UInt32(uint16(at: offset + 2))
    }
}
