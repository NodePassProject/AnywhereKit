//
//  NowhereProtocol.swift
//  Anywhere
//
//  Created by NodePassProject on 5/30/26.
//

import Foundation
import CryptoKit
import Darwin

package nonisolated enum NowhereProtocol {
    package static let closeErrCodeOK: UInt64 = 0x100
    package static let applicationProtocol = "nw3"
    package static let authExporterLabel = "EXPORTER-Nowhere-nw3-Auth"
    package static let authFrameSize = 16
    package static let flowResultSize = 1
    package static let udpHeaderSize = 4
    package static let udpFragmentHeaderSize = 12
    package static let maximumFlowID: UInt32 = 0x3fff_ffff
    package static let maxUDPPacketSize = Int(UInt16.max)
    package static let maxDomainLength = 253

    package typealias AuthKey = Data

    package enum AuthTransport: UInt8 {
        case tlsTCP = 0x01
        case quic = 0x02
    }

    package enum FlowKind: UInt8 {
        case tcp = 0
        case udp = 1
    }

    package enum FlowRejectCode: UInt8, Equatable, CaseIterable {
        case invalidRequest = 1
        case flowLimit = 2
        case dialFailed = 3
        case internalError = 4

        package var label: String {
            switch self {
            case .invalidRequest: "invalid request"
            case .flowLimit: "flow limit reached"
            case .dialFailed: "destination unreachable"
            case .internalError: "internal error"
            }
        }
    }

    package enum FlowResult: Equatable {
        case ready
        case reject(FlowRejectCode)
    }

    package enum Target: Hashable, Sendable {
        case ipv4([UInt8], UInt16)
        case ipv6([UInt8], UInt16)
        case domain(String, UInt16)

        package init(host: String, port: UInt16) throws {
            guard port != 0 else { throw AnywhereError.proxy(.nowhere, .connectionClosed(detail: "invalid zero target port")) }
            let unwrapped = host.hasPrefix("[") && host.hasSuffix("]")
                ? String(host.dropFirst().dropLast())
                : host

            var ipv4 = in_addr()
            if unwrapped.withCString({ inet_pton(AF_INET, $0, &ipv4) }) == 1 {
                let bytes = withUnsafeBytes(of: &ipv4.s_addr) { Array($0) }
                self = .ipv4(bytes, port)
                return
            }

            var ipv6 = in6_addr()
            if unwrapped.withCString({ inet_pton(AF_INET6, $0, &ipv6) }) == 1 {
                let bytes = withUnsafeBytes(of: &ipv6) { Array($0.prefix(16)) }
                self = .ipv6(bytes, port)
                return
            }

            let wireHost = try Self.asciiWireHost(unwrapped)
            try Self.validateDomain(wireHost)
            self = .domain(wireHost, port)
        }

        package func acceptsSource(_ source: NowhereProtocol.Target) -> Bool {
            if source == self { return true }
            guard case .domain(_, let port) = self, source.port == port else { return false }
            switch source {
            case .ipv4, .ipv6: return true
            case .domain: return false
            }
        }

        package var port: UInt16 {
            switch self {
            case .ipv4(_, let port), .ipv6(_, let port), .domain(_, let port): port
            }
        }

        package var encodedLength: Int {
            switch self {
            case .ipv4: return 7
            case .ipv6: return 19
            case .domain(let host, _): return 4 + host.utf8.count
            }
        }

        package func appendEncoded(to output: inout Data) {
            switch self {
            case .ipv4(let address, let port):
                output.append(0x01)
                output.append(contentsOf: address)
                output.appendUInt16(port)
            case .domain(let host, let port):
                output.append(0x03)
                output.append(UInt8(host.utf8.count))
                output.append(contentsOf: host.utf8)
                output.appendUInt16(port)
            case .ipv6(let address, let port):
                output.append(0x04)
                output.append(contentsOf: address)
                output.appendUInt16(port)
            }
        }

        private static func asciiWireHost(_ host: String) throws -> String {
            guard !host.isEmpty else { throw AnywhereError.proxy(.nowhere, .connectionClosed(detail: "empty target host")) }
            if host.unicodeScalars.allSatisfy(\.isASCII) { return host.lowercased() }
            var components = URLComponents()
            components.scheme = "https"
            components.host = host
            guard let converted = components.url?.host,
                  converted.unicodeScalars.allSatisfy(\.isASCII) else {
                throw AnywhereError.proxy(.nowhere, .connectionClosed(detail: "target is not valid IDNA"))
            }
            return converted.lowercased()
        }

        fileprivate static func validateDomain(_ domain: String) throws {
            let bytes = Array(domain.utf8)
            guard !bytes.isEmpty, bytes.count <= maxDomainLength else {
                throw AnywhereError.proxy(.nowhere, .protocolViolation(detail: "invalid target length (\(bytes.count))"))
            }
            for label in domain.split(separator: ".", omittingEmptySubsequences: false) {
                let scalars = label.utf8
                guard !scalars.isEmpty, scalars.count <= 63,
                      scalars.first != Character("-").asciiValue,
                      scalars.last != Character("-").asciiValue,
                      scalars.allSatisfy({ $0.isASCIIAlphaNumeric || $0 == 0x2d }) else {
                    throw AnywhereError.proxy(.nowhere, .connectionClosed(detail: "invalid DNS target"))
                }
            }
        }
    }

    package enum UDPType: UInt8, Equatable {
        case data = 0
        case fragment = 1
        case close = 2
    }

    package struct UDPMessage: Sendable {
        package let type: UDPType
        package let flowID: UInt32
        package let packetID: UInt32
        package let fragmentID: UInt8
        package let fragmentCount: UInt8
        package let totalLength: UInt16
        package let payload: Data
    }

    // MARK: - Authentication

    package static func standbyLifetime(for key: String) -> Duration {
        let hash = hmacSHA256(key: Data(key.utf8), message: Data("nowhere/handshake-timeout".utf8))
        let prefix = hash.prefix(8).reduce(UInt64.zero) { ($0 << 8) | UInt64($1) }
        let milliseconds = 3000 + 100 * Int(prefix % 271)
        let margin = max(500, milliseconds / 10)
        return .milliseconds(min(27000, milliseconds - margin))
    }

    package static func deriveAuthKey(sharedKey: String) -> AuthKey {
        let salt = Data(SHA256.hash(data: Data("nowhere/nw3/auth-root".utf8)))
        let root = hmacSHA256(key: salt, message: Data(sharedKey.utf8))
        var info = Data("vector-authentication".utf8)
        info.append(0x01)
        return hmacSHA256(key: root, message: info)
    }

    package static func makeAuthFrame(
        authKey: AuthKey,
        transport: AuthTransport,
        exporter: Data
    ) throws -> Data {
        guard authKey.count == 32, exporter.count == 32 else {
            throw AnywhereError.proxy(.nowhere, .authenticationRejected(status: nil, detail: "invalid authentication material"))
        }
        var message = Data(capacity: 33)
        message.append(transport.rawValue)
        message.append(exporter)
        return Data(hmacSHA256(key: authKey, message: message).prefix(authFrameSize))
    }

    private static func hmacSHA256(key: Data, message: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key)))
    }

    // MARK: - Flow, target, and result

    package static func encodeTCPRequest(_ target: Target) -> Data {
        var output = Data(capacity: 1 + target.encodedLength)
        output.append(FlowKind.tcp.rawValue)
        target.appendEncoded(to: &output)
        return output
    }

    package static func encodeUDPRequest() -> Data {
        Data([FlowKind.udp.rawValue])
    }

    package static func encodeDatagram(to target: Target, payload: Data) -> Data? {
        guard payload.count <= maxUDPPacketSize - target.encodedLength else { return nil }
        var output = Data(capacity: target.encodedLength + payload.count)
        target.appendEncoded(to: &output)
        output.append(payload)
        return output
    }

    package struct DatagramRun {
        package let source: Target
        package var payloads: [Data]
    }

    package static func decodeDatagram(_ data: Data) -> (source: Target, payload: Data)? {
        guard let end = datagramHeaderEnd(data),
              let source = decodeSource(data[data.startIndex..<end]) else { return nil }
        return (source, Data(data[end...]))
    }

    package static func decodeDatagramRuns(_ packets: [Data]) -> [DatagramRun] {
        var runs: [DatagramRun] = []
        var header = Data()
        for packet in packets {
            guard let end = datagramHeaderEnd(packet) else { continue }
            let address = packet[packet.startIndex..<end]
            if !runs.isEmpty, address == header {
                runs[runs.count - 1].payloads.append(packet[end...])
                continue
            }
            guard let source = decodeSource(address) else { continue }
            runs.append(DatagramRun(source: source, payloads: [packet[end...]]))
            header = address
        }
        return runs
    }

    private static func datagramHeaderEnd(_ data: Data) -> Int? {
        guard let type = data.first, data.count <= maxUDPPacketSize else { return nil }
        let start = data.startIndex
        let end: Int
        switch type {
        case 1: end = start + 7
        case 4: end = start + 19
        case 3:
            guard data.count >= 2 else { return nil }
            end = start + 4 + Int(data[start + 1])
        default: return nil
        }
        guard end <= data.endIndex else { return nil }
        return end
    }

    private static func decodeSource(_ header: Data) -> Target? {
        let start = header.startIndex
        let end = header.endIndex
        let port = UInt16(header[end - 2]) << 8 | UInt16(header[end - 1])
        guard port != 0 else { return nil }
        switch header[start] {
        case 1: return .ipv4(Array(header[(start + 1)..<(end - 2)]), port)
        case 4: return .ipv6(Array(header[(start + 1)..<(end - 2)]), port)
        default:
            let bytes = header[(start + 2)..<(end - 2)]
            guard let host = String(bytes: bytes, encoding: .ascii),
                  (try? Target.validateDomain(host)) != nil else { return nil }
            return .domain(host.lowercased(), port)
        }
    }

    package static func udpFlowID(streamID: Int64) throws -> UInt32 {
        guard streamID >= 0, streamID & 3 == 0 else {
            throw AnywhereError.proxy(.nowhere, .protocolViolation(detail: "invalid business stream direction"))
        }
        let id = (UInt64(streamID) >> 2) + 1
        guard id <= UInt64(maximumFlowID) else {
            throw AnywhereError.proxy(.nowhere, .streamIDsExhausted)
        }
        return UInt32(id)
    }

    package static func decodeFlowResult(_ data: Data, offset: Int = 0) -> FlowResult? {
        guard offset >= 0, offset < data.count else { return nil }
        let value = data.byte(at: offset)
        if value == 0 { return .ready }
        guard let code = FlowRejectCode(rawValue: value) else { return nil }
        return .reject(code)
    }

    // MARK: - QUIC DATAGRAM

    package static func encodeUDPDataFragments(
        flowID: UInt32,
        packetID: UInt32,
        payload: Data,
        maxDatagramSize: Int
    ) throws -> [Data] {
        guard (1...maximumFlowID).contains(flowID) else { throw AnywhereError.proxy(.nowhere, .connectionClosed(detail: "invalid flow ID")) }
        guard payload.count <= maxUDPPacketSize else { throw AnywhereError.proxy(.nowhere, .packetTooLarge) }
        guard maxDatagramSize >= udpHeaderSize else {
            throw AnywhereError.proxy(.nowhere, .datagramTooLarge(maxFrame: maxDatagramSize, headerSize: udpHeaderSize))
        }
        if payload.count <= maxDatagramSize - udpHeaderSize {
            var frame = Data(capacity: udpHeaderSize + payload.count)
            frame.appendUInt32(flowID)
            frame.append(payload)
            return [frame]
        }

        guard packetID != 0, maxDatagramSize > udpFragmentHeaderSize else {
            throw AnywhereError.proxy(.nowhere, .datagramTooLarge(maxFrame: maxDatagramSize, headerSize: udpFragmentHeaderSize))
        }
        let payloadCapacity = maxDatagramSize - udpFragmentHeaderSize
        let count = (payload.count + payloadCapacity - 1) / payloadCapacity
        guard (2...Int(UInt8.max)).contains(count) else { throw AnywhereError.proxy(.nowhere, .packetTooLarge) }

        var frames: [Data] = []
        frames.reserveCapacity(count)
        for index in 0..<count {
            let start = index * payloadCapacity
            let end = min(payload.count, start + payloadCapacity)
            var frame = Data(capacity: udpFragmentHeaderSize + end - start)
            frame.appendUInt32(UInt32(UDPType.fragment.rawValue) << 30 | flowID)
            frame.appendUInt32(packetID)
            frame.append(UInt8(index))
            frame.append(UInt8(count))
            frame.appendUInt16(UInt16(payload.count))
            let startIndex = payload.index(payload.startIndex, offsetBy: start)
            let endIndex = payload.index(payload.startIndex, offsetBy: end)
            frame.append(payload[startIndex..<endIndex])
            frames.append(frame)
        }
        return frames
    }

    package static func decodeUDPDatagram(_ data: Data) -> UDPMessage? {
        guard let (type, flowID) = decodeUDPEnvelope(data) else { return nil }
        switch type {
        case .data:
            let payload = Data(data.dropFirst(udpHeaderSize))
            guard payload.count <= maxUDPPacketSize else { return nil }
            return UDPMessage(type: .data, flowID: flowID, packetID: 0,
                              fragmentID: 0, fragmentCount: 0,
                              totalLength: UInt16(payload.count), payload: payload)
        case .fragment:
            guard data.count > udpFragmentHeaderSize else { return nil }
            let packetID = data.uint32(at: 4)
            let index = data.byte(at: 8)
            let count = data.byte(at: 9)
            let total = data.uint16(at: 10)
            let payload = Data(data.dropFirst(udpFragmentHeaderSize))
            guard packetID != 0, count >= 2, index < count, total != 0,
                  Int(total) >= Int(count), !payload.isEmpty,
                  payload.count + Int(count) - 1 <= Int(total) else { return nil }
            return UDPMessage(type: .fragment, flowID: flowID, packetID: packetID,
                              fragmentID: index, fragmentCount: count,
                              totalLength: total, payload: payload)
        case .close:
            guard data.count == udpHeaderSize else { return nil }
            return UDPMessage(type: .close, flowID: flowID, packetID: 0,
                              fragmentID: 0, fragmentCount: 0,
                              totalLength: 0, payload: Data())
        }
    }

    package static func decodeUDPEnvelope(_ data: Data) -> (type: UDPType, flowID: UInt32)? {
        guard data.count >= udpHeaderSize else { return nil }
        let value = data.uint32(at: 0)
        guard let type = UDPType(rawValue: UInt8(value >> 30)) else { return nil }
        let flowID = value & maximumFlowID
        guard flowID != 0 else { return nil }
        return (type, flowID)
    }

    // MARK: - UDP over stream

    package static func encodeUDPStreamPacket(_ payload: Data) throws -> Data {
        guard payload.count <= maxUDPPacketSize else { throw AnywhereError.proxy(.nowhere, .packetTooLarge) }
        var output = Data(capacity: 2 + payload.count)
        output.appendUInt16(UInt16(payload.count))
        output.append(payload)
        return output
    }

    package static func encodeUDPStreamPackets(_ payloads: [Data]) -> Data {
        var output = Data(capacity: payloads.reduce(0) { $0 + 2 + $1.count })
        for payload in payloads where payload.count <= maxUDPPacketSize {
            output.appendUInt16(UInt16(payload.count))
            output.append(payload)
        }
        return output
    }

    package static func decodeUDPStreamPacket(_ data: Data, offset: Int = 0) -> (payload: Data, consumed: Int)? {
        guard offset >= 0, offset <= data.count, data.count - offset >= 2 else { return nil }
        let length = Int(data.uint16(at: offset))
        guard length <= data.count - offset - 2 else { return nil }
        let start = data.startIndex + offset + 2
        return (data[start..<(start + length)], 2 + length)
    }
}

nonisolated private extension UInt8 {
    var isASCIIAlphaNumeric: Bool {
        (0x30...0x39).contains(self) || (0x41...0x5a).contains(self) || (0x61...0x7a).contains(self)
    }
}

nonisolated private extension Data {
    mutating func appendUInt16(_ value: UInt16) {
        append(UInt8(value >> 8))
        append(UInt8(value & 0xff))
    }

    mutating func appendUInt32(_ value: UInt32) {
        append(UInt8(value >> 24))
        append(UInt8((value >> 16) & 0xff))
        append(UInt8((value >> 8) & 0xff))
        append(UInt8(value & 0xff))
    }

    func byte(at offset: Int) -> UInt8 {
        self[index(startIndex, offsetBy: offset)]
    }

    func uint16(at offset: Int) -> UInt16 {
        (UInt16(byte(at: offset)) << 8) | UInt16(byte(at: offset + 1))
    }

    func uint32(at offset: Int) -> UInt32 {
        (UInt32(byte(at: offset)) << 24)
            | (UInt32(byte(at: offset + 1)) << 16)
            | (UInt32(byte(at: offset + 2)) << 8)
            | UInt32(byte(at: offset + 3))
    }
}
