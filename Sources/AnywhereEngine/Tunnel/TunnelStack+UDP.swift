//
//  TunnelStack+UDP.swift
//  Anywhere
//
//  Created by NodePassProject on 5/23/26.
//

import Foundation
import AnywhereIP
import AnywhereCore

package nonisolated enum DownlinkAdmission: Sendable {
    case accepted
    case saturated
    case dropped
}

extension TunnelStack {
    package static func isSTUNMessage(_ payload: Data) -> Bool {
        guard payload.count >= 20 else { return false }
        let base = payload.startIndex
        guard payload[base] & 0xC0 == 0 else { return false }
        guard payload[base + 4] == 0x21, payload[base + 5] == 0x12,
              payload[base + 6] == 0xA4, payload[base + 7] == 0x42 else { return false }
        let messageLength = Int(payload[base + 2]) << 8 | Int(payload[base + 3])
        return messageLength & 0x3 == 0 && messageLength + 20 == payload.count
    }
    
    package nonisolated func sendICMPUnreachable(_ reason: OutboundPacket.UnreachableReason, rejecting datagram: InboundDatagram) {
        guard let packet = OutboundPacket(unreachable: reason, rejecting: datagram) else { return }
        enqueueOutbound(packet)
    }

    package nonisolated func writeOutboundUDP(_ payload: Data, from source: IPEndpoint, to destination: IPEndpoint) {
        guard let packet = OutboundPacket(datagram: payload, from: source, to: destination) else { return }
        enqueueOutbound(packet)
    }

    package nonisolated func writeDownlinkUDP(_ payload: Data, from source: IPEndpoint, to destination: IPEndpoint) -> DownlinkAdmission {
        guard let packet = OutboundPacket(datagram: payload, from: source, to: destination) else { return .dropped }
        return enqueueDownlink(count: 1) { $0.append(packet) }
    }

    package nonisolated func writeDownlinkUDP(
        _ payloads: [Data],
        from source: IPEndpoint,
        to destination: IPEndpoint
    ) -> (count: Int, byteCount: Int, admission: DownlinkAdmission) {
        var packets: [OutboundPacket] = []
        packets.reserveCapacity(payloads.count)
        var byteCount = 0
        for payload in payloads {
            guard let packet = OutboundPacket(datagram: payload, from: source, to: destination) else { continue }
            packets.append(packet)
            byteCount += payload.count
        }
        guard !packets.isEmpty else { return (0, 0, .accepted) }
        return (packets.count, byteCount, enqueueDownlink(count: packets.count) { $0.append(contentsOf: packets) })
    }

    package nonisolated func writeDownlinkUDP(
        upTo limit: Int,
        from source: IPEndpoint,
        to destination: IPEndpoint,
        filling fill: (UnsafeMutableRawBufferPointer) -> Int?
    ) -> (count: Int, byteCount: Int, admission: DownlinkAdmission) {
        var packets: [OutboundPacket] = []
        var byteCount = 0
        while packets.count < limit {
            let packet = OutboundPacket(datagramFrom: source, to: destination) { buffer in
                let count = fill(buffer)
                byteCount += count ?? 0
                return count
            }
            guard let packet else { break }
            packets.append(packet)
        }
        guard !packets.isEmpty else { return (0, 0, .accepted) }
        return (packets.count, byteCount, enqueueDownlink(count: packets.count) { $0.append(contentsOf: packets) })
    }
}
