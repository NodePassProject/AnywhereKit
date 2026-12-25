//
//  PacketIntakeTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Testing
import TestSupport
import AnywhereIP

@Suite(.tags(.critical), .timeLimit(.minutes(1)))
struct PacketIntakeTests {
    @Test(arguments: IPFamily.allCases)
    func forwardsInboundDatagrams(_ family: IPFamily) throws {
        let harness = StackHarness()
        let flow = Flow(family, serverPort: 53)
        let payload = Array("query".utf8)

        harness.stack.input(Wire.encode(UDPDatagram(source: flow.client, destination: flow.server, payload: payload)))

        let datagram = try #require(harness.takeDatagrams().first)
        #expect(datagram.source == flow.client)
        #expect(datagram.destination == flow.server)
        #expect(Array(datagram.payload) == payload)
    }

    @Test(arguments: IPFamily.allCases)
    func encodesOutboundDatagramsThatVerify(_ family: IPFamily) throws {
        let flow = Flow(family, serverPort: 53)
        var generator = SeededRandom(seed: 7)
        let payload = generator.bytes(count: 1_201)

        let packet = try #require(OutboundPacket(datagram: Data(payload), from: flow.server, to: flow.client))

        let decoded = try Wire.decodeUDP(Data(bytes: packet.data.bytes, count: packet.data.length))
        #expect(decoded == UDPDatagram(source: flow.server, destination: flow.client, payload: payload))
        #expect(packet.isIPv6 == (family == .v6))
    }

    @Test(arguments: IPFamily.allCases)
    func staysOperationalAfterMalformedPackets(_ family: IPFamily) async throws {
        let harness = StackHarness()
        let flow = Flow(family)
        var generator = SeededRandom(seed: 8)
        let templates = [
            Wire.encode(TCPSegment(source: flow.client, destination: flow.server, sequenceNumber: 1, flags: .syn, options: [2, 4, 5, 180])),
            Wire.encode(TCPSegment(source: flow.client, destination: flow.server, sequenceNumber: 2, acknowledgmentNumber: 1, flags: [.ack, .psh], payload: generator.bytes(count: 600))),
            Wire.encode(UDPDatagram(source: flow.client, destination: flow.server, payload: generator.bytes(count: 300))),
        ]

        for _ in 0..<5_000 {
            var packet = [UInt8](templates.randomElement(using: &generator).unsafelyUnwrapped)
            switch Int.random(in: 0..<3, using: &generator) {
            case 0:
                packet.removeLast(Int.random(in: 1...packet.count, using: &generator))
            case 1:
                for _ in 0..<Int.random(in: 1...6, using: &generator) {
                    packet[Int.random(in: 0..<min(packet.count, 64), using: &generator)] = UInt8.random(in: .min ... .max, using: &generator)
                }
            default:
                packet = generator.bytes(count: Int.random(in: 0...120, using: &generator))
            }
            harness.stack.input(Data(packet))
        }
        _ = harness.takeOutput()

        var peer = TCPPeer(flow: Flow(family, clientPort: 50_001), harness: harness)
        let stream = try peer.connect()
        try peer.send(Array("still alive".utf8))
        #expect(try await read(11, from: stream) == Array("still alive".utf8))
    }
}
