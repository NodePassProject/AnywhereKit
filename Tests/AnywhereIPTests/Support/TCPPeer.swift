//
//  TCPPeer.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Testing
import AnywhereIP

struct TCPPeer {
    static let maximumSegmentSize = 1460

    let flow: Flow
    let harness: StackHarness

    var advertisedWindow: UInt16 = .max
    var dropsSegment: (TCPSegment) -> Bool = { _ in false }

    private(set) var sendNext: UInt32
    private(set) var receiveNext: UInt32 = 0
    private(set) var acknowledged: UInt32
    private(set) var received: [UInt8] = []
    private(set) var finReceived = false
    private(set) var resetReceived: TCPSegment?
    private(set) var largestPayload = 0
    private var outOfOrder: [UInt32: TCPSegment] = [:]

    init(flow: Flow, harness: StackHarness, initialSequenceNumber: UInt32 = 0xFFFF_F000) {
        self.flow = flow
        self.harness = harness
        sendNext = initialSequenceNumber
        acknowledged = initialSequenceNumber
    }

    // MARK: - Connection setup

    mutating func sendSYN() throws -> [TCPSegment] {
        var segment = makeSegment(flags: .syn)
        segment.options = [2, 4, UInt8(Self.maximumSegmentSize >> 8), UInt8(Self.maximumSegmentSize & 0xFF)]
        harness.stack.input(Wire.encode(segment))
        sendNext &+= 1
        return try harness.takeOutput().map(Wire.decodeTCP)
    }

    mutating func completeHandshake(_ synAck: TCPSegment) throws -> PendingConnection {
        try #require(synAck.flags == [.syn, .ack])
        receiveNext = synAck.sequenceNumber &+ 1
        acknowledged = synAck.acknowledgmentNumber
        sendAcknowledgment()
        return try #require(harness.takePending())
    }

    mutating func connect() throws -> AnywhereIP.Stream {
        let synAck = try #require(try sendSYN().first)
        return try #require(try completeHandshake(synAck).accept())
    }

    // MARK: - Sending

    mutating func send(_ bytes: [UInt8]) throws {
        try send(bytes, segmentSize: Self.maximumSegmentSize) { _ in }
    }

    mutating func send(
        _ bytes: [UInt8], segmentSize: Int, arranging arrange: (inout [Range<Int>]) -> Void
    ) throws {
        var ranges = stride(from: 0, to: bytes.count, by: segmentSize).map { $0..<min($0 + segmentSize, bytes.count) }
        arrange(&ranges)
        for range in ranges {
            var segment = makeSegment(flags: range.upperBound == bytes.count ? [.ack, .psh] : .ack)
            segment.sequenceNumber = sendNext &+ UInt32(range.lowerBound)
            segment.payload = Array(bytes[range])
            harness.stack.input(Wire.encode(segment))
        }
        sendNext &+= UInt32(bytes.count)
        try pump()
    }

    mutating func sendFIN() throws {
        harness.stack.input(Wire.encode(makeSegment(flags: [.fin, .ack])))
        sendNext &+= 1
        try pump()
    }

    mutating func sendReset() {
        harness.stack.input(Wire.encode(makeSegment(flags: .rst)))
    }

    private func sendAcknowledgment() {
        harness.stack.input(Wire.encode(makeSegment(flags: .ack)))
    }

    private func makeSegment(flags: TCPFlags) -> TCPSegment {
        TCPSegment(
            source: flow.client,
            destination: flow.server,
            sequenceNumber: sendNext,
            acknowledgmentNumber: flags.contains(.ack) ? receiveNext : 0,
            flags: flags,
            window: advertisedWindow
        )
    }

    // MARK: - Receiving

    mutating func pump() throws {
        while true {
            let packets = harness.takeOutput()
            guard !packets.isEmpty else { return }
            for packet in packets {
                try receive(Wire.decodeTCP(packet))
            }
        }
    }

    mutating func pump(until isSatisfied: (TCPPeer) -> Bool) async throws {
        while true {
            try pump()
            if isSatisfied(self) { return }
            try await Task.sleep(for: .milliseconds(1))
        }
    }

    private mutating func receive(_ segment: TCPSegment) throws {
        try #require(segment.source == flow.server && segment.destination == flow.client)
        if segment.flags.contains(.rst) {
            resetReceived = segment
            return
        }
        guard !dropsSegment(segment) else { return }
        if segment.flags.contains(.ack), Self.precedes(acknowledged, segment.acknowledgmentNumber) {
            acknowledged = segment.acknowledgmentNumber
        }
        guard segment.sequenceLength > 0 else { return }
        if !segment.payload.isEmpty {
            largestPayload = max(largestPayload, segment.payload.count)
            let end = segment.sequenceNumber &+ UInt32(segment.payload.count)
            #expect(
                !Self.precedes(receiveNext &+ UInt32(advertisedWindow), end),
                "The stack sent past the window the peer advertised"
            )
        }
        if segment.sequenceNumber == receiveNext {
            accept(segment)
            while let next = outOfOrder.removeValue(forKey: receiveNext) { accept(next) }
        } else if Self.precedes(receiveNext, segment.sequenceNumber) {
            outOfOrder[segment.sequenceNumber] = segment
        }
        sendAcknowledgment()
    }

    private mutating func accept(_ segment: TCPSegment) {
        received.append(contentsOf: segment.payload)
        receiveNext &+= UInt32(segment.payload.count)
        if segment.flags.contains(.fin) {
            finReceived = true
            receiveNext &+= 1
        }
    }

    private static func precedes(_ lhs: UInt32, _ rhs: UInt32) -> Bool {
        Int32(bitPattern: lhs &- rhs) < 0
    }
}
