//
//  TCPConversationTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Testing
import TestSupport
import AnywhereIP

@Suite(.tags(.critical), .timeLimit(.minutes(1)))
struct TCPConversationTests {
    private func randomBytes(_ count: Int, seed: UInt64) -> [UInt8] {
        var generator = SeededRandom(seed: seed)
        return generator.bytes(count: count)
    }

    // MARK: - Establishment

    @Test(arguments: IPFamily.allCases)
    func handshakeSurfacesConnectionOnlyOnceEstablished(_ family: IPFamily) throws {
        let harness = StackHarness()
        let flow = Flow(family)
        var peer = TCPPeer(flow: flow, harness: harness, initialSequenceNumber: 7_000)

        let replies = try peer.sendSYN()
        let synAck = try #require(replies.first)
        #expect(replies.count == 1)
        #expect(synAck.flags == [.syn, .ack])
        #expect(synAck.acknowledgmentNumber == 7_001)
        #expect(harness.takePending() == nil)

        let pending = try peer.completeHandshake(synAck)
        #expect(pending.source == flow.client)
        #expect(pending.destination == flow.server)
        #expect(pending.accept() != nil)
        #expect(harness.stack.connectionCount == 1)
    }

    @Test
    func rejectedConnectionIsReset() throws {
        let harness = StackHarness()
        var peer = TCPPeer(flow: Flow(.v4), harness: harness)
        let synAck = try #require(try peer.sendSYN().first)

        try peer.completeHandshake(synAck).reject()
        try peer.pump()

        #expect(peer.resetReceived != nil)
        #expect(harness.stack.connectionCount == 0)
    }

    @Test
    func filteredSYNIsResetOrDroppedWithoutCreatingConnection() throws {
        let resetting = StackHarness(synFilter: { _, _ in .reset })
        var refused = TCPPeer(flow: Flow(.v4), harness: resetting, initialSequenceNumber: 7_000)
        let replies = try refused.sendSYN()
        #expect(replies.count == 1)
        #expect(replies.first?.flags.contains(.rst) == true)
        #expect(replies.first?.acknowledgmentNumber == 7_001)
        #expect(resetting.stack.connectionCount == 0)

        let dropping = StackHarness(synFilter: { _, _ in .drop })
        var ignored = TCPPeer(flow: Flow(.v4), harness: dropping)
        #expect(try ignored.sendSYN().isEmpty)
        #expect(dropping.stack.connectionCount == 0)
    }

    @Test
    func segmentForUnknownConnectionIsReset() throws {
        let harness = StackHarness()
        let flow = Flow(.v4)
        let stray = TCPSegment(
            source: flow.client, destination: flow.server,
            sequenceNumber: 100, acknowledgmentNumber: 9_000, flags: .ack
        )

        harness.stack.input(Wire.encode(stray))

        let replies = try harness.takeOutput().map(Wire.decodeTCP)
        #expect(replies.count == 1)
        #expect(replies.first?.flags.contains(.rst) == true)
        #expect(replies.first?.sequenceNumber == 9_000)
    }

    // MARK: - Data transfer

    @Test(arguments: IPFamily.allCases)
    func deliversPeerDataAcrossSequenceWraparound(_ family: IPFamily) async throws {
        let harness = StackHarness()
        var peer = TCPPeer(flow: Flow(family), harness: harness, initialSequenceNumber: .max - 50_000)
        let stream = try peer.connect()
        let sent = randomBytes(200_000, seed: 1)

        var received: [UInt8] = []
        for start in stride(from: 0, to: sent.count, by: 32_000) {
            let burst = Array(sent[start..<min(start + 32_000, sent.count)])
            try peer.send(burst)
            received += try await read(burst.count, from: stream)
        }
        try peer.pump()

        #expect(received == sent)
        #expect(peer.acknowledged == peer.sendNext)
    }

    @Test
    func reassemblesReorderedAndDuplicatedSegments() async throws {
        let harness = StackHarness()
        var peer = TCPPeer(flow: Flow(.v4), harness: harness)
        let stream = try peer.connect()
        let sent = randomBytes(40_000, seed: 2)
        var generator = SeededRandom(seed: 3)

        try peer.send(sent, segmentSize: 1_000) { segments in
            segments += segments.prefix(10)
            segments.shuffle(using: &generator)
        }

        #expect(try await read(sent.count, from: stream) == sent)
        #expect(peer.acknowledged == peer.sendNext)
    }

    @Test(arguments: IPFamily.allCases)
    func transmitsApplicationDataIntact(_ family: IPFamily) async throws {
        let harness = StackHarness()
        var peer = TCPPeer(flow: Flow(family), harness: harness)
        let stream = try peer.connect()
        let sent = randomBytes(300_000, seed: 4)

        let sending = Task { try await stream.send(Data(sent)) }
        try await peer.pump { $0.received.count >= sent.count }
        try await sending.value

        #expect(peer.received == sent)
        #expect(peer.largestPayload <= TCPPeer.maximumSegmentSize)
    }

    @Test
    func retransmitsSegmentLostInTransit() async throws {
        let harness = StackHarness()
        var peer = TCPPeer(flow: Flow(.v4), harness: harness)
        let stream = try peer.connect()
        let sent = randomBytes(200_000, seed: 5)
        let lostByte = peer.receiveNext &+ 100_000
        var isLost = false
        peer.dropsSegment = { segment in
            let offset = lostByte &- segment.sequenceNumber
            guard !isLost, offset < UInt32(segment.payload.count) else { return false }
            isLost = true
            return true
        }

        let sending = Task { try await stream.send(Data(sent)) }
        try await peer.pump { $0.received.count >= sent.count }
        try await sending.value

        #expect(isLost)
        #expect(peer.received == sent)
    }

    @Test
    func neverSendsBeyondPeerReceiveWindow() async throws {
        let harness = StackHarness()
        var peer = TCPPeer(flow: Flow(.v4), harness: harness)
        peer.advertisedWindow = 2_920
        let stream = try peer.connect()
        let sent = randomBytes(60_000, seed: 6)

        let sending = Task { try await stream.send(Data(sent)) }
        try await peer.pump { $0.received.count >= sent.count }
        try await sending.value

        #expect(peer.received == sent)
    }

    // MARK: - Teardown

    @Test
    func closesGracefullyAfterPeerFinishes() async throws {
        let harness = StackHarness()
        var peer = TCPPeer(flow: Flow(.v4), harness: harness)
        let stream = try peer.connect()

        try peer.send(Array("request".utf8))
        try peer.sendFIN()
        #expect(try await read(.max, from: stream) == Array("request".utf8))

        try await stream.send(Data("response".utf8))
        stream.finishSending()
        try await peer.pump { $0.finReceived }

        #expect(peer.received == Array("response".utf8))
        #expect(peer.acknowledged == peer.sendNext)
        #expect(harness.stack.connectionCount == 0)
    }

    @Test
    func abortResetsPeerAndFailsReader() async throws {
        let harness = StackHarness()
        var peer = TCPPeer(flow: Flow(.v4), harness: harness)
        let stream = try peer.connect()

        stream.cancel()
        try peer.pump()

        #expect(peer.resetReceived != nil)
        await #expect(throws: ConnectionError.aborted) { try await stream.receive() }
        #expect(harness.stack.connectionCount == 0)
    }

    @Test
    func peerResetFailsReader() async throws {
        let harness = StackHarness()
        var peer = TCPPeer(flow: Flow(.v4), harness: harness)
        let stream = try peer.connect()

        peer.sendReset()

        await #expect(throws: ConnectionError.reset) { try await stream.receive() }
        #expect(harness.stack.connectionCount == 0)
    }
}
