//
//  VLESSVisionUDPStream.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation
import Synchronization
import AnywhereBase
import AnywhereRuntime

package actor VLESSVisionUDPStream {
    package nonisolated let sessionID: UInt16
    package nonisolated let network: VLESSVisionUDPNetwork
    package nonisolated let targetHost: String
    package nonisolated let targetPort: UInt16
    private weak var multiplexer: VLESSVisionUDPMultiplexer?
    private nonisolated let globalID: Data?

    private var firstFrameSent: Bool

    private let sendChain = SerialSender()

    private enum Phase: PhaseTransitionable {
        case open
        case closed

        static func canTransition(from old: Phase, to new: Phase) -> Bool {
            switch (old, new) {
            case (.open, .closed):
                return true
            default:
                return false
            }
        }
    }
    private nonisolated let phase = Mutex<Phase>(.open)
    package nonisolated var closed: Bool { phase.withLock { $0 == .closed } }

    private nonisolated func closeLifecycle() -> Bool {
        phase.withLock { Phase.transition(&$0, to: .closed) }
    }

    private let inbox = AsyncInbox<Data>()

    package init(
        sessionID: UInt16,
        network: VLESSVisionUDPNetwork,
        targetHost: String,
        targetPort: UInt16,
        globalID: Data? = nil,
        multiplexer: VLESSVisionUDPMultiplexer
    ) {
        self.sessionID = sessionID
        self.network = network
        self.targetHost = targetHost
        self.targetPort = targetPort
        self.globalID = globalID
        self.firstFrameSent = globalID == nil
        self.multiplexer = multiplexer
    }

    // MARK: - Send

    package func send(data: Data) async throws {
        try await send(datagrams: [data])
    }

    package func send(datagrams: [Data]) async throws {
        guard !closed else {
            throw AnywhereError.proxy(.vless, .connectionClosed(detail: "mux stream closed"))
        }
        guard let multiplexer else {
            throw AnywhereError.proxy(.vless, .connectionClosed(detail: "mux multiplexer deallocated"))
        }
        try await sendChain.run { [weak self] in
            guard let self else { throw AnywhereError.proxy(.vless, .connectionClosed(detail: "mux stream closed")) }
            try await self.buildAndSend(datagrams, multiplexer: multiplexer)
        }
    }

    private func buildAndSend(_ datagrams: [Data], multiplexer: VLESSVisionUDPMultiplexer) async throws {
        guard !datagrams.isEmpty else { return }
        let opensSession = !firstFrameSent
        if opensSession {
            firstFrameSent = true
        }

        var frames = Data()
        for (index, datagram) in datagrams.enumerated() {
            let isFirstFrame = opensSession && index == 0
            var metadata = VLESSVisionUDPFrameMetadata(
                sessionID: sessionID,
                status: isFirstFrame ? .new : .keep,
                option: .data,
                globalID: (isFirstFrame && network == .udp) ? globalID : nil
            )
            if network == .udp {
                metadata.network = network
                metadata.targetHost = targetHost
                metadata.targetPort = targetPort
            }
            frames.append(VLESSVisionUDPFrame.encode(metadata: metadata, payload: datagram))
        }

        do {
            try await multiplexer.writeFrame(frames)
        } catch {
            if opensSession {
                firstFrameSent = false
            }
            throw error
        }
    }

    // MARK: - Receive (driven by the owning flow)

    package func receive() async throws -> Data? {
        try await inbox.next()
    }

    // MARK: - Close

    package nonisolated func close() {
        guard closeLifecycle() else { return }
        inbox.finish()
        sendChain.cancel(throwing: AnywhereError.transport(.terminated))
        Task { await self.sendEndAndRemove() }
    }

    private func sendEndAndRemove() async {
        guard let multiplexer else { return }
        let metadata = VLESSVisionUDPFrameMetadata(
            sessionID: sessionID,
            status: .end,
            option: []
        )
        let frame = VLESSVisionUDPFrame.encode(metadata: metadata, payload: nil)
        try? await multiplexer.writeFrame(frame)
        multiplexer.removeStream(sessionID)
    }

    // MARK: - Called by VLESSVisionUDPMultiplexer

    package nonisolated func deliverData(_ data: Data) {
        guard !closed else { return }
        inbox.yield(data)
    }

    package nonisolated func deliverClose(error: Error? = nil) {
        guard closeLifecycle() else { return }
        if let error {
            inbox.finish(throwing: error)
        } else {
            inbox.finish()
        }
    }
}

extension VLESSVisionUDPStream: MultiplexerStreamSink, UDPMultiplexerStream {}
