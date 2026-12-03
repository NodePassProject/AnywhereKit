//
//  UDPTransport.swift
//  Anywhere
//
//  Created by NodePassProject on 7/14/26.
//

import Foundation
import Synchronization

package nonisolated final class UDPTransport: DatagramTransport, Sendable {

    // MARK: State

    package enum Phase: PhaseTransitionable {
        case idle
        case connecting
        case ready
        case cancelled

        package static func canTransition(from old: Phase, to new: Phase) -> Bool {
            switch (old, new) {
            case (.idle, .connecting),
                 (.connecting, .ready):
                return true
            case (_, .cancelled):
                return old != .cancelled
            default:
                return false
            }
        }
    }

    private struct State: PhaseHolding {
        var phase: Phase = .idle

        var engine: UDPTransportEngine?
        var flowSlot: FlowSlot?
        var failure: AnywhereError?
    }

    private let state = Mutex(State())

    private let host: String
    private let port: UInt16
    private let resolution: DialResolution
    private let sourcePort: UDPSourcePort?
    package let endpointDescription: String

    package init(
        host: String,
        port: UInt16,
        resolution: DialResolution = .system,
        sourcePort: UDPSourcePort? = nil
    ) {
        self.host = host
        self.port = port
        self.resolution = resolution
        self.sourcePort = sourcePort
        self.endpointDescription = "\(host):\(port)"
    }

    deinit {
        cancel()
    }

    package var isReady: Bool {
        state.withLock { $0.phase == .ready }
    }

    package var hasLiveSocket: Bool {
        state.withLock { $0.failure == nil && $0.engine?.isConnected == true }
    }

    // MARK: - Connect

    package func connect() async throws {
        guard port != 0 else {
            throw AnywhereError.transport(.connectionFailed(endpoint: nil, detail: "invalid port \(port)"))
        }
        let candidates = try await SocketAddress.dialCandidates(host: host, port: port, resolution: resolution)
        let slot = FlowSlot(scope: .udp, subject: endpointDescription)

        let engine = UDPTransportEngine(candidates: candidates, sourcePort: sourcePort)

        let live: Bool = state.withLock { state in
            guard state.transition(to: .connecting) else { return false }
            state.flowSlot = slot
            state.engine = engine
            return true
        }
        guard live else {
            slot.release()
            throw AnywhereError.transport(.terminated)
        }
        let published: Bool = state.withLock { $0.transition(to: .ready) }
        guard published else { throw AnywhereError.transport(.terminated) }
    }

    // MARK: - DatagramTransport

    package func send(_ datagram: Data) async throws {
        let engine = try activeEngine()
        do {
            try await engine.send(datagram)
        } catch {
            throw latchedFailure() ?? AnywhereError.networkFailure(error, operation: .send)
        }
    }

    package func receive() async throws -> Data {
        try await receive(limit: 1)[0]
    }

    package func receive(limit: Int) async throws -> [Data] {
        while true {
            let engine = try activeEngine()
            let batch: [Data]
            do {
                batch = try await engine.receive(limit: limit)
            } catch {
                throw latchedFailure() ?? AnywhereError.networkFailure(error, operation: .receive)
            }
            let datagrams = batch.contains(where: \.isEmpty) ? batch.filter { !$0.isEmpty } : batch
            if !datagrams.isEmpty { return datagrams }
        }
    }

    package func cancel() {
        let (engine, slot): (UDPTransportEngine?, FlowSlot?) = state.withLock { state in
            if state.failure == nil { state.failure = .transport(.terminated) }
            state.transition(to: .cancelled)
            let pair = (state.engine, state.flowSlot)
            state.engine = nil
            state.flowSlot = nil
            return pair
        }
        engine?.cancel()
        slot?.release()
    }

    // MARK: - Helpers

    private func activeEngine() throws -> UDPTransportEngine {
        try state.withLock { state in
            if let failure = state.failure { throw failure }
            if state.phase == .cancelled { throw AnywhereError.transport(.terminated) }
            guard let engine = state.engine else { throw AnywhereError.transport(.notConnected) }
            return engine
        }
    }

    private func latchedFailure() -> AnywhereError? {
        state.withLock { $0.failure }
    }
}

// MARK: - Engine

package nonisolated final class UDPTransportEngine: Sendable {
    private enum Phase {
        case connected(SocketReadinessBridge)
        case failed(Int32)
        case closed
    }

    private struct State {
        var phase: Phase
        var pendingRead: CheckedContinuation<[Data], any Error>?
        var pendingLimit = 1
        var deferredFailure: Int32?
    }

    private static let droppedSendCodes: Set<Int32> = [EAGAIN, ENOBUFS]

    private let state: Mutex<State>
    private let queue = DispatchQueue(label: "com.argsment.Anywhere.UDPTransport", qos: .userInitiated)

    package init(candidates: [SocketAddress], sourcePort: UDPSourcePort? = nil) {
        state = Mutex(State(phase: .failed(EHOSTUNREACH)))
        state.withLock { state in
            for candidate in candidates {
                let descriptor: Int32
                if let sourcePort, !candidate.isLoopback, let shared = Self.dialShared(candidate, sourcePort: sourcePort) {
                    descriptor = shared
                } else {
                    descriptor = candidate.makeSocket(type: SOCK_DGRAM)
                    guard descriptor >= 0 else {
                        state.phase = .failed(errno)
                        continue
                    }
                    let code = candidate.connect(descriptor)
                    guard code == 0 else {
                        close(descriptor)
                        state.phase = .failed(code)
                        continue
                    }
                }
                state.phase = .connected(SocketReadinessBridge(
                    descriptor: descriptor,
                    queue: queue,
                    onReadable: { [weak self] in self?.handleReadable() },
                    onWritable: {},
                    onPathLost: { [weak self] in self?.handlePathLost() }
                ))
                return
            }
        }
    }

    deinit {
        cancel()
    }

    private static func dialShared(_ candidate: SocketAddress, sourcePort: UDPSourcePort) -> Int32? {
        let descriptor = candidate.makeSocket(type: SOCK_DGRAM)
        guard descriptor >= 0 else { return nil }
        guard sourcePort.bind(descriptor, family: candidate.family), candidate.connect(descriptor) == 0 else {
            close(descriptor)
            return nil
        }
        var scratch: UInt8 = 0
        while Darwin.recv(descriptor, &scratch, 1, 0) >= 0 {}
        return descriptor
    }

    package var isConnected: Bool {
        state.withLock { if case .connected = $0.phase { true } else { false } }
    }

    package func cancel() {
        let pending: CheckedContinuation<[Data], any Error>? = state.withLock { state in
            if case .closed = state.phase { return nil }
            if case .connected(let socket) = state.phase { socket.close() }
            state.phase = .closed
            let pending = state.pendingRead
            state.pendingRead = nil
            return pending
        }
        pending?.resume(throwing: CancellationError())
    }

    package func send(_ datagram: Data) async throws {
        let failure: (any Error)? = state.withLock { state in
            switch state.phase {
            case .closed:
                return CancellationError()
            case .failed(let code):
                return AnywhereError.socketFailure(code, operation: .send)
            case .connected(let socket):
                while true {
                    let sent = datagram.withUnsafeBytes { Darwin.send(socket.descriptor, $0.baseAddress, $0.count, 0) }
                    if sent >= 0 { return nil }
                    let code = errno
                    if code == EINTR { continue }
                    if Self.droppedSendCodes.contains(code) { return nil }
                    return AnywhereError.socketFailure(code, operation: .send)
                }
            }
        }
        if let failure { throw failure }
    }

    package func receive(limit: Int) async throws -> [Data] {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<[Data], any Error>) in
                if let immediate = submit(continuation, limit: limit) {
                    continuation.resume(with: immediate)
                }
            }
        } onCancel: {
            cancel()
        }
    }

    private func submit(
        _ continuation: CheckedContinuation<[Data], any Error>,
        limit: Int
    ) -> Result<[Data], any Error>? {
        state.withLock { state in
            switch state.phase {
            case .closed:
                return .failure(CancellationError())
            case .failed(let code):
                return .failure(AnywhereError.socketFailure(code, operation: .receive))
            case .connected(let socket):
                if state.pendingRead == nil,
                   let ready = Self.drain(socket.descriptor, limit: limit, deferredFailure: &state.deferredFailure) {
                    return ready
                }
                state.pendingRead = continuation
                state.pendingLimit = limit
                socket.setReadInterest(true)
                return nil
            }
        }
    }

    private func handlePathLost() {
        let pending: CheckedContinuation<[Data], any Error>? = state.withLock { state in
            guard case .connected(let socket) = state.phase else { return nil }
            socket.close()
            state.phase = .failed(EADDRNOTAVAIL)
            let pending = state.pendingRead
            state.pendingRead = nil
            return pending
        }
        pending?.resume(throwing: AnywhereError.socketFailure(EADDRNOTAVAIL, operation: .receive))
    }

    private func handleReadable() {
        let resumption: (CheckedContinuation<[Data], any Error>, Result<[Data], any Error>)? = state.withLock { state in
            guard case .connected(let socket) = state.phase else { return nil }
            guard let pending = state.pendingRead else {
                socket.setReadInterest(false)
                return nil
            }
            guard let result = Self.drain(
                socket.descriptor, limit: state.pendingLimit, deferredFailure: &state.deferredFailure
            ) else { return nil }
            state.pendingRead = nil
            socket.setReadInterest(false)
            return (pending, result)
        }
        guard let (continuation, result) = resumption else { return }
        continuation.resume(with: result)
    }

    private static func drain(
        _ descriptor: Int32,
        limit: Int,
        deferredFailure: inout Int32?
    ) -> Result<[Data], any Error>? {
        if let code = deferredFailure {
            deferredFailure = nil
            return .failure(AnywhereError.socketFailure(code, operation: .receive))
        }
        var datagrams: [Data] = []
        let failure: Int32? = DatagramScratch.withBuffer { scratch in
            while datagrams.count < limit {
                let count = Darwin.recv(descriptor, scratch.baseAddress, scratch.count, 0)
                if count >= 0 {
                    datagrams.append(Data(bytes: scratch.baseAddress.unsafelyUnwrapped, count: count))
                    continue
                }
                let code = errno
                if code == EINTR { continue }
                return code == EAGAIN ? nil : code
            }
            return nil
        }
        if datagrams.isEmpty {
            return failure.map { .failure(AnywhereError.socketFailure($0, operation: .receive)) }
        }
        deferredFailure = failure
        return .success(datagrams)
    }
}

// MARK: - Scratch

package nonisolated enum DatagramScratch {
    private struct Buffer: @unchecked Sendable {
        let base: UnsafeMutableRawPointer
    }

    private static let size = Int(UInt16.max)
    private static let retainedLimit = 4
    private static let pool = Mutex<[Buffer]>([])

    package static func withBuffer<Result>(_ body: (UnsafeMutableRawBufferPointer) -> Result) -> Result {
        let buffer = pool.withLock { $0.popLast() }
            ?? Buffer(base: .allocate(byteCount: size, alignment: MemoryLayout<UInt64>.alignment))
        defer {
            let retained = pool.withLock { pool -> Bool in
                guard pool.count < retainedLimit else { return false }
                pool.append(buffer)
                return true
            }
            if !retained { buffer.base.deallocate() }
        }
        return body(UnsafeMutableRawBufferPointer(start: buffer.base, count: size))
    }
}
