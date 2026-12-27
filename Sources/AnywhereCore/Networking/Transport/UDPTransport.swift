//
//  UDPTransport.swift
//  Anywhere
//
//  Created by NodePassProject on 7/14/26.
//

import Foundation
import Synchronization
import AnywhereBase
import AnywhereRuntime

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
        while true {
            let datagram = try DatagramScratch.withBuffer { scratch in
                try read(into: scratch).map { Data(bytes: scratch.baseAddress.unsafelyUnwrapped, count: $0) }
            }
            if let datagram { return datagram }
            try await readable()
        }
    }

    package func readable() async throws {
        let engine = try activeEngine()
        do {
            try await engine.readable()
        } catch {
            throw latchedFailure() ?? AnywhereError.networkFailure(error, operation: .receive)
        }
    }

    package func read(into buffer: UnsafeMutableRawBufferPointer) throws -> Int? {
        let engine = try activeEngine()
        do {
            return try engine.read(into: buffer)
        } catch {
            throw latchedFailure() ?? AnywhereError.networkFailure(error, operation: .receive)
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
        var pendingRead: CheckedContinuation<Void, any Error>?
        var coalescing = DatagramReceiveCoalescing(budget: UDPTransportEngine.coalescingBudget)
        var received = 0
        var bulk = 0
        var pollTimer: BridgeDeadlineTimer?
    }

    private static let droppedSendCodes: Set<Int32> = [EAGAIN, ENOBUFS]
    private static let coalescingBudget: UInt64 = 250_000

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
        let pending: CheckedContinuation<Void, any Error>? = state.withLock { state in
            if case .closed = state.phase { return nil }
            if case .connected(let socket) = state.phase { socket.close() }
            state.phase = .closed
            state.pollTimer?.cancel()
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

    package func readable() async throws {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                if let failure = submit(continuation) {
                    continuation.resume(throwing: failure)
                }
            }
        } onCancel: {
            cancel()
        }
    }

    private func submit(_ continuation: CheckedContinuation<Void, any Error>) -> (any Error)? {
        state.withLock { state in
            switch state.phase {
            case .closed:
                return CancellationError()
            case .failed(let code):
                return AnywhereError.socketFailure(code, operation: .receive)
            case .connected(let socket):
                state.pendingRead = continuation
                if !schedulePoll(&state) { socket.setReadInterest(true) }
                return nil
            }
        }
    }

    private func schedulePoll(_ state: inout State) -> Bool {
        let now = MonotonicClock.nanoseconds
        let interval = state.coalescing.isPolling
            ? state.coalescing.afterPoll(received: state.received, at: now)
            : state.coalescing.afterReadable(bulk: state.bulk, at: now)
        state.received = 0
        state.bulk = 0
        guard let interval else { return false }
        if state.pollTimer == nil {
            state.pollTimer = BridgeDeadlineTimer(queue: queue) { [weak self] in self?.handlePoll() }
        }
        state.pollTimer?.schedule(afterNanoseconds: interval)
        return true
    }

    package func read(into buffer: UnsafeMutableRawBufferPointer) throws -> Int? {
        try state.withLock { state in
            switch state.phase {
            case .closed:
                throw CancellationError()
            case .failed(let code):
                throw AnywhereError.socketFailure(code, operation: .receive)
            case .connected(let socket):
                var vector = iovec(iov_base: buffer.baseAddress, iov_len: buffer.count)
                return try withUnsafeMutablePointer(to: &vector) { vector in
                    var message = msghdr()
                    message.msg_iov = vector
                    message.msg_iovlen = 1
                    while true {
                        let count = recvmsg(socket.descriptor, &message, 0)
                        if count > 0, message.msg_flags & MSG_TRUNC == 0 {
                            state.received += 1
                            if count >= DatagramReceiveCoalescing.bulkDatagram { state.bulk += 1 }
                            return count
                        }
                        if count >= 0 { continue }
                        let code = errno
                        if code == EINTR { continue }
                        if code == EAGAIN { return nil }
                        throw AnywhereError.socketFailure(code, operation: .receive)
                    }
                }
            }
        }
    }

    private func handlePathLost() {
        let pending: CheckedContinuation<Void, any Error>? = state.withLock { state in
            guard case .connected(let socket) = state.phase else { return nil }
            socket.close()
            state.phase = .failed(EADDRNOTAVAIL)
            state.pollTimer?.cancel()
            let pending = state.pendingRead
            state.pendingRead = nil
            return pending
        }
        pending?.resume(throwing: AnywhereError.socketFailure(EADDRNOTAVAIL, operation: .receive))
    }

    private func handleReadable() {
        let pending: CheckedContinuation<Void, any Error>? = state.withLock { state in
            guard case .connected(let socket) = state.phase else { return nil }
            socket.setReadInterest(false)
            let pending = state.pendingRead
            state.pendingRead = nil
            return pending
        }
        pending?.resume()
    }

    private func handlePoll() {
        let pending: CheckedContinuation<Void, any Error>? = state.withLock { state in
            guard case .connected = state.phase else { return nil }
            let pending = state.pendingRead
            state.pendingRead = nil
            return pending
        }
        pending?.resume()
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

    package static func withBuffer<Result>(_ body: (UnsafeMutableRawBufferPointer) throws -> Result) rethrows -> Result {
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
        return try body(UnsafeMutableRawBufferPointer(start: buffer.base, count: size))
    }
}
