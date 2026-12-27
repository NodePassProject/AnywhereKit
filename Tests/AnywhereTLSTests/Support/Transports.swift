//
//  Transports.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation
import Network
import Synchronization
import AnywhereBase

// MARK: - LoopbackTransport

final class LoopbackTransport: ByteTransport, Sendable {
    enum Failure: Error {
        case notConnected
    }

    private static let queue = DispatchQueue(label: "AnywhereTLSTests.LoopbackTransport")

    private let connection: NWConnection

    private init(connection: NWConnection) {
        self.connection = connection
    }

    static func connect(port: UInt16) async throws -> LoopbackTransport {
        guard let port = NWEndpoint.Port(rawValue: port) else {
            throw Failure.notConnected
        }
        let options = NWProtocolTCP.Options()
        options.noDelay = true
        let connection = NWConnection(host: .ipv4(.loopback), port: port, using: NWParameters(tls: nil, tcp: options))
        let resumed = Atomic<Bool>(false)
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            connection.stateUpdateHandler = { state in
                let outcome: Result<Void, any Error>
                switch state {
                case .ready: outcome = .success(())
                case .failed(let error), .waiting(let error): outcome = .failure(error)
                case .cancelled: outcome = .failure(Failure.notConnected)
                default: return
                }
                guard !resumed.exchange(true, ordering: .relaxed) else { return }
                continuation.resume(with: outcome)
            }
            connection.start(queue: queue)
        }
        connection.stateUpdateHandler = nil
        return LoopbackTransport(connection: connection)
    }

    var isReady: Bool { connection.state == .ready }

    func send(_ data: consuming Data) async throws {
        let content = data
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            connection.send(content: content, completion: .contentProcessed { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            })
        }
    }

    func receive() async throws -> TransportChunk {
        try await withCheckedThrowingContinuation { continuation in
            connection.receive(minimumIncompleteLength: 1, maximumLength: 1 << 16) { content, _, isComplete, error in
                if let content, !content.isEmpty {
                    continuation.resume(returning: .bytes(content))
                } else if let error {
                    continuation.resume(throwing: error)
                } else if isComplete {
                    continuation.resume(returning: .end)
                } else {
                    continuation.resume(throwing: Failure.notConnected)
                }
            }
        }
    }

    func cancel() {
        connection.cancel()
    }
}

// MARK: - CorruptingTransport

final class CorruptingTransport: ByteTransport, Sendable {
    private let inner: any ByteTransport
    private let armed = Atomic<Bool>(false)

    init(_ inner: any ByteTransport) {
        self.inner = inner
    }

    func corruptNextChunk() {
        armed.store(true, ordering: .relaxed)
    }

    var isReady: Bool { inner.isReady }

    func send(_ data: consuming Data) async throws {
        try await inner.send(data)
    }

    func receive() async throws -> TransportChunk {
        let chunk = try await inner.receive()
        guard case .bytes(var data) = chunk, armed.exchange(false, ordering: .relaxed) else {
            return chunk
        }
        data[data.index(before: data.endIndex)] ^= 0x01
        return .bytes(data)
    }

    func cancel() {
        inner.cancel()
    }
}

// MARK: - SilentTransport

final class SilentTransport: ByteTransport, Sendable {
    struct Cancelled: Error {}

    private struct State {
        var isCancelled = false
        var receivers: [CheckedContinuation<TransportChunk, any Error>] = []
        var watchers: [CheckedContinuation<Void, Never>] = []
        var hasReceiver = false
    }

    private let state = Mutex(State())

    var isCancelled: Bool { state.withLock { $0.isCancelled } }
    var isReady: Bool { !isCancelled }

    func send(_ data: consuming Data) async throws {
        if isCancelled { throw Cancelled() }
    }

    func receive() async throws -> TransportChunk {
        try await withCheckedThrowingContinuation { continuation in
            let (rejected, watchers) = state.withLock { state -> (Bool, [CheckedContinuation<Void, Never>]) in
                guard !state.isCancelled else { return (true, []) }
                state.receivers.append(continuation)
                state.hasReceiver = true
                defer { state.watchers.removeAll() }
                return (false, state.watchers)
            }
            if rejected { continuation.resume(throwing: Cancelled()) }
            watchers.forEach { $0.resume() }
        }
    }

    func cancel() {
        let receivers = state.withLock { state -> [CheckedContinuation<TransportChunk, any Error>] in
            state.isCancelled = true
            defer { state.receivers.removeAll() }
            return state.receivers
        }
        receivers.forEach { $0.resume(throwing: Cancelled()) }
    }

    func untilAwaitingPeer() async {
        await withCheckedContinuation { continuation in
            let ready = state.withLock { state -> Bool in
                if state.hasReceiver { return true }
                state.watchers.append(continuation)
                return false
            }
            if ready { continuation.resume() }
        }
    }
}
