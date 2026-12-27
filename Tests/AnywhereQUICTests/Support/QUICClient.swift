//
//  QUICClient.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation
import Synchronization
import AnywhereCore
import TestbedSupport

final class QUICClient: Sendable {
    enum Failure: Error {
        case noStreamCredit
        case closed
    }

    // MARK: - Stream

    final class Stream: Sendable {
        let id: Int64
        private let connection: QUICConnection
        private let chunks: AsyncThrowingStream<Data, any Error>
        private let stops: AsyncStream<any Error>
        fileprivate let chunkSink: AsyncThrowingStream<Data, any Error>.Continuation
        fileprivate let stopSink: AsyncStream<any Error>.Continuation

        fileprivate init(id: Int64, connection: QUICConnection) {
            self.id = id
            self.connection = connection
            (chunks, chunkSink) = AsyncThrowingStream.makeStream()
            (stops, stopSink) = AsyncStream.makeStream()
        }

        func write(_ data: Data, fin: Bool = false) async throws {
            try await connection.writeStream(id, data: data, fin: fin)
        }

        func read() async throws -> Data? {
            var iterator = chunks.makeAsyncIterator()
            guard let chunk = try await iterator.next() else { return nil }
            connection.extendStreamOffset(id, count: chunk.count)
            return chunk
        }

        func readToEnd() async throws -> Data {
            var received = Data()
            while let chunk = try await read() {
                received.append(chunk)
            }
            return received
        }

        func sendingStopped() async -> (any Error)? {
            await stops.first { _ in true }
        }

        func exchange(_ command: Testbed.QUIC.Command, body: Data = Data()) async throws -> Data {
            try await write(command.line + body, fin: true)
            return try await readToEnd()
        }
    }

    // MARK: - Connection

    let datagrams: AsyncStream<Data>

    private let connection: QUICConnection
    private let streams = Mutex<[Int64: Stream]>([:])
    private let accepted: AsyncStream<Stream>
    private let acceptedSink: AsyncStream<Stream>.Continuation
    private let credits: AsyncStream<Void>
    private let closures: AsyncStream<any Error>

    init(_ connection: QUICConnection) {
        self.connection = connection
        let (datagrams, datagramSink) = AsyncStream<Data>.makeStream()
        let (credits, creditSink) = AsyncStream<Void>.makeStream()
        let (closures, closureSink) = AsyncStream<any Error>.makeStream()
        self.datagrams = datagrams
        self.credits = credits
        self.closures = closures
        (accepted, acceptedSink) = AsyncStream.makeStream()

        connection.handlers.withLock { handlers in
            handlers.streamData = { [weak self] id, chunks, fin in
                guard let stream = self?.stream(id) else { return }
                for chunk in chunks { stream.chunkSink.yield(chunk) }
                if fin { stream.chunkSink.finish() }
            }
            handlers.streamTermination = { [weak self] id, error, _ in
                self?.stream(id).chunkSink.finish(throwing: error)
            }
            handlers.streamSendingStopped = { [weak self] id, error in
                self?.stream(id).stopSink.yield(error)
            }
            handlers.datagram = { datagramSink.yield($0) }
            handlers.bidiCredit = { _ in creditSink.yield() }
            handlers.connectionClosed = { [weak self] error in
                closureSink.yield(error)
                closureSink.finish()
                datagramSink.finish()
                creditSink.finish()
                self?.finish(with: error)
            }
        }
    }

    func close() {
        connection.close()
    }

    func closure() async -> (any Error)? {
        await closures.first { _ in true }
    }

    func send(_ datagrams: [Data]) async throws {
        try await connection.writeDatagrams(datagrams)
    }

    // MARK: - Streams

    func openStream(bidirectional: Bool = true) throws -> Stream {
        guard let id = bidirectional ? connection.openBidiStream() : connection.openUniStream() else {
            throw Failure.noStreamCredit
        }
        return stream(id)
    }

    func openStreamOnceCredited() async throws -> Stream {
        while true {
            do {
                return try openStream()
            } catch Failure.noStreamCredit {
                guard await credits.first(where: { _ in true }) != nil else { throw Failure.closed }
            }
        }
    }

    func acceptStream() async throws -> Stream {
        guard let stream = await accepted.first(where: { _ in true }) else { throw Failure.closed }
        return stream
    }

    private func stream(_ id: Int64) -> Stream {
        let (stream, isAccepted) = streams.withLock { streams -> (Stream, Bool) in
            if let stream = streams[id] { return (stream, false) }
            let stream = Stream(id: id, connection: connection)
            streams[id] = stream
            return (stream, Self.isOpenedByServer(id))
        }
        if isAccepted { acceptedSink.yield(stream) }
        return stream
    }

    private static func isOpenedByServer(_ id: Int64) -> Bool {
        id & 1 == 1
    }

    private func finish(with error: any Error) {
        acceptedSink.finish()
        for stream in streams.withLock({ Array($0.values) }) {
            stream.chunkSink.finish(throwing: error)
            stream.stopSink.finish()
        }
    }

    // MARK: - Commands

    func request(
        _ command: Testbed.QUIC.Command,
        body: Data = Data(),
        bidirectional: Bool = true
    ) async throws -> Data {
        let stream = try openStream(bidirectional: bidirectional)
        guard bidirectional else {
            try await stream.write(command.line + body, fin: true)
            return try await acceptStream().readToEnd()
        }
        return try await stream.exchange(command, body: body)
    }

    func info() async throws -> Testbed.QUIC.Info {
        try JSONDecoder().decode(Testbed.QUIC.Info.self, from: try await request(.info))
    }
}

// MARK: - Failures

extension Error {
    var quicFailure: AnywhereError.QUIC? {
        guard case .quic(let failure)? = self as? AnywhereError else { return nil }
        return failure
    }
}
