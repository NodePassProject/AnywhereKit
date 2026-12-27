//
//  ThroughputTestRun.swift
//  Anywhere
//
//  Created by NodePassProject on 12/3/26.
//

import Foundation
import Synchronization
import AnywhereRuntime
import AnywhereCore

package nonisolated final class ThroughputTestRun: Sendable {
    package enum Outcome: Sendable {
        case finished(ThroughputTestResult)
        case unreachable
        case cancelled
    }

    package struct Progress: Sendable {
        package let elapsed: TimeInterval
        package let receivedBytes: Int64
    }

    private struct Streams {
        var senders: [Int32] = []
        var receivers: [Int32] = []
    }

    private final class Counter: Sendable {
        let bytes = Atomic<Int64>(0)
        let packets = Atomic<Int64>(0)
    }

    private static let loopback = "127.0.0.1"
    private static let datagramOverhead = 28
    private static let minimumPacketSize = 64
    private static let establishTimeout: TimeInterval = 5
    private static let streamBufferSize = 128 * 1024
    private static let datagramBufferSizes: [Int32] = [4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024]
    private static let drainLimit: TimeInterval = 0.5
    private static let drainQuietPeriod: TimeInterval = 0.1
    private static let pacingDebtLimit: TimeInterval = 0.01

    private let configuration: ThroughputTestConfiguration
    private let host: String
    private let packetSize: Int
    private let received: [Counter]
    private let sent: [Counter]
    private let descriptors = Mutex<[Int32]>([])
    private let cancelled = Atomic<Bool>(false)
    private let sendingStopped = Atomic<Bool>(false)
    private let receivingStopped = Atomic<Bool>(false)
    private let startedAt = Atomic<TimeInterval>(-1)

    package init(configuration: ThroughputTestConfiguration, mtu: Int, host: String = TunnelAddress.throughputTest) {
        self.configuration = configuration
        self.host = host
        self.packetSize = max(Self.minimumPacketSize, min(configuration.packetSize, mtu - Self.datagramOverhead))
        self.received = (0..<configuration.streams).map { _ in Counter() }
        self.sent = (0..<configuration.streams).map { _ in Counter() }
    }

    package var progress: Progress? {
        let start = startedAt.load(ordering: .relaxed)
        guard start >= 0 else { return nil }
        return Progress(elapsed: MonotonicClock.now - start, receivedBytes: receivedBytes)
    }

    package func run() async -> Outcome {
        await withCheckedContinuation { continuation in
            let thread = Thread { continuation.resume(returning: self.execute()) }
            thread.qualityOfService = .userInitiated
            thread.start()
        }
    }

    package func cancel() {
        cancelled.store(true, ordering: .relaxed)
        sendingStopped.store(true, ordering: .relaxed)
        receivingStopped.store(true, ordering: .relaxed)
    }

    // MARK: - Coordinator

    private var isCancelled: Bool { cancelled.load(ordering: .relaxed) }

    private var receivedBytes: Int64 {
        received.reduce(0) { $0 + $1.bytes.load(ordering: .relaxed) }
    }

    private var receivedPackets: Int64 {
        received.reduce(0) { $0 + $1.packets.load(ordering: .relaxed) }
    }

    private var sentPackets: Int64 {
        sent.reduce(0) { $0 + $1.packets.load(ordering: .relaxed) }
    }

    private func execute() -> Outcome {
        defer { closeAll() }
        let isStream = configuration.transport == .tcp
        guard let streams = isStream ? establishStreams() : establishDatagrams() else {
            return isCancelled ? .cancelled : .unreachable
        }

        let workers = DispatchGroup()
        for (index, descriptor) in streams.receivers.enumerated() {
            let counter = received[index]
            spawn(in: workers) {
                if isStream {
                    self.receiveStream(descriptor, into: counter)
                } else {
                    self.receiveDatagrams(descriptor, into: counter)
                }
            }
        }
        let start = MonotonicClock.now
        startedAt.store(start, ordering: .relaxed)
        for (index, descriptor) in streams.senders.enumerated() {
            let counter = sent[index]
            spawn(in: workers) {
                if isStream {
                    self.sendStream(descriptor)
                } else {
                    self.sendDatagrams(descriptor, counter: counter)
                }
            }
        }

        let deadline = start + TimeInterval(configuration.duration)
        while !isCancelled, MonotonicClock.now < deadline {
            usleep(20_000)
        }
        let elapsed = MonotonicClock.now - start
        let bytes = receivedBytes
        sendingStopped.store(true, ordering: .relaxed)
        if !isStream, !isCancelled { drain() }
        receivingStopped.store(true, ordering: .relaxed)
        workers.wait()

        guard !isCancelled, elapsed > 0 else { return .cancelled }
        let bitsPerSecond = Double(bytes) * 8 / elapsed
        guard !isStream else {
            return .finished(ThroughputTestResult(configuration: configuration, bitsPerSecond: bitsPerSecond))
        }
        let sentPackets = sentPackets
        let packetLoss = sentPackets > 0 ? max(0, 1 - Double(receivedPackets) / Double(sentPackets)) : nil
        return .finished(
            ThroughputTestResult(
                configuration: configuration,
                bitsPerSecond: bitsPerSecond,
                packetLoss: packetLoss,
                packetSize: packetSize
            )
        )
    }

    private func drain() {
        let limit = MonotonicClock.now + Self.drainLimit
        var lastCount = receivedPackets
        var quietSince = MonotonicClock.now
        while MonotonicClock.now < limit {
            usleep(20_000)
            let count = receivedPackets
            let now = MonotonicClock.now
            if count != lastCount {
                lastCount = count
                quietSince = now
            } else if now - quietSince >= Self.drainQuietPeriod {
                return
            }
        }
    }

    private func spawn(in group: DispatchGroup, _ body: @escaping @Sendable () -> Void) {
        group.enter()
        let thread = Thread {
            body()
            group.leave()
        }
        thread.qualityOfService = .userInitiated
        thread.start()
    }

    // MARK: - Sockets

    private func open(_ address: SocketAddress, type: Int32) -> Int32 {
        let descriptor = address.makeSocket(type: type)
        if descriptor >= 0 { descriptors.withLock { $0.append(descriptor) } }
        return descriptor
    }

    private func closeAll() {
        let isStream = configuration.transport == .tcp
        for descriptor in descriptors.withLock({ $0 }) {
            if isStream {
                var value = linger(l_onoff: 1, l_linger: 0)
                _ = setsockopt(descriptor, SOL_SOCKET, SO_LINGER, &value, socklen_t(MemoryLayout<linger>.size))
            }
            close(descriptor)
        }
        descriptors.withLock { $0.removeAll() }
    }

    private static func wait(_ descriptor: Int32, for events: Int32, milliseconds: Int32) -> Bool {
        var entry = pollfd(fd: descriptor, events: Int16(events), revents: 0)
        return poll(&entry, 1, milliseconds) > 0
    }

    private static func makeBuffer(_ byteCount: Int) -> UnsafeMutableRawPointer {
        let buffer = UnsafeMutableRawPointer.allocate(byteCount: byteCount, alignment: 16)
        buffer.initializeMemory(as: UInt8.self, repeating: 0, count: byteCount)
        return buffer
    }

    // MARK: - TCP

    private func establishStreams() -> Streams? {
        guard let local = SocketAddress(ipLiteral: Self.loopback, port: 0) else { return nil }
        let listener = open(local, type: SOCK_STREAM)
        guard listener >= 0, local.bind(listener) == 0, listen(listener, 16) == 0,
              let port = SocketAddress.local(of: listener)?.port,
              let target = SocketAddress(ipLiteral: host, port: port) else { return nil }

        var clients: [Int32] = []
        for _ in 0..<configuration.streams {
            let client = open(target, type: SOCK_STREAM)
            guard client >= 0 else { return nil }
            let code = target.connect(client)
            guard code == 0 || code == EINPROGRESS else { return nil }
            clients.append(client)
        }

        let deadline = MonotonicClock.now + Self.establishTimeout
        for client in clients {
            while !Self.wait(client, for: POLLOUT, milliseconds: 100) {
                guard !isCancelled, MonotonicClock.now < deadline else { return nil }
            }
            guard SocketAddress.option(client, SOL_SOCKET, SO_ERROR) == 0 else { return nil }
        }

        var servers: [Int32] = []
        while servers.count < clients.count {
            guard !isCancelled, MonotonicClock.now < deadline,
                  clients.allSatisfy({ SocketAddress.option($0, SOL_SOCKET, SO_ERROR) == 0 }) else { return nil }
            guard Self.wait(listener, for: POLLIN, milliseconds: 100) else { continue }
            let server = accept(listener, nil, nil)
            guard server >= 0 else { continue }
            _ = fcntl(server, F_SETFL, fcntl(server, F_GETFL) | O_NONBLOCK)
            SocketAddress.setOption(server, SOL_SOCKET, SO_NOSIGPIPE, 1)
            descriptors.withLock { $0.append(server) }
            servers.append(server)
        }

        switch configuration.direction {
        case .upload: return Streams(senders: clients, receivers: servers)
        case .download: return Streams(senders: servers, receivers: clients)
        }
    }

    private func sendStream(_ descriptor: Int32) {
        let buffer = Self.makeBuffer(Self.streamBufferSize)
        defer { buffer.deallocate() }
        while !sendingStopped.load(ordering: .relaxed) {
            if send(descriptor, buffer, Self.streamBufferSize, 0) >= 0 { continue }
            switch errno {
            case EINTR: continue
            case EAGAIN: _ = Self.wait(descriptor, for: POLLOUT, milliseconds: 100)
            default: return
            }
        }
    }

    private func receiveStream(_ descriptor: Int32, into counter: Counter) {
        let byteCount = Self.streamBufferSize * 2
        let buffer = Self.makeBuffer(byteCount)
        defer { buffer.deallocate() }
        while !receivingStopped.load(ordering: .relaxed) {
            let count = recv(descriptor, buffer, byteCount, 0)
            if count > 0 {
                counter.bytes.add(Int64(count), ordering: .relaxed)
                continue
            }
            if count == 0 { return }
            switch errno {
            case EINTR: continue
            case EAGAIN: _ = Self.wait(descriptor, for: POLLIN, milliseconds: 100)
            default: return
            }
        }
    }

    // MARK: - UDP

    private func establishDatagrams() -> Streams? {
        guard let local = SocketAddress(ipLiteral: Self.loopback, port: 0) else { return nil }
        var servers: [Int32] = []
        var clients: [Int32] = []
        for _ in 0..<configuration.streams {
            let server = open(local, type: SOCK_DGRAM)
            guard server >= 0, local.bind(server) == 0,
                  let port = SocketAddress.local(of: server)?.port,
                  let target = SocketAddress(ipLiteral: host, port: port) else { return nil }
            let client = open(target, type: SOCK_DGRAM)
            guard client >= 0, target.connect(client) == 0 else { return nil }
            Self.enlargeReceiveBuffer(server)
            Self.enlargeReceiveBuffer(client)
            servers.append(server)
            clients.append(client)
        }

        var pending = Set(servers.indices)
        let deadline = MonotonicClock.now + Self.establishTimeout
        var probe: UInt8 = 0
        while !pending.isEmpty {
            guard !isCancelled, MonotonicClock.now < deadline else { return nil }
            for index in pending {
                if send(clients[index], &probe, 1, 0) < 0, errno == ECONNREFUSED { return nil }
            }
            var entries = pending.map { pollfd(fd: servers[$0], events: Int16(POLLIN), revents: 0) }
            _ = poll(&entries, nfds_t(entries.count), 100)
            for index in pending where Self.adoptPeer(servers[index]) {
                pending.remove(index)
            }
        }

        switch configuration.direction {
        case .upload: return Streams(senders: clients, receivers: servers)
        case .download: return Streams(senders: servers, receivers: clients)
        }
    }

    private static func enlargeReceiveBuffer(_ descriptor: Int32) {
        for size in datagramBufferSizes {
            var size = size
            if setsockopt(descriptor, SOL_SOCKET, SO_RCVBUF, &size, socklen_t(MemoryLayout<Int32>.size)) == 0 { return }
        }
    }

    private static func adoptPeer(_ descriptor: Int32) -> Bool {
        var scratch: UInt8 = 0
        var storage = sockaddr_storage()
        var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let count = withUnsafeMutablePointer(to: &storage) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                recvfrom(descriptor, &scratch, 1, 0, $0, &length)
            }
        }
        guard count >= 0, let peer = SocketAddress(storage) else { return false }
        return peer.connect(descriptor) == 0
    }

    private func sendDatagrams(_ descriptor: Int32, counter: Counter) {
        let buffer = Self.makeBuffer(packetSize)
        defer { buffer.deallocate() }
        let interval = configuration.bitrate.map { Double(packetSize * 8) / Double($0) }
        var next = MonotonicClock.now
        while !sendingStopped.load(ordering: .relaxed) {
            if interval != nil {
                let now = MonotonicClock.now
                if now < next {
                    usleep(UInt32(min(next - now, 0.001) * 1_000_000))
                    continue
                }
                if now - next > Self.pacingDebtLimit { next = now }
            }
            if send(descriptor, buffer, packetSize, 0) >= 0 {
                counter.packets.add(1, ordering: .relaxed)
                if let interval { next += interval }
                continue
            }
            switch errno {
            case EINTR: continue
            case EAGAIN, ENOBUFS, ECONNREFUSED: usleep(100)
            default: return
            }
        }
    }

    private func receiveDatagrams(_ descriptor: Int32, into counter: Counter) {
        let byteCount = packetSize + 1
        let buffer = Self.makeBuffer(byteCount)
        defer { buffer.deallocate() }
        while !receivingStopped.load(ordering: .relaxed) {
            let count = recv(descriptor, buffer, byteCount, 0)
            if count == packetSize {
                counter.packets.add(1, ordering: .relaxed)
                counter.bytes.add(Int64(count), ordering: .relaxed)
                continue
            }
            if count >= 0 { continue }
            switch errno {
            case EINTR, ECONNREFUSED: continue
            case EAGAIN: _ = Self.wait(descriptor, for: POLLIN, milliseconds: 20)
            default: return
            }
        }
    }
}
