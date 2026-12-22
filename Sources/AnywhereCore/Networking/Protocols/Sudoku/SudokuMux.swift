//
//  SudokuMux.swift
//  Anywhere
//
//  Created by saba-futai on 12/15/26.
//

import Foundation
import Synchronization

nonisolated enum SudokuMux {
    static let data: UInt8 = 0x00, open: UInt8 = 0x01, fin: UInt8 = 0x02, reset: UInt8 = 0x03
    static let window: UInt8 = 0x04, datagram: UInt8 = 0x05, ping: UInt8 = 0x06, pong: UInt8 = 0x07

    static let kindStream: UInt8 = 0x00
    static let kindDatagram: UInt8 = 0x01

    static let maxPayload = 16 << 10
    static let initialWindow = 256 << 10
    static let maxWindow = 16 << 20
    static let batchSize = 64 << 10
    static let datagramQueue = 64 << 10
    static let maxUrgent = 1 << 20
    static let datagramBacklog = 128

    static let second: Int64 = 1_000_000_000
    static let minimumTick = 10 * second
    static let probeAfter = 10 * second
    static let silentPing = 120 * second
    static let pongTimeout = 30 * second
    static let retireAfter = 60 * second

    static let streamReset = SudokuError.violation("sudoku mux: stream reset")
    static let violation = SudokuError.violation("sudoku mux: protocol violation")
    static let silent = SudokuError.violation("sudoku mux: no reply from the server")

    static func now() -> Int64 { Int64(clock_gettime_nsec_np(CLOCK_UPTIME_RAW)) }

    static func appendFrame(_ b: inout Data, _ type: UInt8, _ id: UInt32, _ p: Data = Data()) {
        let h = (type, UInt8(truncatingIfNeeded: id >> 24), UInt8(truncatingIfNeeded: id >> 16),
                 UInt8(truncatingIfNeeded: id >> 8), UInt8(truncatingIfNeeded: id),
                 UInt8(truncatingIfNeeded: p.count >> 8), UInt8(truncatingIfNeeded: p.count))
        withUnsafeBytes(of: h) { b.append(contentsOf: $0) }
        b.append(p)
    }

    static func uint32(_ v: Int) -> Data {
        Data([UInt8(truncatingIfNeeded: v >> 24), UInt8(truncatingIfNeeded: v >> 16),
              UInt8(truncatingIfNeeded: v >> 8), UInt8(truncatingIfNeeded: v)])
    }

    static func bigEndian<T: FixedWidthInteger>(_ b: Data, _ at: Data.Index, as: T.Type) -> T {
        var v: T = 0
        for i in 0..<MemoryLayout<T>.size { v = v << 8 | T(b[at + i]) }
        return v
    }
}

nonisolated final class SudokuSignal: Sendable {
    private struct State {
        var pending = false
        var waiter: CheckedContinuation<Void, Never>?
    }
    private let state = Mutex(State())

    func notify() {
        state.withLock { s -> CheckedContinuation<Void, Never>? in
            guard let w = s.waiter else {
                s.pending = true
                return nil
            }
            s.waiter = nil
            return w
        }?.resume()
    }

    func wait() async {
        await withCheckedContinuation { c in
            let now = state.withLock { s -> Bool in
                if s.pending {
                    s.pending = false
                    return true
                }
                s.waiter = c
                return false
            }
            if now { c.resume() }
        }
    }
}

// MARK: - Session

nonisolated final class SudokuMuxSession: Sendable {
    private let connection: SudokuConnection

    private struct State {
        var streams: [UInt32: SudokuMuxStream] = [:]
        var nextID: UInt32 = 1
        var error: Error?
        var retired = false
        var empty: Int64
    }
    private let state: Mutex<State>

    private struct Writer {
        var urgent = Data()
        var ready: [SudokuMuxStream] = []
        var queued: Set<UInt32> = []
    }
    private let writer = Mutex(Writer())
    private let wake = SudokuSignal()

    private let done = Atomic<Bool>(false)
    let rtt = Atomic<Int64>(0)
    private let lastReceived: Atomic<Int64>
    private let pinged = Atomic<Int64>(0)
    private let busy = Atomic<Bool>(false)
    private let closing = Atomic<Int64>(0)
    private let keepalive = Mutex<Task<Void, Never>?>(nil)

    init(connection: SudokuConnection) {
        self.connection = connection
        let now = SudokuMux.now()
        state = Mutex(State(empty: now))
        lastReceived = Atomic(now)
        Task { await self.readLoop() }
        Task { await self.writeLoop() }
        keepalive.withLock { $0 = Task { await self.keepaliveLoop() } }
    }

    var isDone: Bool { done.load(ordering: .acquiring) }

    func open(kind: UInt8, address: Data) throws -> SudokuMuxStream {
        let now = SudokuMux.now()
        let (stream, end) = state.withLock { s -> (SudokuMuxStream?, Bool) in
            if s.error != nil || retire(&s, now) { return (nil, s.error == nil && s.streams.isEmpty) }
            let opened = SudokuMuxStream(session: self, id: s.nextID, now: now)
            s.streams[s.nextID] = opened
            s.nextID += 2
            return (opened, false)
        }
        guard let stream else {
            if end { self.end() }
            throw SudokuError.closed
        }
        var p = Data([kind])
        p.append(address)
        control(SudokuMux.open, stream.id, p)
        return stream
    }

    func close() { fail(SudokuError.closed) }

    private func fail(_ error: Error) {
        let streams = state.withLock { s -> [SudokuMuxStream]? in
            guard s.error == nil else { return nil }
            s.error = error
            defer { s.streams.removeAll() }
            return Array(s.streams.values)
        }
        guard let streams else { return }
        done.store(true, ordering: .releasing)
        connection.close()
        wake.notify()
        keepalive.withLock { $0?.cancel() }
        for stream in streams { stream.end(error) }
    }

    func remove(_ id: UInt32) {
        let end = state.withLock { s -> Bool in
            s.streams[id] = nil
            if s.streams.isEmpty { s.empty = SudokuMux.now() }
            return s.retired && s.streams.isEmpty
        }
        if end { self.end() }
    }

    private func retire(_ s: inout State, _ now: Int64) -> Bool {
        if !s.retired && (now - lastReceived.load(ordering: .relaxed) > SudokuMux.retireAfter ||
                          s.streams.isEmpty && now - s.empty > SudokuMux.retireAfter) {
            s.retired = true
        }
        return s.retired
    }

    private func end() {
        let now = SudokuMux.now()
        if closing.compareExchange(expected: 0, desired: now, ordering: .relaxed).exchanged {
            sendPing(now)
        }
    }

    // MARK: Writing

    func control(_ type: UInt8, _ id: UInt32, _ p: Data = Data()) {
        guard !isDone else { return }
        let abusive = writer.withLock { w -> Bool in
            SudokuMux.appendFrame(&w.urgent, type, id, p)
            return w.urgent.count > SudokuMux.maxUrgent
        }
        if abusive { fail(SudokuMux.violation) }
        wake.notify()
    }

    func datagram(_ id: UInt32, _ p: Data) {
        guard !isDone else { return }
        writer.withLock { w in
            if w.urgent.count < SudokuMux.datagramQueue { SudokuMux.appendFrame(&w.urgent, SudokuMux.datagram, id, p) }
        }
        wake.notify()
    }

    func schedule(_ stream: SudokuMuxStream) {
        writer.withLock { w in
            if w.queued.insert(stream.id).inserted { w.ready.append(stream) }
        }
        wake.notify()
    }

    private func batch() -> Data {
        writer.withLock { w in
            var b = w.urgent
            w.urgent = Data()
            let end = b.count + SudokuMux.batchSize
            if !w.ready.isEmpty { b.reserveCapacity(end + SudokuMux.maxPayload + 7) }
            while b.count < end, !w.ready.isEmpty {
                let stream = w.ready.removeFirst()
                if stream.take(&b) {
                    w.ready.append(stream)
                } else {
                    w.queued.remove(stream.id)
                }
            }
            return b
        }
    }

    private func writeLoop() async {
        while true {
            await wake.wait()
            if isDone { return }
            probe()
            while true {
                let b = batch()
                if b.isEmpty { break }
                do {
                    try await connection.write(b)
                } catch {
                    fail(error)
                    return
                }
            }
        }
    }

    // MARK: Reading

    private func readLoop() async {
        var buffer = Data()
        do {
            while true {
                let chunk = try await connection.read()
                if buffer.isEmpty { buffer = chunk } else { buffer.append(chunk) }
                var i = buffer.startIndex
                while buffer.endIndex - i >= 7 {
                    let n = Int(buffer[i + 5]) << 8 | Int(buffer[i + 6])
                    guard n <= SudokuMux.maxPayload else { throw SudokuMux.violation }
                    guard buffer.endIndex - i - 7 >= n else { break }
                    lastReceived.store(SudokuMux.now(), ordering: .relaxed)
                    try handle(buffer[i], SudokuMux.bigEndian(buffer, i + 1, as: UInt32.self), buffer[(i + 7)..<(i + 7 + n)])
                    i += 7 + n
                }
                buffer = i == buffer.endIndex ? Data() : Data(buffer[i...])
            }
        } catch {
            fail(error)
        }
    }

    private func handle(_ type: UInt8, _ id: UInt32, _ p: Data) throws {
        if type != SudokuMux.ping && type != SudokuMux.pong { busy.store(true, ordering: .relaxed) }
        switch type {
        case SudokuMux.ping:
            control(SudokuMux.pong, 0, Data(p))
            return
        case SudokuMux.pong:
            if p.count == 8 {
                let t = SudokuMux.bigEndian(p, p.startIndex, as: Int64.self)
                if t == pinged.load(ordering: .relaxed) { sampleRTT(SudokuMux.now() - t) }
                if t == closing.load(ordering: .relaxed) { throw SudokuError.closed }
            }
            return
        case SudokuMux.open:
            throw SudokuMux.violation
        case 0x80...:
            return
        case (SudokuMux.pong + 1)...:
            throw SudokuMux.violation
        default:
            break
        }
        guard let stream = state.withLock({ $0.streams[id] }) else { return }
        switch type {
        case SudokuMux.data:
            try stream.receive(p)
        case SudokuMux.fin:
            stream.receiveFin()
        case SudokuMux.reset:
            stream.abort()
        case SudokuMux.window:
            guard p.count == 4 else { throw SudokuMux.violation }
            stream.addCredit(Int(SudokuMux.bigEndian(p, p.startIndex, as: UInt32.self)))
        default:
            stream.receiveDatagram(p)
        }
    }

    private func sampleRTT(_ d: Int64) {
        let d = max(d, 1)
        let old = rtt.load(ordering: .relaxed)
        rtt.store(old == 0 ? d : (7 * old + d) / 8, ordering: .relaxed)
    }

    // MARK: Liveness

    private func keepaliveLoop() async {
        while !isDone {
            try? await Task.sleep(nanoseconds: UInt64(SudokuMux.minimumTick + Int64.random(in: 0..<SudokuMux.minimumTick)))
            if isDone || Task.isCancelled { return }
            check(SudokuMux.now())
        }
    }

    private func check(_ now: Int64) {
        let received = lastReceived.load(ordering: .relaxed), last = pinged.load(ordering: .relaxed)
        if last > received && now - last > SudokuMux.pongTimeout {
            fail(SudokuMux.silent)
            return
        }
        if busy.exchange(false, ordering: .relaxed) || now - received > SudokuMux.silentPing {
            ping(now)
        }
        let end = state.withLock { s in s.error == nil && retire(&s, now) && s.streams.isEmpty }
        if end { self.end() }
    }

    private func probe() {
        let now = SudokuMux.now()
        if pinged.load(ordering: .relaxed) == 0 || now - lastReceived.load(ordering: .relaxed) > SudokuMux.probeAfter {
            ping(now)
        }
    }

    private func ping(_ now: Int64) {
        if pinged.load(ordering: .relaxed) <= lastReceived.load(ordering: .relaxed) { sendPing(now) }
    }

    private func sendPing(_ now: Int64) {
        pinged.store(now, ordering: .relaxed)
        var p = SudokuMux.uint32(Int(now >> 32))
        p.append(SudokuMux.uint32(Int(now & 0xffff_ffff)))
        control(SudokuMux.ping, 0, p)
    }
}

// MARK: - Stream

nonisolated final class SudokuMuxStream: Sendable {
    let id: UInt32
    private let session: SudokuMuxSession

    private struct State {
        var buffer = Data()
        var unacked = 0
        var window = SudokuMux.initialWindow
        var epoch: Int64
        var credit = SudokuMux.initialWindow
        var out = Data()
        var taken = 0
        var readError: Error?
        var writeError: Error?
        var finSent = false
        var finReceived = false
        var closed = false
        var datagrams: [Data] = []

        mutating func end(_ error: Error) {
            if readError == nil && !finReceived { readError = error }
            if writeError == nil { writeError = error }
            out = Data()
        }
    }
    private let state: Mutex<State>
    private let readable = SudokuSignal()
    private let writable = SudokuSignal()

    fileprivate init(session: SudokuMuxSession, id: UInt32, now: Int64) {
        self.session = session
        self.id = id
        state = Mutex(State(epoch: now))
    }

    func read() async throws -> Data? {
        while true {
            let (data, increment) = try state.withLock { s -> (Data?, Int) in
                if !s.buffer.isEmpty {
                    let d = s.buffer
                    s.buffer = Data()
                    return (d, consumed(&s, d.count))
                }
                if let e = s.readError { throw e }
                return (s.finReceived ? Data() : nil, 0)
            }
            if increment > 0 { session.control(SudokuMux.window, id, SudokuMux.uint32(increment)) }
            if let data { return data.isEmpty ? nil : data }
            await readable.wait()
        }
    }

    private func consumed(_ s: inout State, _ n: Int) -> Int {
        s.unacked += n
        guard s.unacked >= s.window / 4 else { return 0 }
        var increment = s.unacked
        s.unacked = 0
        let now = SudokuMux.now()
        if s.window < SudokuMux.maxWindow && Double(now - s.epoch) * Double(s.window) < Double(increment) * 2 * Double(session.rtt.load(ordering: .relaxed)) {
            increment += s.window
            s.window *= 2
        }
        s.epoch = now
        return increment
    }

    func write(_ data: Data) async throws {
        guard !data.isEmpty else { return }
        let ready = try state.withLock { s -> Bool in
            if let e = s.writeError { throw e }
            s.out = data
            s.taken = 0
            return s.credit > 0
        }
        if ready { session.schedule(self) }
        while true {
            await writable.wait()
            let finished = try state.withLock { s -> Bool in
                if let e = s.writeError {
                    s.out = Data()
                    throw e
                }
                return s.out.isEmpty
            }
            if finished { return }
        }
    }

    fileprivate func take(_ b: inout Data) -> Bool {
        state.withLock { s in
            let n = min(s.out.count - s.taken, s.credit, SudokuMux.maxPayload)
            guard n > 0 else { return false }
            let start = s.out.startIndex + s.taken
            SudokuMux.appendFrame(&b, SudokuMux.data, id, s.out[start..<(start + n)])
            s.taken += n
            s.credit -= n
            if s.taken == s.out.count {
                s.out = Data()
                writable.notify()
                return false
            }
            return s.credit > 0
        }
    }

    func closeWrite() {
        let done = state.withLock { s -> Bool? in
            guard s.writeError == nil else { return nil }
            s.writeError = SudokuError.closed
            s.finSent = true
            return s.finReceived
        }
        guard let done else { return }
        session.control(SudokuMux.fin, id)
        if done { session.remove(id) }
    }

    func close() {
        let frame = state.withLock { s -> UInt8?? in
            guard !s.closed else { return nil }
            s.closed = true
            let graceful = s.finReceived, finSent = s.finSent
            s.end(SudokuError.closed)
            s.buffer = Data()
            s.datagrams = []
            return !graceful ? SudokuMux.reset : !finSent ? SudokuMux.fin : .some(nil)
        }
        guard let frame else { return }
        readable.notify()
        writable.notify()
        if let frame { session.control(frame, id) }
        session.remove(id)
    }

    func end(_ error: Error) {
        state.withLock { $0.end(error) }
        readable.notify()
        writable.notify()
    }

    fileprivate func receive(_ p: Data) throws {
        try state.withLock { s in
            if s.closed { return }
            if s.finReceived || s.buffer.count + p.count > s.window { throw SudokuMux.violation }
            s.buffer.append(p)
        }
        readable.notify()
    }

    fileprivate func receiveFin() {
        let done = state.withLock { s -> Bool in
            s.finReceived = true
            return s.finSent
        }
        readable.notify()
        if done { session.remove(id) }
    }

    fileprivate func addCredit(_ n: Int) {
        let pending = state.withLock { s -> Bool in
            s.credit += n
            return s.out.count > s.taken
        }
        if pending { session.schedule(self) }
    }

    fileprivate func abort() {
        end(SudokuMux.streamReset)
        session.remove(id)
    }

    fileprivate func receiveDatagram(_ p: Data) {
        let queued = state.withLock { s -> Bool in
            guard !s.closed, s.datagrams.count < SudokuMux.datagramBacklog else { return false }
            s.datagrams.append(Data(p))
            return true
        }
        if queued { readable.notify() }
    }

    func readDatagram() async throws -> Data? {
        while true {
            let d = try state.withLock { s -> Data?? in
                if !s.datagrams.isEmpty { return s.datagrams.removeFirst() }
                if let e = s.readError { throw e }
                return s.finReceived ? .some(nil) : nil
            }
            if let d { return d }
            await readable.wait()
        }
    }

    func writeDatagram(_ p: Data) throws {
        guard p.count <= SudokuMux.maxPayload else { throw SudokuError.violation("sudoku mux: datagram too large") }
        if let e = state.withLock({ $0.writeError }) { throw e }
        session.datagram(id, p)
    }
}

// MARK: - Pool

nonisolated final class SudokuMuxPool: Sendable {
    private let dial: @Sendable () async throws -> SudokuConnection
    private let slots = [SudokuMuxSlot(), SudokuMuxSlot()]
    private let next = Atomic<Int>(0)

    init(dial: @escaping @Sendable () async throws -> SudokuConnection) {
        self.dial = dial
    }

    func open(kind: UInt8, address: Data) async throws -> SudokuMuxStream {
        let slot = slots[next.add(1, ordering: .relaxed).newValue % slots.count]
        let dial: @Sendable () async throws -> SudokuMuxSession = { [dial] in SudokuMuxSession(connection: try await dial()) }
        let session = try await slot.get(replacing: nil, dial)
        do {
            return try session.open(kind: kind, address: address)
        } catch {
            return try await slot.get(replacing: session, dial).open(kind: kind, address: address)
        }
    }

    func closeAll() {
        for slot in slots { slot.close() }
    }
}

nonisolated final class SudokuMuxSlot: Sendable {
    private struct State {
        var value: SudokuMuxSession?
        var dialing: Task<SudokuMuxSession, Error>?
        var closed = false
    }
    private let state = Mutex(State())

    func get(replacing old: SudokuMuxSession?, _ dial: @escaping @Sendable () async throws -> SudokuMuxSession) async throws -> SudokuMuxSession {
        let (live, dialing) = try state.withLock { s -> (SudokuMuxSession?, Task<SudokuMuxSession, Error>?) in
            if s.closed { throw SudokuError.closed }
            if let current = s.value, current !== old, !current.isDone { return (current, nil) }
            if let dialing = s.dialing { return (nil, dialing) }
            let dialing = Task { try await dial() }
            s.dialing = dialing
            return (nil, dialing)
        }
        guard let task = dialing else { return live! }
        let result = await task.result
        let closed = state.withLock { s -> Bool in
            if s.dialing == task {
                s.dialing = nil
                if case .success(let value) = result { s.value = value }
            }
            return s.closed
        }
        let value = try result.get()
        if closed {
            value.close()
            throw SudokuError.closed
        }
        return value
    }

    func close() {
        let (value, dialing) = state.withLock { s in
            s.closed = true
            defer { s.value = nil; s.dialing = nil }
            return (s.value, s.dialing)
        }
        value?.close()
        dialing?.cancel()
    }
}
