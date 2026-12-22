//
//  SudokuHTTPMask.swift
//  Anywhere
//
//  Created by saba-futai on 12/15/26.
//

import CryptoKit
import Foundation
import Synchronization

// MARK: - Route

nonisolated final class SudokuRoute: Sendable {
    let configuration: ProxyConfiguration
    private let directDialHost: String
    private let chain: [ProxyConfiguration]
    private let useResolvedAddressForDirectDial: Bool
    private let tunnel: Mutex<ProxyConnection?>

    init(_ client: ProxyClient) {
        configuration = client.configuration
        directDialHost = client.directDialHost
        useResolvedAddressForDirectDial = client.useResolvedAddressForDirectDial
        tunnel = Mutex(client.takeChainTunnel())
        if let chain = configuration.chain, !chain.isEmpty {
            self.chain = chain
        } else {
            chain = client.parentChain
        }
    }

    var authority: String {
        let host = configuration.serverAddress
        return (host.contains(":") ? "[\(host)]" : host) + ":\(configuration.serverPort)"
    }

    func connect() async throws -> ProxyConnection {
        if let tunnel = tunnel.withLock({ t in defer { t = nil }; return t }) { return tunnel }
        return try await ProxyClient.withChainTunnel(
            through: chain,
            to: (configuration.serverAddress, configuration.serverPort),
            useResolvedAddressForDirectDial: useResolvedAddressForDirectDial
        ) { chainTunnel in
            if let chainTunnel { return chainTunnel }
            let transport = TCPTransport(host: directDialHost, port: configuration.serverPort, resolution: .proxies)
            try await transport.connect()
            return DirectProxyConnection(transport: transport)
        }
    }

    func close() {
        tunnel.withLock { t in defer { t = nil }; return t }?.cancel()
    }
}

// MARK: - Dialer

nonisolated final class SudokuHTTPMask: Sendable {
    static let kindPush: UInt8 = 0
    static let kindPull: UInt8 = 1
    static let pushers = 4
    static let window: UInt32 = 16
    static let maxPush = 256 << 10
    static let maxBuffer = 1 << 20
    static let status = AnywhereError.proxy(.sudoku, .protocolViolation(detail: "httpmask: unexpected response"))

    private let key: Data
    private let prefix: String
    private let http: SudokuHTTP
    private let route: SudokuRoute

    init(_ sudoku: SudokuConfiguration, route: SudokuRoute) throws {
        self.route = route
        key = Data(SHA256.hash(data: Data(("\(sudokuLabel) \(sudokuMaskParameter)" + sudoku.serverKey).utf8)))
        let rest = sudoku.httpMask.host.isEmpty ? Substring(route.authority) : sudoku.httpMask.host[...]
        let slash = rest.firstIndex { "/?#".contains($0) } ?? rest.endIndex
        let authority = String(rest[..<slash])
        var path = rest[slash...].prefix { $0 != "?" && $0 != "#" }
        while path.last == "/" { path.removeLast() }
        prefix = path + "/"
        guard !authority.isEmpty else {
            throw AnywhereError.proxy(.sudoku, .invalidConfiguration(detail: "httpmask: no host"))
        }
        let serverName = authority.hasPrefix("[")
            ? String(authority.dropFirst().prefix { $0 != "]" })
            : String(authority.prefix { $0 != ":" })
        http = SudokuHTTP(route, authority: authority, serverName: sudoku.httpMask.tls ? serverName : nil)
    }

    func dial() -> ProxyConnection { SudokuHTTPMaskConnection(self) }

    func close() {
        http.close()
        route.close()
    }

    func post(_ kind: UInt8, _ sessionID: Data, _ sequence: UInt32, _ body: Data) async throws -> any SudokuHTTPResponse {
        try await http.post(path(kind, sessionID, sequence), body)
    }

    private func path(_ kind: UInt8, _ sessionID: Data, _ sequence: UInt32) -> String {
        var b = sudokuRandom(12)
        let stream = sudokuSHAKE256(key + b, count: 21)
        var field = sessionID
        field.append(kind)
        field.append(contentsOf: [UInt8(sequence >> 24), UInt8(truncatingIfNeeded: sequence >> 16), UInt8(truncatingIfNeeded: sequence >> 8), UInt8(truncatingIfNeeded: sequence)])
        b.append(contentsOf: zip(field, stream).map { $0 ^ $1 })
        b.append(contentsOf: HMAC<SHA256>.authenticationCode(for: b, using: SymmetricKey(data: key)).prefix(8))
        b.append(sudokuRandom(Int(UInt8.random(in: 0...255) & 15)))
        return prefix + b.base64URLEncodedString()
    }
}

nonisolated func sudokuRandom(_ n: Int) -> Data {
    Data((0..<n).map { _ in UInt8.random(in: 0...255) })
}

// MARK: - Connection

nonisolated final class SudokuHTTPMaskConnection: ProxyConnection {
    private struct State {
        var writeBuffer = Data()
        var sequence: UInt32 = 0
        var low: UInt32 = 0
        var acks = Set<UInt32>()
        var pushes: [UInt32: Task<Void, Never>] = [:]
        var pull: (any SudokuHTTPResponse)?
        var pulls: UInt32 = 0
        var pulling: Task<any SudokuHTTPResponse, Error>?
        var error: Error?
    }
    private let mask: SudokuHTTPMask
    private let sessionID = sudokuRandom(16)
    private let state = Mutex(State())
    private let writable = SudokuSignal()

    init(_ mask: SudokuHTTPMask) { self.mask = mask }

    var isConnected: Bool { state.withLock { $0.error == nil } }

    func sendRaw(_ data: Data) async throws {
        while try state.withLock({ s -> Bool in
            if let e = s.error { throw e }
            guard s.writeBuffer.count < SudokuHTTPMask.maxBuffer else { return true }
            if s.writeBuffer.isEmpty { s.writeBuffer = data } else { s.writeBuffer.append(data) }
            return false
        }) {
            await writable.wait()
        }
        push()
    }

    func receiveRaw() async throws -> Data? {
        while true {
            let current = state.withLock { $0.pull }
            let pull = if let current { current } else { try await nextPull() }
            do {
                if let d = try await pull.read() {
                    if d.isEmpty { continue }
                    return d
                }
            } catch {
                fail(error)
                throw error
            }
            state.withLock { s in if s.pull === pull { s.pull = nil } }
            pull.close()
        }
    }

    func cancel() { fail(SudokuError.closed) }

    private func nextPull() async throws -> any SudokuHTTPResponse {
        let task = try state.withLock { s in
            if let e = s.error { throw e }
            let sequence = s.pulls
            s.pulls &+= 1
            let task = Task { [mask, sessionID] in try await mask.post(SudokuHTTPMask.kindPull, sessionID, sequence, Data()) }
            s.pulling = task
            return task
        }
        do {
            let pull = try await task.value
            let kept = state.withLock { s -> Bool in
                s.pulling = nil
                guard s.error == nil else { return false }
                s.pull = pull
                return true
            }
            guard kept else {
                pull.close()
                throw SudokuError.closed
            }
            return pull
        } catch {
            fail(error)
            throw error
        }
    }

    private func push() {
        state.withLock { s in
            while s.error == nil, !s.writeBuffer.isEmpty, s.pushes.count < SudokuHTTPMask.pushers, s.sequence &- s.low < SudokuHTTPMask.window {
                let body: Data
                if s.writeBuffer.count <= SudokuHTTPMask.maxPush {
                    body = s.writeBuffer
                    s.writeBuffer = Data()
                } else {
                    let end = s.writeBuffer.startIndex + SudokuHTTPMask.maxPush
                    body = s.writeBuffer.subdata(in: s.writeBuffer.startIndex..<end)
                    s.writeBuffer.removeSubrange(..<end)
                }
                let sequence = s.sequence
                s.sequence &+= 1
                s.pushes[sequence] = Task { await self.run(sequence, body) }
            }
        }
        writable.notify()
    }

    private func run(_ sequence: UInt32, _ body: Data) async {
        do {
            let response = try await mask.post(SudokuHTTPMask.kindPush, sessionID, sequence, body)
            while try await response.read() != nil {}
        } catch {
            return fail(error)
        }
        state.withLock { s in
            s.pushes[sequence] = nil
            s.acks.insert(sequence)
            while s.acks.remove(s.low) != nil { s.low &+= 1 }
        }
        push()
    }

    private func fail(_ error: Error) {
        guard let (pull, pulling, pushes) = state.withLock({ s -> ((any SudokuHTTPResponse)?, Task<any SudokuHTTPResponse, Error>?, [Task<Void, Never>])? in
            guard s.error == nil else { return nil }
            s.error = error
            defer {
                s.pull = nil
                s.pulling = nil
                s.pushes = [:]
                s.writeBuffer = Data()
            }
            return (s.pull, s.pulling, Array(s.pushes.values))
        }) else { return }
        pull?.close()
        pulling?.cancel()
        for p in pushes { p.cancel() }
        writable.notify()
    }
}

// MARK: - HTTP

nonisolated protocol SudokuHTTPResponse: AnyObject, Sendable {
    func read() async throws -> Data?
    func close()
}

extension XHTTPH2Stream: SudokuHTTPResponse {
    func read() async throws -> Data? { try await receive() }
}

nonisolated final class SudokuHTTP: Sendable {
    private struct State {
        var idle: [SudokuH1Connection] = []
        var h2: Task<XHTTPH2Multiplexer?, Error>?
        var closed = false
    }
    private let route: SudokuRoute
    private let serverName: String?
    private let authority: String
    private let head: String
    private let state = Mutex(State())

    init(_ route: SudokuRoute, authority: String, serverName: String?) {
        self.route = route
        self.serverName = serverName
        self.authority = authority
        head = "Host: \(authority)\r\nUser-Agent: \(ProxyUserAgent.default)\r\nContent-Type: application/octet-stream\r\n"
    }

    func post(_ path: String, _ body: Data) async throws -> any SudokuHTTPResponse {
        if let mux = try await h2() {
            let (stream, sent) = mux.openStream(headerBlock: HPACKEncoder.encodeHeaderBlock([
                (":method", "POST"),
                (":authority", authority),
                (":scheme", "https"),
                (":path", path),
                ("content-length", String(body.count)),
                ("content-type", "application/octet-stream"),
                ("user-agent", ProxyUserAgent.default),
            ]), endStream: body.isEmpty)
            do {
                try await sent.value()
                if !body.isEmpty { try await stream.sendData(body, endStream: true) }
            } catch {
                stream.close()
                throw error
            }
            return stream
        }
        var request = Data("POST \(path) HTTP/1.1\r\n\(head)Content-Length: \(body.count)\r\n\r\n".utf8)
        request.append(body)
        while let c = try reuse() {
            do { return try await c.exchange(request, self) } catch where c.silent && !Task.isCancelled {}
        }
        return try await SudokuH1Connection(try await dial(alpn: ["http/1.1"]).connection).exchange(request, self)
    }

    private func h2() async throws -> XHTTPH2Multiplexer? {
        guard serverName != nil else { return nil }
        let task = try state.withLock { s in
            if s.closed { throw SudokuError.closed }
            if let t = s.h2 { return t }
            let t = Task { try await self.dialH2() }
            s.h2 = t
            return t
        }
        let mux: XHTTPH2Multiplexer?
        do { mux = try await task.value } catch {
            state.withLock { s in if s.h2 == task { s.h2 = nil } }
            throw error
        }
        guard let mux, mux.isPoolClosed else { return mux }
        state.withLock { s in if s.h2 == task { s.h2 = nil } }
        return try await h2()
    }

    private func dialH2() async throws -> XHTTPH2Multiplexer? {
        let (connection, record) = try await dial(alpn: nil)
        guard let record, record.negotiatedALPN == "h2" else {
            release(SudokuH1Connection(connection))
            return nil
        }
        let mux = XHTTPH2Multiplexer(transport: TLSByteTransport(record))
        do { try await mux.connect() } catch {
            mux.poolClose()
            throw error
        }
        return mux
    }

    private func dial(alpn: [String]?) async throws -> (connection: ProxyConnection, record: TLSRecordConnection?) {
        let base = try await route.connect()
        guard let serverName else { return (base, nil) }
        let client = TLSClient(configuration: TLSConfiguration(serverName: serverName, alpn: alpn))
        do {
            let record = try await client.connect(overTunnel: base)
            return (TLSProxyConnection(tlsConnection: record), record)
        } catch {
            client.cancel()
            base.cancel()
            throw error
        }
    }

    func close() {
        let (idle, h2) = state.withLock { s in
            s.closed = true
            defer { s.idle = []; s.h2 = nil }
            return (s.idle, s.h2)
        }
        for c in idle { c.connection.cancel() }
        if let h2 { Task { try? await h2.value?.poolClose() } }
    }

    private func reuse() throws -> SudokuH1Connection? {
        let now = ContinuousClock.now
        let (c, stale) = try state.withLock { s in
            if s.closed { throw SudokuError.closed }
            let fresh = s.idle.firstIndex { now - $0.idleSince < .seconds(30) } ?? s.idle.endIndex
            let stale = Array(s.idle[..<fresh])
            s.idle.removeFirst(fresh)
            return (s.idle.popLast(), stale)
        }
        for c in stale { c.connection.cancel() }
        return c
    }

    fileprivate func release(_ c: SudokuH1Connection) {
        c.idleSince = .now
        let drop = state.withLock { s -> SudokuH1Connection? in
            if s.closed { return c }
            s.idle.append(c)
            return s.idle.count > 2 * SudokuHTTPMask.pushers + 2 ? s.idle.removeFirst() : nil
        }
        drop?.connection.cancel()
    }
}

nonisolated final class SudokuH1Connection: @unchecked Sendable {
    let connection: ProxyConnection
    var silent = true
    var idleSince = ContinuousClock.now
    private var buffer = Data()
    private var position = 0

    init(_ connection: ProxyConnection) {
        self.connection = connection
        position = buffer.startIndex
    }

    func exchange(_ request: Data, _ owner: SudokuHTTP) async throws -> SudokuH1Response {
        do {
            return try await withTaskCancellationHandler {
                silent = true
                try await connection.sendRaw(request)
                let status = try await line()
                guard status.hasPrefix("HTTP/1."), status.split(separator: " ", maxSplits: 2).dropFirst().first == "200" else {
                    throw SudokuHTTPMask.status
                }
                var keep = status.hasPrefix("HTTP/1.1")
                var length: Int?
                var chunked = false
                while true {
                    let h = try await line()
                    if h.isEmpty { break }
                    guard let colon = h.firstIndex(of: ":") else { continue }
                    let name = h[..<colon].lowercased()
                    let value = h[h.index(after: colon)...].trimmingCharacters(in: .whitespaces).lowercased()
                    switch name {
                    case "content-length":
                        guard let n = Int(value), n >= 0 else { throw SudokuHTTPMask.status }
                        length = n
                    case "transfer-encoding": chunked = value.hasSuffix("chunked")
                    case "connection": keep = keep && value != "close"
                    default: break
                    }
                }
                let body: SudokuH1Response.Body = chunked ? .chunk(0) : length.map { .length($0) } ?? .eof
                if case .eof = body { keep = false }
                return SudokuH1Response(self, owner, body, keep: keep)
            } onCancel: {
                connection.cancel()
            }
        } catch {
            connection.cancel()
            throw error
        }
    }

    private func fill() async throws {
        guard let d = try await connection.receiveRaw(), !d.isEmpty else { throw SudokuError.closed }
        silent = false
        if position == buffer.endIndex {
            buffer = d
        } else {
            var b = Data(buffer[position...])
            b.append(d)
            buffer = b
        }
        position = buffer.startIndex
    }

    func line() async throws -> String {
        var scanned = 0
        while true {
            if let lineFeed = buffer[(position + scanned)...].firstIndex(of: 0x0A) {
                let end = lineFeed > position && buffer[lineFeed - 1] == 0x0D ? lineFeed - 1 : lineFeed
                defer { position = lineFeed + 1 }
                return String(decoding: buffer[position..<end], as: UTF8.self)
            }
            scanned = buffer.endIndex - position
            guard scanned < 16 << 10 else { throw SudokuError.violation("httpmask: header line too long") }
            try await fill()
        }
    }

    func take(_ max: Int) async throws -> Data {
        if position == buffer.endIndex { try await fill() }
        let n = min(max, buffer.endIndex - position)
        defer { position += n }
        return position == buffer.startIndex && n == buffer.count ? buffer : buffer[position..<(position + n)]
    }
}

nonisolated final class SudokuH1Response: SudokuHTTPResponse, @unchecked Sendable {
    enum Body {
        case length(Int)
        case chunk(Int)
        case chunkEnd
        case eof
        case done
    }
    private let c: SudokuH1Connection
    private let owner: SudokuHTTP
    private let keep: Bool
    private var body: Body
    private let settled = Atomic<Bool>(false)

    init(_ c: SudokuH1Connection, _ owner: SudokuHTTP, _ body: Body, keep: Bool) {
        self.c = c
        self.owner = owner
        self.body = body
        self.keep = keep
        if case .length(0) = body { finish() }
    }

    func read() async throws -> Data? {
        while true {
            switch body {
            case .done, .length(0):
                finish()
                return nil
            case .length(let n):
                let d = try await c.take(n)
                body = .length(n - d.count)
                return d
            case .chunk(0):
                let size = try await c.line()
                guard let n = Int(size.prefix { $0 != ";" }.trimmingCharacters(in: .whitespaces), radix: 16), n >= 0 else {
                    throw SudokuError.violation("httpmask: bad chunk")
                }
                if n == 0 {
                    while try await !c.line().isEmpty {}
                    body = .done
                } else {
                    body = .chunk(n)
                }
            case .chunk(let n):
                let d = try await c.take(n)
                body = d.count == n ? .chunkEnd : .chunk(n - d.count)
                return d
            case .chunkEnd:
                guard try await c.line().isEmpty else { throw SudokuError.violation("httpmask: bad chunk") }
                body = .chunk(0)
            case .eof:
                do { return try await c.take(.max) } catch AnywhereError.proxy(.sudoku, .connectionClosed) {
                    body = .done
                }
            }
        }
    }

    private func finish() {
        body = .done
        guard !settled.exchange(true, ordering: .relaxed) else { return }
        if keep { owner.release(c) } else { c.connection.cancel() }
    }

    func close() {
        guard !settled.exchange(true, ordering: .relaxed) else { return }
        c.connection.cancel()
    }
}
