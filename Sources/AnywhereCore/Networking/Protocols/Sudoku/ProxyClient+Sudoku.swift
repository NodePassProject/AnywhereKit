//
//  ProxyClient+Sudoku.swift
//  Anywhere
//
//  Created by saba-futai on 12/15/26.
//

import Foundation
import Synchronization

extension ProxyClient {
    package func connectWithSudoku(_ request: ProxyRequest) async throws -> ProxyConnection {
        guard case .sudoku(let sudoku) = configuration.outbound else {
            throw AnywhereError.proxy(.sudoku, .protocolViolation(detail: "missing Sudoku protocol settings"))
        }

        let udp = request.network == .udp
        let address = TrojanProtocol.encodeAddressPort(host: request.host, port: request.port)
        let kind = udp ? SudokuMux.kindDatagram : SudokuMux.kindStream
        let target = udp ? address : Data()

        guard tunnel == nil else {
            let route = SudokuRoute(self)
            var mask: SudokuHTTPMask?
            var session: SudokuMuxSession?
            do {
                let client = try SudokuClient(key: sudoku.key, paddingRate: sudoku.paddingRate, layout: sudoku.asciiMode.layout)
                mask = sudoku.httpMask.disable ? nil : try SudokuHTTPMask(sudoku, route: route)
                let s = try await traced(LogScope(.sudoku), "handshake", subject: serverEndpoint) {
                    SudokuMuxSession(connection: try await SudokuMultiplexerPool.dial(route, mask, client))
                }
                session = s
                let stream = try s.open(kind: kind, address: udp ? Data() : address)
                return try await SudokuMuxConnection.make(stream, target: target, initialData: request.initialData) { [mask] in
                    s.close()
                    mask?.close()
                }
            } catch {
                session?.close()
                mask?.close()
                route.close()
                throw error
            }
        }

        guard let pool = try SudokuMultiplexerRegistry.shared.pool(for: self, sudoku) else {
            throw AnywhereError.proxy(.sudoku, .notReady)
        }
        let stream = try await traced(LogScope(.sudoku), "open", subject: serverEndpoint) {
            try await pool.open(kind: kind, address: udp ? Data() : address)
        }
        return try await SudokuMuxConnection.make(stream, target: target, initialData: request.initialData)
    }
}

// MARK: - SudokuMuxConnection

nonisolated final class SudokuMuxConnection: ProxyConnection {
    private let stream: SudokuMuxStream
    private let target: Data?
    private let onClose: (@Sendable () -> Void)?
    private let closed = Atomic<Bool>(false)

    private init(_ stream: SudokuMuxStream, target: Data?, onClose: (@Sendable () -> Void)?) {
        self.stream = stream
        self.target = target
        self.onClose = onClose
    }

    static func make(
        _ stream: SudokuMuxStream, target: Data, initialData: Data?, onClose: (@Sendable () -> Void)? = nil
    ) async throws -> SudokuMuxConnection {
        let c = SudokuMuxConnection(stream, target: target.isEmpty ? nil : target, onClose: onClose)
        if let initialData, !initialData.isEmpty {
            do { try await c.sendRaw(initialData) } catch {
                c.cancel()
                throw error
            }
        }
        return c
    }

    var deliversDatagrams: Bool { target != nil }

    var isConnected: Bool { !closed.load(ordering: .relaxed) }

    func sendRaw(_ data: Data) async throws {
        guard let target else { return try await stream.write(data) }
        try stream.writeDatagram(target + data)
    }

    func receiveRaw() async throws -> Data? {
        do {
            guard target != nil else { return try await stream.read() }
            while let d = try await stream.readDatagram() {
                if let n = Self.addressLength(d) { return Data(d.dropFirst(n)) }
            }
            return nil
        } catch AnywhereError.proxy(.sudoku, .connectionClosed) {
            return nil
        }
    }

    func cancel() {
        guard !closed.exchange(true, ordering: .relaxed) else { return }
        stream.close()
        onClose?()
    }

    private static func addressLength(_ b: Data) -> Int? {
        guard let t = b.first else { return nil }
        let n: Int
        switch t {
        case 0x01: n = 7
        case 0x04: n = 19
        case 0x03:
            guard b.count > 1 else { return nil }
            n = 4 + Int(b[b.startIndex + 1])
        default: return nil
        }
        return b.count >= n ? n : nil
    }
}
