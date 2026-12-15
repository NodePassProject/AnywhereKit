//
//  SudokuMultiplexerPool.swift
//  Anywhere
//
//  Created by saba-futai on 12/15/26.
//

import Foundation
import Synchronization

// MARK: - SudokuMultiplexerRegistry

package nonisolated final class SudokuMultiplexerRegistry: Sendable {
    package nonisolated static let shared = SudokuMultiplexerRegistry()

    private struct Key: Hashable {
        let serverAddress: String
        let serverPort: UInt16
        let directDialHost: String
        let resolution: DialResolution
        let outbound: Outbound
        let chain: [Proxy]
    }

    private struct State {
        var pools: [Key: SudokuMultiplexerPool] = [:]
        var sealed = false
    }
    private let state = Mutex(State())

    private init() {}

    package func seal() { state.withLock { $0.sealed = true } }

    package func unseal() { state.withLock { $0.sealed = false } }

    func pool(for client: ProxyClient, _ sudoku: SudokuConfiguration) throws -> SudokuMultiplexerPool? {
        let proxy = client.proxy
        let key = Key(
            serverAddress: proxy.serverAddress,
            serverPort: proxy.serverPort,
            directDialHost: client.directDialHost,
            resolution: proxy.dialResolution,
            outbound: proxy.outbound,
            chain: proxy.chain ?? []
        )
        return try state.withLock { state in
            if let existing = state.pools[key] {
                return existing
            }
            guard !state.sealed else { return nil }
            let created = try SudokuMultiplexerPool(SudokuRoute(client), sudoku)
            state.pools[key] = created
            return created
        }
    }

    package func closeAll() {
        let snapshot = state.withLock { state -> [SudokuMultiplexerPool] in
            let values = Array(state.pools.values)
            state.pools.removeAll(keepingCapacity: false)
            return values
        }
        for pool in snapshot {
            pool.closeAll()
        }
    }
}

nonisolated extension SudokuMultiplexerRegistry: TransportPool {
    package func reclaim() { closeAll() }
}

// MARK: - SudokuMultiplexerPool

nonisolated final class SudokuMultiplexerPool: Sendable {
    private let pool: SudokuMuxPool
    private let route: SudokuRoute
    private let mask: SudokuHTTPMask?

    init(_ route: SudokuRoute, _ sudoku: SudokuConfiguration) throws {
        let client = try SudokuClient(key: sudoku.key, paddingRate: sudoku.paddingRate, layout: sudoku.asciiMode.layout)
        let mask = sudoku.httpMask.disable ? nil : try SudokuHTTPMask(sudoku, route: route)
        self.route = route
        self.mask = mask
        pool = SudokuMuxPool { try await SudokuMultiplexerPool.dial(route, mask, client) }
    }

    static func dial(_ route: SudokuRoute, _ mask: SudokuHTTPMask?, _ client: SudokuClient) async throws -> SudokuConnection {
        let transport = if let mask { mask.dial() } else { try await route.connect() }
        do {
            return try SudokuConnection(client: client, transport: transport)
        } catch {
            transport.cancel()
            throw error
        }
    }

    func open(kind: UInt8, address: Data) async throws -> SudokuMuxStream {
        try await pool.open(kind: kind, address: address)
    }

    func closeAll() {
        pool.closeAll()
        mask?.close()
        route.close()
    }
}
