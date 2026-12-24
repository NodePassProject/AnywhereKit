//
//  LatencyCenter.swift
//  Anywhere
//
//  Created by NodePassProject on 8/3/26.
//

import Foundation
import NetworkExtension
import Observation
import AnywhereCore

@MainActor
package protocol LatencyTransport: AnyObject, Sendable {
    var isTunnelActive: Bool { get }
    func sendRaw(_ data: Data) async -> Data?
}

@MainActor
@Observable
package final class LatencyCenter {
    package var latencyResults: [UUID: LatencyResult] = [:]
    package var chainLatencyResults: [UUID: LatencyResult] = [:]

    nonisolated private static let maxConcurrentLatencyTests = 8

    package init() {
        restoreResults()
    }

    // MARK: - Proxy Tests

    @ObservationIgnored private var batchLatencyTask: Task<Void, Never>?
    @ObservationIgnored private var batchLatencyTargetIds: Set<UUID> = []
    @ObservationIgnored private var singleLatencyTasks: [UUID: Task<Void, Never>] = [:]

    package func testLatency(
        for proxy: Proxy,
        transport: LatencyTransport?,
        isLive: @escaping @MainActor @Sendable (UUID) -> Bool = { _ in true }
    ) {
        let proxyId = proxy.id
        singleLatencyTasks[proxyId]?.cancel()
        latencyResults[proxyId] = .testing
        let send = Self.tunnelSend(transport)
        singleLatencyTasks[proxyId] = Task { [weak self] in
            let result = await Self.runSingleLatencyTest(for: proxy, send: send)
            await MainActor.run {
                guard !Task.isCancelled else { return }
                self?.singleLatencyTasks[proxyId] = nil
                self?.recordLatencyResult(result, for: proxyId, isLive: isLive)
            }
        }
    }

    package func testLatencies(
        for targets: [Proxy],
        transport: LatencyTransport?,
        isLive: @escaping @MainActor @Sendable (UUID) -> Bool = { _ in true }
    ) {
        batchLatencyTask?.cancel()
        let targetIds = Set(targets.map(\.id))
        restoreDisplacedResults(in: \.latencyResults, stored: storedLatencyResults, previousTargets: batchLatencyTargetIds, newTargets: targetIds)
        batchLatencyTargetIds = targetIds
        for proxy in targets {
            latencyResults[proxy.id] = .testing
        }
        let send = Self.tunnelSend(transport)
        batchLatencyTask = Task { [weak self] in
            await Self.runLatencyTests(targets, send: send, isStillWanted: isLive) { id, result in
                await MainActor.run {
                    guard !Task.isCancelled else { return }
                    self?.recordLatencyResult(result, for: id, isLive: isLive)
                }
            }
        }
    }

    private func restoreDisplacedResults(
        in results: ReferenceWritableKeyPath<LatencyCenter, [UUID: LatencyResult]>,
        stored: [UUID: LatencyResult],
        previousTargets: Set<UUID>,
        newTargets: Set<UUID>
    ) {
        for staleId in previousTargets where !newTargets.contains(staleId) {
            if self[keyPath: results][staleId] == .testing {
                self[keyPath: results][staleId] = stored[staleId]
            }
        }
    }

    // MARK: - Chain Tests

    @ObservationIgnored private var batchChainLatencyTask: Task<Void, Never>?
    @ObservationIgnored private var batchChainLatencyTargetIds: Set<UUID> = []
    @ObservationIgnored private var singleChainLatencyTasks: [UUID: Task<Void, Never>] = [:]

    package func testChainLatency(
        for chain: Chain,
        proxies: [Proxy],
        transport: LatencyTransport?,
        isLiveChain: @escaping @MainActor @Sendable (UUID) -> Bool = { _ in true }
    ) {
        guard let resolved = chain.resolveComposite(from: proxies) else { return }
        let chainId = chain.id
        singleChainLatencyTasks[chainId]?.cancel()
        chainLatencyResults[chainId] = .testing
        let send = Self.tunnelSend(transport)
        singleChainLatencyTasks[chainId] = Task { [weak self] in
            let result = await Self.runSingleLatencyTest(for: resolved, send: send)
            await MainActor.run {
                guard !Task.isCancelled else { return }
                self?.singleChainLatencyTasks[chainId] = nil
                self?.recordChainLatencyResult(result, for: chainId, isLive: isLiveChain)
            }
        }
    }

    package func testAllChainLatencies(
        chains: [Chain],
        proxies: [Proxy],
        transport: LatencyTransport?,
        isLiveChain: @escaping @MainActor @Sendable (UUID) -> Bool = { _ in true },
        isResolvableChain: @escaping @MainActor @Sendable (UUID) -> Bool = { _ in true }
    ) {
        batchChainLatencyTask?.cancel()
        var chainData: [(UUID, Proxy)] = []
        for chain in chains {
            if let resolved = chain.resolveComposite(from: proxies) {
                chainData.append((chain.id, resolved))
            }
        }
        let targetIds = Set(chainData.map(\.0))
        restoreDisplacedResults(in: \.chainLatencyResults, stored: storedChainLatencyResults, previousTargets: batchChainLatencyTargetIds, newTargets: targetIds)
        batchChainLatencyTargetIds = targetIds
        for (chainId, _) in chainData {
            chainLatencyResults[chainId] = .testing
        }
        let chainIdByProxyId: [UUID: UUID] = Dictionary(uniqueKeysWithValues: chainData.map { ($0.1.id, $0.0) })
        let send = Self.tunnelSend(transport)
        batchChainLatencyTask = Task { [weak self] in
            await Self.runLatencyTests(chainData.map(\.1), send: send, isStillWanted: { compositeId in
                guard let chainId = chainIdByProxyId[compositeId] else { return false }
                return isResolvableChain(chainId)
            }) { proxyId, result in
                if let chainId = chainIdByProxyId[proxyId] {
                    await MainActor.run {
                        guard !Task.isCancelled else { return }
                        self?.recordChainLatencyResult(result, for: chainId, isLive: isLiveChain)
                    }
                }
            }
        }
    }

    // MARK: - Persistence

    @ObservationIgnored private var storedLatencyResults: [UUID: LatencyResult] = [:]
    @ObservationIgnored private var storedChainLatencyResults: [UUID: LatencyResult] = [:]

    private func restoreResults() {
        storedLatencyResults = Self.decodeLatencyResults(AWCore.getLatencyResultsData())
        storedChainLatencyResults = Self.decodeLatencyResults(AWCore.getChainLatencyResultsData())
        latencyResults = storedLatencyResults
        chainLatencyResults = storedChainLatencyResults
    }

    private func recordLatencyResult(
        _ result: LatencyResult,
        for proxyId: UUID,
        isLive: @MainActor (UUID) -> Bool
    ) {
        guard isLive(proxyId) else { return }
        latencyResults[proxyId] = result
        storedLatencyResults[proxyId] = result
        if let data = Self.encodeLatencyResults(storedLatencyResults) {
            AWCore.setLatencyResultsData(data)
        }
    }

    private func recordChainLatencyResult(
        _ result: LatencyResult,
        for chainId: UUID,
        isLive: @MainActor (UUID) -> Bool
    ) {
        guard isLive(chainId) else { return }
        chainLatencyResults[chainId] = result
        storedChainLatencyResults[chainId] = result
        if let data = Self.encodeLatencyResults(storedChainLatencyResults) {
            AWCore.setChainLatencyResultsData(data)
        }
    }

    package func pruneLatencyState(liveProxyIds: Set<UUID>) {
        for (id, task) in singleLatencyTasks where !liveProxyIds.contains(id) {
            task.cancel()
            singleLatencyTasks[id] = nil
        }
        let staleLive = latencyResults.keys.filter { !liveProxyIds.contains($0) }
        for id in staleLive { latencyResults[id] = nil }
        let staleStored = storedLatencyResults.keys.filter { !liveProxyIds.contains($0) }
        if !staleStored.isEmpty {
            for id in staleStored { storedLatencyResults[id] = nil }
            if let data = Self.encodeLatencyResults(storedLatencyResults) {
                AWCore.setLatencyResultsData(data)
            }
        }
    }

    package func pruneChainLatencyState(liveChainIds: Set<UUID>) {
        for (id, task) in singleChainLatencyTasks where !liveChainIds.contains(id) {
            task.cancel()
            singleChainLatencyTasks[id] = nil
        }
        let staleLive = chainLatencyResults.keys.filter { !liveChainIds.contains($0) }
        for id in staleLive { chainLatencyResults[id] = nil }
        let staleStored = storedChainLatencyResults.keys.filter { !liveChainIds.contains($0) }
        if !staleStored.isEmpty {
            for id in staleStored { storedChainLatencyResults[id] = nil }
            if let data = Self.encodeLatencyResults(storedChainLatencyResults) {
                AWCore.setChainLatencyResultsData(data)
            }
        }
    }

    private static func encodeLatencyResults(_ results: [UUID: LatencyResult]) -> Data? {
        try? JSONEncoder().encode(results.mapValues { LatencyTestResponse($0) })
    }

    private static func decodeLatencyResults(_ data: Data?) -> [UUID: LatencyResult] {
        guard let data,
              let responses = try? JSONDecoder().decode([UUID: LatencyTestResponse].self, from: data) else {
            return [:]
        }
        return responses.mapValues { $0.asLatencyResult }
    }

    // MARK: - Execution

    private static func tunnelSend(_ transport: LatencyTransport?) -> (@Sendable (Data) async -> Data?)? {
        guard let transport, transport.isTunnelActive else { return nil }
        return { [weak transport] data in await transport?.sendRaw(data) }
    }

    nonisolated private static func runSingleLatencyTest(
        for proxy: Proxy,
        send: (@Sendable (Data) async -> Data?)?
    ) async -> LatencyResult {
        if let send {
            return await sendLatencyTestMessage(for: proxy, send: send)
        }
        return await LatencyTester.test(proxy)
    }

    nonisolated private static func runLatencyTests(
        _ proxies: [Proxy],
        send: (@Sendable (Data) async -> Data?)?,
        isStillWanted: (@MainActor @Sendable (UUID) -> Bool)? = nil,
        onResult: @Sendable @escaping (UUID, LatencyResult) async -> Void
    ) async {
        guard !proxies.isEmpty else { return }
        await withTaskGroup(of: (UUID, LatencyResult).self) { group in
            var iterator = proxies.makeIterator()
            for _ in 0..<min(Self.maxConcurrentLatencyTests, proxies.count) {
                if let proxy = iterator.next() {
                    group.addTask {
                        let r = await runSingleLatencyTest(for: proxy, send: send)
                        return (proxy.id, r)
                    }
                }
            }
            for await pair in group {
                await onResult(pair.0, pair.1)
                while let proxy = iterator.next() {
                    if let isStillWanted, await !isStillWanted(proxy.id) { continue }
                    group.addTask {
                        let r = await runSingleLatencyTest(for: proxy, send: send)
                        return (proxy.id, r)
                    }
                    break
                }
            }
        }
    }

    nonisolated private static func sendLatencyTestMessage(
        for proxy: Proxy,
        send: @Sendable (Data) async -> Data?
    ) async -> LatencyResult {
        guard let messageData = try? JSONEncoder().encode(TunnelMessage.testLatency(proxy)) else { return .failed }

        let responseData = await send(messageData)
        return (responseData.flatMap { try? JSONDecoder().decode(LatencyTestResponse.self, from: $0) })?.asLatencyResult ?? .failed
    }
}
