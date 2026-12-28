//
//  ProxyClient+Nowhere.swift
//  Anywhere
//
//  Created by NodePassProject on 5/30/26.
//

import Foundation
import Synchronization

nonisolated extension ProxyClient {
    package func connectWithNowhere(_ request: ProxyRequest) async throws -> ProxyConnection {
        let target = try NowhereProtocol.Target(host: request.host, port: request.port)
        if request.network == .tcp {
            return try await openNowhere(tcpTarget: target, initialData: request.initialData)
        }
        return NowhereConnectedUDP(socket: try await openNowhere(tcpTarget: nil), target: target)
    }

    package func openNowhere(tcpTarget: NowhereProtocol.Target?, initialData: Data? = nil) async throws -> ProxyConnection {
        guard case .nowhere(let configuration) = self.proxy.outbound else {
            throw AnywhereError.proxy(.nowhere, .invalidConfiguration(detail: "Nowhere outbound expected"))
        }
        let runtime = try NowhereRuntimeConfiguration(
            proxyHost: self.proxy.serverAddress,
            connectHost: directDialHost,
            proxyPort: self.proxy.serverPort,
            resolution: self.proxy.dialResolution,
            configuration: configuration
        )
        let attempt = NowhereFlowOpenAttempt()
        do {
            return try await withDialDeadline(
                .seconds(30),
                onExpiry: { attempt.cancel(timedOut: !Task.isCancelled) },
                error: { AnywhereError.proxy(.nowhere, .openTimeout) },
                discardingLateResult: { $0.cancel() }
            ) { [self] in
                try Task.checkCancellation()
                guard !isCancelled else { throw AnywhereError.transport(.terminated) }
                let connection: ProxyConnection
                switch runtime.network {
                case .tcp:
                    let tunnel = takeChainTunnel()
                    let direct = tunnel == nil && parentChain.isEmpty && (proxy.chain?.isEmpty ?? true)
                    guard direct || tunnel != nil else {
                        throw AnywhereError.transport(.terminated)
                    }
                    let route = direct && !NowhereEmber.probing ? NowhereEmber.shared.route(for: runtime) : nil
                    let request = tcpTarget.map(NowhereProtocol.encodeTCPRequest) ?? NowhereProtocol.encodeUDPRequest()
                    let carrier = try await traced(LogScope(.nowhere), "carrier open", subject: "\(runtime.proxyHost):\(runtime.proxyPort)") {
                        try await NowhereEmber.open(
                            configuration: runtime, tunnel: tunnel, route: route,
                            request: request, initialData: initialData, attempt: attempt
                        )
                    }
                    connection = tcpTarget != nil ? carrier : NowhereTCPUDPConnection(inner: carrier)
                case .udp:
                    let client = try await acquireNowhereClient(configuration: runtime)
                    if let tcpTarget {
                        connection = try await client.openTCP(
                            destination: tcpTarget,
                            initialData: initialData,
                            attempt: attempt
                        )
                    } else {
                        connection = try await client.openUDP(attempt: attempt)
                    }
                }
                guard !isCancelled, !Task.isCancelled else {
                    connection.cancel()
                    throw AnywhereError.transport(.terminated)
                }
                return connection
            }
        } catch {
            attempt.cancel()
            throw error
        }
    }

    private func acquireNowhereClient(configuration runtime: NowhereRuntimeConfiguration) async throws -> NowhereClient {
        if let tunnel = takeChainTunnel() {
            return NowhereClient.chained(
                configuration: runtime,
                transport: ProxyConnectionDatagramTransport(connection: tunnel)
            )
        }
        guard let chain = proxy.chain, !chain.isEmpty else {
            return try NowhereClient.shared(for: runtime)
        }
        let hopNetworks = try Self.computeChainHopNetworks(chain: chain, lastDeliver: .udp).get()
        let useResolvedAddress = useResolvedAddressForDirectDial
        return try await NowhereClient.acquireChained(configuration: runtime, chain: chain) {
            let holders = Mutex<[ProxyClient]>([])
            do {
                let tunnel = try await ProxyClient.buildDetachedChainTunnel(
                    chain: chain,
                    hopNetworks: hopNetworks,
                    finalDestination: (runtime.proxyHost, runtime.proxyPort),
                    useResolvedAddressForDirectDial: useResolvedAddress,
                    track: { client in holders.withLock { $0.append(client) } }
                )
                return (ProxyConnectionDatagramTransport(connection: tunnel), holders.withLock { $0 })
            } catch {
                for client in holders.withLock({ $0 }) { await client.cancel() }
                throw error
            }
        }
    }
}
