//
//  TunnelStack+Callbacks.swift
//  Anywhere
//
//  Created by NodePassProject on 3/30/26.
//

import Foundation
import Synchronization
import AnywhereRuntime
import AnywhereIP
import AnywhereCore

nonisolated private let logger = AnywhereLogger(category: "TunnelStack+Callbacks")

extension TunnelStack {
    package func makeIPStack() -> IPStack {
        let generation = dataPlaneGeneration.wrappingAdd(1, ordering: .acquiringAndReleasing).newValue
        outputBuffer.withLock { $0.generation = generation }
        return IPStack(
            configuration: .init(
                maximumConnections: TunnelLimits.tcpMaxConnections,
                pendingSendBytes: TunnelConstants.tcpWindowSize,
                acknowledgmentDelay: TunnelConstants.tcpAcknowledgmentDelay,
                maximumWindow: TunnelConstants.tcpMaximumWindow,
                maximumSendBuffer: TunnelConstants.tcpMaximumSendBuffer,
                bufferGrowthBudget: TunnelConstants.tcpBufferGrowthBudget
            ),
            output: { [weak self] packets in
                self?.enqueueTCPOutput(packets, generation: generation)
            },
            accept: { [weak self] pending in
                guard let self else { pending.reject(); return }
                Task {
                    let origin = RequestOrigin(transport: .tcp, source: pending.source, destination: pending.destination)
                    let source = await self.sourceForRouting(origin)
                    await self.accept(pending, source: source, generation: generation)?.start()
                }
            },
            datagrams: { [weak self] batch in
                self?.admitDatagrams(batch)
            },
            synFilter: { [weak self] source, destination in
                guard let self else { return .drop }
                guard !self.isRejectMarked(destination.address, from: source.address), self.ipStackSynVerdict() else {
                    self.recordRejectedSYN(from: source, to: destination)
                    return .drop
                }
                return .accept
            },
            strayFilter: { [weak self] source, destination in
                self.map { !$0.isRejectMarked(destination.address, from: source.address) } ?? false
            }
        )
    }

    package nonisolated func requestSource(for origin: RequestOrigin) -> RequestSource {
        let locality = sourceClassifier.locality(of: origin.source.address)
        return locality == .local ? RequestSource(origin: origin) : RequestSource(origin: origin, remote: locality)
    }

    package nonisolated func admits(_ source: RequestSource) -> Bool {
        source.locality != .foreign || !gatewayEnabled
    }

    package nonisolated func sourceForRouting(_ origin: RequestOrigin) async -> RequestSource {
        let source = requestSource(for: origin)
        guard case .unresolved = source.process, domainRouter.hasProcessRules else { return source }
        return RequestSource(origin: origin, process: .resolved(await processResolver.process(for: origin)))
    }

    package nonisolated func isRejectMarked(_ address: IPAddress, from source: IPAddress) -> Bool {
        let isMarked = withUnsafeTemporaryAllocation(byteCount: 16, alignment: 8) { bytes in
            address.write(to: bytes.baseAddress!)
            return connectionRouter.isRejectMarkedDestination(rawIP: bytes.baseAddress!, isIPv6: address.isIPv6)
        }
        guard isMarked else { return false }
        let udpConfig = udpConfig()
        return udpConfig.honorsRejectMarks(policy(for: source, in: udpConfig))
    }

    nonisolated private func recordRejectedSYN(from source: IPEndpoint, to destination: IPEndpoint) {
        let ip = destination.address.description
        requestLog.record(
            source: requestSource(for: RequestOrigin(transport: .tcp, source: source, destination: destination)),
            protocol: .tcp,
            host: connectionRouter.syntheticAddressPool.lookup(ip: ip)?.domain ?? ip,
            port: destination.port,
            routeTarget: .reject
        )
    }

    nonisolated private func ipStackSynVerdict() -> Bool {
        guard tcpConnections.withLock({ $0.count }) >= TunnelLimits.tcpMaxConnections else { return true }
        let now = MonotonicClock.now
        guard let victim = findPressureVictim(now: now) else {
            tcpPressureLog.withLock { $0.noteDropped(now: now, logger: logger) }
            return false
        }
        victim.evictForConnectionPressure()
        return true
    }

    nonisolated private func findPressureVictim(now: TimeInterval) -> TCPConnection? {
        var halfClosed: (connection: TCPConnection, idleFor: TimeInterval)?
        var establishing: (connection: TCPConnection, idleFor: TimeInterval)?
        var established: (connection: TCPConnection, idleFor: TimeInterval)?
        for delegate in tcpConnections.withLock({ Array($0.connections.values) }) {
            guard let tier = delegate.connectionPressureCandidate(now: now) else { continue }
            switch tier {
            case .halfClosed(let idleFor):
                if idleFor > (halfClosed?.idleFor ?? -1) { halfClosed = (delegate, idleFor) }
            case .establishing(let idleFor):
                if idleFor > (establishing?.idleFor ?? -1) { establishing = (delegate, idleFor) }
            case .established(let idleFor):
                if idleFor > (established?.idleFor ?? -1) { established = (delegate, idleFor) }
            }
        }
        return (halfClosed ?? establishing ?? established)?.connection
    }

    private func accept(
        _ pending: PendingConnection,
        source: RequestSource,
        generation: UInt64
    ) -> TCPConnection? {
        guard dataPlaneUp, dataPlaneGeneration.load(ordering: .acquiring) == generation, let defaultProxy = proxy else {
            pending.reject(); return nil
        }
        guard admits(source) else {
            logger.warning(.gateway, "Rejected a connection from outside the local network")
            pending.reject(); return nil
        }
        if gatewayMITMProfileServerEnabled, GatewayMITMProfileServer.serves(pending.destination) {
            guard let stream = pending.accept() else { return nil }
            let server = GatewayMITMProfileServer(certificateStore: mitmCertificateStore)
            Task { await server.serve(stream) }
            return nil
        }
        if ThroughputTest.serves(pending.destination.address) {
            guard admitsThroughputTest(from: source) else {
                pending.reject(); return nil
            }
            guard let nativeConnection = pending.accept() else { return nil }
            let delegate = TCPConnection(
                stack: self,
                connection: nativeConnection,
                source: source,
                dstHost: ThroughputTest.host,
                dstPort: pending.destination.port,
                proxy: defaultProxy,
                routeTarget: .direct,
                routeIsPinned: true
            )
            tcpConnections.withLock { $0.insert(delegate) }
            return delegate
        }
        let policy = policy(for: source)
        let dstIPString = pending.destination.address.description
        let dstPort = pending.destination.port
        let decision = connectionRouter.decision(forIP: dstIPString, policy: policy)

        var connectionProxy = defaultProxy
        var routeTarget: RouteTarget = .default
        var ruleSetName: String? = nil

        switch decision.action {
        case .route(let target, let proxy, let matchedRuleSet):
            routeTarget = target
            ruleSetName = matchedRuleSet
            if let proxy {
                connectionProxy = proxy
            }
        case .reject(let matchedRuleSet):
            requestLog.record(
                source: source,
                protocol: .tcp,
                host: decision.host,
                port: dstPort,
                routeTarget: .reject,
                ruleSetName: matchedRuleSet
            )
            pending.reject(reset: false); return nil
        case .unreachable:
            pending.reject(); return nil
        }

        let dstHost = decision.host

        var routeIsPinned = false
        if let process = source.resolvedProcess, let action = connectionRouter.action(forProcess: process, host: dstHost, policy: policy) {
            switch action {
            case .route(let target, let proxy, let matchedRuleSet):
                routeTarget = target
                ruleSetName = matchedRuleSet
                connectionProxy = proxy ?? defaultProxy
                routeIsPinned = true
            case .reject(let matchedRuleSet):
                requestLog.record(
                    source: source,
                    protocol: .tcp,
                    host: dstHost,
                    port: dstPort,
                    routeTarget: .reject,
                    ruleSetName: matchedRuleSet
                )
                pending.reject(reset: false); return nil
            case .unreachable:
                break
            }
        }

        var sniffSNI = !decision.hostIsResolvedDomain
        if policy.mitmEnabled && mitmPolicy.matches(dstHost) {
            sniffSNI = true
        }
        
        guard let nativeConnection = pending.accept() else { return nil }
        if policy.quicPolicy == .automatic {
            quicFallback.noteTCP(host: dstHost, port: dstPort)
        }
        let delegate = TCPConnection(
            stack: self,
            connection: nativeConnection,
            source: source,
            dstHost: dstHost,
            dstPort: dstPort,
            proxy: connectionProxy,
            routeTarget: routeTarget,
            ruleSetName: ruleSetName,
            routeIsPinned: routeIsPinned,
            sniffSNI: sniffSNI,
            hostIsResolvedDomain: decision.hostIsResolvedDomain
        )
        tcpConnections.withLock { $0.insert(delegate) }
        return delegate
    }
}
