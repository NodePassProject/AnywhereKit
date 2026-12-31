//
//  UDPPlane.swift
//  Anywhere
//
//  Created by NodePassProject on 7/17/26.
//

import Foundation
import Synchronization
import AnywhereRuntime
import AnywhereIP
import AnywhereCore

nonisolated private let logger = AnywhereLogger(category: "UDPPlane")

package nonisolated enum UDPPlaneCommand {
    case setMultiplexerPool((any UDPMultiplexerPool)?)
    case revalidateQUIC
    case reclaim
}

package actor UDPPlane {
    private unowned let stack: TunnelStack

    // MARK: Registry / session state

    private var flows: [TunnelStack.UDPFlowKey: UDPFlow] = [:] {
        didSet { FlowGauge.publishUDPTable(flows.count) }
    }

    private var cleanupDeadline: TimeInterval?
    
    nonisolated private let bufferLedger = UDPBufferLedger(budget: TunnelConstants.udpGlobalBufferBudget)

    package nonisolated let sourcePorts = UDPSourcePortTable()

    private var udpPressureLog = PressureEventThrottle(scope: .udp, message: "Flow table full")

    private struct PendingDatagrams {
        var datagrams: [InboundDatagram] = []
        var byteCount = 0
    }
    private var pendingResolutions: [TunnelStack.UDPFlowKey: PendingDatagrams] = [:]
    private var pendingProcessLookups: [TunnelStack.UDPFlowKey: PendingDatagrams] = [:]

    private struct PendingSniff {
        let source: RequestSource
        var sniffer: QUICClientHelloSniffer
        var datagrams: [InboundDatagram] = []
        var byteCount = 0
        let generation: UInt64
    }
    private var pendingSniffs: [TunnelStack.UDPFlowKey: PendingSniff] = [:]
    private var sniffGeneration: UInt64 = 0
    private var pendingSniffCapWarned = false

    private struct QUICBlock {
        enum Cause {
            case policy
            case mitm(host: String)
            case proxied(RouteTarget, host: String?)
            case rejected
        }
        let cause: Cause
        var deadline: TimeInterval
    }
    private var quicBlocks: [TunnelStack.UDPFlowKey: QUICBlock] = [:]

    private var blockLogged: Set<TunnelStack.UDPFlowKey> = []

    private struct UnreachableHold {
        let reason: OutboundPacket.UnreachableReason
        var duration: TimeInterval
        var blockedUntil: TimeInterval
        var expiry: TimeInterval
        var lastReply: TimeInterval = -.infinity
    }
    private var unreachableHolds: [TunnelStack.UDPFlowKey: UnreachableHold] = [:]

    private enum SniffStage {
        case pending
        case done(serverName: String?)
    }

    private var nowhereSockets: [UUID: NowhereSocket] = [:]
    private var nowhereSocketIDs: [NowhereSocketKey: UUID] = [:]

    fileprivate enum NowhereReplyAddress: Hashable {
        case original
        case translated(IPAddress, host: String)
        case dns(IPEndpoint, NowhereProtocol.Target)
    }

    fileprivate struct NowhereSocketKey: Hashable {
        let source: IPEndpoint
        let proxy: Proxy
        let route: RouteTarget
        let replyAddress: NowhereReplyAddress
    }

    package struct NowhereRegistration {
        fileprivate let id: UUID
        package let target: NowhereProtocol.Target
        package let ready: Task<ProxyConnection, Error>
    }

    private struct NowhereSocket {
        let key: NowhereSocketKey
        let ready: Task<ProxyConnection, Error>
        let reader: Task<Void, Never>
        let client: ProxyClient
        let meter: TrafficMeter
        var flows: [IPEndpoint: UDPFlow]
        var unmatchedReplyDeadline: TimeInterval = -.infinity

        func cancel() {
            reader.cancel()
            ready.cancel()
            client.cancel()
        }
    }

    private var ssSessions: [UUID: ShadowsocksUDPSession] = [:]

    private var multiplexerPoolStorage: (any UDPMultiplexerPool)?

    private var pendingResolutionCapWarned = false

    package init(stack: TunnelStack) {
        self.stack = stack
    }

    // MARK: - Multiplexer pool

    package var multiplexerPool: (any UDPMultiplexerPool)? { multiplexerPoolStorage }

    package func apply(_ command: UDPPlaneCommand) {
        switch command {
        case .setMultiplexerPool(let pool):
            multiplexerPoolStorage = pool
        case .revalidateQUIC:
            revalidateQUIC()
        case .reclaim:
            reclaim()
        }
    }

    // MARK: - Intake

    private struct FlowBatch {
        let flow: UDPFlow
        var datagrams: [InboundDatagram]
    }

    package func feed(_ datagrams: [InboundDatagram]) async {
        let udpConfig = stack.udpConfig()
        var batches: [FlowBatch] = []
        for datagram in datagrams {
            guard stack.publishedPhase.load(ordering: .relaxed) == .running else { break }
            if let flow = openFlow(for: datagram, udpConfig: udpConfig) {
                if let index = batches.firstIndex(where: { $0.flow === flow }) {
                    batches[index].datagrams.append(datagram)
                } else {
                    batches.append(FlowBatch(flow: flow, datagrams: [datagram]))
                }
                continue
            }
            await deliver(&batches)
            await handleInboundUDP(datagram)
        }
        await deliver(&batches)
    }

    private func openFlow(for datagram: InboundDatagram, udpConfig: TunnelStack.UDPConfig) -> UDPFlow? {
        let destination = datagram.destination
        if TunnelStack.ThroughputTest.serves(destination.address) {
            return flows[TunnelStack.UDPFlowKey(datagram)].flatMap { $0.isClosed ? nil : $0 }
        }
        let policy = udpConfig.devicePolicies.isEmpty
            ? udpConfig.hostPolicy
            : stack.policy(for: datagram.source.address, in: udpConfig)
        if destination.port == 53 || policy.blockUDP { return nil }
        if policy.blockWebRTC && TunnelStack.isSTUNMessage(datagram.payload) { return nil }
        guard let flow = flows[TunnelStack.UDPFlowKey(datagram)], !flow.isClosed else { return nil }
        if flow.isQUIC && policy.quicPolicy.blocksAllQUIC { return nil }
        return flow
    }

    private func deliver(_ batches: inout [FlowBatch]) async {
        for batch in batches {
            await batch.flow.handleReceivedData(batch.datagrams)
        }
        batches.removeAll(keepingCapacity: true)
    }

    private func deferUntilResolved(
        _ datagram: InboundDatagram,
        flowKey: TunnelStack.UDPFlowKey,
        source: RequestSource,
        domain: String
    ) -> Bool {
        if var pending = pendingResolutions[flowKey] {
            guard pending.byteCount + datagram.payload.count <= TunnelConstants.udpPendingResolutionMaxBytes
                    else { return true }
            pending.datagrams.append(datagram)
            pending.byteCount += datagram.payload.count
            pendingResolutions[flowKey] = pending
            return true
        }

        guard pendingResolutions.count < TunnelLimits.udpMaxPendingResolutions else {
            if !pendingResolutionCapWarned {
                pendingResolutionCapWarned = true
                logger.warning(.udp, "Pending-resolution table full")
            }
            return false
        }

        pendingResolutions[flowKey] = PendingDatagrams(datagrams: [datagram],
                                                       byteCount: datagram.payload.count)
        Task { [weak self] in
            _ = await DNSResolver.requests.resolveHost(domain)
            await self?.resumeAfterResolution(flowKey: flowKey, source: source)
        }
        return true
    }

    private func resumeAfterResolution(flowKey: TunnelStack.UDPFlowKey, source: RequestSource) async {
        guard let pending = pendingResolutions.removeValue(forKey: flowKey) else { return }
        if pendingResolutionCapWarned, pendingResolutions.count <= TunnelLimits.udpMaxPendingResolutions / 2 {
            pendingResolutionCapWarned = false
        }
        for datagram in pending.datagrams {
            guard stack.publishedPhase.load(ordering: .relaxed) == .running else { return }
            await handleInboundUDP(datagram, source: source, awaitedResolution: true)
        }
    }

    private func deferUntilProcessResolved(
        _ datagram: InboundDatagram,
        flowKey: TunnelStack.UDPFlowKey,
        source: RequestSource
    ) -> Bool {
        if var pending = pendingProcessLookups[flowKey] {
            guard pending.byteCount + datagram.payload.count <= TunnelConstants.udpPendingResolutionMaxBytes
                    else { return true }
            pending.datagrams.append(datagram)
            pending.byteCount += datagram.payload.count
            pendingProcessLookups[flowKey] = pending
            return true
        }

        guard pendingProcessLookups.count < TunnelLimits.udpMaxPendingResolutions else { return false }

        pendingProcessLookups[flowKey] = PendingDatagrams(datagrams: [datagram],
                                                          byteCount: datagram.payload.count)
        Task { [weak self, resolver = stack.processResolver] in
            var source = source
            source.process = .resolved(await resolver.process(for: source.origin))
            await self?.resumeAfterProcessLookup(flowKey: flowKey, source: source)
        }
        return true
    }

    private func resumeAfterProcessLookup(flowKey: TunnelStack.UDPFlowKey, source: RequestSource) async {
        guard let pending = pendingProcessLookups.removeValue(forKey: flowKey) else { return }
        for datagram in pending.datagrams {
            guard stack.publishedPhase.load(ordering: .relaxed) == .running else { return }
            await handleInboundUDP(datagram, source: source)
        }
    }

    private func handleInboundUDP(
        _ datagram: InboundDatagram,
        source: RequestSource? = nil,
        awaitedResolution: Bool = false,
        sniff: SniffStage = .pending
    ) async {
        let payload = datagram.payload
        let dstAddress = datagram.destination.address
        let dstPort = datagram.destination.port

        let udpConfig = stack.udpConfig()
        let flowKey = TunnelStack.UDPFlowKey(datagram)
        let source = source ?? stack.requestSource(for: flowKey.origin)
        let policy = udpConfig.policy(for: datagram.source.address, isRemote: source.isRemote)

        if TunnelStack.ThroughputTest.serves(dstAddress) {
            await handleThroughputTest(datagram, flowKey: flowKey, source: source, proxy: udpConfig.proxy)
            return
        }

        if dstPort == 53 {
            if let destination = TunnelStack.dnsDestination(
                for: dstAddress.description, exempting: udpConfig.interceptExemptDNSServers
            ) {
                if await handleDNSQuery(
                    datagram, destination: destination, udpConfig: udpConfig, policy: policy, locality: source.locality
                ) {
                    return
                }
            }
        }

        if policy.blockUDP && dstPort != 53 {
            logBlock(datagram, flowKey: flowKey, source: source)
            stack.sendICMPUnreachable(.port, rejecting: datagram)
            return
        }

        let liveFlow = flows[flowKey].flatMap { $0.isClosed ? nil : $0 }
        let isQUIC = liveFlow?.isQUIC ?? Self.isQUIC(payload, port: dstPort)

        if isQUIC && policy.quicPolicy.blocksAllQUIC {
            blockQUIC(datagram, flowKey: flowKey, source: source, cause: .policy)
            return
        }

        if policy.blockWebRTC && TunnelStack.isSTUNMessage(payload) {
            logBlock(datagram, flowKey: flowKey, source: source)
            stack.sendICMPUnreachable(.port, rejecting: datagram)
            return
        }

        if let flow = flows[flowKey] {
            if !flow.isClosed {
                await flow.handleReceivedData([datagram])
                return
            }
            flows.removeValue(forKey: flowKey)
        }

        if replyToBlockedQUIC(datagram, flowKey: flowKey) {
            return
        }

        if replyToUnreachable(datagram, flowKey: flowKey) {
            return
        }

        if stack.isRejectMarked(dstAddress, from: datagram.source.address) {
            return
        }

        guard let defaultProxy = udpConfig.proxy else { return }

        guard stack.admits(source) else { return }
        if case .unresolved = source.process, stack.domainRouter.hasProcessRules,
           deferUntilProcessResolved(datagram, flowKey: flowKey, source: source) {
            return
        }

        let decision = stack.connectionRouter.decision(forIP: dstAddress.description, policy: policy)

        let dstHost = decision.host

        var flowProxy = defaultProxy
        var routeTarget: RouteTarget = .default
        var ruleSetName: String? = nil

        switch decision.action {
        case .route(let target, let proxy, let matchedRuleSet):
            routeTarget = target
            ruleSetName = matchedRuleSet
            if let proxy {
                flowProxy = proxy
            }
        case .reject(let matchedRuleSet):
            stack.requestLog.record(source: source, protocol: .udp, host: dstHost, port: dstPort, routeTarget: .reject, ruleSetName: matchedRuleSet)
            return
        case .unreachable:
            stack.sendICMPUnreachable(.port, rejecting: datagram)
            return
        }

        var routeIsPinned = false
        if let process = source.resolvedProcess, let action = stack.connectionRouter.action(forProcess: process, host: dstHost, policy: policy) {
            switch action {
            case .route(let target, let proxy, let matchedRuleSet):
                routeTarget = target
                ruleSetName = matchedRuleSet
                flowProxy = proxy ?? defaultProxy
                routeIsPinned = true
            case .reject(let matchedRuleSet):
                recordQUICBlock(flowKey, cause: .rejected)
                stack.requestLog.record(source: source, protocol: .udp, host: dstHost, port: dstPort, routeTarget: .reject, ruleSetName: matchedRuleSet)
                return
            case .unreachable:
                break
            }
        }

        var sniffedServerName: String?
        switch sniff {
        case .done(let serverName):
            sniffedServerName = serverName
        case .pending:
            if !decision.hostIsResolvedDomain {
                switch await sniffQUIC(datagram, flowKey: flowKey, source: source) {
                case .consumed:
                    return
                case .finished(let serverName):
                    sniffedServerName = serverName
                }
            }
        }

        if let sniffedServerName,
           let action = stack.connectionRouter.action(forSniffedHost: sniffedServerName, policy: policy) {
            switch action {
            case .route(let target, let proxy, let matchedRuleSet):
                if !routeIsPinned {
                    routeTarget = target
                    ruleSetName = matchedRuleSet
                    flowProxy = proxy ?? defaultProxy
                }
            case .reject(let matchedRuleSet):
                recordQUICBlock(flowKey, cause: .rejected)
                stack.requestLog.record(source: source, protocol: .udp, host: sniffedServerName, port: dstPort, routeTarget: .reject, ruleSetName: matchedRuleSet)
                return
            case .unreachable:
                stack.sendICMPUnreachable(.port, rejecting: datagram)
                return
            }
        }

        let policyHost = sniffedServerName ?? dstHost

        if isQUIC, blocksQUIC(to: policyHost, policy: policy) {
            blockQUIC(datagram, flowKey: flowKey, source: source, host: policyHost, cause: .mitm(host: policyHost))
            return
        }

        if !awaitedResolution, !routeIsPinned, decision.ipRuleLookupPending,
           deferUntilResolved(datagram, flowKey: flowKey, source: source, domain: dstHost) {
            return
        }

        if isQUIC, blocksQUIC(routedTo: routeTarget, policy: policy) {
            let probedHost = flowProxy.relaysUDP ? policyHost : nil
            guard let probedHost, admitsQUIC(datagram, to: probedHost) else {
                blockQUIC(datagram, flowKey: flowKey, source: source, host: policyHost, cause: .proxied(routeTarget, host: probedHost))
                return
            }
        }

        guard makeRoomForNewFlow() else { return }

        let flow = UDPFlow(
            stack: stack,
            plane: self,
            ledger: bufferLedger,
            flowKey: flowKey,
            source: source,
            dstHost: dstHost,
            sniffedHost: sniffedServerName,
            isQUIC: isQUIC,
            proxy: flowProxy,
            routeTarget: routeTarget,
            ruleSetName: ruleSetName
        )
        insert(flow)
        await flow.handleReceivedData([datagram])
    }

    // MARK: - Throughput test

    private func handleThroughputTest(
        _ datagram: InboundDatagram,
        flowKey: TunnelStack.UDPFlowKey,
        source: RequestSource,
        proxy: Proxy?
    ) async {
        if let flow = flows[flowKey] {
            if !flow.isClosed {
                await flow.handleReceivedData([datagram])
                return
            }
            flows.removeValue(forKey: flowKey)
        }
        guard stack.admitsThroughputTest(from: source), let proxy, makeRoomForNewFlow() else {
            stack.sendICMPUnreachable(.port, rejecting: datagram)
            return
        }
        let flow = UDPFlow(
            stack: stack,
            plane: self,
            ledger: bufferLedger,
            flowKey: flowKey,
            source: source,
            dstHost: TunnelStack.ThroughputTest.host,
            proxy: proxy,
            routeTarget: .direct,
            ruleSetName: nil
        )
        insert(flow)
        await flow.handleReceivedData([datagram])
    }

    // MARK: - QUIC policy

    private func blocksQUIC(to host: String, policy: SourcePolicy) -> Bool {
        policy.quicPolicy.blocksQUIC(
            mitmListed: policy.mitmEnabled && stack.mitmPolicy.matches(host)
        )
    }

    private func blocksQUIC(routedTo routeTarget: RouteTarget, policy: SourcePolicy) -> Bool {
        policy.quicPolicy.blocksQUIC(
            isProxied: routeTarget.resolved(against: policy.defaultRouteTarget).proxyID != nil
        )
    }

    private func admitsQUIC(_ datagram: InboundDatagram, to host: String) -> Bool {
        let port = datagram.destination.port
        return QUICClientHelloSniffer.looksLikeClientInitial(datagram.payload)
            ? stack.quicFallback.admitsQUIC(host: host, port: port)
            : stack.quicFallback.isQUICOnly(host: host, port: port)
    }

    private func revalidateQUIC() {
        let udpConfig = stack.udpConfig()
        for (key, block) in quicBlocks
        where !stillBlocks(block.cause, policy: stack.policy(for: key.source.address, in: udpConfig)) {
            quicBlocks.removeValue(forKey: key)
        }
        for (key, flow) in flows where flow.isQUIC {
            let host = flow.sniffedHost ?? flow.dstHost
            let policy = stack.policy(for: key.source.address, in: udpConfig)
            let cause: QUICBlock.Cause
            if policy.quicPolicy.blocksAllQUIC {
                cause = .policy
            } else if blocksQUIC(to: host, policy: policy) {
                cause = .mitm(host: host)
            } else if blocksQUIC(routedTo: flow.routeTarget, policy: policy),
                      !stack.quicFallback.isQUICOnly(host: host, port: key.destination.port) {
                cause = .proxied(flow.routeTarget, host: host)
            } else {
                continue
            }
            flows.removeValue(forKey: key)
            recordQUICBlock(key, cause: cause)
            Task { await flow.close() }
        }
    }

    private func stillBlocks(_ cause: QUICBlock.Cause, policy: SourcePolicy) -> Bool {
        switch cause {
        case .policy: return policy.quicPolicy.blocksAllQUIC
        case .mitm(let host): return blocksQUIC(to: host, policy: policy)
        case .proxied(let routeTarget, _): return blocksQUIC(routedTo: routeTarget, policy: policy)
        case .rejected: return true
        }
    }

    private static func isQUIC(_ payload: Data, port: UInt16) -> Bool {
        port == 443
            ? QUICClientHelloSniffer.mayBeQUIC(payload)
            : QUICClientHelloSniffer.looksLikeClientInitial(payload)
    }

    private func blockQUIC(
        _ datagram: InboundDatagram,
        flowKey: TunnelStack.UDPFlowKey,
        source: RequestSource,
        host: String? = nil,
        cause: QUICBlock.Cause
    ) {
        recordQUICBlock(flowKey, cause: cause)
        logBlock(datagram, flowKey: flowKey, source: source, host: host)
        stack.sendICMPUnreachable(.port, rejecting: datagram)
    }

    private func logBlock(
        _ datagram: InboundDatagram,
        flowKey: TunnelStack.UDPFlowKey,
        source: RequestSource,
        host: String? = nil
    ) {
        if blockLogged.count >= TunnelConstants.requestLogMaxLoggedUDPBlocks { blockLogged.removeAll(keepingCapacity: true) }
        guard blockLogged.insert(flowKey).inserted else { return }
        let ip = datagram.destination.address.description
        stack.requestLog.record(
            source: source,
            protocol: .udp,
            host: host ?? stack.syntheticAddressPool.lookup(ip: ip)?.domain ?? ip,
            port: datagram.destination.port,
            routeTarget: .reject
        )
    }

    private func recordQUICBlock(_ flowKey: TunnelStack.UDPFlowKey, cause: QUICBlock.Cause) {
        if quicBlocks[flowKey] == nil, quicBlocks.count >= TunnelLimits.udpMaxQUICBlocks,
           let oldest = quicBlocks.min(by: { $0.value.deadline < $1.value.deadline })?.key {
            quicBlocks.removeValue(forKey: oldest)
        }
        let deadline = MonotonicClock.now + TunnelConstants.udpQUICBlockIdleTimeout
        quicBlocks[flowKey] = QUICBlock(cause: cause, deadline: deadline)
        if cleanupDeadline.map({ deadline < $0 }) ?? true {
            stack.scheduleUDPCleanup(at: deadline)
        }
    }

    private func replyToBlockedQUIC(_ datagram: InboundDatagram, flowKey: TunnelStack.UDPFlowKey) -> Bool {
        guard var block = quicBlocks[flowKey] else { return false }
        let now = MonotonicClock.now
        guard now <= block.deadline else {
            quicBlocks.removeValue(forKey: flowKey)
            return false
        }
        if case .proxied(_, let host?) = block.cause, admitsQUIC(datagram, to: host) {
            quicBlocks.removeValue(forKey: flowKey)
            return false
        }
        block.deadline = now + TunnelConstants.udpQUICBlockIdleTimeout
        quicBlocks[flowKey] = block
        if case .rejected = block.cause { return true }
        stack.sendICMPUnreachable(.port, rejecting: datagram)
        return true
    }

    // MARK: - Unreachable holds

    private func holdUnreachable(_ flowKey: TunnelStack.UDPFlowKey, reason: OutboundPacket.UnreachableReason) {
        let now = MonotonicClock.now
        var duration = TunnelConstants.udpUnreachableHoldMin
        if let previous = unreachableHolds[flowKey] {
            duration = min(previous.duration * 2, TunnelConstants.udpUnreachableHoldMax)
        } else if unreachableHolds.count >= TunnelLimits.udpMaxUnreachableHolds,
                  let oldest = unreachableHolds.min(by: { $0.value.expiry < $1.value.expiry })?.key {
            unreachableHolds.removeValue(forKey: oldest)
        }
        let expiry = now + duration + TunnelConstants.udpUnreachableHoldMax
        unreachableHolds[flowKey] = UnreachableHold(
            reason: reason, duration: duration, blockedUntil: now + duration, expiry: expiry
        )
        if cleanupDeadline.map({ expiry < $0 }) ?? true {
            stack.scheduleUDPCleanup(at: expiry)
        }
    }

    private func replyToUnreachable(_ datagram: InboundDatagram, flowKey: TunnelStack.UDPFlowKey) -> Bool {
        guard var hold = unreachableHolds[flowKey] else { return false }
        let now = MonotonicClock.now
        guard now < hold.blockedUntil else { return false }
        if now - hold.lastReply >= TunnelConstants.udpUnreachableReplyInterval {
            hold.lastReply = now
            unreachableHolds[flowKey] = hold
            stack.sendICMPUnreachable(hold.reason, rejecting: datagram)
        }
        return true
    }

    // MARK: - QUIC SNI sniffing

    private enum SniffOutcome {
        case consumed
        case finished(serverName: String?)
    }

    private func sniffQUIC(
        _ datagram: InboundDatagram,
        flowKey: TunnelStack.UDPFlowKey,
        source: RequestSource
    ) async -> SniffOutcome {
        var pending: PendingSniff
        if let held = pendingSniffs.removeValue(forKey: flowKey) {
            pending = held
        } else {
            guard QUICClientHelloSniffer.looksLikeClientInitial(datagram.payload) else {
                return .finished(serverName: nil)
            }
            guard pendingSniffs.count < TunnelLimits.udpMaxPendingSniffs else {
                if !pendingSniffCapWarned {
                    pendingSniffCapWarned = true
                    logger.warning(.udp, "Pending-sniff table full")
                }
                return .finished(serverName: nil)
            }
            sniffGeneration += 1
            pending = PendingSniff(
                source: source,
                sniffer: QUICClientHelloSniffer(
                    bufferLimit: TunnelConstants.quicSnifferBufferLimit,
                    datagramLimit: TunnelConstants.quicSnifferDatagramLimit
                ),
                generation: sniffGeneration
            )
        }

        var state = pending.sniffer.feed(datagram.payload)
        if state == .needMore, pending.byteCount + datagram.payload.count > TunnelConstants.udpPendingSniffMaxBytes {
            state = .unavailable
        }

        switch state {
        case .needMore:
            pending.datagrams.append(datagram)
            pending.byteCount += datagram.payload.count
            let isFirst = pending.datagrams.count == 1
            pendingSniffs[flowKey] = pending
            if isFirst {
                let generation = pending.generation
                Task { [weak self] in
                    try? await Task.sleep(seconds: TunnelConstants.sniffDeadline, precision: .prompt)
                    await self?.sniffDeadlineFired(flowKey: flowKey, generation: generation)
                }
            }
            return .consumed
        case .found(let serverName):
            notePendingSniffDrained()
            return await releaseHeldDatagrams(pending.datagrams, then: datagram, source: pending.source, serverName: serverName)
        case .notQUIC, .unavailable:
            notePendingSniffDrained()
            return await releaseHeldDatagrams(pending.datagrams, then: datagram, source: pending.source, serverName: nil)
        }
    }

    private func releaseHeldDatagrams(
        _ held: [InboundDatagram],
        then datagram: InboundDatagram,
        source: RequestSource,
        serverName: String?
    ) async -> SniffOutcome {
        guard !held.isEmpty else {
            return .finished(serverName: serverName)
        }
        for datagram in held + [datagram] {
            guard stack.publishedPhase.load(ordering: .relaxed) == .running else { break }
            await handleInboundUDP(datagram, source: source, sniff: .done(serverName: serverName))
        }
        return .consumed
    }

    private func sniffDeadlineFired(flowKey: TunnelStack.UDPFlowKey, generation: UInt64) async {
        guard let pending = pendingSniffs[flowKey], pending.generation == generation else { return }
        pendingSniffs.removeValue(forKey: flowKey)
        notePendingSniffDrained()
        for datagram in pending.datagrams {
            guard stack.publishedPhase.load(ordering: .relaxed) == .running else { return }
            await handleInboundUDP(datagram, source: pending.source, sniff: .done(serverName: nil))
        }
    }

    private func notePendingSniffDrained() {
        if pendingSniffCapWarned, pendingSniffs.count <= TunnelLimits.udpMaxPendingSniffs / 2 {
            pendingSniffCapWarned = false
        }
    }

    // MARK: - Flow registry

    private func insert(_ flow: UDPFlow) {
        flows[flow.flowKey] = flow
        if cleanupDeadline.map({ flow.idleDeadline < $0 }) ?? true {
            stack.scheduleUDPCleanup(at: flow.idleDeadline)
        }
    }

    package func remove(_ flow: UDPFlow, unreachable reason: OutboundPacket.UnreachableReason? = nil) {
        if flows[flow.flowKey] === flow {
            flows.removeValue(forKey: flow.flowKey)
        }
        if let reason {
            holdUnreachable(flow.flowKey, reason: reason)
        }
    }
    
    private func makeRoomForNewFlow() -> Bool {
        guard flows.count >= TunnelLimits.udpMaxFlows else { return true }
        let now = MonotonicClock.now
        var unassured: (key: TunnelStack.UDPFlowKey, idleFor: TimeInterval)?
        var assured: (key: TunnelStack.UDPFlowKey, idleFor: TimeInterval)?
        for (key, flow) in flows {
            if flow.isClosed {
                flows.removeValue(forKey: key)
                return true
            }
            let snapshot = flow.pressureSnapshot(now: now)
            if !snapshot.isAssured {
                if snapshot.idleFor > (unassured?.idleFor ?? -1) { unassured = (key, snapshot.idleFor) }
            } else if snapshot.idleFor >= TunnelConstants.pressureIdleTimeout,
                      snapshot.idleFor > (assured?.idleFor ?? -1) {
                assured = (key, snapshot.idleFor)
            }
        }
        guard let victim = unassured ?? assured, let flow = flows.removeValue(forKey: victim.key) else {
            udpPressureLog.noteDropped(now: now, logger: logger)
            return false
        }
        Task { await flow.evict() }
        return true
    }

    // MARK: - Cleanup

    package func cleanup() -> TimeInterval? {
        let now = MonotonicClock.now
        var socketDeadlines: [ObjectIdentifier: TimeInterval] = [:]
        for socket in nowhereSockets.values where socket.unmatchedReplyDeadline >= now {
            if let owner = socket.flows.values.lazy.filter({ self.isLiveNowhereFlow($0) })
                .max(by: { $0.idleDeadline < $1.idleDeadline }) {
                socketDeadlines[ObjectIdentifier(owner)] = socket.unmatchedReplyDeadline
            }
        }
        var next: TimeInterval?
        var expiredFlows: [(key: TunnelStack.UDPFlowKey, flow: UDPFlow)] = []
        for (key, flow) in flows {
            let deadline = max(flow.idleDeadline, socketDeadlines[ObjectIdentifier(flow)] ?? -.infinity)
            if now > deadline {
                expiredFlows.append((key, flow))
            } else if next.map({ deadline < $0 }) ?? true {
                next = deadline
            }
        }
        for (key, flow) in expiredFlows {
            Task { await flow.close() }
            flows.removeValue(forKey: key)
        }
        var expiredBlocks: [TunnelStack.UDPFlowKey] = []
        for (key, block) in quicBlocks {
            if now > block.deadline {
                expiredBlocks.append(key)
            } else if next.map({ block.deadline < $0 }) ?? true {
                next = block.deadline
            }
        }
        for key in expiredBlocks { quicBlocks.removeValue(forKey: key) }
        var expiredHolds: [TunnelStack.UDPFlowKey] = []
        for (key, hold) in unreachableHolds {
            if now > hold.expiry {
                expiredHolds.append(key)
            } else if next.map({ hold.expiry < $0 }) ?? true {
                next = hold.expiry
            }
        }
        for key in expiredHolds { unreachableHolds.removeValue(forKey: key) }
        cleanupDeadline = next
        return next
    }

    package func registerNowhere(_ flow: UDPFlow) throws -> NowhereRegistration {
        guard isLiveNowhereFlow(flow) else { throw CancellationError() }
        let destination = flow.flowKey.destination
        let target = try NowhereProtocol.Target(host: flow.dstHost, port: flow.dstPort)
        let original = try NowhereProtocol.Target(host: destination.address.description, port: destination.port)
        let replyAddress: NowhereReplyAddress
        if flow.restoresNowherePort {
            replyAddress = .dns(destination, target)
        } else if target != original {
            if case .domain(let host, _) = target {
                replyAddress = .translated(destination.address, host: host)
            } else {
                replyAddress = .translated(destination.address, host: flow.dstHost)
            }
        } else {
            replyAddress = .original
        }
        let key = NowhereSocketKey(
            source: flow.flowKey.source,
            proxy: flow.proxy,
            route: flow.trafficMeter.target,
            replyAddress: replyAddress
        )
        if let id = nowhereSocketIDs[key], var socket = nowhereSockets[id] {
            socket.flows[destination] = flow
            nowhereSockets[id] = socket
            return NowhereRegistration(id: id, target: target, ready: socket.ready)
        }
        let client = ProxyClient(
            proxy: flow.proxy,
            isDefaultProxy: stack.isDefaultProxy(flow.proxy.id)
        )
        let id = UUID()
        let ready = Task { try await client.connectNowhereUDP() }
        let reader = Task { [weak self] in
            do {
                let connection = try await ready.value
                var received = 0
                while let packets = try await connection.receiveDatagrams(upTo: TunnelConstants.udpReceiveBatchLimit) {
                    guard !Task.isCancelled else { return }
                    let runs = NowhereProtocol.decodeDatagramRuns(packets)
                    if !runs.isEmpty {
                        await self?.receiveNowhere(runs, id: id)
                    }
                    received += packets.count
                    if received >= TunnelConstants.udpReceiveBatchLimit {
                        received = 0
                        await Task.yield()
                    }
                }
                await self?.finishNowhere(id: id, error: nil)
            } catch {
                await self?.finishNowhere(id: id, error: error)
            }
        }
        nowhereSockets[id] = NowhereSocket(
            key: key, ready: ready, reader: reader, client: client,
            meter: flow.trafficMeter,
            flows: [destination: flow]
        )
        nowhereSocketIDs[key] = id
        return NowhereRegistration(id: id, target: target, ready: ready)
    }

    package func unregisterNowhere(_ registration: NowhereRegistration, flow: UDPFlow) {
        let id = registration.id
        guard var socket = nowhereSockets[id],
              socket.flows[flow.flowKey.destination] === flow else { return }
        socket.flows.removeValue(forKey: flow.flowKey.destination)
        if socket.flows.isEmpty {
            removeNowhereSocket(id)
            socket.cancel()
        } else {
            nowhereSockets[id] = socket
        }
    }

    private func finishNowhere(id: UUID, error: Error?) async {
        guard let socket = removeNowhereSocket(id) else { return }
        await socket.client.cancel()
        for flow in socket.flows.values {
            await flow.nowhereSocketClosed(error: error)
        }
    }

    @discardableResult
    private func removeNowhereSocket(_ id: UUID) -> NowhereSocket? {
        guard let socket = nowhereSockets.removeValue(forKey: id) else { return nil }
        nowhereSocketIDs.removeValue(forKey: socket.key)
        return socket
    }

    private func receiveNowhere(_ runs: [NowhereProtocol.DatagramRun], id: UUID) async {
        guard let socket = nowhereSockets[id] else { return }
        var deliveries: [(flow: UDPFlow, sender: IPEndpoint, payloads: [Data])] = []
        for run in runs {
            guard let (sender, forwardsUnmatched) = nowhereSender(of: run.source, key: socket.key) else { continue }
            if let flow = socket.flows[sender], isLiveNowhereFlow(flow) {
                deliveries.append((flow, sender, run.payloads))
            } else if forwardsUnmatched, socket.flows.values.contains(where: { isLiveNowhereFlow($0) }) {
                for payload in run.payloads {
                    guard stack.writeDownlinkUDP(payload, from: sender, to: socket.key.source) != .dropped else { continue }
                    nowhereSockets[id]?.unmatchedReplyDeadline = MonotonicClock.now + TunnelConstants.udpIdleTimeoutUnreplied
                    socket.meter.addBytesIn(payload.count)
                }
            }
        }
        for delivery in deliveries {
            await delivery.flow.receiveNowhere(delivery.payloads, source: delivery.sender)
        }
    }

    private func nowhereSender(
        of source: NowhereProtocol.Target,
        key: NowhereSocketKey
    ) -> (sender: IPEndpoint, forwardsUnmatched: Bool)? {
        var sender = key.source
        sender.port = source.port
        switch key.replyAddress {
        case .dns(let destination, let upstream):
            guard upstream.acceptsSource(source) else { return nil }
            return (destination, false)
        case .translated(let address, let host):
            if case .domain(let sourceHost, _) = source, sourceHost != host { fallthrough }
            sender.address = address
            return (sender, true)
        case .original:
            let isIPv6 = key.source.address.isIPv6
            var resolved = source
            var forwardsUnmatched = true
            if case .domain(let host, _) = source {
                guard let address = DNSResolver.requests.uniqueCachedIP(for: host, family: isIPv6 ? .ipv6 : .ipv4),
                      let target = try? NowhereProtocol.Target(host: address, port: sender.port) else { return nil }
                resolved = target
                forwardsUnmatched = false
            }
            let bytes: [UInt8]
            switch resolved {
            case .ipv4(let address, _), .ipv6(let address, _): bytes = address
            case .domain: return nil
            }
            guard bytes.count == key.source.address.byteCount else { return nil }
            sender.address = bytes.withUnsafeBytes {
                IPAddress(bytes: $0.baseAddress!, isIPv6: isIPv6)
            }
            return (sender, forwardsUnmatched)
        }
    }

    private func isLiveNowhereFlow(_ flow: UDPFlow) -> Bool {
        !flow.isClosed && flows[flow.flowKey] === flow
    }

    // MARK: - Shadowsocks UDP sessions

    package func shadowsocksSession(for proxy: Proxy) -> Result<ShadowsocksUDPSession, AnywhereError> {
        if let existing = ssSessions[proxy.id], existing.isUsable {
            return .success(existing)
        }
        ssSessions.removeValue(forKey: proxy.id)

        guard case .shadowsocks(let shadowsocks) = proxy.outbound else {
            return .failure(AnywhereError.proxy(.shadowsocks, .invalidConfiguration(detail: "password not set")))
        }
        guard let cipher = shadowsocks.cipher else {
            return .failure(AnywhereError.proxy(.shadowsocks, .cipher(.unsupportedMethod(shadowsocks.method))))
        }

        let mode: ShadowsocksUDPSession.Mode
        if cipher.isSS2022 {
            guard let pskList = ShadowsocksKeyDerivation.decodePSKList(password: shadowsocks.password, keySize: cipher.keySize) else {
                return .failure(AnywhereError.proxy(.shadowsocks, .cipher(.invalidKey)))
            }
            if cipher == .blake3chacha20poly1305 {
                mode = .ss2022ChaCha(psk: pskList.last!)
            } else {
                mode = .ss2022AES(cipher: cipher, pskList: pskList)
            }
        } else {
            let masterKey = ShadowsocksKeyDerivation.deriveKey(password: shadowsocks.password, keySize: cipher.keySize)
            mode = .legacy(cipher: cipher, masterKey: masterKey)
        }

        let session = ShadowsocksUDPSession(
            mode: mode,
            serverHost: proxy.serverAddress,
            serverPort: proxy.serverPort,
            resolution: proxy.dialResolution
        )
        ssSessions[proxy.id] = session
        return .success(session)
    }

    private func purgeShadowsocksUDPSessions() {
        let all = Array(ssSessions.values)
        ssSessions.removeAll()
        for session in all { session.cancel() }
    }

    // MARK: - DNS interception (synthetic address)

    private func handleDNSQuery(
        _ datagram: InboundDatagram,
        destination: TunnelStack.DNSDestination,
        udpConfig: TunnelStack.UDPConfig,
        policy: SourcePolicy,
        locality: SourceLocality
    ) async -> Bool {
        let payload = datagram.payload
        guard let parsed = payload.withUnsafeBytes({ ptr -> (domain: String, qtype: UInt16)? in
            guard let base = ptr.bindMemory(to: UInt8.self).baseAddress else { return nil }
            return DNSPacket.parseQuery(UnsafeBufferPointer(start: base, count: ptr.count))
        }) else { return false }

        let domain = parsed.domain.lowercased()
        let qtype = parsed.qtype

        if domain == "_dns.resolver.arpa" {
            return sendNODATA(answering: datagram, qtype: qtype)
        }

        if GatewayBeacon.matches(domain: domain, qtype: qtype) {
            let proxiesForSource = stack.gatewayEnabled && locality == .neighbor && !policy.proxyMode.sendsDirectly
            guard proxiesForSource, destination == .anywhereResolver else {
                return sendNODATA(answering: datagram, qtype: qtype)
            }
            return sendGatewayBeaconAnswer(answering: datagram)
        }

        if qtype == 65 {
            return sendNODATA(answering: datagram, qtype: qtype)
        }

        let (verdict, rulesVersion) = stack.connectionRouter.dnsVerdict(forDomain: domain)
        if let ruleMatch = verdict?.honored(in: policy.ruleScope), case .reject = ruleMatch.action,
           !stack.connectionRouter.ignoresReject(for: domain, policy: policy) {
            if stack.connectionRouter.shouldLogDNSReject(domain: domain) {
                stack.requestLog.record(
                    source: stack.requestSource(for: TunnelStack.UDPFlowKey(datagram).origin),
                    protocol: .unknown,
                    host: domain,
                    port: 53,
                    routeTarget: .reject,
                    ruleSetName: ruleMatch.ruleSetName
                )
            }
            guard qtype == 1 || qtype == 28 else {
                return sendNODATA(answering: datagram, qtype: qtype)
            }
            let zeroIP = [UInt8](repeating: 0, count: qtype == 1 ? 4 : 16)
            return sendAddressAnswer(
                answering: datagram,
                ips: [zeroIP],
                qtype: qtype,
                ttl: TunnelConstants.dnsBlockedAnswerTTL
            )
        }

        if qtype == 28 {
            return sendNODATA(answering: datagram, qtype: qtype)
        }

        guard qtype == 1 else {
            if destination == .anywhereResolver {
                if await forwardToUpstreamResolver(datagram, policy: policy) {
                    return true
                }
                return sendNODATA(answering: datagram, qtype: qtype)
            }
            return false
        }

        if udpConfig.syntheticAddressExcludedDomains.contains(domain) {
            if let mapped = DNSHosts.shared.addresses(for: domain, family: .ipv4) {
                return sendAddressAnswer(
                    answering: datagram,
                    ips: mapped.compactMap(Self.ipv4Bytes),
                    qtype: qtype,
                    ttl: TunnelConstants.dnsHostMappingAnswerTTL
                )
            }
            if destination == .anywhereResolver {
                if await forwardToUpstreamResolver(datagram, policy: policy) {
                    return true
                }
                return sendNODATA(answering: datagram, qtype: qtype)
            }
            return false
        }

        let offset = stack.syntheticAddressPool.allocate(domain: domain, verdict: verdict, verdictVersion: rulesVersion)
        let ipv4 = SyntheticAddressPool.ipv4Bytes(offset: offset)
        return sendAddressAnswer(
            answering: datagram,
            ips: [[ipv4.0, ipv4.1, ipv4.2, ipv4.3]],
            qtype: qtype,
            ttl: TunnelConstants.dnsSyntheticAddressAnswerTTL
        )
    }

    private func forwardToUpstreamResolver(_ datagram: InboundDatagram, policy: SourcePolicy) async -> Bool {
        let udpConfig = stack.udpConfig()
        guard let defaultProxy = udpConfig.proxy else { return false }

        let upstream = DNSUpstream.forwardingServers(
            preferring: AWCore.getFallbackDNSUpstream(), includeIPv6: false
        ).first ?? DNSUpstream.defaultUDPServer
        let dstPort = datagram.destination.port

        let flowKey = TunnelStack.UDPFlowKey(datagram)
        if let existing = flows[flowKey] {
            if !existing.isClosed {
                await existing.handleReceivedData([datagram])
                return true
            }
            flows.removeValue(forKey: flowKey)
        }

        let decision = stack.connectionRouter.decision(forIP: upstream, policy: policy)

        var flowProxy = defaultProxy
        var routeTarget: RouteTarget = .default
        var ruleSetName: String? = nil

        switch decision.action {
        case .route(let target, let ruleConfiguration, let matchedRuleSet):
            routeTarget = target
            ruleSetName = matchedRuleSet
            if let ruleConfiguration { flowProxy = ruleConfiguration }
        case .reject(let matchedRuleSet):
            stack.requestLog.record(
                source: stack.requestSource(for: flowKey.origin),
                protocol: .udp, host: upstream, port: dstPort,
                routeTarget: .reject,
                ruleSetName: matchedRuleSet
            )
            return false
        case .unreachable:
            return false
        }

        guard makeRoomForNewFlow() else { return true }

        let flow = UDPFlow(
            stack: stack,
            plane: self,
            ledger: bufferLedger,
            flowKey: flowKey,
            source: stack.requestSource(for: flowKey.origin),
            dstHost: upstream,
            restoresNowherePort: true,
            proxy: flowProxy,
            routeTarget: routeTarget,
            ruleSetName: ruleSetName
        )
        insert(flow)
        await flow.handleReceivedData([datagram])
        return true
    }

    private func sendNODATA(answering datagram: InboundDatagram, qtype: UInt16) -> Bool {
        guard let responseData = datagram.payload.withUnsafeBytes({ ptr -> Data? in
            guard let base = ptr.bindMemory(to: UInt8.self).baseAddress else { return nil }
            return DNSPacket.generateResponse(
                query: UnsafeBufferPointer(start: base, count: ptr.count),
                answerIPs: [],
                qtype: qtype
            )
        }) else { return false }

        stack.writeOutboundUDP(responseData, from: datagram.destination, to: datagram.source)

        return true
    }

    private func sendGatewayBeaconAnswer(answering datagram: InboundDatagram) -> Bool {
        guard let responseData = datagram.payload.withUnsafeBytes({ ptr -> Data? in
            guard let base = ptr.bindMemory(to: UInt8.self).baseAddress else { return nil }
            return GatewayBeacon.answer(to: UnsafeBufferPointer(start: base, count: ptr.count))
        }) else { return false }

        stack.writeOutboundUDP(responseData, from: datagram.destination, to: datagram.source)

        return true
    }

    private func sendAddressAnswer(
        answering datagram: InboundDatagram,
        ips: [[UInt8]],
        qtype: UInt16,
        ttl: UInt32
    ) -> Bool {
        guard let responseData = datagram.payload.withUnsafeBytes({ ptr -> Data? in
            guard let base = ptr.bindMemory(to: UInt8.self).baseAddress else { return nil }
            return DNSPacket.generateResponse(
                query: UnsafeBufferPointer(start: base, count: ptr.count),
                answerIPs: ips,
                qtype: qtype,
                ttl: ttl
            )
        }) else { return false }

        stack.writeOutboundUDP(responseData, from: datagram.destination, to: datagram.source)

        return true
    }

    private static func ipv4Bytes(_ address: String) -> [UInt8]? {
        var raw = in_addr()
        guard inet_pton(AF_INET, address, &raw) == 1 else { return nil }
        return withUnsafeBytes(of: raw) { Array($0) }
    }

    // MARK: - Reclaim

    private func reclaim() {
        multiplexerPoolStorage?.closeAll()
        multiplexerPoolStorage = nil
        purgeShadowsocksUDPSessions()
        let sockets = nowhereSockets.values
        nowhereSockets.removeAll()
        nowhereSocketIDs.removeAll()
        for socket in sockets { socket.cancel() }
        pendingResolutions.removeAll()
        pendingProcessLookups.removeAll()
        pendingResolutionCapWarned = false
        pendingSniffs.removeAll()
        pendingSniffCapWarned = false
        quicBlocks.removeAll()
        blockLogged.removeAll()
        unreachableHolds.removeAll()
        let all = Array(flows.values)
        flows.removeAll()
        for flow in all {
            Task { await flow.close() }
        }
    }
}
