//
//  UDPFlow.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation
import Synchronization
import AnywhereBase
import AnywhereRuntime
import AnywhereIP
import AnywhereCore

nonisolated private let logger = AnywhereLogger(category: "UDPFlow")

package actor UDPFlow {
    nonisolated private var flowID: ObjectIdentifier { ObjectIdentifier(self) }
    
    private weak var stack: TunnelStack?

    private weak var plane: UDPPlane?

    package nonisolated let flowKey: TunnelStack.UDPFlowKey
    package nonisolated let dstHost: String
    package nonisolated let restoresNowherePort: Bool
    package nonisolated let sniffedHost: String?
    package nonisolated let isQUIC: Bool
    package nonisolated var dstPort: UInt16 { flowKey.destination.port }
    package nonisolated let proxy: Proxy

    private struct Activity {
        var lastActivity: TimeInterval
        var replyCount: Int
    }
    private let activity = Mutex(Activity(lastActivity: MonotonicClock.now, replyCount: 0))

    package nonisolated var idleDeadline: TimeInterval {
        activity.withLock { a in
            a.lastActivity + (
                a.replyCount >= TunnelConstants.udpStreamMinReplies
                ? TunnelConstants.udpIdleTimeoutStream
                : TunnelConstants.udpIdleTimeoutUnreplied
            )
        }
    }

    package struct PressureSnapshot {
        package let idleFor: TimeInterval
        package let isAssured: Bool
    }

    package nonisolated func pressureSnapshot(now: TimeInterval) -> PressureSnapshot {
        activity.withLock { a in
            PressureSnapshot(
                idleFor: now - a.lastActivity,
                isAssured: a.replyCount >= TunnelConstants.udpStreamMinReplies
            )
        }
    }

    private enum Phase: PhaseTransitionable {
        case idle
        case dialing
        case established
        case closed

        static func canTransition(from old: Phase, to new: Phase) -> Bool {
            switch (old, new) {
            case (.idle, .dialing),
                 (.dialing, .established):
                return true
            case (_, .closed):
                return old != .closed
            default:
                return false
            }
        }
    }
    private var phase: Phase = .idle

    @discardableResult
    private func transition(to new: Phase) -> Bool {
        guard Phase.transition(&phase, to: new) else { return false }
        if new == .established { requestRecord.establish() }
        if new == .closed {
            _closed.store(true, ordering: .relaxed)
            requestRecord.close()
        }
        return true
    }

    private enum Outbound {
        case direct(UDPTransport)
        case shadowsocks(session: ShadowsocksUDPSession, token: ShadowsocksUDPSession.Token)
        case multiplexer(any UDPMultiplexerStream)
        case nowhere(NowhereConnectedUDP)
        case proxy(ProxyConnection)
    }
    private var outbound: Outbound?

    private var nowhereRegistration: UDPPlane.NowhereRegistration?

    private var sourcePortLease: UDPSourcePortTable.Lease?

    private var proxyClient: ProxyClient?

    private var rootTask: Task<Void, Never>?

    private nonisolated let _closed = Atomic<Bool>(false)
    package nonisolated var isClosed: Bool { _closed.load(ordering: .relaxed) }

    package nonisolated let routeTarget: RouteTarget

    private nonisolated let requestRecord: RequestLog.Record

    package nonisolated let trafficMeter: TrafficMeter

    private var bypass: Bool {
        let resolved = routeTarget.resolved(against: stack?.policy(for: flowKey.source.address).defaultRouteTarget ?? .direct)
        if case .direct = resolved { return true }
        return false
    }

    private var uplink = UDPUplinkQueue()
    private let ledger: UDPBufferLedger
    private var didWarnBufferDrop = false
    private var didWarnDownlinkDrop = false
    private var didWarnTransientFailure = false

    private var lastDatagram: InboundDatagram?
    private var lastUnreachableReply: TimeInterval = -.infinity

    private let wakeups: AsyncStream<Void>
    private nonisolated let wakeContinuation: AsyncStream<Void>.Continuation

    private let failureReporter: ConnectionFailureReporter

    package init(
        stack: TunnelStack,
        plane: UDPPlane,
        ledger: UDPBufferLedger,
        flowKey: TunnelStack.UDPFlowKey,
        source: RequestSource,
        dstHost: String,
        restoresNowherePort: Bool = false,
        sniffedHost: String? = nil,
        isQUIC: Bool = false,
        proxy: Proxy,
        routeTarget: RouteTarget,
        ruleSetName: String?
    ) {
        self.stack = stack
        self.plane = plane
        self.ledger = ledger
        self.flowKey = flowKey
        self.dstHost = dstHost
        self.restoresNowherePort = restoresNowherePort
        self.sniffedHost = sniffedHost
        self.isQUIC = isQUIC
        self.proxy = proxy
        self.routeTarget = routeTarget
        self.requestRecord = stack.requestLog.open(
            source: source,
            protocol: .udp,
            host: sniffedHost ?? dstHost,
            port: flowKey.destination.port,
            routeTarget: routeTarget,
            ruleSetName: ruleSetName
        )
        self.failureReporter = ConnectionFailureReporter(scope: .udp, logger: logger, record: requestRecord)
        self.trafficMeter = stack.openTrafficMeter(target: routeTarget, policy: stack.policy(for: source))
        (self.wakeups, self.wakeContinuation) = AsyncStream.makeStream(of: Void.self, bufferingPolicy: .bufferingNewest(1))
    }

    private func reportFailure(_ operation: String, error: Error) {
        failureReporter.report(operation: operation, endpoint: "\(flowKey)", error: error)
    }

    private func noteTransientFailure(_ operation: String, error: Error) {
        guard phase != .closed, !didWarnTransientFailure, AnywhereError.logLevel(of: error) != nil else { return }
        didWarnTransientFailure = true
        logger.report(.udp, "\(operation) failed", subject: "\(flowKey)", error: error, atMost: .warning, request: requestRecord.id)
    }

    nonisolated private static func unreachableReason(of error: Error) -> OutboundPacket.UnreachableReason? {
        switch AnywhereError.root(of: error)?.posixErrno {
        case ECONNREFUSED: .port
        case EHOSTUNREACH, EHOSTDOWN: .host
        case ENETUNREACH, ENETDOWN, EADDRNOTAVAIL: .network
        default: nil
        }
    }

    nonisolated private static func proxyFailureReason(_ error: Error) -> OutboundPacket.UnreachableReason {
        let dialFailed = NowhereProtocol.FlowRejectCode.dialFailed.rawValue
        if case .proxy(.nowhere, .flowRejected(code: dialFailed))? = AnywhereError.root(of: error) {
            return .host
        }
        return .network
    }

    private var failedUnanswered: Bool {
        let now = MonotonicClock.now
        return activity.withLock {
            $0.replyCount == 0 && now - $0.lastActivity <= TunnelConstants.udpUnreachableEvidenceWindow
        }
    }

    private func replyUnreachable(_ reason: OutboundPacket.UnreachableReason) {
        guard let lastDatagram else { return }
        let now = MonotonicClock.now
        guard now - lastUnreachableReply >= TunnelConstants.udpUnreachableReplyInterval else { return }
        lastUnreachableReply = now
        stack?.sendICMPUnreachable(reason, rejecting: lastDatagram)
    }

    private func handleDirectFailure(_ operation: String, error: Error) {
        guard phase != .closed else { return }
        noteTransientFailure(operation, error: error)
        if let reason = Self.unreachableReason(of: error) { replyUnreachable(reason) }
    }

    private func handleProxySendError(_ error: Error, connection: ProxyConnection) async {
        guard phase != .closed else { return }
        if Self.isTerminalProxySendError(error, connection: connection) {
            reportFailure("Send", error: error)
            await closeAndRemove(unreachable: failedUnanswered ? Self.proxyFailureReason(error) : nil)
        } else {
            noteTransientFailure("Send", error: error)
        }
    }

    nonisolated private static func isTerminalProxySendError(_ error: Error, connection: ProxyConnection) -> Bool {
        let root = AnywhereError.root(of: error)
        if case .quic(let quicError)? = root {
            switch quicError {
            case .handshakeFailed, .streamReset, .streamClosedWithError, .closed:
                return true
            case .datagramTooLarge, .datagramQueueFull, .connectionFailed, .streamFailed, .timedOut:
                return false
            }
        }
        if case .proxy(.hysteria, let failure)? = root {
            switch failure {
            case .authenticationRejected, .unsupported, .datagramTooLarge, .streamClosed:
                return true
            case .notReady, .connectionClosed, .tunnelRejected:
                return false
            default:
                return !connection.isConnected
            }
        }
        if case .proxy(.nowhere, let failure)? = root {
            switch failure {
            case .authenticationRejected, .protocolViolation, .invalidConfiguration, .datagramTooLarge, .streamClosed,
                    .flowRejected, .openTimeout:
                return true
            case .notReady, .connectionClosed, .packetTooLarge:
                return false
            default:
                return !connection.isConnected
            }
        }
        return !connection.isConnected
    }

    // MARK: - Uplink

    package func handleReceivedData(_ datagrams: [InboundDatagram]) {
        guard phase != .closed, let last = datagrams.last else { return }
        let now = MonotonicClock.now
        activity.withLock { $0.lastActivity = now }
        lastDatagram = last

        let byteCount = datagrams.reduce(0) { $0 + $1.payload.count }
        trafficMeter.addBytesOut(byteCount)
        requestRecord.addBytesOut(byteCount)

        let reserved = datagrams.count > 1 && ledger.reserve(flow: flowID, handle: flowKey, bytes: byteCount)
        var surplus = 0
        for datagram in datagrams {
            surplus += enqueue(datagram.payload, now: now, reserved: reserved)
        }
        if surplus > 0 { ledger.release(flow: flowID, bytes: surplus) }

        switch phase {
        case .idle:
            transition(to: .dialing)
            rootTask = Task { await self.run() }
        case .established:
            wakeContinuation.yield()
        case .dialing, .closed:
            break
        }
    }

    private func enqueue(_ payload: Data, now: TimeInterval, reserved: Bool) -> Int {
        let size = payload.count
        var freed = 0
        if phase == .established {
            freed = uplink.discardExpired(before: now - TunnelConstants.udpFlowQueueMaxAge)
                + uplink.discardOldest(
                    toFit: size,
                    maxBytes: TunnelConstants.udpFlowQueueMaxBytes,
                    maxCount: TunnelConstants.udpFlowQueueMaxDatagrams
                )
            if freed > 0 { noteUplinkDrop() }
        } else if uplink.bytes + size > TunnelConstants.udpDialingQueueMaxBytes {
            noteUplinkDrop()
            return reserved ? size : 0
        }

        if !reserved {
            if freed > 0 {
                ledger.release(flow: flowID, bytes: freed)
                freed = 0
            }
            guard ledger.reserve(flow: flowID, handle: flowKey, bytes: size) else {
                noteUplinkDrop()
                return 0
            }
        }
        uplink.append(payload, at: now)
        return freed
    }

    private func noteUplinkDrop() {
        guard !didWarnBufferDrop else { return }
        didWarnBufferDrop = true
        logger.warning(.udp, "Uplink buffer full", subject: "\(flowKey)", request: requestRecord.id)
    }

    // MARK: - Root task / nursery

    private func run() async {
        await withDiscardingTaskGroup { group in
            group.addTask { await self.runLifecycle() }
            group.addTask { await self.runSendLoop() }
        }
    }

    private func dequeueBatch() -> [Data] {
        let cutoff = MonotonicClock.now - TunnelConstants.udpFlowQueueMaxAge
        var batch: [Data] = []
        var bytes = 0
        var released = 0
        while batch.count < TunnelConstants.udpSendBatchMaxDatagrams,
              bytes < TunnelConstants.udpSendBatchMaxBytes,
              let entry = uplink.popFirst() {
            released += entry.payload.count
            guard entry.enqueuedAt >= cutoff else {
                noteUplinkDrop()
                continue
            }
            batch.append(entry.payload)
            bytes += entry.payload.count
        }
        if released > 0 { ledger.release(flow: flowID, bytes: released) }
        return batch
    }

    private func runSendLoop() async {
        for await _ in self.wakeups {
            while phase == .established {
                let batch = dequeueBatch()
                guard !batch.isEmpty else { break }
                await runSend(batch)
            }
        }
    }

    private func runSend(_ batch: [Data]) async {
        guard phase != .closed, let outbound else { return }
        switch outbound {
        case .direct(let transport):
            for payload in batch {
                do { try await transport.send(payload) } catch { handleDirectFailure("Send", error: error) }
            }
        case .shadowsocks(let session, let token):
            for payload in batch {
                do {
                    try await session.send(token: token, dstHost: dstHost, dstPort: dstPort, payload: payload)
                } catch {
                    noteTransientFailure("Send", error: error)
                }
            }
        case .multiplexer(let stream):
            do { try await stream.send(datagrams: batch) } catch { noteTransientFailure("Send", error: error) }
        case .nowhere(let connection):
            do {
                try await connection.send(datagrams: batch)
            } catch {
                noteTransientFailure("Send", error: error)
            }
        case .proxy(let connection):
            do {
                try await connection.send(datagrams: batch)
            } catch {
                await handleProxySendError(error, connection: connection)
            }
        }
    }

    // MARK: - Lifecycle (dial → receive)

    private func runLifecycle() async {
        if bypass {
            await runDirectLifecycle()
            return
        }

        let hasChain = proxy.chain != nil && !proxy.chain!.isEmpty

        if !hasChain {
            let isDefaultProxy = stack?.isDefaultProxy(proxy.id) ?? false
            if isDefaultProxy, let pool = await plane?.multiplexerPool {
                guard phase != .closed else { return }
                await runMultiplexerLifecycle(pool: pool)
                return
            }
            if proxy.outboundProtocol == .shadowsocks {
                await runShadowsocksLifecycle()
                return
            }
        }

        if proxy.outboundProtocol == .nowhere {
            await runNowhereLifecycle()
        } else {
            await runProxyClientLifecycle()
        }
    }

    private func runNowhereLifecycle() async {
        guard let plane, phase != .closed else { return }
        do {
            let registration = try await plane.registerNowhere(self)
            guard phase != .closed else {
                await plane.unregisterNowhere(registration, flow: self)
                return
            }
            nowhereRegistration = registration
            let socket = try await registration.ready.value
            guard socket.isConnected else {
                await closeAndRemove()
                return
            }
            _ = establish(.nowhere(NowhereConnectedUDP(socket: socket, target: registration.target)))
        } catch {
            guard phase != .closed else { return }
            reportFailure("Connect", error: error)
            await closeAndRemove(unreachable: Self.proxyFailureReason(error))
        }
    }

    package func nowhereSocketClosed(error: Error?) async {
        guard phase == .established else { return }
        await receiveClosed(operation: "Receive", error: error)
    }

    package func receiveNowhere(_ payloads: [Data], source: IPEndpoint) {
        guard phase == .established, let stack else { return }
        let written = stack.writeDownlinkUDP(payloads, from: source, to: flowKey.source)
        if written.count > 0 { noteDownlink(written.admission, count: written.count, byteCount: written.byteCount) }
    }

    private func establish(_ newOutbound: Outbound) -> Bool {
        guard transition(to: .established) else { return false }
        outbound = newOutbound
        uplink.restamp(MonotonicClock.now)
        wakeContinuation.yield()
        return true
    }

    // MARK: Direct

    private func runDirectLifecycle() async {
        guard phase != .closed else { return }
        sourcePortLease = plane?.sourcePorts.lease(for: flowKey.source)
        let transport = UDPTransport(
            host: dstHost,
            port: dstPort,
            resolution: .requests,
            sourcePort: sourcePortLease?.port
        )

        let connectError: Error?
        do {
            try await transport.connect()
            connectError = nil
        } catch {
            connectError = error
        }
        guard phase != .closed else {
            transport.cancel()
            return
        }

        if let connectError {
            reportFailure("Connect", error: connectError)
            await closeAndRemove(unreachable: Self.unreachableReason(of: connectError) ?? .host)
            return
        }

        guard establish(.direct(transport)) else {
            transport.cancel()
            return
        }

        while true {
            do {
                guard let received = try receiveDirect(from: transport) else { return }
                if received.admission != .accepted {
                    await stack?.downlinkRoom()
                } else if received.count < TunnelConstants.udpReceiveBatchLimit {
                    try await transport.readable()
                }
            } catch {
                guard transport.hasLiveSocket, Self.unreachableReason(of: error) != nil else {
                    await receiveClosed(operation: "Receive", error: error, direct: true)
                    return
                }
                handleDirectFailure("Receive", error: error)
            }
        }
    }

    // MARK: Multiplexer

    private func runMultiplexerLifecycle(pool: any UDPMultiplexerPool) async {
        let result: Result<any UDPMultiplexerStream, Error>
        do {
            result = .success(try await pool.acquireUDPStream(
                host: dstHost, port: dstPort, sourceAddress: "udp:\(flowKey.source.address):\(flowKey.source.port)"))
        } catch {
            result = .failure(error)
        }
        guard phase != .closed else {
            if case .success(let stream) = result { stream.close() }
            return
        }

        switch result {
        case .success(let stream):
            guard !stream.closed else {
                await closeAndRemove(unreachable: .network)
                return
            }
            guard establish(.multiplexer(stream)) else {
                stream.close()
                return
            }

            do {
                while let data = try await stream.receive() {
                    handleProxyData(data)
                }
                await receiveClosed(operation: "Multiplexer", error: nil)
            } catch {
                await receiveClosed(operation: "Multiplexer", error: error)
            }

        case .failure(let error):
            reportFailure("Connect", error: error)
            await closeAndRemove(unreachable: Self.proxyFailureReason(error))
        }
    }

    // MARK: Shadowsocks

    private func runShadowsocksLifecycle() async {
        guard let plane else {
            await closeAndRemove()
            return
        }

        let sessionResult = await plane.shadowsocksSession(for: proxy)
        guard phase != .closed else { return }
        let session: ShadowsocksUDPSession
        switch sessionResult {
        case .success(let s):
            session = s
        case .failure(let error):
            reportFailure("SS session", error: error)
            await closeAndRemove(unreachable: .network)
            return
        }

        let (token, stream) = await session.register(dstHost: dstHost, dstPort: dstPort)
        guard establish(.shadowsocks(session: session, token: token)) else {
            await session.unregister(token: token)
            return
        }

        do {
            for try await data in stream {
                handleProxyData(data)
            }
        } catch {
            await receiveClosed(operation: "Receive", error: error)
        }
    }

    // MARK: ProxyClient

    private func runProxyClientLifecycle() async {
        guard phase != .closed else { return }

        let client = ProxyClient(
            proxy: proxy,
            isDefaultProxy: stack?.isDefaultProxy(proxy.id) ?? false
        )
        self.proxyClient = client

        let result: Result<ProxyConnection, Error>
        do {
            result = .success(try await client.connectUDP(to: dstHost, port: dstPort))
        } catch {
            result = .failure(error)
        }
        guard phase != .closed else {
            if case .success(let connection) = result { connection.cancel() }
            return
        }

        switch result {
        case .success(let proxyConnection):
            guard establish(.proxy(proxyConnection)) else {
                proxyConnection.cancel()
                return
            }

            do {
                while let data = try await proxyConnection.receive() {
                    handleProxyData(data)
                }
                await receiveClosed(operation: "Receive", error: nil)
            } catch {
                await receiveClosed(operation: "Receive", error: error)
            }

        case .failure(let error):
            reportFailure("Connect", error: error)
            await closeAndRemove(unreachable: Self.proxyFailureReason(error))
        }
    }

    // MARK: - Downlink

    private func handleProxyData(_ data: Data) {
        guard phase != .closed, let stack else { return }
        let admission = stack.writeDownlinkUDP(data, from: flowKey.destination, to: flowKey.source)
        noteDownlink(admission, count: 1, byteCount: data.count)
    }

    private func receiveDirect(from transport: UDPTransport) throws -> (count: Int, admission: DownlinkAdmission)? {
        guard phase != .closed, let stack else { return nil }
        var failure: (any Error)?
        let received = stack.writeDownlinkUDP(
            upTo: TunnelConstants.udpReceiveBatchLimit, from: flowKey.destination, to: flowKey.source
        ) { buffer in
            do {
                return try transport.read(into: buffer)
            } catch {
                failure = error
                return nil
            }
        }
        if received.count > 0 { noteDownlink(received.admission, count: received.count, byteCount: received.byteCount) }
        if let failure { throw failure }
        return (received.count, received.admission)
    }

    private func noteDownlink(_ admission: DownlinkAdmission, count: Int, byteCount: Int) {
        activity.withLock {
            $0.lastActivity = MonotonicClock.now
            $0.replyCount += count
        }
        guard admission != .dropped else {
            noteDownlinkDrop()
            return
        }
        trafficMeter.addBytesIn(byteCount)
        requestRecord.addBytesIn(byteCount)
    }

    private func noteDownlinkDrop() {
        guard !didWarnDownlinkDrop else { return }
        didWarnDownlinkDrop = true
        logger.warning(.udp, "Downlink buffer full", subject: "\(flowKey)", request: requestRecord.id)
    }

    private func receiveClosed(operation: String, error: Error?, direct: Bool = false) async {
        guard phase != .closed else { return }
        var reason = OutboundPacket.UnreachableReason.port
        if let error, !AnywhereError.isPeerClose(error) {
            reportFailure(operation, error: error)
            reason = direct ? Self.unreachableReason(of: error) ?? .host : Self.proxyFailureReason(error)
        }
        await closeAndRemove(unreachable: failedUnanswered ? reason : nil)
    }

    // MARK: - Close / teardown

    private func closeAndRemove(unreachable reason: OutboundPacket.UnreachableReason? = nil) async {
        if let reason { replyUnreachable(reason) }
        close()
        await plane?.remove(self, unreachable: reason)
    }

    package func close() {
        guard transition(to: .closed) else { return }
        teardown()
    }

    package func evict() {
        requestRecord.setCloseReason(.pressure)
        close()
    }

    private func teardown() {
        wakeContinuation.finish()

        let doomed = outbound
        outbound = nil
        let client = proxyClient
        proxyClient = nil
        let registration = nowhereRegistration
        nowhereRegistration = nil
        uplink.removeAll()
        ledger.releaseAll(flow: flowID)
        lastDatagram = nil

        switch doomed {
        case .direct(let transport):
            transport.cancel()
        case .shadowsocks(let session, let token):
            Task { await session.unregister(token: token) }
        case .multiplexer(let stream):
            stream.close()
        case .proxy(let connection):
            connection.cancel()
        case .nowhere, nil:
            break
        }
        if let registration, let plane {
            Task { await plane.unregisterNowhere(registration, flow: self) }
        }
        client?.cancel()
        sourcePortLease?.release()
        sourcePortLease = nil

        rootTask?.cancel()
        rootTask = nil
    }
}
