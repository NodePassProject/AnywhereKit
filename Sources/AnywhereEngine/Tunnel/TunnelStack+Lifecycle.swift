//
//  TunnelStack+Lifecycle.swift
//  Anywhere
//
//  Created by NodePassProject on 3/30/26.
//

import Foundation
import Synchronization
@preconcurrency import NetworkExtension
import AnywhereRuntime
import AnywhereIP
import AnywhereCore

nonisolated private let logger = AnywhereLogger(category: "TunnelStack+Lifecycle")

extension TunnelStack {

    // MARK: - Lifecycle

    package func start(packetFlow: NEPacketTunnelFlow, proxy: Proxy) async -> Bool {
        guard transition(to: .starting) else { return false }
        let epoch = claimStartEpoch()
        TransportReclaim.unsealAll()
        asleep.store(false, ordering: .relaxed)
        makeFreshDutyCycleStreams()
        purgeOutputBuffer()
        AnywhereLogger.installLogSink { [weak self] event in
            self?.appendLog(event)
        }
        attachPacketFlow(packetFlow)
        self.proxy = proxy
        requestedProxy = proxy

        let udpPlane = UDPPlane(stack: self)
        self.udpPlane = udpPlane

        var precompiledRouting: DomainRouter.CompiledRouting?
        let startingSettings = TunnelSettings.load()
        let startingMode = Self.effectiveProxyMode(settings: startingSettings, network: networkContext)
        if let scope = Self.loadedRuleScope(settings: startingSettings, hostProxyMode: startingMode) {
            precompiledRouting = await domainRouter.compileRoutingConfiguration(scope: scope)
        }

        guard phase == .starting, epoch == startEpoch else {
            if epoch == startEpoch {
                attachPacketFlow(nil)
                self.proxy = nil
                requestedProxy = nil
                self.udpPlane = nil
            }
            return false
        }
        configureRuntime(for: proxy, precompiledRouting: precompiledRouting)
        bringUpDataPlane(proxy: proxy)

        rootTask = Task { await self.run(packetFlow: packetFlow, udpPlane: udpPlane) }

        transition(to: .running)
        return true
    }

    // MARK: - Task tree

    private func run(packetFlow: NEPacketTunnelFlow, udpPlane: UDPPlane) async {
        await withDiscardingTaskGroup { group in
            group.addTask { [planeCommands] in
                for await command in planeCommands {
                    await udpPlane.apply(command)
                }
            }
            group.addTask {
                await self.runDutyCycle(packetFlow: packetFlow, udpPlane: udpPlane)
                await self.finishShutdown()
            }
        }
    }

    private func runDutyCycle(packetFlow: NEPacketTunnelFlow, udpPlane: UDPPlane) async {
        await withDiscardingTaskGroup { group in
            group.addTask { await self.runReadLoop(packetFlow: packetFlow, udpPlane: udpPlane) }
            group.addTask { await self.runOutputWriter() }
            group.addTask { await self.runSettingsObserver() }
            group.addTask { await self.runUDPCleanupLoop(udpPlane: udpPlane) }
            group.addTask { await self.runTCPIdleSweep() }
            for await job in self.nurseryJobs {
                switch job {
                case .deferredRestart(let delay, let generation):
                    group.addTask { await self.runDeferredRestart(delay: delay, generation: generation) }
                }
            }
            group.cancelAll()
        }
    }

    private func finishShutdown() {
        TransportReclaim.sealAll()
        tearDownDataPlane(tcp: .graceful)
        purgeOutputBuffer()
        attachPacketFlow(nil)
        OutboundConnector.setRoutingContext(nil)
        syntheticAddressPool.reset()
        connectionRouter.clearRejectMarks()
        ConnectionMetrics.shared.setDefaultServer(nil)
        proxy = nil
        requestedProxy = nil
        finishPlaneCommands()
    }

    package func stop() async {
        switch phase {
        case .idle, .stopped:
            return
        case .stopping:
            await withCheckedContinuation { stopWaiters.append($0) }
            return
        case .starting, .running:
            break
        }
        transition(to: .stopping)
        nurseryJobContinuation.finish()
        await rootTask?.value
        rootTask = nil
        AnywhereLogger.installLogSink(nil)
        transition(to: .stopped)
        let waiters = stopWaiters
        stopWaiters = []
        for waiter in waiters { waiter.resume() }
    }
    
    package func applyProxy(_ newProxy: Proxy) {
        guard phase == .running, newProxy != requestedProxy else { return }
        requestedProxy = newProxy
        restartStackIfNeeded()
    }

    package func sleep() {
        guard phase == .running, let proxy else { return }
        asleep.store(true, ordering: .relaxed)
        tearDownDataPlane(tcp: .silent)
        bringUpDataPlane(proxy: proxy)
    }

    package nonisolated func wake() {
        asleep.store(false, ordering: .relaxed)
    }

    package func updateNetworkContext(_ context: NetworkContext) {
        guard context != networkContext else { return }
        if context.isBehindGateway != networkContext.isBehindGateway {
            logger.info(.gateway, context.isBehindGateway ? "Anywhere gateway detected" : "Anywhere gateway no longer detected")
        }
        networkContext = context

        guard phase == .running else { return }
        restartStackIfNeeded()
    }

    package func updateGatewayPresence(_ isBehindGateway: Bool) {
        var context = networkContext
        context.isBehindGateway = isBehindGateway
        updateNetworkContext(context)
    }

#if os(macOS)
    package func updateWiFiSSID(_ ssid: String?) {
        guard networkContext.isWiFi else { return }
        var context = networkContext
        context.ssid = ssid
        updateNetworkContext(context)
    }
#endif

    // MARK: - Data plane

    private enum TCPTeardown {
        case graceful
        case silent
    }
    
    private func bringUpDataPlane(proxy: Proxy) {
        guard !dataPlaneUp else {
            logger.error(.tunnelStack, "Data plane already up")
            return
        }
        dataPlaneUp = true
        let ipStack = makeIPStack()
        self.ipStack = ipStack
        liveIPStack.withLock { $0 = ipStack }
        startIPStackTick()
        submitPlaneCommand(.setMultiplexerPool(proxy.makeUDPMultiplexerPool()))
    }
    
    private func tearDownDataPlane(tcp: TCPTeardown) {
        guard dataPlaneUp else { return }
        dataPlaneUp = false
        liveIPStack.withLock { $0 = nil }

        ipStackTick?.cancel()
        ipStackTick = nil

        ipStackAbortContext.store(.teardown, ordering: .relaxed)
        switch tcp {
        case .graceful:
            purgeOutputBuffer()
            closeAllActiveTCP()
            dataPlaneGeneration.wrappingAdd(1, ordering: .acquiringAndReleasing)
        case .silent:
            dataPlaneGeneration.wrappingAdd(1, ordering: .acquiringAndReleasing)
            purgeOutputBuffer()
            discardAllActiveTCP()
        }

        reclaimAllOutboundPools()
        submitPlaneCommand(.reclaim)

        ipStack?.shutdown()
        ipStack = nil
        tcpConnections.withLock { $0.removeAll() }
        ipStackAbortContext.store(.none, ordering: .relaxed)
    }

    private func closeAllActiveTCP() {
        for connection in ipStack?.connections() ?? [] { connection.close() }
    }

    private func discardAllActiveTCP() {
        for connection in ipStack?.connections() ?? [] { connection.discard() }
    }

    private func reclaimAllOutboundPools() {
        TransportReclaim.reclaimAll()
        MITMScriptHTTP2Pool.shared.reclaim()
    }

    // MARK: - Restart

    private var needsRestart: Bool {
        requestedProxy != proxy || computeEffectiveProxyMode() != proxyMode
    }

    private func restartStackIfNeeded() {
        guard needsRestart else { return }
        restartStack(isForced: false)
    }

    private func restartStack(isForced: Bool) {
        let elapsed = MonotonicClock.now - lastRestartTime
        guard elapsed < TunnelConstants.restartThrottleInterval else {
            restartStackNow()
            return
        }
        if isForced { deferredRestartIsForced = true }
        guard !deferredRestartScheduled else { return }
        deferredRestartGeneration += 1
        deferredRestartScheduled = true
        nurseryJobContinuation.yield(.deferredRestart(
            delay: TunnelConstants.restartThrottleInterval - elapsed,
            generation: deferredRestartGeneration
        ))
    }

    private func runDeferredRestart(delay: TimeInterval, generation: Int) async {
        try? await Task.sleep(seconds: delay, precision: .relaxed)
        guard generation == deferredRestartGeneration else { return }
        let isForced = deferredRestartIsForced
        deferredRestartScheduled = false
        deferredRestartIsForced = false
        guard !Task.isCancelled, phase == .running, isForced || needsRestart else { return }
        restartStackNow()
    }

    private func restartStackNow() {
        guard phase == .running, let proxy = requestedProxy else { return }
        deferredRestartGeneration += 1
        deferredRestartScheduled = false
        deferredRestartIsForced = false
        lastRestartTime = MonotonicClock.now

        tearDownDataPlane(tcp: .graceful)

        connectionRouter.clearRejectMarks()

        self.proxy = proxy
        configureRuntime(for: proxy)
        bringUpDataPlane(proxy: proxy)
    }

    // MARK: - Settings Observation

    private func runSettingsObserver() async {
        for await change in AWNotificationCenter.observe([.activeProxy, .tunnelSettings, .routing, .mitm]) {
            switch change {
            case .activeProxy: handleActiveProxyChanged()
            case .tunnelSettings: handleSettingsChanged()
            case .routing: await handleRoutingChanged()
            case .mitm: handleMITMChanged()
            case .certificatePolicy: break
            }
        }
    }

    private func handleActiveProxyChanged() {
        guard phase == .running else { return }
        let active: Proxy?
        do {
            active = try ActiveProxy.load()
        } catch {
            logger.report(.store, error: AnywhereError.store(.corrupted(.proxies, detail: AnywhereError.describe(error))))
            return
        }
        guard let active else { return }
        applyProxy(active)
    }

    private func handleSettingsChanged() {
        DNSHosts.shared.invalidate()
        guard phase == .running, let proxy else { return }

        let old = settings
        let new = TunnelSettings.load()
        guard new != old else { return }
        settings = new

        let mitmScopeChanged = new.mitmHostEnabled != old.mitmHostEnabled
            || new.mitmGatewayEnabled != old.mitmGatewayEnabled
        if mitmScopeChanged {
            loadMITMSetting()
        }

        publishUDPConfig()

        if mitmScopeChanged {
            connectionRouter.clearRejectMarks()
        }

        if new.quicPolicy != old.quicPolicy || mitmScopeChanged {
            submitPlaneCommand(.revalidateQUIC)
        }
        if new.preventDNSLeak != old.preventDNSLeak {
            publishOutboundRoutingContext(proxy: proxy)
        }
        if new.gatewayEnabled != old.gatewayEnabled
            || new.gatewayMITMProfileServerEnabled != old.gatewayMITMProfileServerEnabled {
            publishGatewayEnabled()
        }
        let tunnelRoutesChanged = new.tunnelIncludedRoutes != old.tunnelIncludedRoutes
            || new.tunnelExcludedRoutes != old.tunnelExcludedRoutes
            || new.hideVPNIcon != old.hideVPNIcon
            || new.gatewayEnabled != old.gatewayEnabled
        if tunnelRoutesChanged {
            requestReapplyTunnelSettings()
        }

        let gatewayDevicesChanged = (new.gatewayEnabled ? new.gatewayDeviceSettings : [])
            != (old.gatewayEnabled ? old.gatewayDeviceSettings : [])
        if computeEffectiveProxyMode() != proxyMode || gatewayDevicesChanged {
            restartStack(isForced: true)
        }
    }

    private func handleRoutingChanged() async {
        guard phase == .running else { return }
        guard let scope = loadedRuleScope else { return }
        let compiled = await domainRouter.compileRoutingConfiguration(scope: scope)
        guard phase == .running, loadedRuleScope == scope else { return }
        domainRouter.install(compiled)
        connectionRouter.clearRejectMarks()
    }

    private func handleMITMChanged() {
        guard phase == .running else { return }
        loadMITMSetting()
        publishUDPConfig()
        connectionRouter.clearRejectMarks()
        submitPlaneCommand(.revalidateQUIC)
    }
}
