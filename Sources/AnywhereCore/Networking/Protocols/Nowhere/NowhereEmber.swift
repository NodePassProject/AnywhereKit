//
//  NowhereEmber.swift
//  Anywhere
//
//  Created by NodePassProject on 12/28/26.
//

import Foundation
import Synchronization
import AnywhereRuntime

nonisolated final class NowhereEmber: Sendable {
    static let shared = NowhereEmber()

    private static let limit = 8
    private static let routeLimit = 128

    private init() {}

    static func open(
        configuration: NowhereRuntimeConfiguration,
        tunnel: ProxyConnection?,
        route: Route?,
        request: Data,
        initialData: Data?,
        attempt: NowhereFlowOpenAttempt
    ) async throws -> NowhereTCPConnection {
        var demand = route
        if let route, let (standby, cutoff) = route.claim() {
            guard attempt.bind(standby) else { throw CancellationError() }
            do {
                try await standby.openFlow(
                    request: request, initialData: initialData, route: route, cutoff: cutoff
                )
                return standby
            } catch AnywhereError.proxy(.nowhere, .flowRejected(let code))
                where code == NowhereProtocol.FlowRejectCode.invalidRequest.rawValue {
                try Task.checkCancellation()
                demand = nil
            }
        }
        let fresh = NowhereTCPConnection(
            configuration: configuration,
            connectHost: configuration.connectHost,
            tunnel: tunnel
        )
        guard attempt.bind(fresh) else { throw CancellationError() }
        try await fresh.openFlow(request: request, initialData: initialData, route: demand)
        return fresh
    }

    private struct State {
        var routes: [NowhereRuntimeConfiguration: Route] = [:]
        var sealed = false
    }

    private let state = Mutex(State())
    private let occupied = Mutex(0)

    func route(for configuration: NowhereRuntimeConfiguration) -> Route? {
        state.withLock { state in
            guard !state.sealed else { return nil }
            if let route = state.routes[configuration] { return route }
            if state.routes.count >= Self.routeLimit,
               let key = state.routes.first(where: { $0.value.retireIfIdle() })?.key {
                state.routes.removeValue(forKey: key)
            }
            guard state.routes.count < Self.routeLimit else { return nil }
            let route = Route(configuration)
            state.routes[configuration] = route
            return route
        }
    }

    func reset(sealed: Bool? = nil) {
        let routes = state.withLock { state in
            if let sealed { state.sealed = sealed }
            let routes = state.routes
            state.routes.removeAll()
            return routes
        }
        for route in routes.values { route.retire() }
    }

    private func reserve(upTo count: Int) -> Int {
        occupied.withLock { used in
            let added = min(count, Self.limit - used)
            used += added
            return added
        }
    }

    private func release() {
        occupied.withLock { $0 -= 1 }
    }

    private final class Slot: Sendable {
        let carrier: NowhereTCPConnection
        let generation: UInt64
        let deadline = MonotonicClock.instant.advanced(by: .seconds(20))

        init(_ configuration: NowhereRuntimeConfiguration, generation: UInt64) {
            self.generation = generation
            carrier = NowhereTCPConnection(configuration: configuration, connectHost: configuration.connectHost, tunnel: nil)
        }

        deinit { NowhereEmber.shared.release() }
    }

    private struct Ready {
        let slot: Slot
        let publication: UInt64
        let deadline: Deadline
        let expiry: DeadlineToken
    }

    private struct Inventory {
        var retired = false
        var credit = 0.0
        var last: MonotonicClock.Instant?
        var cooldown: MonotonicClock.Instant?
        var backoff = 0
        var generation: UInt64 = 0
        var publication: UInt64 = 0
        var connecting: [ObjectIdentifier: Slot] = [:]
        var ready: [Ready] = []

        mutating func demand(at now: MonotonicClock.Instant) -> Int {
            if let last {
                let gap = last.duration(to: now).components
                credit *= exp(-Double(gap.seconds) - Double(gap.attoseconds) / 1e18)
            }
            last = now
            credit = min(Double(limit), credit + 1)
            if let cooldown, now < cooldown { return 0 }
            return max(0, Int(credit) - connecting.count - ready.count)
        }

        mutating func failed(_ slot: Slot) {
            guard generation == slot.generation, !retired else { return }
            let now = MonotonicClock.instant
            if let cooldown, now < cooldown { return }
            backoff = min(30, max(3, backoff * 2))
            cooldown = now.advanced(by: .seconds(backoff))
            generation &+= 1
        }

        mutating func published() {
            if cooldown != nil { generation &+= 1 }
            cooldown = nil
            backoff = 0
            publication &+= 1
        }
    }

    final class Route: Sendable {
        fileprivate let configuration: NowhereRuntimeConfiguration
        private let lifetime: Duration
        private let inventory = Mutex(Inventory())

        fileprivate init(_ configuration: NowhereRuntimeConfiguration) {
            self.configuration = configuration
            lifetime = NowhereProtocol.standbyLifetime(for: configuration.key)
        }

        fileprivate func retireIfIdle() -> Bool {
            inventory.withLock { state in
                guard state.connecting.isEmpty, state.ready.isEmpty else { return false }
                state.retired = true
                return true
            }
        }

        fileprivate func claim() -> (NowhereTCPConnection, UInt64)? {
            while let (entry, cutoff) = inventory.withLock({ state -> (Ready, UInt64)? in
                guard !state.retired, !state.ready.isEmpty else { return nil }
                return (state.ready.removeFirst(), state.publication)
            }) {
                entry.expiry.cancel()
                if !entry.deadline.isDue() {
                    return (entry.slot.carrier, cutoff)
                }
                entry.slot.carrier.cancel()
            }
            return nil
        }

        func refill() {
            let demand = inventory.withLock { state in
                state.retired ? 0 : state.demand(at: MonotonicClock.instant)
            }
            guard demand > 0 else { return }
            let reserved = NowhereEmber.shared.reserve(upTo: demand)
            for _ in 0..<reserved {
                let slot = inventory.withLock { state -> Slot? in
                    guard !state.retired, state.cooldown.map({ $0 <= MonotonicClock.instant }) ?? true,
                          state.connecting.count + state.ready.count < Int(state.credit) else { return nil }
                    let slot = Slot(configuration, generation: state.generation)
                    state.connecting[ObjectIdentifier(slot.carrier)] = slot
                    return slot
                }
                guard let slot else {
                    NowhereEmber.shared.release()
                    continue
                }
                Task.detached(priority: .utility) { await self.prepare(slot) }
            }
        }

        private func prepare(_ slot: Slot) async {
            let carrier = slot.carrier
            let id = ObjectIdentifier(carrier)
            do {
                try await withDialDeadline(
                    MonotonicClock.instant.duration(to: slot.deadline),
                    onExpiry: { carrier.cancel() },
                    error: { AnywhereError.proxy(.nowhere, .openTimeout) }
                ) {
                    try await carrier.prepareStandby(route: self)
                }
            } catch {
                inventory.withLock { state in
                    if state.connecting.removeValue(forKey: id) != nil { state.failed(slot) }
                }
                carrier.cancel()
                return
            }
            let deadline = Deadline(in: lifetime, precision: .prompt)
            let published = inventory.withLock { state in
                guard state.connecting.removeValue(forKey: id) != nil, !state.retired else { return false }
                state.published()
                let expiry = TickScheduler.shared.schedule(deadline) { [weak self, weak carrier] in
                    if let carrier, self?.discard(carrier) == true { carrier.cancel() }
                }
                state.ready.append(Ready(slot: slot, publication: state.publication, deadline: deadline, expiry: expiry))
                return true
            }
            if !published { carrier.cancel() }
        }

        func discard(_ carrier: NowhereTCPConnection) -> Bool {
            inventory.withLock { state in
                if state.connecting.removeValue(forKey: ObjectIdentifier(carrier)) != nil { return true }
                guard let index = state.ready.firstIndex(where: { $0.slot.carrier === carrier }) else { return false }
                state.ready.remove(at: index).expiry.cancel()
                return true
            }
        }

        func invalidate(through cutoff: UInt64) {
            let expired = inventory.withLock { state in
                let expired = state.ready.prefix { $0.publication <= cutoff }
                state.ready.removeFirst(expired.count)
                return expired
            }
            for entry in expired {
                entry.expiry.cancel()
                entry.slot.carrier.cancel()
            }
        }

        fileprivate func retire() {
            let connecting = inventory.withLock { state in
                state.retired = true
                let pending = state.connecting
                state.connecting.removeAll()
                return pending
            }
            for slot in connecting.values { slot.carrier.cancel() }
            invalidate(through: .max)
        }
    }
}
