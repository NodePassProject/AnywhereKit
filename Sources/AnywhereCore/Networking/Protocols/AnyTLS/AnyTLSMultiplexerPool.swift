//
//  AnyTLSMultiplexerPool.swift
//  Anywhere
//
//  Created by NodePassProject on 5/16/26.
//

import Foundation
import Synchronization
import AnywhereRuntime

package nonisolated final class AnyTLSMultiplexerPool: TransportPool {

    package struct Extra {
        package var sessionCounter: UInt64 = 0
        fileprivate var dialing = Dialing()
    }

    private typealias Base = MultiplexerPool<AnyTLSMultiplexer, Extra>
    private let pool = Base(extra: Extra())

    package typealias DialOut = @Sendable () async throws -> ProxyConnection

    fileprivate typealias Session = (multiplexer: AnyTLSMultiplexer, pooled: Bool)

    fileprivate struct Waiter {
        let id: UInt64
        let continuation: CheckedContinuation<Session, any Error>
    }

    fileprivate struct Dialing {
        enum Admission {
            case dial(Int)
            case cooling(until: TimeInterval)
            case hold
        }

        static let maxConcurrentDials = 16
        static let initialBackoff: TimeInterval = 0.5
        static let maximumBackoff: TimeInterval = 30

        var waiters: [Waiter] = []
        var nextWaiterID: UInt64 = 0
        var dials: [UInt64: Task<Void, Never>] = [:]
        var nextDialID: UInt64 = 0
        var failures = 0
        var retryAt: TimeInterval = 0
        var pathEpoch: UInt64 = 0
        var cooldown: DeadlineToken?

        mutating func admission(now: TimeInterval, pathEpoch: UInt64) -> Admission {
            let wanted = waiters.count - dials.count
            guard wanted > 0 else { return .hold }
            guard failures > 0 else {
                return .dial(min(wanted, Self.maxConcurrentDials - dials.count))
            }
            if self.pathEpoch != pathEpoch {
                self.pathEpoch = pathEpoch
                failures = 1
                retryAt = 0
            }
            guard dials.isEmpty else { return .hold }
            guard now >= retryAt else { return .cooling(until: retryAt) }
            return .dial(1)
        }

        mutating func noteSuccess() -> DeadlineToken? {
            failures = 0
            retryAt = 0
            defer { cooldown = nil }
            return cooldown
        }

        mutating func noteFailure(level: Int, now: TimeInterval, pathEpoch: UInt64) {
            if level >= failures { failures += 1 }
            retryAt = now + min(Self.initialBackoff * pow(2, Double(failures - 1)), Self.maximumBackoff)
            self.pathEpoch = pathEpoch
        }

        mutating func takeFirstWaiter() -> Waiter? {
            waiters.isEmpty ? nil : waiters.removeFirst()
        }

        mutating func drain() -> (waiters: [Waiter], dials: [Task<Void, Never>], cooldown: DeadlineToken?) {
            defer {
                waiters = []
                dials = [:]
                cooldown = nil
                failures = 0
                retryAt = 0
            }
            return (waiters, Array(dials.values), cooldown)
        }
    }

    private static let bucket = "anytls"

    private static let defaultIdleSessionSoftCap = 4
    private static let defaultPooledSessionHardCap = 128

    private static let minimumIdleInterval: TimeInterval = 5

    private static let dialDeadline: Duration = .seconds(45)

    private let idleSessionSoftCap: Int
    private let pooledSessionHardCap: Int

    private let dialOut: DialOut
    private let passwordHash: Data

    package init(
        password: String,
        idleSessionCheckInterval: TimeInterval,
        idleSessionTimeout: TimeInterval,
        minIdleSession: Int,
        dialOut: @escaping DialOut
    ) {
        self.passwordHash = AnyTLSProtocol.passwordHash(password)
        self.dialOut = dialOut
        let minIdleKeep = max(0, minIdleSession)
        let softCap = max(minIdleKeep, Self.defaultIdleSessionSoftCap)
        self.idleSessionSoftCap = softCap
        self.pooledSessionHardCap = max(softCap, Self.defaultPooledSessionHardCap)
        pool.startIdleEviction(
            MultiplexerPolicy(
                idleTimeout: max(Self.minimumIdleInterval, idleSessionTimeout),
                idleCheckInterval: max(Self.minimumIdleInterval, idleSessionCheckInterval),
                minIdleKeep: minIdleKeep,
                softCapPerKey: softCap,
                hardCapPerKey: pooledSessionHardCap
            )
        )
    }

    package func reclaim() {
        abandonDials()
        pool.drainAll()
    }

    package func acquireStream() async throws -> AnyTLSStream {
        let session = try await acquireSession()
        guard !Task.isCancelled else {
            session.multiplexer.releaseReservation()
            if session.pooled {
                retireIfSurplus(session.multiplexer)
            } else {
                session.multiplexer.close(error: nil)
            }
            throw CancellationError()
        }
        return try await dispatchOpenStream(on: session.multiplexer, pooled: session.pooled)
    }

    package func closeAll() {
        pool.retire()
        abandonDials()
    }

    // MARK: - Sessions

    private func acquireSession() async throws -> Session {
        let waiterID: UInt64 = pool.state.withLock { state in
            state.extra.dialing.nextWaiterID &+= 1
            return state.extra.dialing.nextWaiterID
        }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Session, any Error>) in
                let immediate: Result<Session, any Error>? = pool.state.withLock { state in
                    guard state.phase == .open else {
                        return .failure(AnywhereError.transport(.terminated))
                    }
                    if Task.isCancelled {
                        return .failure(CancellationError())
                    }
                    if let reused = state.multiplexers[Self.bucket]?.first(where: { $0.tryReserveStream() }) {
                        state.lastActivity[ObjectIdentifier(reused)] = MonotonicClock.now
                        return .success((reused, true))
                    }
                    state.extra.dialing.waiters.append(Waiter(id: waiterID, continuation: continuation))
                    launchDials(&state)
                    return nil
                }
                if let immediate { continuation.resume(with: immediate) }
            }
        } onCancel: {
            withdraw(waiterID)
        }
    }

    private func withdraw(_ waiterID: UInt64) {
        let waiter: Waiter? = pool.state.withLock { state in
            guard let index = state.extra.dialing.waiters.firstIndex(where: { $0.id == waiterID }) else { return nil }
            return state.extra.dialing.waiters.remove(at: index)
        }
        waiter?.continuation.resume(throwing: CancellationError())
    }

    // MARK: - Dialing

    private func launchDials(_ state: inout Base.PoolState) {
        guard state.phase == .open else { return }
        switch state.extra.dialing.admission(now: MonotonicClock.now, pathEpoch: PathLedger.shared.epoch) {
        case .hold:
            return
        case .cooling(let retryAt):
            guard state.extra.dialing.cooldown == nil else { return }
            state.extra.dialing.cooldown = TickScheduler.shared.schedule(
                Deadline(atSeconds: retryAt, precision: .relaxed)
            ) { [weak self] in self?.cooldownFired() }
        case .dial(let count):
            for _ in 0..<count { launchDial(&state) }
        }
    }

    private func cooldownFired() {
        pool.state.withLock { state in
            state.extra.dialing.cooldown = nil
            launchDials(&state)
        }
    }

    private func launchDial(_ state: inout Base.PoolState) {
        state.extra.dialing.nextDialID &+= 1
        let dialID = state.extra.dialing.nextDialID
        let level = state.extra.dialing.failures
        state.extra.dialing.dials[dialID] = Task { [weak self, dialOut] in
            let result: Result<ProxyConnection, any Error>
            do {
                result = .success(try await withDialDeadline(Self.dialDeadline, onExpiry: {}, error: {
                    AnywhereError.transport(.timedOut(.connect, endpoint: nil, detail: "AnyTLS session dial"))
                }, discardingLateResult: { connection in
                    connection.cancel()
                }, operation: dialOut))
            } catch {
                result = .failure(error)
            }
            guard let self else {
                if case .success(let connection) = result { connection.cancel() }
                return
            }
            await ConnectionMetrics.$currentAttempt.withValue(nil) {
                await self.settleDial(dialID, level: level, result: result)
            }
        }
    }

    private func settleDial(_ dialID: UInt64, level: Int, result: Result<ProxyConnection, any Error>) async {
        let connection: ProxyConnection
        switch result {
        case .failure(let error):
            failDial(dialID, level: level, error: error)
            return
        case .success(let dialed):
            connection = dialed
        }
        let seq: UInt64? = pool.state.withLock { state in
            guard state.phase == .open, !Task.isCancelled else { return nil }
            state.extra.sessionCounter &+= 1
            return state.extra.sessionCounter
        }
        guard let seq else {
            connection.cancel()
            failDial(dialID, level: level, error: AnywhereError.transport(.terminated))
            return
        }
        let multiplexer = AnyTLSMultiplexer(
            inner: connection,
            passwordHash: passwordHash,
            padding: AnyTLSPaddingScheme.default,
            seq: seq,
            onClose: { [weak self] multiplexer in
                self?.pool.removeMultiplexer(multiplexer, key: Self.bucket)
            }
        )
        await multiplexer.start()
        adopt(multiplexer, dialID: dialID, level: level)
    }

    private func adopt(_ multiplexer: AnyTLSMultiplexer, dialID: UInt64, level: Int) {
        enum Outcome {
            case delivered(Waiter, pooled: Bool, cooldown: DeadlineToken?)
            case parked(cooldown: DeadlineToken?)
            case discarded(cooldown: DeadlineToken?)
            case failed(Waiter?)
        }
        let abandoned = Task.isCancelled
        let outcome: Outcome = pool.state.withLock { state in
            state.extra.dialing.dials.removeValue(forKey: dialID)
            guard state.phase == .open, !abandoned else { return .discarded(cooldown: nil) }
            guard !multiplexer.isClosed else {
                state.extra.dialing.noteFailure(
                    level: level,
                    now: MonotonicClock.now,
                    pathEpoch: PathLedger.shared.epoch
                )
                let waiter = state.extra.dialing.takeFirstWaiter()
                launchDials(&state)
                return .failed(waiter)
            }
            let cooldown = state.extra.dialing.noteSuccess()
            defer { launchDials(&state) }
            let tracked = state.multiplexers[Self.bucket]?.count ?? 0
            if let waiter = state.extra.dialing.takeFirstWaiter() {
                _ = multiplexer.tryReserveStream()
                guard tracked < pooledSessionHardCap else {
                    return .delivered(waiter, pooled: false, cooldown: cooldown)
                }
                state.multiplexers[Self.bucket, default: []].append(multiplexer)
                state.lastActivity[ObjectIdentifier(multiplexer)] = MonotonicClock.now
                return .delivered(waiter, pooled: true, cooldown: cooldown)
            }
            let idle = state.multiplexers[Self.bucket]?.count(where: { !$0.isClosed && $0.activeStreamCount == 0 }) ?? 0
            guard tracked < pooledSessionHardCap, idle < idleSessionSoftCap else {
                return .discarded(cooldown: cooldown)
            }
            state.multiplexers[Self.bucket, default: []].append(multiplexer)
            state.lastActivity[ObjectIdentifier(multiplexer)] = MonotonicClock.now
            return .parked(cooldown: cooldown)
        }
        switch outcome {
        case .delivered(let waiter, let pooled, let cooldown):
            cooldown?.cancel()
            if pooled { pool.noteMultiplexersChanged() }
            waiter.continuation.resume(returning: (multiplexer, pooled))
        case .parked(let cooldown):
            cooldown?.cancel()
            pool.noteMultiplexersChanged()
        case .discarded(let cooldown):
            cooldown?.cancel()
            multiplexer.close(error: nil)
        case .failed(let waiter):
            waiter?.continuation.resume(
                throwing: AnywhereError.proxy(.anyTLS, .connectionClosed(detail: "failed to open a session"))
            )
        }
    }

    private func failDial(_ dialID: UInt64, level: Int, error: any Error) {
        let abandoned = Task.isCancelled
        let waiter: Waiter? = pool.state.withLock { state in
            state.extra.dialing.dials.removeValue(forKey: dialID)
            guard state.phase == .open, !abandoned else { return nil }
            state.extra.dialing.noteFailure(
                level: level,
                now: MonotonicClock.now,
                pathEpoch: PathLedger.shared.epoch
            )
            let waiter = state.extra.dialing.takeFirstWaiter()
            launchDials(&state)
            return waiter
        }
        waiter?.continuation.resume(throwing: error)
    }

    private func abandonDials() {
        let abandoned = pool.state.withLock { $0.extra.dialing.drain() }
        abandoned.cooldown?.cancel()
        for dial in abandoned.dials { dial.cancel() }
        for waiter in abandoned.waiters {
            waiter.continuation.resume(throwing: AnywhereError.transport(.terminated))
        }
    }

    // MARK: - Private

    private func dispatchOpenStream(on multiplexer: AnyTLSMultiplexer, pooled: Bool) async throws -> AnyTLSStream {
        let onEnd: @Sendable () -> Void = { [weak self, weak multiplexer] in
            guard let multiplexer else { return }
            multiplexer.releaseReservation()
            guard pooled, let self else {
                // Detached, or the pool is gone: the session has nothing left to serve.
                multiplexer.close(error: nil)
                return
            }
            self.retireIfSurplus(multiplexer)
        }
        guard let stream = await multiplexer.openStream(onEnd: onEnd) else {
            if !pooled { multiplexer.close(error: nil) }
            throw AnywhereError.proxy(.anyTLS, .connectionClosed(detail: "failed to open a stream"))
        }
        return stream
    }

    private func retireIfSurplus(_ multiplexer: AnyTLSMultiplexer) {
        let identifier = ObjectIdentifier(multiplexer)
        let evict: Bool = pool.state.withLock { state in
            guard state.lastActivity[identifier] != nil else { return false }
            let idleOthers = state.multiplexers[Self.bucket]?.reduce(into: 0) { count, candidate in
                guard candidate !== multiplexer, !candidate.isClosed, candidate.activeStreamCount == 0 else { return }
                count += 1
            } ?? 0
            guard idleOthers >= idleSessionSoftCap else {
                state.lastActivity[identifier] = MonotonicClock.now
                return false
            }
            state.multiplexers[Self.bucket]?.removeAll { $0 === multiplexer }
            state.lastActivity.removeValue(forKey: identifier)
            if state.multiplexers[Self.bucket]?.isEmpty == true {
                state.multiplexers.removeValue(forKey: Self.bucket)
            }
            return true
        }
        if evict { multiplexer.close(error: nil) }
    }
}
