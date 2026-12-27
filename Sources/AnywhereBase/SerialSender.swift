//
//  SerialSender.swift
//  Anywhere
//
//  Created by NodePassProject on 7/17/26.
//

import Foundation
import Synchronization

package nonisolated final class SerialSender: Sendable {
    package struct Pending: Sendable {
        fileprivate let completion: Completion

        package func value() async throws {
            try await completion.wait()
        }
    }

    fileprivate final class Completion: Sendable {
        private struct State {
            var result: Result<Void, Error>?
            var waiter: CheckedContinuation<Void, Error>?
            var isWaiterCancelled = false
        }

        private let state = Mutex(State())

        func resolve(_ result: Result<Void, Error>) {
            let waiter = state.withLock { state -> CheckedContinuation<Void, Error>? in
                guard state.result == nil else { return nil }
                state.result = result
                defer { state.waiter = nil }
                return state.waiter
            }
            waiter?.resume(with: result)
        }

        func wait() async throws {
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                    let ready = state.withLock { state -> Result<Void, Error>? in
                        if let result = state.result { return result }
                        if state.isWaiterCancelled { return .failure(CancellationError()) }
                        state.waiter = continuation
                        return nil
                    }
                    if let ready { continuation.resume(with: ready) }
                }
            } onCancel: {
                let waiter = state.withLock { state -> CheckedContinuation<Void, Error>? in
                    state.isWaiterCancelled = true
                    defer { state.waiter = nil }
                    return state.waiter
                }
                waiter?.resume(throwing: CancellationError())
            }
        }
    }

    private struct Job: Sendable {
        let body: @Sendable () async throws -> Void
        let completion: Completion
    }

    private final class Core: Sendable {
        private static let compactHeadThreshold = 32

        private enum Admission {
            case rejected(any Error)
            case queued
            case starts(round: UInt64)
        }

        private struct State {
            var jobs: [Job] = []
            var head = 0
            var isDraining = false
            var cancellation: (any Error)?
            var round: UInt64 = 0
            var drain: Task<Void, Never>?
        }

        private let state = Mutex(State())

        func submit(_ job: Job, startingImmediately: Bool) {
            let admission = state.withLock { state -> Admission in
                if let cancellation = state.cancellation { return .rejected(cancellation) }
                state.jobs.append(job)
                guard !state.isDraining else { return .queued }
                state.isDraining = true
                state.round &+= 1
                return .starts(round: state.round)
            }
            switch admission {
            case .rejected(let error):
                job.completion.resolve(.failure(error))
            case .queued:
                break
            case .starts(let round):
                let drain = startDrain(immediately: startingImmediately)
                let cancelled = state.withLock { state -> Bool in
                    if state.isDraining, state.round == round { state.drain = drain }
                    return state.cancellation != nil
                }
                if cancelled { drain.cancel() }
            }
        }

        private func startDrain(immediately: Bool) -> Task<Void, Never> {
            if immediately {
                return Task.immediate { await self.drain(yieldingAfterFirstJob: true) }
            }
            return Task { await self.drain(yieldingAfterFirstJob: false) }
        }

        func cancel(throwing error: any Error) -> Bool {
            let (drain, hadUnfinishedJobs) = state.withLock { state -> (Task<Void, Never>?, Bool) in
                guard state.cancellation == nil else { return (nil, false) }
                state.cancellation = error
                return (state.drain, state.isDraining)
            }
            drain?.cancel()
            return hadUnfinishedJobs
        }

        private func drain(yieldingAfterFirstJob: Bool) async {
            guard var job = next() else { return }
            var yields = yieldingAfterFirstJob
            while true {
                do {
                    try await job.body()
                    job.completion.resolve(.success(()))
                } catch {
                    job.completion.resolve(.failure(error))
                }
                guard let following = next() else { return }
                if yields {
                    yields = false
                    await Task.yield()
                }
                job = following
            }
        }

        private func next() -> Job? {
            state.withLock { state in
                guard state.head < state.jobs.count else {
                    state.jobs.removeAll(keepingCapacity: state.cancellation == nil)
                    state.head = 0
                    state.isDraining = false
                    state.drain = nil
                    return nil
                }
                let job = state.jobs[state.head]
                state.head += 1
                if state.head == state.jobs.count {
                    state.jobs.removeAll(keepingCapacity: true)
                    state.head = 0
                } else if state.head >= Self.compactHeadThreshold, state.head * 2 >= state.jobs.count {
                    state.jobs.removeFirst(state.head)
                    state.head = 0
                }
                return job
            }
        }
    }

    private let core = Core()

    package init() {}

    deinit {
        _ = core.cancel(throwing: CancellationError())
    }

    @discardableResult
    package func cancel(throwing error: any Error) -> Bool {
        core.cancel(throwing: error)
    }

    package func submit(_ body: @escaping @Sendable () async throws -> Void) -> Pending {
        let completion = Completion()
        core.submit(Job(body: body, completion: completion), startingImmediately: false)
        return Pending(completion: completion)
    }

    package func run(
        startingImmediately: Bool = false,
        _ body: @escaping @Sendable () async throws -> Void
    ) async throws {
        let completion = Completion()
        core.submit(Job(body: body, completion: completion), startingImmediately: startingImmediately)
        try await completion.wait()
    }
}
