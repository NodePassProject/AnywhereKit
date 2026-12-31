//
//  MITMBodyReplace.swift
//  Anywhere
//
//  Created by NodePassProject on 5/31/26.
//

import Foundation
import Synchronization
import AnywhereCore

nonisolated private let logger = AnywhereLogger(category: "MITMBodyReplace")

package nonisolated enum MITMBodyReplace {
    package struct CompiledOperation {
        package let search: NSRegularExpression
        package let template: String
        package let requiredLiterals: [[UInt8]]

        fileprivate func mayMatch(_ bytes: UnsafeBufferPointer<UInt8>) -> Bool {
            requiredLiterals.allSatisfy { MITMRegexLiterals.contains(bytes, $0) }
        }
    }

    package static func compile(search: String, replacement: String) -> CompiledOperation? {
        guard let regex = try? NSRegularExpression(pattern: search, options: []) else { return nil }
        let template = MITMCaptureTemplate(replacement).regularExpressionTemplate(captureGroupCount: regex.numberOfCaptureGroups)
        let requiredLiterals = (MITMRegexLiterals.required(in: search) ?? []).map { Array($0.utf8) }
        return CompiledOperation(search: regex, template: template, requiredLiterals: requiredLiterals)
    }

    package static func applyAll(_ operations: [CompiledOperation], to body: Data) async -> Data {
        guard !operations.isEmpty else { return body }
        let mayMatchAny = body.withUnsafeBytes { bytes in
            let bytes = bytes.bindMemory(to: UInt8.self)
            return operations.contains { $0.mayMatch(bytes) }
        }
        guard mayMatchAny else { return body }
        let encoding: String.Encoding
        let text: String
        if let utf8 = String(data: body, encoding: .utf8) {
            encoding = .utf8
            text = utf8
        } else if let latin1 = String(data: body, encoding: .isoLatin1) {
            encoding = .isoLatin1
            text = latin1
        } else {
            return body
        }
        var current = text
        var replacedAny = false
        for operation in operations {
            guard current.withUTF8({ operation.mayMatch($0) }) else { continue }
            switch await boundedReplace(current, operation: operation) {
            case .failed:
                return body
            case .unmatched:
                continue
            case .replaced(let replaced):
                current = replaced
                replacedAny = true
            }
        }
        guard replacedAny else { return body }
        guard let out = current.data(using: encoding) else { return body }
        return out
    }

    private enum Substitution {
        case replaced(String)
        case unmatched
        case failed
    }

    private static let substitutionTimeLimitSeconds = 1
    private static let hardCapSeconds = 30

    private static let turns = SubstitutionTurns()

    private static func boundedReplace(_ text: String, operation: CompiledOperation) async -> Substitution {
        guard let turn = await turns.take() else {
            logger.warning(.mitm, "bodyReplace", cause: "an earlier regex is still running past its time limit")
            return .failed
        }

        let byteCount = text.utf8.count
        let outcome = await MITMRegexConcurrencyBridge.shared.applyingSubstitution(
            operation.search, to: text,
            template: operation.template,
            deadlineMillis: substitutionTimeLimitSeconds * 1000,
            hardCapSeconds: hardCapSeconds,
            hardCapMessage: {
                "bodyReplace regex substitution did not return \(hardCapSeconds)s after blowing its soft budget over a \(byteCount) B body — a worker thread is permanently pinned by catastrophic backtracking and can't be reclaimed, leaving bodyReplace disabled process-wide. Crashing the Network Extension so the system relaunches it clean."
            },
            onResolved: { turns.finish() }
        )

        switch outcome {
        case .completed(let out?):
            return .replaced(out)
        case .completed(nil):
            return .unmatched
        case .timedOut:
            turns.markOverrun(turn)
            logger.warning(.mitm, "bodyReplace", cause: "regex \(operation.search.pattern) timed out")
            return .failed
        }
    }
}

private nonisolated final class SubstitutionTurns: Sendable {
    private struct State {
        var current: UInt64 = 0
        var isBusy = false
        var isOverrun = false
        var waiters: [CheckedContinuation<UInt64?, Never>] = []

        mutating func begin() -> UInt64 {
            current += 1
            isBusy = true
            isOverrun = false
            return current
        }
    }

    private enum Admission {
        case granted(UInt64)
        case refused
        case queued
    }

    private let state = Mutex(State())

    func take() async -> UInt64? {
        await withCheckedContinuation { continuation in
            let admission: Admission = state.withLock { state in
                guard state.isBusy else { return .granted(state.begin()) }
                guard !state.isOverrun else { return .refused }
                state.waiters.append(continuation)
                return .queued
            }
            switch admission {
            case .granted(let turn): continuation.resume(returning: turn)
            case .refused: continuation.resume(returning: nil)
            case .queued: break
            }
        }
    }

    func finish() {
        let next = state.withLock { state -> (waiter: CheckedContinuation<UInt64?, Never>, turn: UInt64)? in
            guard !state.waiters.isEmpty else {
                state.isBusy = false
                state.isOverrun = false
                return nil
            }
            return (state.waiters.removeFirst(), state.begin())
        }
        next?.waiter.resume(returning: next?.turn)
    }

    func markOverrun(_ turn: UInt64) {
        let refused = state.withLock { state -> [CheckedContinuation<UInt64?, Never>] in
            guard state.isBusy, state.current == turn else { return [] }
            state.isOverrun = true
            defer { state.waiters = [] }
            return state.waiters
        }
        for waiter in refused { waiter.resume(returning: nil) }
    }
}
