//
//  ThroughputTestModel.swift
//  Anywhere
//
//  Created by NodePassProject on 12/3/26.
//

import Foundation
import Observation
import AnywhereCore

@MainActor
@Observable
package final class ThroughputTestModel {
    package enum Failure: Sendable {
        case noResponse
        case unreachable
    }

    private static let armMargin: TimeInterval = 15
    private static let sampleInterval: Duration = .milliseconds(500)

    package var configuration = ThroughputTestConfiguration()

    package private(set) var isRunning = false
    package private(set) var progress: Double = 0
    package private(set) var bitsPerSecond: Double?
    package private(set) var result: ThroughputTestResult?
    package private(set) var failure: Failure?

    @ObservationIgnored private var task: Task<Void, Never>?
    @ObservationIgnored private var run: ThroughputTestRun?

    package init() {}

    package func start(using tunnel: TunnelController) {
        guard !isRunning else { return }
        isRunning = true
        progress = 0
        bitsPerSecond = nil
        result = nil
        failure = nil
        let configuration = configuration
        task = Task { [weak self] in
            let duration = TimeInterval(configuration.duration) + Self.armMargin
            let response = await tunnel.send(.beginThroughputTest(duration))
                .flatMap { try? JSONDecoder().decode(ThroughputTestResponse.self, from: $0) }
            guard let self else { return }
            guard let response else {
                self.finish(failure: .noResponse)
                return
            }
            guard !Task.isCancelled else {
                _ = await tunnel.send(.endThroughputTest)
                self.finish()
                return
            }
            let run = ThroughputTestRun(configuration: configuration, mtu: response.mtu)
            self.run = run
            let sampler = Task { [weak self] in await self?.sample(run, duration: configuration.duration) }
            let outcome = await run.run()
            sampler.cancel()
            _ = await tunnel.send(.endThroughputTest)
            switch outcome {
            case .finished(let result): self.finish(result: result)
            case .unreachable: self.finish(failure: .unreachable)
            case .cancelled: self.finish()
            }
        }
    }

    package func stop() {
        task?.cancel()
        run?.cancel()
    }

    private func sample(_ run: ThroughputTestRun, duration: Int) async {
        var last: ThroughputTestRun.Progress?
        while !Task.isCancelled {
            try? await Task.sleep(for: Self.sampleInterval)
            guard !Task.isCancelled, let current = run.progress else { continue }
            progress = min(current.elapsed / TimeInterval(duration), 1)
            if let last, current.elapsed > last.elapsed {
                bitsPerSecond = Double(current.receivedBytes - last.receivedBytes) * 8 / (current.elapsed - last.elapsed)
            }
            last = current
        }
    }

    private func finish(result: ThroughputTestResult? = nil, failure: Failure? = nil) {
        self.result = result
        self.failure = failure
        bitsPerSecond = nil
        progress = 0
        isRunning = false
        run = nil
        task = nil
    }
}
