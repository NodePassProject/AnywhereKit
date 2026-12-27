//
//  TracedError.swift
//  Anywhere
//
//  Created by NodePassProject on 11/20/26.
//

import Foundation

package nonisolated struct TracedError: Error {
    package struct Frame: Sendable, Hashable, Codable {
        package let layer: LogScope
        package let operation: String
        package let subject: String?

        package var label: String {
            [layer.rawValue, operation].filter { !$0.isEmpty }.joined(separator: " ")
        }

        package var description: String {
            subject.map { label.isEmpty ? $0 : "\(label) (\($0))" } ?? label
        }
    }

    package let root: any Error
    package private(set) var frames: [Frame]

    fileprivate init(root: any Error, frame: Frame) {
        self.root = root
        self.frames = [frame]
    }

    fileprivate func adding(_ frame: Frame) -> TracedError {
        var copy = self
        copy.frames.append(frame)
        return copy
    }

    package var chainDescription: String {
        var parts = frames.reversed().map(\.description)
        if let root = AnywhereError.normalized(root), root.scope == frames.first?.layer {
            parts.append(root.conciseDescription)
        } else {
            parts.append(AnywhereError.logDescription(root))
        }
        return parts.joined(separator: " ← ")
    }
}

nonisolated extension TracedError: LocalizedError {
    package var errorDescription: String? { chainDescription }
}

nonisolated extension Error {
    package func traced(
        _ layer: LogScope,
        _ operation: @autoclosure () -> String,
        subject: @autoclosure () -> String? = nil
    ) -> any Error {
        guard !AnywhereError.isSignal(self) else { return self }
        let frame = TracedError.Frame(layer: layer, operation: operation(), subject: subject())
        if let traced = self as? TracedError {
            return traced.frames.last == frame ? traced : traced.adding(frame)
        }
        return TracedError(root: self, frame: frame)
    }
}

package nonisolated func traced<T>(
    _ layer: LogScope,
    _ operation: @autoclosure () -> String,
    subject: @autoclosure () -> String? = nil,
    _ body: () async throws -> T
) async throws -> T {
    do {
        return try await body()
    } catch {
        throw error.traced(layer, operation(), subject: subject())
    }
}

nonisolated extension LogScope {
    package init(_ wire: AnywhereError.Wire) {
        self.init(rawValue: wire.rawValue)
    }
}
