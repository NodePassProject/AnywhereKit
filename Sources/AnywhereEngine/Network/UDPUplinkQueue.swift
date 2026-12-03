//
//  UDPUplinkQueue.swift
//  Anywhere
//
//  Created by NodePassProject on 12/3/26.
//

import Foundation

package nonisolated struct UDPUplinkQueue {
    package struct Entry {
        package var payload: Data
        package var enqueuedAt: TimeInterval
    }

    private static let compactHeadThreshold = 64

    private var entries: [Entry] = []
    private var head = 0

    package private(set) var bytes = 0

    package init() {}

    package var count: Int { entries.count - head }

    package var isEmpty: Bool { head == entries.count }

    package mutating func append(_ payload: Data, at now: TimeInterval) {
        entries.append(Entry(payload: payload, enqueuedAt: now))
        bytes += payload.count
    }

    package mutating func popFirst() -> Entry? {
        guard head < entries.count else { return nil }
        let entry = entries[head]
        entries[head].payload = Data()
        head += 1
        bytes -= entry.payload.count
        compactIfNeeded()
        return entry
    }

    package mutating func discardExpired(before cutoff: TimeInterval) -> Int {
        var freed = 0
        while head < entries.count, entries[head].enqueuedAt < cutoff {
            freed += discardFirst()
        }
        compactIfNeeded()
        return freed
    }

    package mutating func discardOldest(toFit size: Int, maxBytes: Int, maxCount: Int) -> Int {
        var freed = 0
        while head < entries.count, bytes + size > maxBytes || count >= maxCount {
            freed += discardFirst()
        }
        compactIfNeeded()
        return freed
    }

    package mutating func restamp(_ now: TimeInterval) {
        for index in head..<entries.count {
            entries[index].enqueuedAt = now
        }
    }

    package mutating func removeAll() {
        entries.removeAll()
        head = 0
        bytes = 0
    }

    private mutating func discardFirst() -> Int {
        let size = entries[head].payload.count
        entries[head].payload = Data()
        head += 1
        bytes -= size
        return size
    }

    private mutating func compactIfNeeded() {
        if head == entries.count {
            entries.removeAll(keepingCapacity: true)
            head = 0
        } else if head >= Self.compactHeadThreshold, head * 2 >= entries.count {
            entries.removeFirst(head)
            head = 0
        }
    }
}
