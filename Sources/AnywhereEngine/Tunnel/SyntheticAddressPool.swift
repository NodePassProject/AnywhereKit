//
//  SyntheticAddressPool.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation
import Synchronization
import AnywhereCore

package nonisolated final class SyntheticAddressPool: Sendable {
    package struct Entry {
        package let domain: String
        package var shouldReject = false
        package var verdict: DomainRouter.Match?
        package var verdictVersion: UInt64 = 0
    }

    private struct Slot {
        var entry: Entry
        var newer: UInt32 = 0
        var older: UInt32 = 0
    }

    private struct State {
        var domainToOffset: [String: UInt32] = [:]
        var slots: ContiguousArray<Slot> = []
        var newest: UInt32 = 0
        var oldest: UInt32 = 0

        // MARK: LRU Index List

        mutating func touch(_ offset: UInt32) {
            guard newest != offset else { return }
            unlink(offset)
            linkAsNewest(offset)
        }

        mutating func store(_ entry: Entry) -> UInt32 {
            let offset: UInt32
            if slots.count < TunnelConstants.syntheticAddressPoolSize {
                if slots.count == slots.capacity {
                    slots.reserveCapacity(min(max(slots.capacity * 2, 64), TunnelConstants.syntheticAddressPoolSize))
                }
                slots.append(Slot(entry: entry))
                offset = UInt32(slots.count)
            } else {
                offset = oldest
                unlink(offset)
                domainToOffset.removeValue(forKey: slots[Int(offset) - 1].entry.domain)
                slots[Int(offset) - 1].entry = entry
            }
            domainToOffset[entry.domain] = offset
            linkAsNewest(offset)
            return offset
        }

        private mutating func unlink(_ offset: UInt32) {
            let newer = slots[Int(offset) - 1].newer
            let older = slots[Int(offset) - 1].older
            if newer == 0 { newest = older } else { slots[Int(newer) - 1].older = older }
            if older == 0 { oldest = newer } else { slots[Int(older) - 1].newer = newer }
        }

        private mutating func linkAsNewest(_ offset: UInt32) {
            slots[Int(offset) - 1].newer = 0
            slots[Int(offset) - 1].older = newest
            if newest == 0 { oldest = offset } else { slots[Int(newest) - 1].newer = offset }
            newest = offset
        }
    }

    private let state = Mutex(State())

    // MARK: - Static Helpers
    
    package static func isSyntheticAddress(_ ip: String) -> Bool {
        ip.hasPrefix("198.18.") || ip.hasPrefix("198.19.")
    }

    package static func ipv4Bytes(offset: Int) -> (UInt8, UInt8, UInt8, UInt8) {
        let ip32 = TunnelConstants.syntheticAddressPoolBaseIPv4 + UInt32(offset)
        return (
            UInt8((ip32 >> 24) & 0xFF),
            UInt8((ip32 >> 16) & 0xFF),
            UInt8((ip32 >> 8) & 0xFF),
            UInt8(ip32 & 0xFF)
        )
    }

    // MARK: - Pool Operations

    package func allocate(domain: String, verdict: DomainRouter.Match?, verdictVersion: UInt64) -> Int {
        state.withLock { state in
            if let offset = state.domainToOffset[domain] {
                state.touch(offset)
                state.slots[Int(offset) - 1].entry.verdict = verdict
                state.slots[Int(offset) - 1].entry.verdictVersion = verdictVersion
                return Int(offset)
            }
            return Int(state.store(Entry(domain: domain, verdict: verdict, verdictVersion: verdictVersion)))
        }
    }
    
    package func cacheVerdict(domain: String, match: DomainRouter.Match?, version: UInt64) {
        state.withLock { state in
            guard let offset = state.domainToOffset[domain] else { return }
            state.slots[Int(offset) - 1].entry.verdict = match
            state.slots[Int(offset) - 1].entry.verdictVersion = version
        }
    }

    package func cachedVerdict(domain: String) -> (match: DomainRouter.Match?, version: UInt64)? {
        state.withLock { state in
            guard let offset = state.domainToOffset[domain] else { return nil }
            let entry = state.slots[Int(offset) - 1].entry
            return (entry.verdict, entry.verdictVersion)
        }
    }

    package func lookup(ip: String) -> Entry? {
        guard let offset = ipv4ToOffset(ip) else { return nil }
        return state.withLock { state in
            guard offset <= state.slots.count else { return nil }
            state.touch(UInt32(offset))
            return state.slots[offset - 1].entry
        }
    }

    package func reset() {
        state.withLock { $0 = State() }
    }

    package var count: Int { state.withLock { $0.slots.count } }

    // MARK: - Reject Marks
    
    package func markRejected(domain: String) {
        state.withLock { state in
            guard let offset = state.domainToOffset[domain] else { return }
            state.slots[Int(offset) - 1].entry.shouldReject = true
        }
    }
    
    package func clearRejectMarks() {
        state.withLock { state in
            for index in state.slots.indices where state.slots[index].entry.shouldReject {
                state.slots[index].entry.shouldReject = false
            }
        }
    }
    
    package func isRejectMarked(ipv4 ip32: UInt32) -> Bool {
        guard let offset = Self.offset(ipv4: ip32) else { return false }
        return state.withLock { $0.slots.count >= offset && $0.slots[offset - 1].entry.shouldReject }
    }

    // MARK: - IP ↔ Offset Conversion

    private static func offset(ipv4 ip32: UInt32) -> Int? {
        guard ip32 > TunnelConstants.syntheticAddressPoolBaseIPv4 else { return nil }
        let offset = Int(ip32 - TunnelConstants.syntheticAddressPoolBaseIPv4)
        guard offset <= TunnelConstants.syntheticAddressPoolSize else { return nil }
        return offset
    }

    private func ipv4ToOffset(_ ip: String) -> Int? {
        var octets: (UInt32, UInt32, UInt32, UInt32) = (0, 0, 0, 0)
        var current: UInt32 = 0
        var octetIndex = 0
        for c in ip.utf8 {
            if c == UInt8(ascii: ".") {
                guard octetIndex < 3 else { return nil }
                switch octetIndex {
                case 0: octets.0 = current
                case 1: octets.1 = current
                case 2: octets.2 = current
                default: return nil
                }
                current = 0
                octetIndex += 1
            } else if c >= UInt8(ascii: "0") && c <= UInt8(ascii: "9") {
                current = current * 10 + UInt32(c - UInt8(ascii: "0"))
                guard current <= 255 else { return nil }
            } else {
                return nil
            }
        }
        guard octetIndex == 3 else { return nil }
        octets.3 = current
        guard octets.3 <= 255 else { return nil }
        let ip32 = (octets.0 << 24) | (octets.1 << 16) | (octets.2 << 8) | octets.3
        return Self.offset(ipv4: ip32)
    }
}
