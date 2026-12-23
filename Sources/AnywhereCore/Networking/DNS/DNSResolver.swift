//
//  DNSResolver.swift
//  Anywhere
//
//  Created by NodePassProject on 3/8/26.
//

import Foundation

package nonisolated final class DNSResolver: Sendable {
    private static let proxies = DNSResolver(
        upstream: { AWCore.getProxyDNSUpstream() },
        fallsBackToSystem: true,
        servesStaleOnFailure: true,
        waitLimit: nil
    )

    package static func proxies(for subscriptionId: UUID?) -> DNSResolver {
        guard let subscriptionId else { return proxies }
        return DNSResolver(sharing: proxies) { AWCore.getProxyDNSUpstream(for: subscriptionId) }
    }

    package static let requests = DNSResolver(
        upstream: { AWCore.getRequestDNSUpstream() },
        fallsBackToSystem: false,
        servesStaleOnFailure: false,
        waitLimit: .seconds(4)
    )

    package static let system = DNSResolver(
        upstream: { .system },
        fallsBackToSystem: false,
        servesStaleOnFailure: false,
        waitLimit: .seconds(4)
    )

    package static let defaultTTL: TimeInterval = 120

    package static let maxEntries = 1024

    private struct Query: Hashable, Sendable {
        let name: String
        let family: DNSAddressFamily
    }

    private let upstreamSource: @Sendable () -> DNSUpstream
    private let hosts = DNSHosts.shared
    private let fallsBackToSystem: Bool
    private let cache: DNSLookupCache<Query, [String]>
    private let blockingBridge: DNSSyscallConcurrencyBridge

    private init(
        upstream: @escaping @Sendable () -> DNSUpstream,
        fallsBackToSystem: Bool,
        servesStaleOnFailure: Bool,
        waitLimit: Duration?
    ) {
        self.upstreamSource = upstream
        self.fallsBackToSystem = fallsBackToSystem
        self.cache = DNSLookupCache(
            capacity: Self.maxEntries,
            missing: [],
            servesStaleOnFailure: servesStaleOnFailure,
            waitLimit: waitLimit
        )
        self.blockingBridge = DNSSyscallConcurrencyBridge()
    }

    private init(sharing resolver: DNSResolver, upstream: @escaping @Sendable () -> DNSUpstream) {
        self.upstreamSource = upstream
        self.fallsBackToSystem = resolver.fallsBackToSystem
        self.cache = resolver.cache
        self.blockingBridge = resolver.blockingBridge
    }

    // MARK: - Public API

    package var usesSystemUpstream: Bool { upstreamSource() == .system }

    package func mappedAddress(for host: String, family: DNSAddressFamily = .preferIPv4) -> String? {
        hosts.addresses(for: DNSName.stripBrackets(host), family: family)?.first
    }

    package func resolveAll(_ host: String, family: DNSAddressFamily = .preferIPv4, forceFresh: Bool = false) async -> [String] {
        let bare = DNSName.stripBrackets(host)
        if DNSName.isIPAddress(bare) { return family.admits(bare) ? [bare] : [] }
        if let mapped = hosts.addresses(for: bare, family: family) { return mapped }
        let query = Query(name: DNSName.cacheKey(for: bare), family: family)
        let upstream = upstreamSource()
        return await cache.value(for: query, from: upstream, forceFresh: forceFresh) { [self] in
            await lookup(bare, family: family, upstream: upstream)
        }
    }

    package func resolveHost(_ host: String, family: DNSAddressFamily = .preferIPv4, forceFresh: Bool = false) async -> String? {
        await resolveAll(host, family: family, forceFresh: forceFresh).first
    }
    
    package func prewarm(_ host: String, family: DNSAddressFamily = .preferIPv4) {
        let bare = DNSName.stripBrackets(host)
        guard !DNSName.isIPAddress(bare), hosts.addresses(for: bare, family: family) == nil else { return }
        let query = Query(name: DNSName.cacheKey(for: bare), family: family)
        let upstream = upstreamSource()
        cache.warm(query, from: upstream) { [self] in
            await lookup(bare, family: family, upstream: upstream)
        }
    }

    package func cachedIPs(for host: String, family: DNSAddressFamily = .preferIPv4) -> [String]? {
        let bare = DNSName.stripBrackets(host)
        if DNSName.isIPAddress(bare) { return family.admits(bare) ? [bare] : nil }
        if let mapped = hosts.addresses(for: bare, family: family) { return mapped }
        return cache.cachedValue(for: Query(name: DNSName.cacheKey(for: bare), family: family), from: upstreamSource())
    }

    package func uniqueCachedIP(for host: String, family: DNSAddressFamily) -> String? {
        let bare = DNSName.stripBrackets(host)
        if DNSName.isIPAddress(bare) { return family.admits(bare) ? bare : nil }
        if let mapped = hosts.addresses(for: bare, family: family) {
            return mapped.count == 1 ? mapped.first : nil
        }
        let name = DNSName.cacheKey(for: bare)
        let upstream = upstreamSource()
        let specific = cache.cachedValue(for: Query(name: name, family: family), from: upstream) ?? []
        let preferred = cache.cachedValue(for: Query(name: name, family: .preferIPv4), from: upstream) ?? []
        let matches = Set(specific + preferred.filter(family.admits))
        return matches.count == 1 ? matches.first : nil
    }

    package func translatedAddresses(for address: String) async -> [String] {
        await blockingBridge.translateAddress(address)
    }

    // MARK: - Internal

    private func lookup(
        _ host: String,
        family: DNSAddressFamily,
        upstream: DNSUpstream
    ) async -> (value: [String], ttl: TimeInterval)? {
        if upstream != .system {
            let resolved = (try? await DNSUpstreamClient.resolve(host, via: upstream, family: family)) ?? []
            guard resolved.isEmpty, fallsBackToSystem else { return Self.cacheable(resolved) }
        }
        return Self.cacheable(await blockingBridge.resolveAddresses(host, family: family))
    }

    private static func cacheable(_ addresses: [String]) -> (value: [String], ttl: TimeInterval)? {
        addresses.isEmpty ? nil : (value: addresses, ttl: defaultTTL)
    }
}
