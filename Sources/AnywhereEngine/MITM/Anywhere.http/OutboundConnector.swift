//
//  OutboundConnector.swift
//  Anywhere
//
//  Created by NodePassProject on 7/1/26.
//

import Foundation
import Synchronization
import AnywhereCore

package nonisolated enum OutboundConnector {
    package struct Dialed {
        package let connection: ProxyConnection
        package let proxyClient: ProxyClient?
    }

    // MARK: - Ambient Routing Context

    package struct RoutingContext {
        package let domainRouter: DomainRouter
        package let mitmPolicy: MITMRewritePolicy
        package let requestLog: RequestLog
        package let ruleScope: DomainRouter.Scope?
        package let defaultRouteTarget: RouteTarget
        package let defaultProxy: Proxy?
        package let preventDNSLeak: Bool

        package func isDefaultProxy(_ id: UUID) -> Bool {
            defaultProxy?.id == id
        }
    }

    private static let context = Mutex<RoutingContext?>(nil)

    package static func setRoutingContext(_ context: RoutingContext?) {
        Self.context.withLock { $0 = context }
    }

    private static func routingContext() -> RoutingContext? {
        context.withLock { $0 }
    }

    // MARK: - Route resolution

    package static func resolveRoute(host: String) async -> (target: RouteTarget, ruleSetName: String?) {
        guard let context = routingContext() else { return (.direct, nil) }
        let router = context.domainRouter

        let isLiteral = isIPLiteral(host)
        let scope = context.ruleScope
        let matched = isLiteral
            ? router.matchIP(host, scope: scope)
            : router.matchDomain(host, scope: scope, ignoringRejectIf: context.mitmPolicy.matches(host))
        if let matched { return (matched.action, matched.ruleSetName) }

        if isLoopbackOrPrivate(host) { return (.direct, nil) }

        if !isLiteral, !context.preventDNSLeak, router.hasIPRules(in: scope),
           let ip = await DNSResolver.requests.resolveHost(host),
           let ruleMatch = router.matchIP(ip, scope: scope, ignoringRejectIf: context.mitmPolicy.matches(host)) {
            return (ruleMatch.action, ruleMatch.ruleSetName)
        }

        return (.default, nil)
    }

    // MARK: - Dial

    package static func dial(host: String, port: UInt16) async throws -> Dialed {
        let (route, ruleSetName) = await resolveRoute(host: host)
        let context = routingContext()
        context?.requestLog.record(
            source: nil,
            protocol: .unknown,
            host: host,
            port: port,
            routeTarget: route,
            ruleSetName: ruleSetName
        )
        switch route.resolved(against: context?.defaultRouteTarget ?? .direct) {
        case .reject:
            throw AnywhereError.routing(.rejectedByRule(host: host))
        case .default, .defaultProxy, .direct:
            return try await dialDirect(host: host, port: port)
        case .proxy(let id):
            guard let context, let proxy = resolveProxy(for: id, context: context) ?? context.defaultProxy else {
                throw AnywhereError.transport(.notConnected)
            }
            return try await dialProxy(proxy: proxy, host: host, port: port)
        }
    }

    private static func resolveProxy(for id: UUID, context: RoutingContext) -> Proxy? {
        if let resolved = context.domainRouter.resolveProxy(action: .proxy(id)) { return resolved }
        if context.isDefaultProxy(id) { return context.defaultProxy }
        return nil
    }

    private static func dialDirect(host: String, port: UInt16) async throws -> Dialed {
        let transport = TCPTransport(host: host, port: port, resolution: .requests)
        let connection = DirectProxyConnection(transport: transport)
        do {
            try await transport.connect()
        } catch {
            connection.cancel()
            throw error
        }
        return Dialed(connection: connection, proxyClient: nil)
    }

    private static func dialProxy(
        proxy: Proxy, host: String, port: UInt16
    ) async throws -> Dialed {
        let client = ProxyClient(
            proxy: proxy,
            isDefaultProxy: routingContext()?.isDefaultProxy(proxy.id) ?? false
        )
        do {
            let connection = try await client.connect(to: host, port: port, initialData: nil)
            return Dialed(connection: connection, proxyClient: client)
        } catch {
            await client.cancel()
            throw error
        }
    }

    // MARK: - Address classification

    package static func isIPLiteral(_ host: String) -> Bool {
        var v4 = in_addr()
        if inet_pton(AF_INET, host, &v4) == 1 { return true }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, host, &v6) == 1 { return true }
        return false
    }

    package static func isLoopbackOrPrivate(_ host: String) -> Bool {
        if host.caseInsensitiveCompare("localhost") == .orderedSame { return true }

        var v4 = in_addr()
        if inet_pton(AF_INET, host, &v4) == 1 {
            let ip = UInt32(bigEndian: v4.s_addr)
            if ip & 0xFF00_0000 == 0x7F00_0000 { return true } // 127.0.0.0/8 loopback
            if ip & 0xFF00_0000 == 0x0A00_0000 { return true } // 10.0.0.0/8
            if ip & 0xFFF0_0000 == 0xAC10_0000 { return true } // 172.16.0.0/12
            if ip & 0xFFFF_0000 == 0xC0A8_0000 { return true } // 192.168.0.0/16
            if ip & 0xFFFF_0000 == 0xA9FE_0000 { return true } // 169.254.0.0/16 link-local
            return false
        }

        var v6 = in6_addr()
        if inet_pton(AF_INET6, host, &v6) == 1 {
            return withUnsafeBytes(of: &v6) { raw -> Bool in
                var isLoopback = raw[15] == 1
                if isLoopback {
                    for i in 0..<15 where raw[i] != 0 {
                        isLoopback = false
                        break
                    }
                }
                if isLoopback { return true }
                if raw[0] == 0xFE && (raw[1] & 0xC0) == 0x80 { return true } // fe80::/10 link-local
                if (raw[0] & 0xFE) == 0xFC { return true }                  // fc00::/7 unique local
                return false
            }
        }
        return false
    }
}
