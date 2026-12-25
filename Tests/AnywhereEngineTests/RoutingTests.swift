//
//  RoutingTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Testing
import TestSupport
import SandboxSupport
import AnywhereCore
@testable import AnywhereData
@testable import AnywhereEngine

@Suite(.tags(.critical), .serialized)
struct RoutingTests {
    private typealias Entry = RoutingBinaryWriter.Entry

    private static let streamingProxy = UUID()

    private let domainRouter = DomainRouter()
    private let pool = SyntheticAddressPool()
    private let router: ConnectionRouter

    init() {
        Sandbox.install()
        router = ConnectionRouter(syntheticAddressPool: pool, domainRouter: domainRouter, mitmPolicy: MITMRewritePolicy())
    }

    private static func entry(
        _ tier: RoutingBinaryFormat.Tier, _ action: RoutingBinaryFormat.Action, proxy: UUID? = nil,
        name: String, _ rules: [(RoutingRuleType, String)]
    ) -> Entry {
        Entry(tier: tier, action: action, proxyId: proxy, name: name, rules: rules.map { RoutingRule(type: $0.0, value: $0.1) })
    }

    private func publish(_ entries: [Entry], scope: DomainRouter.Scope = .allRules) {
        AWCore.setRoutingData(RoutingBinaryWriter.encode(proxyData: Data("{}".utf8), entries: entries))
        domainRouter.loadRoutingConfiguration(scope: scope)
    }

    private static func policy(_ proxyMode: ProxyMode = .routed) -> SourcePolicy {
        SourcePolicy(
            proxyMode: proxyMode, defaultRouteTarget: .default, blockUDP: false, quicPolicy: .automatic,
            blockWebRTC: false, mitmEnabled: false, preventDNSLeak: true
        )
    }

    private func syntheticAddressBytes(for domain: String) -> [UInt8] {
        let bytes = SyntheticAddressPool.ipv4Bytes(offset: pool.allocate(domain: domain, verdict: nil, verdictVersion: 0))
        return [bytes.0, bytes.1, bytes.2, bytes.3]
    }

    private func syntheticAddress(for domain: String) -> String {
        syntheticAddressBytes(for: domain).map(String.init).joined(separator: ".")
    }

    // MARK: - Payload contract

    @Test
    func rulesPublishedByAppAreMatchedByTunnel() {
        publish([
            Self.entry(.user, .direct, name: "Office", [
                (.domainSuffix, "Corp.Example"), (.domainKeyword, "intranet"),
                (.ipCIDR, "10.20.0.0/16"), (.ipCIDR6, "fd00:20::/32"),
            ]),
            Self.entry(.builtIn, .proxy, proxy: Self.streamingProxy, name: "Streaming", [(.domainSuffix, "video.example")]),
            Self.entry(.neutral, .defaultProxy, name: "Everything Else", [(.domainSuffix, "example")]),
        ])

        let office = domainRouter.matchDomain("git.CORP.example", scope: .allRules)
        #expect(office?.action == .direct)
        #expect(office?.ruleSetName == "Office")
        #expect(domainRouter.matchDomain("my-intranet.test", scope: .allRules)?.action == .direct)
        #expect(domainRouter.matchIP("10.20.30.40", scope: .allRules)?.action == .direct)
        #expect(domainRouter.matchIP("fd00:20::1", scope: .allRules)?.action == .direct)

        let streaming = domainRouter.matchDomain("cdn.video.example", scope: .allRules)
        #expect(streaming?.action == .proxy(Self.streamingProxy))
        #expect(streaming?.ruleSetName == "Streaming")
        #expect(domainRouter.matchDomain("other.example", scope: .allRules)?.action == .defaultProxy)

        #expect(domainRouter.matchDomain("unlisted.test", scope: .allRules) == nil)
        #expect(domainRouter.matchIP("10.21.0.1", scope: .allRules) == nil)
    }

    @Test
    func tiersTakePrecedenceInFormatOrder() {
        let tiers: [RoutingBinaryFormat.Tier] = [.adBlock, .builtIn, .user, .neutral, .bypass]
        publish(tiers.enumerated().reversed().map { index, tier in
            Self.entry(tier, .direct, name: "tier \(index)", (0...index).map { (.domainSuffix, "host\($0).example") })
        })

        for index in tiers.indices {
            #expect(domainRouter.matchDomain("host\(index).example", scope: .allRules)?.ruleSetName == "tier \(index)")
        }
    }

    @Test
    func adBlockOnlyScopeKeepsNothingButAdBlockRejects() {
        let entries = [
            Self.entry(.adBlock, .reject, name: "ADBlock", [(.domainSuffix, "ads.example")]),
            Self.entry(.adBlock, .direct, name: "ADBlock Allowed", [(.domainSuffix, "allowed.example")]),
            Self.entry(.user, .reject, name: "Blocked By User", [(.domainSuffix, "blocked.example"), (.ipCIDR, "192.0.2.0/24")]),
        ]

        publish(entries, scope: .adBlockOnly)
        #expect(domainRouter.matchDomain("x.ads.example", scope: .adBlockOnly)?.action == .reject)
        #expect(domainRouter.matchDomain("allowed.example", scope: .adBlockOnly) == nil)
        #expect(domainRouter.matchDomain("blocked.example", scope: .adBlockOnly) == nil)
        #expect(domainRouter.matchIP("192.0.2.1", scope: .adBlockOnly) == nil)

        publish(entries, scope: .allRules)
        #expect(domainRouter.matchDomain("x.ads.example", scope: .adBlockOnly)?.action == .reject)
        #expect(domainRouter.matchDomain("blocked.example", scope: .adBlockOnly) == nil)
        #expect(domainRouter.matchDomain("blocked.example", scope: .allRules)?.action == .reject)
        #expect(domainRouter.matchDomain("x.ads.example", scope: nil) == nil)

        publish(Array(entries.dropFirst()), scope: .adBlockOnly)
        #expect(!domainRouter.hasRules)
    }

    @Test
    func ignoredRejectFallsThroughToNextMatchingRule() {
        publish([
            Self.entry(.user, .direct, name: "Office", [(.domainSuffix, "example.com")]),
            Self.entry(.adBlock, .reject, name: "ADBlock", [(.domainSuffix, "ads.example.com"), (.domainSuffix, "tracker.test")]),
        ])

        #expect(domainRouter.matchDomain("ads.example.com", scope: .allRules)?.action == .reject)
        #expect(domainRouter.matchDomain("ads.example.com", scope: .allRules, ignoringRejectIf: true)?.action == .direct)
        #expect(domainRouter.matchDomain("tracker.test", scope: .allRules, ignoringRejectIf: true) == nil)
    }

    @Test
    func damagedPayloadLoadsNoRules() {
        let payload = RoutingBinaryWriter.encode(proxyData: Data("{}".utf8), entries: [
            Self.entry(.user, .proxy, proxy: Self.streamingProxy, name: "Streaming", [(.domainSuffix, "video.example"), (.ipCIDR, "10.0.0.0/8")]),
        ])
        var foreign = payload
        foreign[0] = 0x58
        let damagedPayloads = (0..<payload.count).map { payload.prefix($0) } + [foreign]

        for damaged in damagedPayloads {
            AWCore.setRoutingData(damaged)
            domainRouter.loadRoutingConfiguration(scope: .allRules)
            #expect(!domainRouter.hasRules, "\(damaged.count) of \(payload.count) bytes")
        }
    }

    // MARK: - Connection decisions

    private enum Outcome: Equatable {
        case route(RouteTarget, ruleSet: String?)
        case reject(ruleSet: String?)
        case unreachable
    }

    private func outcome(forIP address: String, in proxyMode: ProxyMode = .routed) -> Outcome {
        switch router.decision(forIP: address, policy: Self.policy(proxyMode)).action {
        case .route(let target, _, let ruleSetName): .route(target, ruleSet: ruleSetName)
        case .reject(let ruleSetName): .reject(ruleSet: ruleSetName)
        case .unreachable: .unreachable
        }
    }

    @Test
    func syntheticAddressIsRoutedByItsDomain() {
        publish([
            Self.entry(.user, .direct, name: "Office", [(.domainSuffix, "corp.example")]),
            Self.entry(.adBlock, .reject, name: "ADBlock", [(.domainSuffix, "ads.example")]),
        ])

        let office = router.decision(forIP: syntheticAddress(for: "git.corp.example"), policy: Self.policy())
        #expect(office.host == "git.corp.example")
        #expect(office.hostIsResolvedDomain)

        #expect(outcome(forIP: syntheticAddress(for: "git.corp.example")) == .route(.direct, ruleSet: "Office"))
        #expect(outcome(forIP: syntheticAddress(for: "x.ads.example")) == .reject(ruleSet: "ADBlock"))
        #expect(outcome(forIP: syntheticAddress(for: "unlisted.test")) == .route(.default, ruleSet: nil))
        #expect(syntheticAddressBytes(for: "x.ads.example").withUnsafeBytes {
            router.isRejectMarkedDestination(rawIP: $0.baseAddress.unsafelyUnwrapped, isIPv6: false)
        })
        #expect(!syntheticAddressBytes(for: "git.corp.example").withUnsafeBytes {
            router.isRejectMarkedDestination(rawIP: $0.baseAddress.unsafelyUnwrapped, isIPv6: false)
        })
    }

    @Test
    func decisionFollowsRulesReloadedAfterAddressWasHandedOut() {
        publish([Self.entry(.user, .reject, name: "Blocked", [(.domainSuffix, "service.example")])])
        let address = syntheticAddress(for: "service.example")
        #expect(outcome(forIP: address) == .reject(ruleSet: "Blocked"))

        publish([Self.entry(.user, .direct, name: "Allowed", [(.domainSuffix, "service.example")])])

        #expect(outcome(forIP: address) == .route(.direct, ruleSet: "Allowed"))
    }

    @Test
    func syntheticAddressNobodyWasGivenIsUnreachable() {
        publish([])

        #expect(outcome(forIP: "198.18.99.99") == .unreachable)
    }

    @Test(arguments: [
        (ProxyMode.routed, RouteTarget.direct, "Office"),
        (.global, .default, nil),
        (.strictGlobal, .default, nil),
    ] as [(ProxyMode, RouteTarget, String?)])
    func userRulesApplyOnlyInRoutedMode(proxyMode: ProxyMode, target: RouteTarget, ruleSet: String?) {
        publish([Self.entry(.user, .direct, name: "Office", [(.ipCIDR, "203.0.113.0/24")])])

        #expect(outcome(forIP: "203.0.113.9", in: proxyMode) == .route(target, ruleSet: ruleSet))
    }
}
