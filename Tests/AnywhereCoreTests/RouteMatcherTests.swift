//
//  RouteMatcherTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Testing
import TestSupport
import AnywhereCore

@Suite(.tags(.critical))
struct RouteMatcherTests {
    private enum Pattern: Sendable {
        case suffix(String)
        case keyword(String)
        case cidr(String)
    }

    private struct Rule: Sendable {
        var tier = 0
        var pattern: Pattern
        var payload: Int
    }

    private func makeMatcher(tierCount: Int = 1, _ rules: [Rule]) throws -> TieredRouteMatcher<Int> {
        var matcher = TieredRouteMatcher<Int>(tierCount: tierCount)
        var suffixBytes: [UInt8] = []
        for rule in rules {
            switch rule.pattern {
            case .suffix(let suffix):
                matcher.tiers[rule.tier].collectSuffix(offset: suffixBytes.count, length: suffix.utf8.count, payload: rule.payload)
                suffixBytes += suffix.utf8
            case .keyword(let keyword):
                matcher.tiers[rule.tier].insertKeyword(keyword, payload: rule.payload)
            case .cidr(let cidr) where cidr.contains(":"):
                let parsed = try #require(RouteMatching.parseIPv6CIDR(cidr))
                matcher.tiers[rule.tier].insertIPv6(network: parsed.network, prefixLen: parsed.prefixLen, payload: rule.payload)
            case .cidr(let cidr):
                let parsed = try #require(RouteMatching.parseIPv4CIDR(cidr))
                matcher.tiers[rule.tier].insertIPv4(network: parsed.network, prefixLen: parsed.prefixLen, payload: rule.payload)
            }
        }
        suffixBytes.withUnsafeBufferPointer { matcher.finalize(base: $0) }
        return matcher
    }

    // MARK: - Domains

    @Test(arguments: [
        ("example.com", true),
        ("www.example.com", true),
        ("a.b.example.com", true),
        ("WWW.Example.COM", true),
        ("notexample.com", false),
        ("example.com.attacker.net", false),
        ("example.org", false),
        ("com", false),
        ("", false),
    ])
    func suffixMatchesOnlyOnLabelBoundaries(host: String, matches: Bool) throws {
        let matcher = try makeMatcher([Rule(pattern: .suffix("example.com"), payload: 1)])

        #expect(matcher.matchDomain(host) == (matches ? 1 : nil))
    }

    @Test
    func mostSpecificSuffixWins() throws {
        let matcher = try makeMatcher([
            Rule(pattern: .suffix("api.example.com"), payload: 2),
            Rule(pattern: .suffix("example.com"), payload: 1),
            Rule(pattern: .suffix("com"), payload: 0),
        ])

        #expect(matcher.matchDomain("v1.api.example.com") == 2)
        #expect(matcher.matchDomain("www.example.com") == 1)
        #expect(matcher.matchDomain("example.net.com") == 0)
    }

    @Test
    func suffixOutranksKeywordAndLongestKeywordWins() throws {
        let matcher = try makeMatcher([
            Rule(pattern: .keyword("google"), payload: 1),
            Rule(pattern: .keyword("googlevideo"), payload: 2),
            Rule(pattern: .suffix("google.com"), payload: 3),
        ])

        #expect(matcher.matchDomain("www.google.com") == 3)
        #expect(matcher.matchDomain("r4.googlevideo.net") == 2)
        #expect(matcher.matchDomain("mygoogle.net") == 1)
        #expect(matcher.matchDomain("example.net") == nil)
    }

    // MARK: - Addresses

    @Test
    func longestPrefixWins() throws {
        let matcher = try makeMatcher([
            Rule(pattern: .cidr("10.0.0.0/8"), payload: 1),
            Rule(pattern: .cidr("10.1.0.0/16"), payload: 2),
            Rule(pattern: .cidr("10.1.2.3/32"), payload: 3),
            Rule(pattern: .cidr("2001:db8::/32"), payload: 4),
            Rule(pattern: .cidr("2001:db8:1::/48"), payload: 5),
        ])

        #expect(matcher.matchIP("10.1.2.3") == 3)
        #expect(matcher.matchIP("10.1.2.4") == 2)
        #expect(matcher.matchIP("10.200.0.1") == 1)
        #expect(matcher.matchIP("11.0.0.1") == nil)
        #expect(matcher.matchIP("2001:db8:1::5") == 5)
        #expect(matcher.matchIP("2001:db8:2::5") == 4)
        #expect(matcher.matchIP("2001:db9::1") == nil)
        #expect(matcher.matchIP("not-an-address") == nil)
    }

    // MARK: - Precedence

    @Test
    func laterRuleReplacesEarlierOneForSamePattern() throws {
        let matcher = try makeMatcher([
            Rule(pattern: .suffix("example.com"), payload: 1),
            Rule(pattern: .suffix("example.com"), payload: 2),
            Rule(pattern: .keyword("ads"), payload: 3),
            Rule(pattern: .keyword("cdn"), payload: 4),
            Rule(pattern: .cidr("192.0.2.0/24"), payload: 5),
            Rule(pattern: .cidr("192.0.2.0/24"), payload: 6),
        ])

        #expect(matcher.matchDomain("www.example.com") == 2)
        #expect(matcher.matchDomain("cdn.ads.test") == 4)
        #expect(matcher.matchDomain("ads.cdn.test") == 4)
        #expect(matcher.matchIP("192.0.2.1") == 6)
    }

    @Test
    func earlierTierWinsAndSkippedPayloadFallsThrough() throws {
        let matcher = try makeMatcher(tierCount: 2, [
            Rule(tier: 0, pattern: .suffix("example.com"), payload: 1),
            Rule(tier: 1, pattern: .suffix("ads.example.com"), payload: 2),
            Rule(tier: 0, pattern: .cidr("192.0.2.0/24"), payload: 1),
            Rule(tier: 1, pattern: .cidr("192.0.2.7/32"), payload: 2),
        ])
        var host = "ads.example.com"

        #expect(matcher.matchDomain(host) == 1)
        #expect(host.withUTF8 { matcher.matchDomain(bytes: $0, skipping: { $0 == 1 }) } == 2)
        #expect(matcher.matchIP("192.0.2.7") == 1)
        #expect(matcher.matchIP("192.0.2.7", skipping: { $0 == 1 }) == 2)
    }

    // MARK: - Reference model

    @Test
    func agreesWithLinearScanOnRandomRules() throws {
        var generator = SeededRandom(seed: 0xA11CE)
        let labels = ["a", "b", "ab", "cdn", "www", "img", "api"]
        let roots = ["com", "net", "io"]
        func randomHost(maximumDepth: Int) -> String {
            let depth = Int.random(in: 0...maximumDepth, using: &generator)
            let prefix = (0..<depth).map { _ in labels.randomElement(using: &generator).unsafelyUnwrapped }
            return (prefix + [roots.randomElement(using: &generator).unsafelyUnwrapped]).joined(separator: ".")
        }
        func randomIPv4() -> String {
            "10.\(Int.random(in: 0..<4, using: &generator)).\(Int.random(in: 0..<256, using: &generator)).\(Int.random(in: 0..<256, using: &generator))"
        }
        func randomIPv6() -> String {
            let groups = (0..<3).map { _ in String(Int.random(in: 0..<4, using: &generator), radix: 16) }
            return "2001:db8:\(groups.joined(separator: ":"))::\(String(Int.random(in: 0..<0x10000, using: &generator), radix: 16))"
        }

        var rules: [Rule] = []
        for _ in 0..<150 {
            let suffix = labels.randomElement(using: &generator).unsafelyUnwrapped + "." + randomHost(maximumDepth: 2)
            rules.append(Rule(tier: Int.random(in: 0..<3, using: &generator), pattern: .suffix(suffix), payload: rules.count))
        }
        for _ in 0..<40 {
            let keyword = String((0..<Int.random(in: 2...4, using: &generator)).map { _ in "abcdnwig.".randomElement(using: &generator).unsafelyUnwrapped })
            rules.append(Rule(tier: Int.random(in: 0..<3, using: &generator), pattern: .keyword(keyword), payload: rules.count))
        }
        for _ in 0..<300 {
            let cidr = "\(randomIPv4())/\(Int.random(in: 6...32, using: &generator))"
            rules.append(Rule(tier: Int.random(in: 0..<3, using: &generator), pattern: .cidr(cidr), payload: rules.count))
        }
        for _ in 0..<300 {
            let cidr = "\(randomIPv6())/\(Int.random(in: 28...128, using: &generator))"
            rules.append(Rule(tier: Int.random(in: 0..<3, using: &generator), pattern: .cidr(cidr), payload: rules.count))
        }
        let matcher = try makeMatcher(tierCount: 3, rules)
        let reference = LinearScan(rules: rules, tierCount: 3)

        for _ in 0..<1_500 {
            let host = randomHost(maximumDepth: 5)
            #expect(matcher.matchDomain(host) == reference.match(host: host), "\(host)")
        }
        for _ in 0..<1_500 {
            let address = Bool.random(using: &generator) ? randomIPv4() : randomIPv6()
            #expect(matcher.matchIP(address) == reference.match(address: address), "\(address)")
        }
    }

    private struct LinearScan {
        private struct Network {
            let tier: Int
            let prefix: ArraySlice<Bool>
            let isIPv6: Bool
            let payload: Int
        }

        private let rules: [Rule]
        private let networks: [Network]
        private let tierCount: Int

        init(rules: [Rule], tierCount: Int) {
            self.rules = rules
            self.tierCount = tierCount
            networks = rules.compactMap { rule in
                guard case .cidr(let cidr) = rule.pattern else { return nil }
                let parts = cidr.split(separator: "/")
                let bits = Self.bits(of: String(parts[0]))
                return Network(
                    tier: rule.tier,
                    prefix: bits.prefix(Int(parts[1]).unsafelyUnwrapped),
                    isIPv6: bits.count == 128,
                    payload: rule.payload
                )
            }
        }

        func match(host: String) -> Int? {
            for tier in 0..<tierCount {
                var best: (length: Int, payload: Int)?
                for rule in rules where rule.tier == tier {
                    guard case .suffix(let suffix) = rule.pattern, host == suffix || host.hasSuffix("." + suffix) else { continue }
                    if suffix.count >= best?.length ?? 0 { best = (suffix.count, rule.payload) }
                }
                if let best { return best.payload }
                for rule in rules where rule.tier == tier {
                    guard case .keyword(let keyword) = rule.pattern, host.contains(keyword) else { continue }
                    if keyword.count >= best?.length ?? 0 { best = (keyword.count, rule.payload) }
                }
                if let best { return best.payload }
            }
            return nil
        }

        func match(address: String) -> Int? {
            let bits = Self.bits(of: address)
            for tier in 0..<tierCount {
                var best: (length: Int, payload: Int)?
                for network in networks where network.tier == tier && network.isIPv6 == (bits.count == 128) {
                    guard bits.starts(with: network.prefix) else { continue }
                    if network.prefix.count >= best?.length ?? 0 { best = (network.prefix.count, network.payload) }
                }
                if let best { return best.payload }
            }
            return nil
        }

        private static func bits(of address: String) -> [Bool] {
            var bytes = [UInt8](repeating: 0, count: address.contains(":") ? 16 : 4)
            precondition(inet_pton(address.contains(":") ? AF_INET6 : AF_INET, address, &bytes) == 1)
            return bytes.flatMap { byte in (0..<8).map { byte & (0x80 >> $0) != 0 } }
        }
    }
}
