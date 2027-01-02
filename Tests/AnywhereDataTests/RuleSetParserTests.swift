//
//  RuleSetParserTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Testing
import TestSupport
import AnywhereCore
import AnywhereData

@MainActor
@Suite(.tags(.important))
struct RuleSetParserTests {
    @Test
    func routingRuleSetKeepsValidLinesAndDropsTheRest() {
        let parsed = RoutingRuleSetParser.parse("""
            # Office networks
            Name = Office
            ROUTING = 1
            color = red

            2, corp.example
            3,intranet
            0, 10.20.0.1
            1, fd00:20::/32
            4, Safari.app
            // everything below is malformed
            9, unknown-type.example
            2,
            just some text
            """)

        #expect(parsed.name == "Office")
        #expect(parsed.routing == .direct)
        #expect(parsed.rules == [
            RoutingRule(type: .domainSuffix, value: "corp.example"),
            RoutingRule(type: .domainKeyword, value: "intranet"),
            RoutingRule(type: .ipCIDR, value: "10.20.0.1/32"),
            RoutingRule(type: .ipCIDR6, value: "fd00:20::/32"),
            RoutingRule(type: .processName, value: "Safari"),
        ])
    }

    @Test
    func mitmRuleSetKeepsValidLinesAndDropsTheRest() {
        let parsed = MITMRuleSetParser.parse(#"""
            name = Cleaner
            hostname = api.example.com, cdn.example.com
            0, 0, ^https://api\.example\.com/ads/(.*), 1, https://example.org/$1
            0, 0, ^https://api\.example\.com/splash, 2
            0, 0, ^https://api\.example\.com/config, 5, "{""ads"":[]}"
            0, 0, ^https://api\.example\.com/track, 6
            0, 0, ^https://api\.example\.com/popup, 7
            0, 0, ^https://api\.example\.com/popup, 6, unexpected
            1, 6, ^https://api\.example\.com/beacon
            1, 3, ^https://api\.example\.com/, Cache-Control, "no-store, private"
            1, 5, ^https://api\.example\.com/feed, delete, $.sponsored
            0, 1, (unclosed, X-Header, value
            0, 42, ^https://api\.example\.com/, whatever
            [Parameters]
            1, 0, region, Region, "Where to route", eu, "[us, eu]"
            0, 0, token, , , secret
            0, 0, token, , , duplicate
            0, 0, not a name, , , x
            """#)

        #expect(parsed.name == "Cleaner")
        #expect(parsed.domainSuffixes == ["api.example.com", "cdn.example.com"])
        #expect(parsed.rules.map(\.phase) == [.httpRequest, .httpRequest, .httpRequest, .httpRequest, .httpRequest, .httpRequest, .httpResponse, .httpResponse])
        #expect(parsed.rules.map(\.operation) == [
            .rewrite(.redirect302(url: "https://example.org/$1")),
            .rewrite(.text200(content: "")),
            .rewrite(.json200(content: #"{"ads":[]}"#)),
            .rewrite(.empty200),
            .rewrite(.empty404),
            .disconnect,
            .headerReplace(name: "Cache-Control", value: "no-store, private"),
            .bodyJSON(.delete(path: "$.sponsored")),
        ])
        #expect(parsed.parameters == [
            MITMParameter(type: .picker, name: "region", defaultValue: "eu", options: ["us", "eu"], label: "Region", description: "Where to route"),
            MITMParameter(type: .input, name: "token", defaultValue: "secret"),
        ])
    }

    @Test
    func moduleSplitsIntoItsRuleSets() throws {
        let content = ModuleParser.parse(#"""
            name = Starter
            description = Rules for a new install

            [Routing]
            name = Office
            routing = 1
            2, corp.example

            [Routing]
            2, second.example

            [Routing]
            # nothing but a comment

            [MITM]
            hostname = api.example.com
            1, 2, ^https://api\.example\.com/, Set-Cookie
            """#)

        #expect(content.name == "Starter")
        #expect(content.description == "Rules for a new install")
        #expect(content.routingRuleSets.map(\.name) == ["Office", "Routing 2"])
        #expect(content.routingRuleSets.map(\.rules) == [
            [RoutingRule(type: .domainSuffix, value: "corp.example")],
            [RoutingRule(type: .domainSuffix, value: "second.example")],
        ])
        #expect(content.routingSeeds == [try #require(content.routingRuleSets.first).id: "DIRECT"])
        #expect(content.mitmRuleSets.map(\.name) == ["MITM 1"])
        #expect(content.mitmRuleSets.first?.domainSuffixes == ["api.example.com"])
        #expect(content.mitmRuleSets.first?.rules.map(\.operation) == [.headerDelete(name: "Set-Cookie")])
    }
}
