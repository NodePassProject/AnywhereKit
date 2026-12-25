//
//  YAMLTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Testing
import TestSupport
import YAML

@Suite(.tags(.supporting))
struct YAMLTests {
    @Test
    func readsStructureOfTypicalConfiguration() throws {
        let root = try Node(yaml: #"""
            # subscription
            port: 7890
            mode: rule
            defaults: &defaults
              udp: true
              skip-cert-verify: false
            proxies:
              - name: "Tokyo \u00b7 01"
                type: ss
                server: example.com
                <<: *defaults
              - { name: 'it''s flow', type: trojan, alpn: [h2, http/1.1] }
            proxy-groups:
            - name: Auto
              proxies: [Tokyo, Flow]
            note: |
              first line
              second line
            folded: >
              one
              two
            empty:
            """#)

        #expect(root["port"]?.string == "7890")
        #expect(root["mode"]?.string == "rule")

        let proxies = try #require(root["proxies"]?.sequence)
        #expect(proxies.count == 2)
        #expect(proxies[0]["name"]?.string == "Tokyo · 01")
        #expect(proxies[0]["server"]?.string == "example.com")
        #expect(proxies[1]["name"]?.string == "it's flow")
        #expect(proxies[1]["alpn"]?.sequence?.map(\.string) == ["h2", "http/1.1"])

        #expect(root["proxy-groups"]?.sequence?.first?["proxies"]?.sequence?.map(\.string) == ["Tokyo", "Flow"])
        #expect(root["note"]?.string == "first line\nsecond line\n")
        #expect(root["folded"]?.string == "one two\n")
        #expect(root["empty"]?.isNull == true)
    }

    @Test
    func aliasRepeatsAnchoredNode() throws {
        let root = try Node(yaml: """
            base: &base
              udp: true
            copy: *base
            """)

        #expect(root["copy"] == root["base"])
        #expect(root["copy"]?["udp"]?.string == "true")
    }

    @Test(arguments: [
        "key: [a, b",
        "key: \"unterminated",
        "key: value\n  nested: wrong",
        "- a\nb: c",
        "key: *missing",
    ])
    func reportsMalformedDocument(_ text: String) {
        #expect(throws: YAMLError.self) {
            try Node(yaml: text)
        }
    }
}
