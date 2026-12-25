//
//  MITMPayloadTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Testing
import TestSupport
import AnywhereCore
import AnywhereEngine

@Suite(.tags(.important))
struct MITMPayloadTests {
    private static let operations: [MITMOperation] = [
        .rewrite(.transparent(url: "https://mirror.example/$1")),
        .rewrite(.redirect302(url: "https://example.org/")),
        .rewrite(.reject200Text(content: "blocked")),
        .rewrite(.reject200Gif),
        .rewrite(.reject200Data(base64: "AAEC")),
        .headerAdd(name: "X-Added", value: "1"),
        .headerDelete(name: "Cookie"),
        .headerReplace(name: "User-Agent", value: "Anywhere"),
        .script(scriptBase64: "ZG9uZSgp"),
        .streamScript(scriptBase64: "ZG9uZSgp"),
        .bodyReplace(search: "\"ads\":true", replacement: "\"ads\":false"),
        .bodyJSON(.add(path: "$.a", value: "1")),
        .bodyJSON(.replace(path: "$.a", value: "2")),
        .bodyJSON(.delete(path: "$.a")),
        .bodyJSON(.replaceRecursive(key: "ads", value: "[]")),
        .bodyJSON(.deleteRecursive(key: "ads")),
        .bodyJSON(.removeWhereKeyExists(path: "$.items", key: "sponsor")),
        .bodyJSON(.removeWhereFieldIn(path: "$.items", field: "kind", values: "ad,promo")),
    ]

    private static let ruleSets: [MITMRuleSet] = [
        MITMRuleSet(
            name: "Everything",
            domainSuffixes: ["example.com", "api.example.org"],
            rules: operations.enumerated().map { index, operation in
                MITMRule(phase: index.isMultiple(of: 2) ? .httpRequest : .httpResponse, urlPattern: "^https://example\\.com/\(index)/(.*)", operation: operation)
            },
            parameters: [
                MITMParameter(type: .picker, name: "region", defaultValue: "us", options: ["us", "eu"]),
                MITMParameter(type: .input, name: "token", defaultValue: ""),
            ],
            parameterValues: ["region": "eu", "stale": "ignored"]
        ),
        MITMRuleSet(name: "Disabled", enabled: false, domainSuffixes: ["example.net"]),
    ]

    @Test
    func tunnelReadsBackWhatAppWrote() throws {
        let decoded = try #require(MITMBinaryReader.decode(MITMBinaryWriter.encode(enabled: true, ruleSets: Self.ruleSets)))

        #expect(decoded.enabled)
        #expect(decoded.ruleSets.map(\.id) == Self.ruleSets.map(\.id))
        #expect(decoded.ruleSets.map(\.name) == ["Everything", "Disabled"])
        #expect(decoded.ruleSets.map(\.enabled) == [true, false])
        #expect(decoded.ruleSets.map(\.domainSuffixes) == Self.ruleSets.map(\.domainSuffixes))
        #expect(decoded.ruleSets[0].rules.map(\.operation) == Self.operations)
        #expect(decoded.ruleSets[0].rules.map(\.phase) == Self.ruleSets[0].rules.map(\.phase))
        #expect(decoded.ruleSets[0].rules.map(\.urlPattern) == Self.ruleSets[0].rules.map(\.urlPattern))
        #expect(decoded.ruleSets[0].parameterValues == ["region": "eu", "token": ""])
        #expect(MITMBinaryReader.decode(MITMBinaryWriter.encode(enabled: false, ruleSets: []))?.enabled == false)
    }

    @Test
    func damagedPayloadIsRefusedWhole() {
        let payload = MITMBinaryWriter.encode(enabled: true, ruleSets: Self.ruleSets)
        var foreign = payload
        foreign[0] = 0x58
        let damagedPayloads = (0..<payload.count).map { payload.prefix($0) } + [foreign]

        for damaged in damagedPayloads {
            #expect(MITMBinaryReader.decode(damaged) == nil, "\(damaged.count) of \(payload.count) bytes")
        }
    }
}
