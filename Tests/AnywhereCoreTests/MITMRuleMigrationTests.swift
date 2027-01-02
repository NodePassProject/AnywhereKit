//
//  MITMRuleMigrationTests.swift
//  Anywhere
//
//  Created by NodePassProject on 1/1/27.
//

import Foundation
import Testing
import TestSupport
import AnywhereCore

@Suite(.tags(.important))
struct MITMRuleMigrationTests {
    private static func rule(kind: String, fields: String = "") -> Data {
        Data(#"{"phase":"httpRequest","urlPattern":"^https://ads\\.example\\.com/","operation":{"kind":"rewrite","rewrite":{"kind":"\#(kind)"\#(fields)}}}"#.utf8)
    }

    private static func storedKind(of action: MITMRewriteAction) throws -> String? {
        let rule = MITMRule(phase: .httpRequest, urlPattern: ".*", operation: .rewrite(action))
        let object = try JSONSerialization.jsonObject(with: JSONEncoder().encode(rule)) as? [String: Any]
        let operation = object?["operation"] as? [String: Any]
        return (operation?["rewrite"] as? [String: Any])?["kind"] as? String
    }

    @Test(arguments: [
        ("reject200Text", #","content":"blocked""#, MITMRewriteAction.text200(content: "blocked")),
        ("reject200Gif", "", .gif200),
        ("reject200Data", #","base64":"QQ==""#, .data200(base64: "QQ==")),
        ("text200", #","content":"blocked""#, .text200(content: "blocked")),
        ("gif200", "", .gif200),
        ("data200", #","base64":"QQ==""#, .data200(base64: "QQ==")),
    ])
    func responseRulesAreReadUnderBothNames(kind: String, fields: String, expected: MITMRewriteAction) throws {
        let rule = try JSONDecoder().decode(MITMRule.self, from: Self.rule(kind: kind, fields: fields))
        #expect(rule.operation == .rewrite(expected))
    }

    @Test
    func renamedKindsAreStillWrittenUnderTheNamesOlderBuildsRead() throws {
        #expect(try Self.storedKind(of: .text200(content: "")) == "reject200Text")
        #expect(try Self.storedKind(of: .gif200) == "reject200Gif")
        #expect(try Self.storedKind(of: .data200(base64: "")) == "reject200Data")
        #expect(try Self.storedKind(of: .json200(content: "{}")) == "json200")
    }
}
