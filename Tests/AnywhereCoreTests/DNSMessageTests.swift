//
//  DNSMessageTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Testing
import TestSupport
import AnywhereCore

@Suite(.tags(.critical))
struct DNSMessageTests {
    private static let question = "07 6578616d706c65 03 636f6d 00"

    private static let response = Data([UInt8](hex: """
        beef 8180 0001 0003 0000 0000
        \(question) 0001 0001
        c00c 0005 0001 0000003c 0006 03 777777 c00c
        c029 0001 0001 0000012c 0004 5db8d822
        c029 001c 0001 0000012c 0010 26062800 02200001 02481893 25c81946
        """))

    @Test
    func encodesQueryInWireFormat() {
        let plain = DNSMessage.makeQuery(domain: "example.com", type: DNSMessage.typeA, id: 0x1234)
        let extended = DNSMessage.makeQuery(domain: "example.com", type: DNSMessage.typeAAAA, id: 0x1234, udpPayloadSize: 1232)

        #expect(plain?.hex == [UInt8](hex: "1234 0100 0001 0000 0000 0000 \(Self.question) 0001 0001").hex)
        #expect(extended?.hex == [UInt8](hex: "1234 0100 0001 0000 0000 0001 \(Self.question) 001c 0001 00 0029 04d0 00000000 0000").hex)
    }

    @Test(arguments: ["", ".", String(repeating: "a", count: 64) + ".com", "bücher.example"])
    func refusesNamesThatCannotBeEncoded(_ domain: String) {
        #expect(DNSMessage.makeQuery(domain: domain, type: DNSMessage.typeA, id: 1) == nil)
    }

    @Test
    func readsAddressesBehindCompressionAndAliases() throws {
        #expect(try DNSMessage.parseAddresses(Self.response, expectedID: 0xBEEF) == ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"])

        let records = try DNSMessage.parseRecords(Self.response, expectedID: 0xBEEF, type: DNSMessage.typeA)
        #expect(records.map(\.ttl) == [300])
        #expect(records.map { Array($0.rdata) } == [[93, 184, 216, 34]])
    }

    @Test
    func rejectsResponsesItCannotTrust() {
        var refused = Self.response
        refused[3] = 0x83
        var unanswered = Self.response
        unanswered[2] = 0x01

        #expect(throws: DNSMessage.ParseFailure.identifierMismatch) {
            try DNSMessage.parseAddresses(Self.response, expectedID: 0xBEEE)
        }
        #expect(throws: DNSMessage.ParseFailure.serverFailure(rcode: 3)) {
            try DNSMessage.parseAddresses(refused, expectedID: 0xBEEF)
        }
        #expect(throws: DNSMessage.ParseFailure.malformed) {
            try DNSMessage.parseAddresses(unanswered, expectedID: 0xBEEF)
        }
    }

    @Test
    func rejectsEveryTruncationOfValidResponse() {
        for length in 0..<Self.response.count {
            #expect(throws: DNSMessage.ParseFailure.malformed, "truncated to \(length) bytes") {
                try DNSMessage.parseAddresses(Self.response.prefix(length), expectedID: 0xBEEF)
            }
        }
    }
}
