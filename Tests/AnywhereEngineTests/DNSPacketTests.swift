//
//  DNSPacketTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Testing
import TestSupport
import AnywhereCore
import AnywhereEngine

@Suite(.tags(.critical))
struct DNSPacketTests {
    private static func query(_ domain: String, type: UInt16, id: UInt16 = 0x4242) throws -> [UInt8] {
        [UInt8](try #require(DNSMessage.makeQuery(domain: domain, type: type, id: id, udpPayloadSize: 1232)))
    }

    @Test(arguments: [DNSMessage.typeA, DNSMessage.typeAAAA, DNSMessage.typeHTTPS])
    func readsQuestionOfQuery(_ type: UInt16) throws {
        let parsed = try Self.query("Api.Example.com", type: type).withUnsafeBufferPointer(DNSPacket.parseQuery)

        #expect(parsed?.domain == "Api.Example.com")
        #expect(parsed?.qtype == type)
    }

    @Test
    func nameWithNonASCIIByteIsNotReadAsQuery() throws {
        var query = try Self.query("example.com", type: DNSMessage.typeA)
        query[13] = 0xC3

        #expect(query.withUnsafeBufferPointer(DNSPacket.parseQuery) == nil)
    }

    @Test(arguments: [
        (DNSMessage.typeA, [[198, 18, 0, 7]], ["198.18.0.7"]),
        (DNSMessage.typeA, [[192, 0, 2, 1], [192, 0, 2, 2]], ["192.0.2.1", "192.0.2.2"]),
        (DNSMessage.typeAAAA, [[0x20, 0x01, 0x0D, 0xB8] + [UInt8](repeating: 0, count: 11) + [1]], ["2001:db8::1"]),
        (DNSMessage.typeAAAA, [[198, 18, 0, 7]], []),
        (DNSMessage.typeHTTPS, [], []),
    ] as [(UInt16, [[UInt8]], [String])])
    func answerIsAcceptedByResolverSideParser(type: UInt16, answers: [[UInt8]], addresses: [String]) throws {
        let query = try Self.query("example.com", type: type)

        let response = try #require(query.withUnsafeBufferPointer {
            DNSPacket.generateResponse(query: $0, answerIPs: answers, qtype: type, ttl: 90)
        })

        #expect(try DNSMessage.parseAddresses(response, expectedID: 0x4242) == addresses)
        #expect(try DNSMessage.parseRecords(response, expectedID: 0x4242, type: type).map(\.ttl) == addresses.map { _ in 90 })
        #expect(response.withUnsafeBytes { DNSPacket.parseQuery($0.bindMemory(to: UInt8.self)) }?.domain == "example.com")
    }

    @Test
    func truncatedQueryNeverYieldsAnswer() throws {
        let query = try Self.query("example.com", type: DNSMessage.typeA)
        let questionEnd = 12 + 13 + 4

        for length in 0..<questionEnd {
            let truncated = Array(query.prefix(length))
            let response = truncated.withUnsafeBufferPointer {
                DNSPacket.generateResponse(query: $0, answerIPs: [[198, 18, 0, 7]], qtype: DNSMessage.typeA)
            }
            #expect(response == nil, "truncated to \(length) bytes")
        }
    }
}
