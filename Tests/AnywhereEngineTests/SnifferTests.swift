//
//  SnifferTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Testing
import TestSupport
import AnywhereEngine

@Suite(.tags(.important))
struct SnifferTests {
    private static func clientHello(serverName: String?) -> [UInt8] {
        var extensions: [UInt8] = [0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 0x68, 0x32]
        if let serverName {
            let name = Array(serverName.utf8)
            extensions += [0x00, 0x00] + uint16(name.count + 5) + uint16(name.count + 3) + [0x00] + uint16(name.count) + name
        }
        var body: [UInt8] = [0x03, 0x03] + [UInt8](repeating: 0xAB, count: 32)
        body += [0x00]
        body += [0x00, 0x02, 0x13, 0x01]
        body += [0x01, 0x00]
        body += uint16(extensions.count) + extensions
        return [0x01, 0x00] + uint16(body.count) + body
    }

    private static func records(_ handshake: [UInt8], fragmentSize: Int) -> Data {
        var bytes: [UInt8] = []
        for start in stride(from: 0, to: handshake.count, by: fragmentSize) {
            let fragment = handshake[start..<min(start + fragmentSize, handshake.count)]
            bytes += [0x16, 0x03, 0x01] + uint16(fragment.count) + fragment
        }
        return Data(bytes)
    }

    private static func uint16(_ value: Int) -> [UInt8] {
        [UInt8(value >> 8), UInt8(value & 0xFF)]
    }

    // MARK: - TLS

    @Test(arguments: [16_384, 40])
    func findsServerNameHoweverClientHelloArrives(fragmentSize: Int) {
        let stream = Self.records(Self.clientHello(serverName: "Login.Example.com"), fragmentSize: fragmentSize)

        var whole = TLSClientHelloSniffer()
        #expect(whole.feed(stream) == .found(serverName: "login.example.com"))

        var trickled = TLSClientHelloSniffer()
        let states = stream.map { trickled.feed(Data([$0])) }
        #expect(states.dropLast().allSatisfy { $0 == .needMore })
        #expect(states.last == .found(serverName: "login.example.com"))
    }

    @Test
    func givesUpOnStreamsWithoutServerName() {
        var plaintext = TLSClientHelloSniffer()
        #expect(plaintext.feed(Data("GET / HTTP/1.1\r\n".utf8)) == .notTLS)

        var anonymous = TLSClientHelloSniffer()
        #expect(anonymous.feed(Self.records(Self.clientHello(serverName: nil), fragmentSize: 16_384)) == .unavailable)

        var oversized = TLSClientHelloSniffer(bufferLimit: 64)
        #expect(oversized.feed(Self.records(Self.clientHello(serverName: "example.com"), fragmentSize: 16_384).prefix(65)) == .unavailable)
    }

    // MARK: - HTTP

    @Test(arguments: [
        ("GET /index.html HTTP/1.1\r\nUser-Agent: test\r\nHOST: Example.com:8080\r\n\r\n", "example.com"),
        ("GET http://Proxy.Example.com/path HTTP/1.1\r\n", "proxy.example.com"),
        ("POST /upload HTTP/1.0\r\nHost: [2001:db8::1]:8443\r\n\r\n", "2001:db8::1"),
    ])
    func findsRequestAuthority(request: String, authority: String) {
        var sniffer = HTTPRequestSniffer()

        let states = request.utf8.map { sniffer.feed(Data([$0])) }

        #expect(states.last == .found(authority: authority))
        #expect(states.dropLast().allSatisfy { $0 == .needMore || $0 == .found(authority: authority) })
    }

    @Test(arguments: [
        "\u{16}\u{03}\u{01}\u{00}\u{05}hello",
        "SSH-2.0-OpenSSH_9.6\r\n",
        "CONNECT example.com:443 HTTP/1.1\r\n\r\n",
    ])
    func leavesNonHTTPStreamsAlone(_ bytes: String) {
        var sniffer = HTTPRequestSniffer()

        #expect(sniffer.feed(Data(bytes.utf8)) == .notHTTP)
    }
}
