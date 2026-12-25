//
//  MITMCertificateTests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import CryptoKit
import Foundation
import Security
import Testing
import TestSupport
import AnywhereCore

@Suite(.tags(.important))
struct MITMCertificateTests {
    private let authorityKey: SecKey
    private let authority: Data

    init() throws {
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256]
        authorityKey = try #require(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
        authority = try X509Builder.buildCACertificate(
            privateKey: authorityKey,
            subjectCN: "Anywhere Test Root",
            organization: "Anywhere",
            serial: Data([0x01]),
            notBefore: .now.addingTimeInterval(-3_600),
            notAfter: .now.addingTimeInterval(365 * 86_400)
        )
    }

    private func evaluate(leafFor hostname: String, presentedAs name: String) throws -> Bool {
        let leaf = try X509Builder.buildLeafCertificate(
            leafPublicKey: P256.Signing.PrivateKey().publicKey,
            caPrivateKey: authorityKey,
            caCertificateDER: authority,
            hostname: hostname,
            serial: Data([0x02]),
            notBefore: .now.addingTimeInterval(-3_600),
            notAfter: .now.addingTimeInterval(7 * 86_400)
        )
        let chain = try [leaf, authority].map { try #require(SecCertificateCreateWithData(nil, $0 as CFData)) }
        var trust: SecTrust?
        try #require(SecTrustCreateWithCertificates(chain as CFArray, SecPolicyCreateSSL(true, name as CFString), &trust) == errSecSuccess)
        let evaluated = try #require(trust)
        try #require(SecTrustSetAnchorCertificates(evaluated, [chain[1]] as CFArray) == errSecSuccess)
        try #require(SecTrustSetAnchorCertificatesOnly(evaluated, true) == errSecSuccess)
        return SecTrustEvaluateWithError(evaluated, nil)
    }

    @Test(arguments: [
        ("example.com", "example.com"),
        ("192.0.2.10", "192.0.2.10"),
        ("[2001:db8::1]", "2001:db8::1"),
    ])
    func systemTrustsLeafForItsOwnHost(hostname: String, presentedAs name: String) throws {
        #expect(try evaluate(leafFor: hostname, presentedAs: name))
    }

    @Test
    func systemRejectsLeafForAnotherHost() throws {
        #expect(try !evaluate(leafFor: "example.com", presentedAs: "example.org"))
    }
}
