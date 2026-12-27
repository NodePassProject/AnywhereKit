//
//  RealityConfiguration.swift
//  Anywhere
//
//  Created by NodePassProject on 1/26/26.
//

import Foundation
import AnywhereTLS

package nonisolated struct RealityConfiguration {
    package let serverName: String          // SNI of the website to impersonate
    package let publicKey: Data             // X25519, 32 bytes
    package let shortId: Data               // 0-8 bytes
    package let fingerprint: TLSFingerprint

    package init(serverName: String, publicKey: Data, shortId: Data, fingerprint: TLSFingerprint = .default) {
        self.serverName = serverName
        self.publicKey = publicKey
        self.shortId = shortId
        self.fingerprint = fingerprint
    }

    package static func parse(from params: [String: String]) throws -> RealityConfiguration? {
        guard params["security"] == "reality" else { return nil }

        guard let sni = params["sni"], !sni.isEmpty else {
            throw AnywhereError.proxy(.vless, .invalidConfiguration(detail: "missing sni parameter"))
        }

        guard let pbkString = params["pbk"], !pbkString.isEmpty else {
            throw AnywhereError.proxy(.vless, .invalidConfiguration(detail: "missing pbk (public key) parameter"))
        }

        guard let publicKey = Data(base64URLEncoded: pbkString), publicKey.count == 32 else {
            throw AnywhereError.reality(.invalidPublicKey)
        }

        let sidString = params["sid"] ?? ""
        let shortId = Data(hexString: sidString) ?? Data()

        let fingerprint = TLSFingerprint(linkValue: params["fp"])

        return RealityConfiguration(
            serverName: sni,
            publicKey: publicKey,
            shortId: shortId,
            fingerprint: fingerprint
        )
    }
}

extension RealityConfiguration: Codable {
    package enum CodingKeys: String, CodingKey {
        case serverName, publicKey, shortId, fingerprint
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        serverName = try container.decode(String.self, forKey: .serverName)
        fingerprint = try container.decode(TLSFingerprint.self, forKey: .fingerprint)

        let publicKeyString = try container.decode(String.self, forKey: .publicKey)
        guard let pk = Data(base64URLEncoded: publicKeyString) else {
            throw DecodingError.dataCorruptedError(forKey: .publicKey, in: container, debugDescription: "Invalid base64url public key")
        }
        publicKey = pk

        let shortIdString = try container.decode(String.self, forKey: .shortId)
        shortId = Data(hexString: shortIdString) ?? Data()
    }

    package func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(serverName, forKey: .serverName)
        try container.encode(publicKey.base64URLEncodedString(), forKey: .publicKey)
        try container.encode(shortId.hexEncodedString(), forKey: .shortId)
        try container.encode(fingerprint, forKey: .fingerprint)
    }
}

nonisolated extension RealityConfiguration: Equatable, Hashable {
    package static func == (lhs: RealityConfiguration, rhs: RealityConfiguration) -> Bool {
        lhs.serverName == rhs.serverName &&
        lhs.publicKey == rhs.publicKey &&
        lhs.shortId == rhs.shortId &&
        lhs.fingerprint == rhs.fingerprint
    }

    package func hash(into hasher: inout Hasher) {
        hasher.combine(serverName)
        hasher.combine(publicKey)
        hasher.combine(shortId)
        hasher.combine(fingerprint)
    }
}
