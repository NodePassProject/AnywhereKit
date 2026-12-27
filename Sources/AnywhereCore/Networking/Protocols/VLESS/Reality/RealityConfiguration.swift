//
//  RealityConfiguration.swift
//  Anywhere
//
//  Created by NodePassProject on 1/26/26.
//

import Foundation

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

package nonisolated enum TLSFingerprint: String, Codable, CaseIterable {
    case chrome155 = "chrome_155"
    case chrome133 = "chrome_133"

    case firefox148 = "firefox_148"

    case safari26 = "safari_26"

    package init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = TLSFingerprint(importValue: raw) ?? .default
    }

    package var displayName: String {
        switch self {
        case .chrome155:  return "Chrome 155"
        case .chrome133:  return "Chrome 133"
        case .firefox148: return "Firefox 148"
        case .safari26:   return "Safari 26.3"
        }
    }

    package static var `default`: TLSFingerprint { .chrome155 }

    package var sendsP256KeyShare: Bool { self == .firefox148 }

    package init(linkValue: String?) {
        guard let linkValue, !linkValue.isEmpty else {
            self = .default
            return
        }
        self = TLSFingerprint(importValue: linkValue) ?? .default
    }

    package init?(importValue: String) {
        if let exact = TLSFingerprint(rawValue: importValue) {
            self = exact
            return
        }
        switch importValue.lowercased() {
        case "chrome", "chrome_120", "chrome_106":  self = .chrome155
        case "firefox", "firefox_120":              self = .firefox148
        case "safari", "ios":                       self = .safari26
        case "edge", "edge_106":                    self = .chrome155
        case "plain":                               self = .default
        default:                                    return nil
        }
    }
}
