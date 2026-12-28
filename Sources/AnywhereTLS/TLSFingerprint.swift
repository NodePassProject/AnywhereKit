//
//  TLSFingerprint.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation

package nonisolated enum TLSFingerprint: String, Codable, CaseIterable {
    case chrome155 = "chrome_155"
    case chrome133 = "chrome_133"

    case firefox148 = "firefox_148"

    case safari26 = "safari_26"

    case plain = "plain"

    package static let allCases: [TLSFingerprint] = [.chrome155, .chrome133, .firefox148, .safari26]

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
        case .plain:      return "Plain"
        }
    }

    package static var `default`: TLSFingerprint { .chrome155 }

    package var sendsP256KeyShare: Bool { self == .firefox148 }

    package var sendsHybridKeyShare: Bool { self != .plain }

    package var offersCertificateCompression: Bool { self != .plain }

    package init(linkValue: String?) {
        guard let linkValue, !linkValue.isEmpty else {
            self = .default
            return
        }
        self = TLSFingerprint(importValue: linkValue) ?? .default
    }

    package init?(importValue: String) {
        if let exact = TLSFingerprint.allCases.first(where: { $0.rawValue == importValue }) {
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
