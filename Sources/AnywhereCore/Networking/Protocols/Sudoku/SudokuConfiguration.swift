//
//  SudokuConfiguration.swift
//  Anywhere
//
//  Created by saba-futai on 12/15/26.
//

import Foundation

package nonisolated enum SudokuASCIIMode: String, CaseIterable, Codable, Hashable {
    case preferASCII = "prefer_ascii"
    case preferEntropy = "prefer_entropy"

    package init?(normalized value: String) {
        switch value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "", "ascii", "prefer_ascii":
            self = .preferASCII
        case "entropy", "prefer_entropy":
            self = .preferEntropy
        default:
            return nil
        }
    }

    package var displayName: String {
        switch self {
        case .preferASCII:
            "Prefer ASCII"
        case .preferEntropy:
            "Prefer Entropy"
        }
    }

    var layout: SudokuLayout {
        switch self {
        case .preferASCII:
            .ascii
        case .preferEntropy:
            .entropy
        }
    }
}

package nonisolated struct SudokuHTTPMaskConfiguration: Codable, Hashable {
    package var disable: Bool
    package var tls: Bool
    package var host: String

    package init(disable: Bool = true, tls: Bool = false, host: String = "") {
        self.disable = disable
        self.tls = tls
        self.host = host.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    package init(url: String) {
        let separator = url.range(of: "://")
        self.init(
            disable: false,
            tls: url.lowercased().hasPrefix("https://"),
            host: separator.map { String(url[$0.upperBound...]) } ?? url
        )
    }

    private enum CodingKeys: String, CodingKey {
        case disable
        case tls
        case host
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            disable: try container.decodeIfPresent(Bool.self, forKey: .disable) ?? true,
            tls: try container.decodeIfPresent(Bool.self, forKey: .tls) ?? false,
            host: try container.decodeIfPresent(String.self, forKey: .host) ?? ""
        )
    }
}

package nonisolated struct SudokuConfiguration: Codable, Hashable {
    package var key: String
    package var asciiMode: SudokuASCIIMode
    package var paddingRate: Double
    package var httpMask: SudokuHTTPMaskConfiguration

    package init(
        key: String,
        asciiMode: SudokuASCIIMode = .preferASCII,
        paddingRate: Double = 0,
        httpMask: SudokuHTTPMaskConfiguration = .init()
    ) {
        self.key = key.trimmingCharacters(in: .whitespacesAndNewlines)
        self.asciiMode = asciiMode
        self.paddingRate = paddingRate.isFinite ? max(0, min(1, paddingRate)) : 0
        self.httpMask = httpMask
    }

    private enum CodingKeys: String, CodingKey {
        case key
        case asciiMode
        case paddingRate
        case httpMask
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            key: try container.decode(String.self, forKey: .key),
            asciiMode: try container.decodeIfPresent(SudokuASCIIMode.self, forKey: .asciiMode) ?? .preferASCII,
            paddingRate: try container.decodeIfPresent(Double.self, forKey: .paddingRate) ?? 0,
            httpMask: try container.decodeIfPresent(SudokuHTTPMaskConfiguration.self, forKey: .httpMask) ?? .init()
        )
    }

    package func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(key, forKey: .key)
        try container.encode(asciiMode, forKey: .asciiMode)
        try container.encode(paddingRate, forKey: .paddingRate)
        try container.encode(httpMask, forKey: .httpMask)
    }

    package var serverKey: Substring { key.prefix { $0 != ":" } }
}
