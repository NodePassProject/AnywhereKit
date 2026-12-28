//
//  NowhereConfiguration.swift
//  Anywhere
//
//  Created by NodePassProject on 5/30/26.
//

import Foundation
import Synchronization
import AnywhereTLS

package nonisolated enum NowhereNetwork: String, Codable, CaseIterable, Sendable {
    case tcp
    case udp
}

package nonisolated enum NowhereMorphGrade: String, Codable, CaseIterable, Sendable {
    case full
    case core

    package static let `default`: Self = .core

    package var displayName: String {
        switch self {
        case .full: String(localized: "Full", bundle: .module)
        case .core: String(localized: "Core", bundle: .module)
        }
    }
}

package nonisolated enum NowhereMorphCipher: String, Codable, CaseIterable, Sendable {
    case chacha
    case aes

    package static let `default`: Self = .aes

    package var displayName: String {
        switch self {
        case .chacha: "ChaCha20-IETF"
        case .aes: "AES-128-CTR"
        }
    }
}

package nonisolated enum NowhereMorphPrelude: String, Codable, CaseIterable, Sendable {
    case fade
    case full8
    case low7

    package var displayName: String {
        switch self {
        case .fade: String(localized: "Fading Random", bundle: .module)
        case .full8: String(localized: "8-bit Random", bundle: .module)
        case .low7: String(localized: "7-bit Random", bundle: .module)
        }
    }
}

package nonisolated struct NowhereConfiguration: Codable, Hashable, Sendable {
    package let key: String
    package let network: NowhereNetwork
    package let cipher: NowhereMorphCipher
    package let grade: NowhereMorphGrade
    package let morph: Bool
    package let morphPrelude: NowhereMorphPrelude

    package init(
        key: String,
        network: NowhereNetwork = .tcp,
        morph: Bool = true,
        morphPrelude: NowhereMorphPrelude = .fade,
        cipher: NowhereMorphCipher = .default,
        grade: NowhereMorphGrade = .default
    ) {
        self.key = key
        self.network = network
        self.cipher = cipher
        self.grade = grade
        self.morph = morph
        self.morphPrelude = morphPrelude
    }

    private enum CodingKeys: String, CodingKey {
        case key, network, morph, morphPrelude, cipher, grade
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            key: try container.decode(String.self, forKey: .key),
            network: try container.decodeIfPresent(NowhereNetwork.self, forKey: .network) ?? .tcp,
            morph: try container.decodeIfPresent(Bool.self, forKey: .morph) ?? true,
            morphPrelude: try container.decodeIfPresent(NowhereMorphPrelude.self, forKey: .morphPrelude) ?? .fade,
            cipher: container.contains(.cipher) ? try container.decode(NowhereMorphCipher.self, forKey: .cipher) : .chacha,
            grade: container.contains(.grade) ? try container.decode(NowhereMorphGrade.self, forKey: .grade) : .full
        )
    }

    package static func tlsConfiguration(for host: String) -> TLSConfiguration {
        TLSConfiguration(
            serverName: host,
            alpn: [NowhereProtocol.applicationProtocol],
            minVersion: .tls13,
            maxVersion: .tls13,
            fingerprint: .default
        )
    }
}

package nonisolated struct NowhereRuntimeConfiguration: Hashable, Sendable {
    private struct DerivedKeys: Sendable {
        let auth: NowhereProtocol.AuthKey
        let standbyLifetime: Duration
        let morph: NowhereMorph.Keys
    }

    private static let keyCacheLimit = 32
    private static let keyCache = Mutex<[String: DerivedKeys]>([:])

    private static func derivedKeys(for sharedKey: String) -> DerivedKeys {
        keyCache.withLock { cache in
            if let keys = cache[sharedKey] { return keys }
            let keys = DerivedKeys(
                auth: NowhereProtocol.deriveAuthKey(sharedKey: sharedKey),
                standbyLifetime: NowhereProtocol.standbyLifetime(for: sharedKey),
                morph: NowhereMorph.deriveKeys(sharedKey: sharedKey)
            )
            if cache.count >= keyCacheLimit { cache.removeAll(keepingCapacity: true) }
            cache[sharedKey] = keys
            return keys
        }
    }

    package let proxyHost: String
    package let connectHost: String
    package let proxyPort: UInt16
    package let resolution: DialResolution
    package let key: String
    package let network: NowhereNetwork
    package let cipher: NowhereMorphCipher
    package let grade: NowhereMorphGrade
    package let morph: Bool
    package let morphPrelude: NowhereMorphPrelude
    package let authKey: NowhereProtocol.AuthKey
    package let standbyLifetime: Duration
    package let morphKeys: NowhereMorph.Keys?

    package init(
        proxyHost: String,
        connectHost: String,
        proxyPort: UInt16,
        resolution: DialResolution,
        configuration: NowhereConfiguration
    ) throws {
        guard proxyPort != 0 else {
            throw AnywhereError.proxy(.nowhere, .invalidConfiguration(detail: "port must not be 0"))
        }
        self.proxyHost = proxyHost
        self.connectHost = connectHost
        self.proxyPort = proxyPort
        self.resolution = resolution
        key = configuration.key
        network = configuration.network
        cipher = configuration.cipher
        grade = configuration.grade
        morph = configuration.morph
        morphPrelude = configuration.morphPrelude
        let keys = Self.derivedKeys(for: configuration.key)
        authKey = keys.auth
        standbyLifetime = keys.standbyLifetime
        morphKeys = configuration.morph ? keys.morph : nil
    }

    package var tlsConfiguration: TLSConfiguration {
        NowhereConfiguration.tlsConfiguration(for: proxyHost)
    }
}
