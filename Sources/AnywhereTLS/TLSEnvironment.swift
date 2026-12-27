//
//  TLSEnvironment.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation
import Security

// MARK: - TLSCertificateVerdict

package nonisolated enum TLSCertificateVerdict: Sendable {
    case trusted
    case rejected(reason: String)
}

// MARK: - TLSEnvironment

package nonisolated struct TLSEnvironment: Sendable {
    package var verifyCertificateChain: @Sendable (_ chain: [SecCertificate], _ serverName: String) async -> TLSCertificateVerdict
    package var allowsInsecure: @Sendable () -> Bool
    package var resolveECHConfigList: @Sendable (_ serverName: String) async -> Data?

    package init(
        verifyCertificateChain: @escaping @Sendable (_ chain: [SecCertificate], _ serverName: String) async -> TLSCertificateVerdict,
        allowsInsecure: @escaping @Sendable () -> Bool,
        resolveECHConfigList: @escaping @Sendable (_ serverName: String) async -> Data?
    ) {
        self.verifyCertificateChain = verifyCertificateChain
        self.allowsInsecure = allowsInsecure
        self.resolveECHConfigList = resolveECHConfigList
    }
}
