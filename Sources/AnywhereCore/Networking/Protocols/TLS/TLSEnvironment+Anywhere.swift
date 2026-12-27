//
//  TLSEnvironment+Anywhere.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation
import AnywhereTLS

nonisolated extension TLSEnvironment {
    package static let anywhere = TLSEnvironment(
        verifyCertificateChain: { chain, serverName in
            switch await CertificatePolicy.verify(chain: chain, serverName: serverName) {
            case .trusted: .trusted
            case .rejected(let reason): .rejected(reason: reason)
            }
        },
        allowsInsecure: { CertificatePolicy.allowInsecure },
        resolveECHConfigList: { serverName in
            await ECHResolver.shared.resolveConfigList(for: serverName)
        }
    )
}

extension TLSClient {
    package init(configuration: TLSConfiguration, customization: TLSClientCustomization? = nil) {
        self.init(configuration: configuration, customization: customization, environment: .anywhere)
    }
}
