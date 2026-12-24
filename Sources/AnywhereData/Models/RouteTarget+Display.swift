//
//  RouteTarget+Display.swift
//  Anywhere
//
//  Created by NodePassProject on 6/7/26.
//

import Foundation
import AnywhereCore

extension RouteTarget {
    package func displayName(proxyStore: ProxyStore, chainStore: ChainStore, selection: ProxySelection? = nil) -> String {
        switch self {
        case .default:
            return String(localized: "Default", bundle: .module)
        case .defaultProxy:
            return selection?.selectedProxy?.name ?? String(localized: "Proxy", bundle: .module)
        case .direct:
            return String(localized: "DIRECT", bundle: .module)
        case .reject:
            return String(localized: "REJECT", bundle: .module)
        case .proxy(let id):
            if let proxy = proxyStore.proxies.first(where: { $0.id == id }) {
                return proxy.name
            }
            if let chain = chainStore.chains.first(where: { $0.id == id }) {
                return chain.name
            }
            return String(localized: "Proxy", bundle: .module)
        }
    }
}
