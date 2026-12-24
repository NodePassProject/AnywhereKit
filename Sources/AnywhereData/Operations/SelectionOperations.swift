//
//  SelectionOperations.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct SelectionOperations {
    package let proxySelection: ProxySelection

    package func select(_ proxy: Proxy) {
        proxySelection.select(proxy)
    }

    package func selectChain(_ chain: Chain, proxies: [Proxy]) {
        proxySelection.selectChain(chain, proxies: proxies)
    }

    package func selectIfNone(_ proxy: Proxy) {
        proxySelection.selectIfNone(proxy)
    }
}
