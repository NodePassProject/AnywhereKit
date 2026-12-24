//
//  ProxySelection.swift
//  Anywhere
//
//  Created by NodePassProject on 8/3/26.
//

import Foundation
import Observation
import AnywhereCore

@MainActor
@Observable
package final class ProxySelection {
    package private(set) var selectedProxy: Proxy?
    package private(set) var selectedChainId: UUID?

    // MARK: - Mutations

    package func select(_ proxy: Proxy) {
        selectedChainId = nil
        AWCore.setSelectedChainId(nil)
        AWCore.setSelectedProxyId(proxy.id)
        selectedProxy = proxy
    }

    @discardableResult
    package func selectChain(_ chain: Chain, proxies: [Proxy]) -> Bool {
        guard let resolved = chain.resolveComposite(from: proxies) else { return false }
        selectedChainId = chain.id
        AWCore.setSelectedChainId(chain.id)
        AWCore.setSelectedProxyId(nil)
        selectedProxy = resolved
        return true
    }

    @discardableResult
    package func selectIfNone(_ proxy: Proxy) -> Bool {
        guard selectedProxy == nil else { return false }
        select(proxy)
        return true
    }

    // MARK: - Revalidation
    
    package func revalidate(proxies: [Proxy], chains: [Chain]) {
        if selectedProxy == nil, selectedChainId == nil {
            restoreSelection(proxies: proxies, chains: chains)
            return
        }
        if let chainId = selectedChainId {
            if let chain = chains.first(where: { $0.id == chainId }),
               let resolved = chain.resolveComposite(from: proxies) {
                if resolved != selectedProxy {
                    selectedProxy = resolved
                }
            } else {
                selectedChainId = nil
                AWCore.setSelectedChainId(nil)
                fallBack(to: proxies.first)
            }
        } else if let selected = selectedProxy {
            if let refreshed = proxies.first(where: { $0.id == selected.id }) {
                if refreshed != selected {
                    selectedProxy = refreshed
                }
            } else {
                fallBack(to: proxies.first)
            }
        }
    }

    private func restoreSelection(proxies: [Proxy], chains: [Chain]) {
        if let savedChainId = AWCore.getSelectedChainId(),
           let chain = chains.first(where: { $0.id == savedChainId }),
           let resolved = chain.resolveComposite(from: proxies) {
            selectedChainId = savedChainId
            selectedProxy = resolved
        } else if let savedProxyId = AWCore.getSelectedProxyId(),
                  let proxy = proxies.first(where: { $0.id == savedProxyId }) {
            selectedProxy = proxy
        } else {
            fallBack(to: proxies.first)
        }
    }

    private func fallBack(to proxy: Proxy?) {
        AWCore.setSelectedChainId(nil)
        AWCore.setSelectedProxyId(proxy?.id)
        selectedProxy = proxy
    }
}
