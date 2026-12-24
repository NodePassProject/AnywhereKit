//
//  ListItems.swift
//  Anywhere
//
//  Created by NodePassProject on 6/5/26.
//

import Foundation
import Observation
import AnywhereCore

@MainActor
@Observable
package final class ProxyListItem: Identifiable {
    package nonisolated let id: UUID
    package nonisolated let subscriptionId: UUID?
    package var name: String
    package var protocolName: String
    package var networkTag: String?
    package var transportLayerTag: String?
    package var securityLayerTag: String?
    package var isVision: Bool
    package var isMorph: Bool
    package var isSelected: Bool
    package var latency: LatencyResult?

    package func tags(morphLabel: String) -> [String] {
        var result = [protocolName]
        if let transportLayerTag { result.append(transportLayerTag) }
        if let securityLayerTag { result.append(securityLayerTag) }
        if isVision { result.append("Vision") }
        if isMorph { result.append(morphLabel) }
        return result
    }

    package init(_ proxy: Proxy, isSelected: Bool, latency: LatencyResult?) {
        id = proxy.id
        subscriptionId = proxy.subscriptionId
        name = proxy.name
        protocolName = proxy.outboundProtocol.name
        networkTag = proxy.displayNetworkTag
        transportLayerTag = proxy.displayTransportLayerTag
        securityLayerTag = proxy.displaySecurityLayerTag
        isVision = proxy.hasVisionFlow
        isMorph = proxy.nowhereMorph
        self.isSelected = isSelected
        self.latency = latency
    }
    
    package func update(_ proxy: Proxy, isSelected: Bool, latency: LatencyResult?) {
        if name != proxy.name { name = proxy.name }
        if protocolName != proxy.outboundProtocol.name { protocolName = proxy.outboundProtocol.name }
        if networkTag != proxy.displayNetworkTag { networkTag = proxy.displayNetworkTag }
        if transportLayerTag != proxy.displayTransportLayerTag { transportLayerTag = proxy.displayTransportLayerTag }
        if securityLayerTag != proxy.displaySecurityLayerTag { securityLayerTag = proxy.displaySecurityLayerTag }
        if isVision != proxy.hasVisionFlow { isVision = proxy.hasVisionFlow }
        if isMorph != proxy.nowhereMorph { isMorph = proxy.nowhereMorph }
        if self.isSelected != isSelected { self.isSelected = isSelected }
        if self.latency != latency { self.latency = latency }
    }
}

@MainActor
@Observable
package final class ChainListItem: Identifiable {
    package nonisolated let id: UUID
    package var name: String
    package var proxyNames: [String]
    package var isValid: Bool
    package var entryAddress: String?
    package var exitAddress: String?
    package var isSelected: Bool
    package var latency: LatencyResult?

    package var infoText: String {
        var text = String(localized: "\(proxyNames.count) proxie(s)", bundle: .module)
        if let entryAddress, let exitAddress {
            text += " · \(entryAddress) → \(exitAddress)"
        }
        return text
    }

    package init(_ chain: Chain, proxies: [Proxy], isSelected: Bool, latency: LatencyResult?) {
        let displayInfo = chain.listDisplayInfo(proxies: proxies)
        id = chain.id
        name = chain.name
        proxyNames = displayInfo.names
        isValid = displayInfo.isValid
        entryAddress = displayInfo.entry
        exitAddress = displayInfo.exit
        self.isSelected = isSelected
        self.latency = latency
    }
    
    package func update(_ chain: Chain, proxies: [Proxy], isSelected: Bool, latency: LatencyResult?) {
        let d = chain.listDisplayInfo(proxies: proxies)
        if name != chain.name { name = chain.name }
        if proxyNames != d.names { proxyNames = d.names }
        if isValid != d.isValid { isValid = d.isValid }
        if entryAddress != d.entry { entryAddress = d.entry }
        if exitAddress != d.exit { exitAddress = d.exit }
        if self.isSelected != isSelected { self.isSelected = isSelected }
        if self.latency != latency { self.latency = latency }
    }
}
