//
//  SubscriptionDNS.swift
//  Anywhere
//
//  Created by NodePassProject on 12/21/26.
//

import Foundation
import AnywhereCore

package nonisolated struct SubscriptionDNS: Codable, Equatable, Sendable {
    package var mode: DNSMode
    package var udpServer: String
    package var dohURL: String

    package init(
        mode: DNSMode = .system,
        udpServer: String = DNSUpstream.defaultUDPServer,
        dohURL: String = DNSUpstream.defaultDoHURL
    ) {
        self.mode = mode
        self.udpServer = udpServer
        self.dohURL = dohURL
    }

    package var upstream: DNSUpstream {
        DNSUpstream(mode: mode, udpServer: udpServer, dohURL: dohURL)
    }
}
