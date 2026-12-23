//
//  ProxyDNS.swift
//  Anywhere
//
//  Created by NodePassProject on 12/22/26.
//

import Foundation

package nonisolated struct ProxyDNS: Codable, Hashable, Sendable {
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
