//
//  TLSClientHelloRetry.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation

package nonisolated struct TLSClientHelloRetry {
    package struct KeyShare {
        package let group: UInt16
        package let keyExchange: Data

        package init(group: UInt16, keyExchange: Data) {
            self.group = group
            self.keyExchange = keyExchange
        }
    }

    private struct Entry {
        var type: UInt16
        var data: Data
    }

    private let prefix: Data
    private var entries: [Entry]

    package let supportedGroups: [UInt16]
    package let keyShareGroups: [UInt16]

    // MARK: Initialization

    package init?(clientHello: Data) {
        var reader = TLSByteReader(clientHello)
        guard reader.readUInt8() == TLSHandshakeType.clientHello,
              reader.readUInt24() != nil,
              reader.skip(2 + 32),
              reader.readUInt8LengthPrefixed() != nil,
              reader.readUInt16LengthPrefixed() != nil,
              reader.readUInt8LengthPrefixed() != nil else {
            return nil
        }
        let prefixLength = clientHello.count - reader.remaining
        guard let encoded = reader.readUInt16LengthPrefixed(), reader.isEmpty else {
            return nil
        }

        var entries: [Entry] = []
        var supportedGroups: [UInt16] = []
        var keyShareGroups: [UInt16] = []
        var extensions = TLSByteReader(encoded)
        while !extensions.isEmpty {
            guard let type = extensions.readUInt16(), let data = extensions.readUInt16LengthPrefixed() else {
                return nil
            }
            entries.append(Entry(type: type, data: data))
            var content = TLSByteReader(data)
            switch type {
            case TLSExtensionType.supportedGroups:
                guard let list = content.readUInt16LengthPrefixed(), content.isEmpty else { return nil }
                var groups = TLSByteReader(list)
                while let group = groups.readUInt16() {
                    supportedGroups.append(group)
                }
            case TLSExtensionType.keyShare:
                guard let list = content.readUInt16LengthPrefixed(), content.isEmpty else { return nil }
                var shares = TLSByteReader(list)
                while !shares.isEmpty {
                    guard let group = shares.readUInt16(), shares.readUInt16LengthPrefixed() != nil else { return nil }
                    keyShareGroups.append(group)
                }
            default:
                break
            }
        }

        self.prefix = clientHello.subdata(in: (clientHello.startIndex + TLSHandshakeMessage.headerLength)..<(clientHello.startIndex + prefixLength))
        self.entries = entries
        self.supportedGroups = supportedGroups
        self.keyShareGroups = keyShareGroups
    }

    package var offersPreSharedKey: Bool {
        entries.contains { $0.type == TLSExtensionType.preSharedKey }
    }

    // MARK: - Rewriting

    package func clientHello(replacingKeyShareWith keyShare: KeyShare?, cookie: Data?) -> Data? {
        var entries = entries
        guard let keyShareIndex = entries.firstIndex(where: { $0.type == TLSExtensionType.keyShare }) else {
            return nil
        }
        if let keyShare {
            var share = Data()
            Self.append(keyShare.group, to: &share)
            Self.append(UInt16(keyShare.keyExchange.count), to: &share)
            share.append(keyShare.keyExchange)
            var data = Data()
            Self.append(UInt16(share.count), to: &data)
            data.append(share)
            entries[keyShareIndex].data = data
        }
        if let cookie {
            var data = Data()
            Self.append(UInt16(cookie.count), to: &data)
            data.append(cookie)
            entries.removeAll { $0.type == TLSExtensionType.cookie }
            let position = entries.firstIndex(where: { $0.type == TLSExtensionType.keyShare }).map { $0 + 1 } ?? entries.count
            entries.insert(Entry(type: TLSExtensionType.cookie, data: data), at: position)
        }

        var extensions = Data()
        for entry in entries {
            guard entry.data.count <= Int(UInt16.max) else { return nil }
            Self.append(entry.type, to: &extensions)
            Self.append(UInt16(entry.data.count), to: &extensions)
            extensions.append(entry.data)
        }
        guard extensions.count <= Int(UInt16.max) else { return nil }

        var body = prefix
        Self.append(UInt16(extensions.count), to: &body)
        body.append(extensions)

        var message = Data(capacity: TLSHandshakeMessage.headerLength + body.count)
        message.append(TLSHandshakeType.clientHello)
        message.append(UInt8((body.count >> 16) & 0xFF))
        message.append(UInt8((body.count >> 8) & 0xFF))
        message.append(UInt8(body.count & 0xFF))
        message.append(body)
        return message
    }

    private static func append(_ value: UInt16, to data: inout Data) {
        data.append(UInt8(value >> 8))
        data.append(UInt8(value & 0xFF))
    }
}
