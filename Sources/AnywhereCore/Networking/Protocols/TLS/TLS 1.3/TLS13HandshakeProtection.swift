//
//  TLS13HandshakeProtection.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation
import CryptoKit

package nonisolated struct TLS13HandshakeProtection {
    private let cipherSuite: UInt16
    private let sealKey: SymmetricKey
    private let sealIV: Data
    private let openKey: SymmetricKey
    private let openIV: Data
    private var sealSequence: UInt64 = 0
    private var openSequence: UInt64 = 0

    package init(cipherSuite: UInt16, sealSecret: Data, openSecret: Data) {
        let keyDerivation = TLS13KeyDerivation(cipherSuite: cipherSuite)
        let seal = keyDerivation.trafficKeys(secret: sealSecret)
        let open = keyDerivation.trafficKeys(secret: openSecret)
        self.cipherSuite = cipherSuite
        self.sealKey = SymmetricKey(data: seal.key)
        self.sealIV = seal.iv
        self.openKey = SymmetricKey(data: open.key)
        self.openIV = open.iv
    }

    package mutating func open(_ record: TLSRecord) throws(TLSError) -> Data {
        let content: Data
        do {
            content = try TLSRecordCrypto.decryptHandshakeRecord(
                ciphertext: record.payload,
                key: openKey,
                iv: openIV,
                seqNum: openSequence,
                recordHeader: record.header,
                cipherSuite: cipherSuite
            )
        } catch let error as TLSError {
            throw error
        } catch {
            throw .peerViolation(.badRecordMac, reason: "record decryption failed")
        }
        openSequence += 1
        return content
    }

    package mutating func seal(_ content: Data, contentType: UInt8 = TLSContentType.handshake) throws(TLSError) -> Data {
        let record: Data
        do {
            record = try TLSRecordCrypto.encryptHandshakeRecord(
                plaintext: content,
                key: sealKey,
                iv: sealIV,
                sequenceNumber: sealSequence,
                cipherSuite: cipherSuite,
                contentType: contentType
            )
        } catch {
            throw .record(.encryptionFailed)
        }
        sealSequence += 1
        return record
    }
}
