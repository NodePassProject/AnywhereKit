//
//  TLSRecordCrypto.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation
import CryptoKit

package nonisolated struct TLSRecordCrypto {

    package static func encryptHandshakeRecord(plaintext: Data, key: SymmetricKey, iv: Data, sequenceNumber: UInt64, cipherSuite: UInt16 = TLSCipherSuite.TLS_AES_128_GCM_SHA256, contentType: UInt8 = TLSContentType.handshake) throws -> Data {
        let nonce = buildNonce(iv: iv, seqNum: sequenceNumber)

        var innerPlaintext = plaintext
        innerPlaintext.append(contentType)

        let length = UInt16(innerPlaintext.count + 16)
        let aad = Data([TLSContentType.applicationData, 0x03, 0x03, UInt8(length >> 8), UInt8(length & 0xFF)])

        let (ct, tag) = try sealAEAD(plaintext: innerPlaintext, key: key, nonce: nonce, aad: aad, cipherSuite: cipherSuite)

        var record = aad
        record.append(ct)
        record.append(tag)
        return record
    }

    package static func decryptHandshakeRecord(ciphertext: Data, key: SymmetricKey, iv: Data, seqNum: UInt64, recordHeader: Data, cipherSuite: UInt16 = TLSCipherSuite.TLS_AES_128_GCM_SHA256) throws -> Data {
        let nonce = buildNonce(iv: iv, seqNum: seqNum)

        guard ciphertext.count >= 16 else {
            throw TLSError.record(.ciphertextTooShort)
        }

        let ct = ciphertext.prefix(ciphertext.count - 16)
        let tag = ciphertext.suffix(16)

        let decrypted = try openAEAD(ciphertext: Data(ct), tag: Data(tag), key: key, nonce: nonce, aad: recordHeader, cipherSuite: cipherSuite)

        guard !decrypted.isEmpty else {
            throw TLSError.record(.emptyPlaintext)
        }

        var contentEnd = decrypted.count - 1
        while contentEnd >= 0 && decrypted[contentEnd] == 0 {
            contentEnd -= 1
        }

        guard contentEnd >= 0 else {
            throw TLSError.record(.missingContentType)
        }

        let contentType = decrypted[contentEnd]
        let content = Data(decrypted.prefix(contentEnd))
        switch contentType {
        case TLSContentType.handshake:
            return content
        case TLSContentType.alert:
            throw TLSError.receivedAlert(content)
        default:
            throw TLSError.peerViolation(.unexpectedMessage, reason: "unexpected content type \(contentType) during the handshake")
        }
    }

    package static func encryptAESGCM(plaintext: Data, key: SymmetricKey, nonce: Data, aad: Data) throws -> Data {
        let typedNonce = try AES.GCM.Nonce(data: nonce)
        let sealedBox = try AES.GCM.seal(plaintext, using: key, nonce: typedNonce, authenticating: aad)

        var result = Data(sealedBox.ciphertext)
        result.append(contentsOf: sealedBox.tag)
        return result
    }

    // MARK: - AEAD Dispatch

    private static func sealAEAD(plaintext: Data, key: SymmetricKey, nonce: Data, aad: Data, cipherSuite: UInt16) throws -> (ciphertext: Data, tag: Data) {
        if cipherSuite == TLSCipherSuite.TLS_CHACHA20_POLY1305_SHA256 {
            let nonceObj = try ChaChaPoly.Nonce(data: nonce)
            let sealedBox = try ChaChaPoly.seal(plaintext, using: key, nonce: nonceObj, authenticating: aad)
            return (Data(sealedBox.ciphertext), Data(sealedBox.tag))
        } else {
            let nonceObj = try AES.GCM.Nonce(data: nonce)
            let sealedBox = try AES.GCM.seal(plaintext, using: key, nonce: nonceObj, authenticating: aad)
            return (Data(sealedBox.ciphertext), Data(sealedBox.tag))
        }
    }

    private static func openAEAD(ciphertext: Data, tag: Data, key: SymmetricKey, nonce: Data, aad: Data, cipherSuite: UInt16) throws -> Data {
        do {
            if cipherSuite == TLSCipherSuite.TLS_CHACHA20_POLY1305_SHA256 {
                let nonceObj = try ChaChaPoly.Nonce(data: nonce)
                let sealedBox = try ChaChaPoly.SealedBox(nonce: nonceObj, ciphertext: ciphertext, tag: tag)
                return Data(try ChaChaPoly.open(sealedBox, using: key, authenticating: aad))
            } else {
                let nonceObj = try AES.GCM.Nonce(data: nonce)
                let sealedBox = try AES.GCM.SealedBox(nonce: nonceObj, ciphertext: ciphertext, tag: tag)
                return Data(try AES.GCM.open(sealedBox, using: key, authenticating: aad))
            }
        } catch CryptoKitError.authenticationFailure {
            throw TLSError.record(.authenticationFailed)
        }
    }

    // MARK: - Private

    private static func buildNonce(iv: Data, seqNum: UInt64) -> Data {
        var nonce = iv
        for i in 0..<8 {
            nonce[nonce.count - 8 + i] ^= UInt8((seqNum >> (56 - i * 8)) & 0xFF)
        }
        return nonce
    }
}
