//
//  TLSRecordConnection+TLS13.swift
//  Anywhere
//
//  Created by NodePassProject on 6/19/26.
//

import Foundation
import CryptoKit
import CommonCrypto
import Synchronization
import AnywhereBase

nonisolated extension TLSRecordConnection {

    // MARK: - TLS 1.3 Record Crypto

    package func encryptTLS13Record(plaintext: Data, contentType: UInt8 = TLSContentType.applicationData) throws -> Data {
        var innerPlaintext = Data(capacity: plaintext.count + 1)
        innerPlaintext.append(plaintext)
        innerPlaintext.append(contentType)
        var record = Data(capacity: 5 + innerPlaintext.count + 16)
        try appendTLS13Record(innerPlaintext: innerPlaintext, to: &record)
        return record
    }

    package func appendTLS13Record(innerPlaintext: Data, to records: inout Data) throws {
        let egress = nextEgressState()

        let encryptedLen = innerPlaintext.count + 16

        var nonce = egress.iv
        xorSeqIntoNonce(&nonce, seqNum: egress.seqNum)

        let aad = Data([TLSContentType.applicationData, 0x03, 0x03, UInt8(encryptedLen >> 8), UInt8(encryptedLen & 0xFF)])

        records.append(aad)
        try appendSealedAEAD(plaintext: innerPlaintext, nonce: nonce, aad: aad, key: egress.symmetricKey, to: &records)
    }
    
    package func decryptTLS13Record(ciphertext: Data, header: Data, ingress: DirectionState, receive state: inout ReceiveState) throws -> Data {
        guard ciphertext.count >= 16 else {
            throw TLSError.record(.ciphertextTooShort)
        }

        var nonce = ingress.iv
        xorSeqIntoNonce(&nonce, seqNum: ingress.seqNum)

        let ct = ciphertext.prefix(ciphertext.count - 16)
        let tag = ciphertext.suffix(16)

        let decrypted = try openAEAD(ciphertext: ct, tag: tag, nonce: nonce, aad: header, key: ingress.symmetricKey)

        guard !decrypted.isEmpty else {
            throw TLSError.record(.emptyPlaintext)
        }

        var innerContentType: UInt8 = 0
        let contentLen: ssize_t = decrypted.withUnsafeBytes { pointer -> ssize_t in
            let decryptedBytes = pointer.bindMemory(to: UInt8.self)
            var i = decryptedBytes.count - 1
            while i >= 0 && decryptedBytes[i] == 0 { i -= 1 }
            guard i >= 0 else { return -1 }
            innerContentType = decryptedBytes[i]
            return ssize_t(i)
        }

        guard contentLen >= 0 else {
            throw TLSError.record(.missingContentType)
        }
        
        if innerContentType == TLSContentType.handshake {
            try handlePostHandshakeTLS13(decrypted.prefix(Int(contentLen)), receive: &state)
            return Data()
        }

        if innerContentType == TLSContentType.alert {
            let body = decrypted.prefix(Int(contentLen))
            let description = body.count >= 2 ? body[body.startIndex + 1] : 0
            if description == TLSAlert.closeNotify.rawValue {
                state.receivedCloseNotify = true
                return Data()
            }
            throw TLSError.peerAlert(TLSAlert(rawValue: description))
        }

        guard state.postHandshakeMessages.isEmpty else {
            throw TLSError.peerViolation(.unexpectedMessage, reason: "application data interleaved with a handshake message")
        }
        return decrypted.prefix(Int(contentLen))
    }

    // MARK: - TLS 1.3 Post-Handshake Messages
    
    private func handlePostHandshakeTLS13(_ fragment: Data, receive state: inout ReceiveState) throws(TLSError) {
        try state.postHandshakeMessages.append(fragment)
        while let message = try state.postHandshakeMessages.next() {
            switch message.type {
            case TLSHandshakeType.keyUpdate:
                let body = message.body
                guard body.count == 1 else {
                    throw .peerViolation(.decodeError, reason: "KeyUpdate malformed")
                }
                guard body[body.startIndex] <= 1 else {
                    throw .peerViolation(.illegalParameter, reason: "KeyUpdate carries request value \(body[body.startIndex])")
                }
                guard state.postHandshakeMessages.isEmpty else {
                    throw .peerViolation(.unexpectedMessage, reason: "handshake data follows KeyUpdate before the key change")
                }
                rekeyIngress()
                if body[body.startIndex] == 1 {
                    state.keyUpdateResponsePending = true
                }

            case TLSHandshakeType.newSessionTicket where direction == .client:
                break

            default:
                throw .peerViolation(.unexpectedMessage, reason: "unexpected handshake message type \(message.type) after the handshake")
            }
        }
    }

    private func rekeyIngress() {
        let keyDerivation = TLS13KeyDerivation(cipherSuite: cipherSuite)
        mutateIngressState { state in
            guard let current = state.appSecret else { return }
            let next = keyDerivation.nextApplicationGeneration(trafficSecret: current)
            state.appSecret = next.secret
            state.key = next.key
            state.iv = next.iv
            state.symmetricKey = SymmetricKey(data: next.key)
            state.seqNum = 0
        }
    }
    
    package func enqueueKeyUpdateResponseAndRekeyEgress() {
        enqueueChainedSend { [self] in
            let record: Data
            do {
                let keyUpdate = Data([TLSHandshakeType.keyUpdate, 0x00, 0x00, 0x01, 0x00])
                record = try encryptTLS13Record(plaintext: keyUpdate, contentType: TLSContentType.handshake)
            } catch {
                return
            }

            if let connection {
                try? await connection.send(record)
            }

            let kd = TLS13KeyDerivation(cipherSuite: cipherSuite)
            mutateEgressState { state in
                guard let current = state.appSecret else { return }
                let next = kd.nextApplicationGeneration(trafficSecret: current)
                state.appSecret = next.secret
                state.key = next.key
                state.iv = next.iv
                state.symmetricKey = SymmetricKey(data: next.key)
                state.seqNum = 0
            }
        }
    }
}
