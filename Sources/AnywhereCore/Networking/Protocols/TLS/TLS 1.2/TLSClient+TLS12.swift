//
//  TLSClient+TLS12.swift
//  Anywhere
//
//  Created by NodePassProject on 6/19/26.
//

import Foundation
import CryptoKit
import Security
import AnywhereBase

extension TLSClient {

    // MARK: - TLS 1.2 Handshake

    package func handleTLS12Handshake(
        serverHello: Data,
        clientHello: Data
    ) async throws -> TLSRecordConnection {
        var transcript = Data()
        transcript.append(clientHello)
        transcript.append(serverHello)

        let usesKeyExchange = TLSCipherSuite.isECDHE(tls12CipherSuite)
        var messages = TLS12HandshakeMessages()
        var stage = TLS12ServerFlightStage.awaitingCertificate
        serverFlight: while true {
            let message = try await nextPlaintextHandshakeMessage(during: .serverHandshake)
            if try isIgnoredHelloRequest(message) {
                continue
            }
            transcript.append(message.raw)
            switch (stage, message.type) {
            case (.awaitingCertificate, TLSHandshakeType.certificate):
                messages.certificates = try certificateChain(from: TLSCertificateMessage(tls12Body: message.body).certificates)
                stage = .receivedCertificate

            case (.receivedCertificate, TLSHandshakeType.certificateStatus):
                stage = .receivedCertificateStatus

            case (.receivedCertificate, TLSHandshakeType.serverKeyExchange) where usesKeyExchange,
                 (.receivedCertificateStatus, TLSHandshakeType.serverKeyExchange) where usesKeyExchange:
                messages.serverKeyExchange = message.body
                stage = .receivedKeyExchange

            case (.receivedCertificate, TLSHandshakeType.certificateRequest) where !usesKeyExchange,
                 (.receivedCertificateStatus, TLSHandshakeType.certificateRequest) where !usesKeyExchange,
                 (.receivedKeyExchange, TLSHandshakeType.certificateRequest):
                messages.certificateRequested = true
                stage = .receivedCertificateRequest

            case (.receivedCertificate, TLSHandshakeType.serverHelloDone) where !usesKeyExchange,
                 (.receivedCertificateStatus, TLSHandshakeType.serverHelloDone) where !usesKeyExchange,
                 (.receivedKeyExchange, TLSHandshakeType.serverHelloDone),
                 (.receivedCertificateRequest, TLSHandshakeType.serverHelloDone):
                guard message.raw.count == TLSHandshakeMessage.headerLength else {
                    throw TLSError.peerViolation(.decodeError, reason: "ServerHelloDone carries a body")
                }
                break serverFlight

            default:
                throw TLSError.peerViolation(.unexpectedMessage, reason: "unexpected handshake message type \(message.type) \(stage.rawValue)")
            }
        }
        guard handshakeMessages.isEmpty else {
            throw TLSError.peerViolation(.unexpectedMessage, reason: "handshake data follows ServerHelloDone")
        }
        self.tls12Transcript = transcript

        return try await processTLS12HandshakeResult(messages)
    }

    private enum TLS12ServerFlightStage: String {
        case awaitingCertificate = "awaiting Certificate"
        case receivedCertificate = "after Certificate"
        case receivedCertificateStatus = "after CertificateStatus"
        case receivedKeyExchange = "after ServerKeyExchange"
        case receivedCertificateRequest = "after CertificateRequest"
    }

    private func isIgnoredHelloRequest(_ message: TLSHandshakeMessage) throws(TLSError) -> Bool {
        guard message.type == TLSHandshakeType.helloRequest else { return false }
        guard message.raw.count == TLSHandshakeMessage.headerLength else {
            throw .peerViolation(.decodeError, reason: "HelloRequest carries a body")
        }
        return true
    }

    private struct TLS12HandshakeMessages {
        var certificates: [SecCertificate] = []
        var serverKeyExchange: Data?
        var certificateRequested: Bool = false
    }

    private func processTLS12HandshakeResult(
        _ messages: TLS12HandshakeMessages
    ) async throws -> TLSRecordConnection {
        serverCertificates = messages.certificates

        try await validateCertificate()

        let preMasterSecret: Data
        let clientKeyExchangeBody: Data

        if TLSCipherSuite.isECDHE(self.tls12CipherSuite) {
            guard let ske = messages.serverKeyExchange else {
                throw TLSError.peerViolation(.unexpectedMessage, reason: "ECDHE cipher suite without ServerKeyExchange")
            }
            try self.verifyServerKeyExchange(ske, certificates: messages.certificates)
            (preMasterSecret, clientKeyExchangeBody) = try self.processECDHEServerKeyExchange(ske)
        } else {
            (preMasterSecret, clientKeyExchangeBody) = try self.processRSAKeyExchange(certificates: messages.certificates)
        }

        return try await self.completeTLS12Handshake(
            preMasterSecret: preMasterSecret,
            clientKeyExchangeBody: clientKeyExchangeBody,
            certificateRequested: messages.certificateRequested
        )
    }

    // MARK: - TLS 1.2 ECDHE Key Exchange

    private func processECDHEServerKeyExchange(_ body: Data) throws -> (preMasterSecret: Data, clientKeyExchange: Data) {
        guard body.count >= 4 else {
            throw TLSError.peerViolation(.decodeError, reason: "ServerKeyExchange too short")
        }

        let curveType = body[0]
        guard curveType == 0x03 else {
            throw TLSError.peerViolation(.illegalParameter, reason: "unsupported curve type \(curveType)")
        }

        let namedCurve = UInt16(body[1]) << 8 | UInt16(body[2])
        let pubKeyLen = Int(body[3])
        guard body.count >= 4 + pubKeyLen else {
            throw TLSError.peerViolation(.decodeError, reason: "ServerKeyExchange public key truncated")
        }

        let serverPubKeyData = body.subdata(in: 4..<(4 + pubKeyLen))

        switch namedCurve {
        case TLSNamedGroup.x25519:
            let serverPubKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: serverPubKeyData)
            guard let privateKey = ephemeralPrivateKey else {
                throw TLSError.internalFailure(reason: "ephemeral key unavailable")
            }
            let sharedSecret = try privateKey.sharedSecretFromKeyAgreement(with: serverPubKey)
            let preMasterSecret = sharedSecret.withUnsafeBytes { Data($0) }
            var cke = Data()
            let pubKey = privateKey.publicKey.rawRepresentation
            cke.append(UInt8(pubKey.count))
            cke.append(pubKey)
            return (preMasterSecret, cke)

        case TLSNamedGroup.secp256:
            let serverPubKey = try P256.KeyAgreement.PublicKey(x963Representation: serverPubKeyData)
            let clientKey = P256.KeyAgreement.PrivateKey()
            self.ecdhP256PrivateKey = clientKey
            let sharedSecret = try clientKey.sharedSecretFromKeyAgreement(with: serverPubKey)
            let preMasterSecret = sharedSecret.withUnsafeBytes { Data($0) }
            var cke = Data()
            let pubKey = clientKey.publicKey.x963Representation
            cke.append(UInt8(pubKey.count))
            cke.append(pubKey)
            return (preMasterSecret, cke)

        case TLSNamedGroup.secp384:
            let serverPubKey = try P384.KeyAgreement.PublicKey(x963Representation: serverPubKeyData)
            let clientKey = P384.KeyAgreement.PrivateKey()
            self.ecdhP384PrivateKey = clientKey
            let sharedSecret = try clientKey.sharedSecretFromKeyAgreement(with: serverPubKey)
            let preMasterSecret = sharedSecret.withUnsafeBytes { Data($0) }
            var cke = Data()
            let pubKey = clientKey.publicKey.x963Representation
            cke.append(UInt8(pubKey.count))
            cke.append(pubKey)
            return (preMasterSecret, cke)

        default:
            throw TLSError.peerViolation(.illegalParameter, reason: "unsupported ECDHE curve 0x\(String(format: "%04x", namedCurve))")
        }
    }

    private func verifyServerKeyExchange(_ body: Data, certificates: [SecCertificate]) throws {
        guard let serverCert = certificates.first else {
            throw TLSError.certificateValidationFailed(.missing(detail: "no server certificate for ServerKeyExchange verification"))
        }

        guard body.count >= 4 else {
            throw TLSError.peerViolation(.decodeError, reason: "ServerKeyExchange too short for signature")
        }

        let pubKeyLen = Int(body[3])
        let paramsEnd = 4 + pubKeyLen
        guard body.count >= paramsEnd + 4 else {
            throw TLSError.peerViolation(.decodeError, reason: "ServerKeyExchange missing signature")
        }

        let sigAlgorithm = UInt16(body[paramsEnd]) << 8 | UInt16(body[paramsEnd + 1])
        let sigLen = Int(body[paramsEnd + 2]) << 8 | Int(body[paramsEnd + 3])
        guard body.count >= paramsEnd + 4 + sigLen else {
            throw TLSError.peerViolation(.decodeError, reason: "ServerKeyExchange signature truncated")
        }

        let signature = body.subdata(in: (paramsEnd + 4)..<(paramsEnd + 4 + sigLen))

        guard let serverPublicKey = SecCertificateCopyKey(serverCert) else {
            throw TLSError.certificateValidationFailed(.unusableKey)
        }

        guard let clientRandom = clientRandom, let serverRandom = serverRandom else {
            throw TLSError.internalFailure(reason: "handshake randoms unavailable for signature verification")
        }

        var content = clientRandom
        content.append(serverRandom)
        content.append(body.subdata(in: 0..<paramsEnd))

        let secAlgorithm = TLSSignatureScheme.secKeyAlgorithm(for: sigAlgorithm)

        var error: Unmanaged<CFError>?
        let isValid = SecKeyVerifySignature(
            serverPublicKey,
            secAlgorithm,
            content as CFData,
            signature as CFData,
            &error
        )

        if !isValid {
            let message = error?.takeRetainedValue().localizedDescription ?? "Signature verification failed"
            if CertificatePolicy.allowInsecure {
                return
            }
            throw TLSError.certificateValidationFailed(.signatureInvalid(detail: "ServerKeyExchange signature verification failed (\(message))"))
        }
    }

    // MARK: - TLS 1.2 RSA Key Exchange

    private func processRSAKeyExchange(certificates: [SecCertificate]) throws -> (preMasterSecret: Data, clientKeyExchange: Data) {
        guard let serverCert = certificates.first,
              let serverPublicKey = SecCertificateCopyKey(serverCert) else {
            throw TLSError.peerViolation(.badCertificate, reason: "no server certificate for RSA key exchange")
        }

        var preMasterSecret = Data(count: 48)
        preMasterSecret[0] = 0x03
        preMasterSecret[1] = 0x03
        guard preMasterSecret.withUnsafeMutableBytes({ pointer in
            SecRandomCopyBytes(kSecRandomDefault, 46, pointer.baseAddress! + 2)
        }) == errSecSuccess else {
            throw TLSError.internalFailure(reason: "failed to generate pre-master secret")
        }

        var encryptError: Unmanaged<CFError>?
        guard let encrypted = SecKeyCreateEncryptedData(
            serverPublicKey,
            .rsaEncryptionPKCS1,
            preMasterSecret as CFData,
            &encryptError
        ) as Data? else {
            let message = encryptError?.takeRetainedValue().localizedDescription ?? "RSA encryption failed"
            throw TLSError.internalFailure(reason: "RSA key exchange failed (\(message))")
        }

        var cke = Data()
        cke.append(UInt8((encrypted.count >> 8) & 0xFF))
        cke.append(UInt8(encrypted.count & 0xFF))
        cke.append(encrypted)

        return (preMasterSecret, cke)
    }

    // MARK: - TLS 1.2 Key Derivation & Finish

    private func completeTLS12Handshake(
        preMasterSecret: Data,
        clientKeyExchangeBody: Data,
        certificateRequested: Bool
    ) async throws -> TLSRecordConnection {
        guard let cRandom = clientRandom, let sRandom = serverRandom else {
            throw TLSError.internalFailure(reason: "handshake randoms unavailable")
        }

        let useSHA384 = TLSCipherSuite.usesSHA384(tls12CipherSuite)

        var ckeMessage = Data()
        ckeMessage.append(TLSHandshakeType.clientKeyExchange)
        let ckeLen = clientKeyExchangeBody.count
        ckeMessage.append(UInt8((ckeLen >> 16) & 0xFF))
        ckeMessage.append(UInt8((ckeLen >> 8) & 0xFF))
        ckeMessage.append(UInt8(ckeLen & 0xFF))
        ckeMessage.append(clientKeyExchangeBody)
        
        var clientCertMessage: Data? = nil
        if certificateRequested {
            let certMsg = Data([TLSHandshakeType.certificate, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00])
            tls12Transcript?.append(certMsg)
            clientCertMessage = certMsg
        }

        tls12Transcript?.append(ckeMessage)

        guard let transcript = tls12Transcript else {
            throw TLSError.internalFailure(reason: "handshake transcript unavailable")
        }

        let masterSecret: Data
        if useExtendedMasterSecret {
            let sessionHash = TLS12KeyDerivation.transcriptHash(transcript, useSHA384: useSHA384)
            masterSecret = TLS12KeyDerivation.extendedMasterSecret(
                preMasterSecret: preMasterSecret,
                sessionHash: sessionHash,
                useSHA384: useSHA384
            )
        } else {
            masterSecret = TLS12KeyDerivation.masterSecret(
                preMasterSecret: preMasterSecret,
                clientRandom: cRandom,
                serverRandom: sRandom,
                useSHA384: useSHA384
            )
        }
        self.masterSecret = masterSecret

        let macLen = TLSCipherSuite.macLength(tls12CipherSuite)
        let keyLen = TLSCipherSuite.keyLength(tls12CipherSuite)
        let ivLen = TLSCipherSuite.ivLength(tls12CipherSuite)

        let keys = TLS12KeyDerivation.keysFromMasterSecret(
            masterSecret: masterSecret,
            clientRandom: cRandom,
            serverRandom: sRandom,
            macLen: macLen,
            keyLen: keyLen,
            ivLen: ivLen,
            useSHA384: useSHA384
        )

        let transcriptHash = TLS12KeyDerivation.transcriptHash(transcript, useSHA384: useSHA384)
        let clientVerifyData = TLS12KeyDerivation.finishedPayload(
            masterSecret: masterSecret, label: "client finished",
            handshakeHash: transcriptHash, useSHA384: useSHA384
        )

        var finishedMessage = Data()
        finishedMessage.append(TLSHandshakeType.finished)
        finishedMessage.append(0x00)
        finishedMessage.append(0x00)
        finishedMessage.append(UInt8(clientVerifyData.count))
        finishedMessage.append(clientVerifyData)

        let version = negotiatedVersion
        var wireData = Data()
        
        var flightBody = Data()
        if let clientCertMessage { flightBody.append(clientCertMessage) }
        flightBody.append(ckeMessage)

        wireData.append(TLSContentType.handshake)
        wireData.append(UInt8(version >> 8))
        wireData.append(UInt8(version & 0xFF))
        wireData.append(UInt8((flightBody.count >> 8) & 0xFF))
        wireData.append(UInt8(flightBody.count & 0xFF))
        wireData.append(flightBody)

        wireData.append(contentsOf: [TLSContentType.changeCipherSpec, UInt8(version >> 8), UInt8(version & 0xFF), 0x00, 0x01, 0x01])

        let clientProtection = TLS12RecordProtection(
            cipherSuite: tls12CipherSuite, version: version,
            key: keys.clientKey, iv: keys.clientIV, macKey: keys.clientMACKey
        )
        try clientProtection.seal(finishedMessage, contentType: TLSContentType.handshake, sequence: 0, into: &wireData)

        tls12Transcript?.append(finishedMessage)

        guard let connection else {
            throw TLSError.cancelled
        }
        tls12ClientProtection = clientProtection
        clientFinishedSent = true
        try await connection.send(wireData)

        return try await receiveTLS12ServerFinished(keys: keys)
    }

    package func tls12FailureAlertRecord(_ payload: Data) -> Data? {
        guard let tls12ClientProtection else { return nil }
        var record = Data()
        do {
            try tls12ClientProtection.seal(payload, contentType: TLSContentType.alert, sequence: 1, into: &record)
        } catch {
            return nil
        }
        return record
    }

    private func receiveTLS12ServerFinished(keys: TLS12HandshakeKeys) async throws -> TLSRecordConnection {
        guard let masterSecret, var transcript = tls12Transcript else {
            throw TLSError.internalFailure(reason: "Finished verification state unavailable")
        }

        var receivedSessionTicket = false
        beforeKeyChange: while true {
            if let message = try handshakeMessages.next() {
                if try isIgnoredHelloRequest(message) {
                    continue
                }
                guard message.type == TLSHandshakeType.newSessionTicket, !receivedSessionTicket else {
                    throw TLSError.peerViolation(.unexpectedMessage, reason: "unexpected handshake message type \(message.type) before ChangeCipherSpec")
                }
                receivedSessionTicket = true
                transcript.append(message.raw)
                continue
            }
            let record = try await nextRecord(during: .serverFinished)
            switch record.contentType {
            case TLSContentType.handshake:
                try handshakeMessages.append(record.payload)
            case TLSContentType.changeCipherSpec:
                guard record.payload == Data([0x01]) else {
                    throw TLSError.peerViolation(.unexpectedMessage, reason: "malformed ChangeCipherSpec")
                }
                guard handshakeMessages.isEmpty else {
                    throw TLSError.peerViolation(.unexpectedMessage, reason: "handshake message spans the key change")
                }
                break beforeKeyChange
            case TLSContentType.alert:
                throw TLSError.receivedAlert(record.payload)
            default:
                throw TLSError.peerViolation(.unexpectedMessage, reason: "unexpected content type \(record.contentType) before ChangeCipherSpec")
            }
        }

        let serverProtection = TLS12RecordProtection(
            cipherSuite: tls12CipherSuite, version: negotiatedVersion,
            key: keys.serverKey, iv: keys.serverIV, macKey: keys.serverMACKey
        )
        var serverSeqNum: UInt64 = 0
        let finished: TLSHandshakeMessage
        afterKeyChange: while true {
            if let message = try handshakeMessages.next() {
                finished = message
                break afterKeyChange
            }
            let record = try await nextRecord(during: .serverFinished)
            guard record.contentType == TLSContentType.handshake || record.contentType == TLSContentType.alert else {
                throw TLSError.peerViolation(.unexpectedMessage, reason: "unexpected content type \(record.contentType) before server Finished")
            }
            let plaintext = try serverProtection.open(record.payload, contentType: record.contentType, sequence: serverSeqNum)
            serverSeqNum += 1
            guard record.contentType == TLSContentType.handshake else {
                throw TLSError.receivedAlert(plaintext)
            }
            try handshakeMessages.append(plaintext)
        }

        guard finished.type == TLSHandshakeType.finished else {
            throw TLSError.peerViolation(.unexpectedMessage, reason: "expected server Finished, got handshake message type \(finished.type)")
        }
        guard handshakeMessages.isEmpty else {
            throw TLSError.peerViolation(.unexpectedMessage, reason: "handshake data follows server Finished")
        }

        let useSHA384 = TLSCipherSuite.usesSHA384(tls12CipherSuite)
        let expectedVerifyData = TLS12KeyDerivation.finishedPayload(
            masterSecret: masterSecret, label: "server finished",
            handshakeHash: TLS12KeyDerivation.transcriptHash(transcript, useSHA384: useSHA384),
            useSHA384: useSHA384
        )
        let verifyData = finished.body
        guard verifyData.count == expectedVerifyData.count,
              constantTimeEqual(verifyData, expectedVerifyData) else {
            throw TLSError.peerViolation(.decryptError, reason: "server Finished verification failed")
        }

        return try buildTLS12Connection(keys: keys, serverSeqNum: serverSeqNum)
    }

    private func buildTLS12Connection(
        keys: TLS12HandshakeKeys,
        serverSeqNum: UInt64
    ) throws -> TLSRecordConnection {
        let tlsConnection = TLSRecordConnection(
            tls12ClientKey: keys.clientKey,
            clientIV: keys.clientIV,
            serverKey: keys.serverKey,
            serverIV: keys.serverIV,
            clientMACKey: keys.clientMACKey,
            serverMACKey: keys.serverMACKey,
            cipherSuite: tls12CipherSuite,
            protocolVersion: negotiatedVersion,
            initialClientSeqNum: 1,
            initialServerSeqNum: serverSeqNum
        )
        try commitHandshake(tlsConnection)
        tlsConnection.publishNegotiatedALPN(self.negotiatedALPN)

        let remaining = records.takeRemainder()
        if !remaining.isEmpty {
            tlsConnection.prependToReceiveBuffer(remaining)
        }

        clearHandshakeState()
        return tlsConnection
    }
}
