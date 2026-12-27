//
//  TLSServer+TLS12.swift
//  Anywhere
//
//  Created by NodePassProject on 6/19/26.
//

import Foundation
import CryptoKit
import Security
import AnywhereBase

nonisolated extension TLSServer {

    // MARK: - TLS 1.2 ECDHE Key

    package enum TLS12ECDHEKey {
        case x25519(Curve25519.KeyAgreement.PrivateKey)
        case p256(P256.KeyAgreement.PrivateKey)
        case p384(P384.KeyAgreement.PrivateKey)

        package var namedCurve: UInt16 {
            switch self {
            case .x25519: return TLSNamedGroup.x25519
            case .p256: return TLSNamedGroup.secp256
            case .p384: return TLSNamedGroup.secp384
            }
        }

        package var publicKey: Data {
            switch self {
            case .x25519(let key):
                return key.publicKey.rawRepresentation
            case .p256(let key):
                return key.publicKey.x963Representation
            case .p384(let key):
                return key.publicKey.x963Representation
            }
        }

        package static func generate(namedCurve: UInt16) -> TLS12ECDHEKey? {
            switch namedCurve {
            case TLSNamedGroup.x25519:
                return .x25519(Curve25519.KeyAgreement.PrivateKey())
            case TLSNamedGroup.secp256:
                return .p256(P256.KeyAgreement.PrivateKey())
            case TLSNamedGroup.secp384:
                return .p384(P384.KeyAgreement.PrivateKey())
            default:
                return nil
            }
        }

        package func sharedSecret(with clientPublicKey: Data) throws -> Data {
            switch self {
            case .x25519(let key):
                let publicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: clientPublicKey)
                let shared = try key.sharedSecretFromKeyAgreement(with: publicKey)
                return shared.withUnsafeBytes { Data($0) }
            case .p256(let key):
                let publicKey = try P256.KeyAgreement.PublicKey(x963Representation: clientPublicKey)
                let shared = try key.sharedSecretFromKeyAgreement(with: publicKey)
                return shared.withUnsafeBytes { Data($0) }
            case .p384(let key):
                let publicKey = try P384.KeyAgreement.PublicKey(x963Representation: clientPublicKey)
                let shared = try key.sharedSecretFromKeyAgreement(with: publicKey)
                return shared.withUnsafeBytes { Data($0) }
            }
        }
    }

    // MARK: - TLS 1.2 Handshake

    package func processClientHelloTLS12(parsed: TLSClientHelloParsed) throws {
        negotiatedTLSVersion = 0x0303
        sni = parsed.serverName

        guard parsed.compressionMethods.contains(0) else {
            sendAlertAndFail(.handshakeFailure, reason: "null compression required")
            return
        }

        guard let suite = preferredCipherSuites12.first(where: { parsed.cipherSuites.contains($0) }) else {
            sendAlertAndFail(.handshakeFailure, reason: "no shared TLS 1.2 cipher")
            return
        }
        chosenCipherSuite = suite

        // Absent signature_algorithms extension is allowed; defaults to server preference.
        if !parsed.signatureAlgorithms.isEmpty && !parsed.signatureAlgorithms.contains(TLSSignatureScheme.ecdsa_secp256r1_sha256) {
            sendAlertAndFail(.handshakeFailure, reason: "ecdsa_secp256r1_sha256 required (TLS 1.2)")
            return
        }

        var serverRandom = Data(count: 32)
        _ = serverRandom.withUnsafeMutableBytes { pointer in
            SecRandomCopyBytes(kSecRandomDefault, 32, pointer.baseAddress!)
        }
        let preferredGroups: [UInt16] = [TLSNamedGroup.x25519, TLSNamedGroup.secp256, TLSNamedGroup.secp384]
        let candidateGroups = parsed.supportedGroups.isEmpty
            ? preferredGroups
            : preferredGroups.filter { parsed.supportedGroups.contains($0) }
        guard let namedCurve = candidateGroups.first,
              let serverPriv = TLS12ECDHEKey.generate(namedCurve: namedCurve) else {
            sendAlertAndFail(.handshakeFailure, reason: "no shared TLS 1.2 ECDHE group")
            return
        }
        ephemeralKey12 = serverPriv

        handshake12.clientRandom = parsed.random
        handshake12.serverRandom = serverRandom
        handshake12.extendedMasterSecret = parsed.extendedMasterSecret

        handshake12.transcript = parsed.handshakeMessage

        var newSessionID = Data(count: 32)
        _ = newSessionID.withUnsafeMutableBytes { pointer in
            SecRandomCopyBytes(kSecRandomDefault, 32, pointer.baseAddress!)
        }

        let serverHello = TLSServerHelloBuilder.buildServerHello12(
            legacySessionID: newSessionID,
            cipherSuite: suite,
            alpn: negotiatedALPN.isEmpty ? nil : negotiatedALPN,
            extendedMasterSecret: parsed.extendedMasterSecret,
            secureRenegotiation: parsed.secureRenegotiation,
            serverRandom: serverRandom
        )
        handshake12.transcript.append(serverHello)

        let cert = TLSServerHelloBuilder.buildCertificate12(leafCertDER: leafCertDER)
        handshake12.transcript.append(cert)

        let parameters = TLSServerHelloBuilder.serverECDHEParams(
            namedCurve: serverPriv.namedCurve,
            publicKey: serverPriv.publicKey
        )
        var signedContent = Data()
        signedContent.append(parsed.random)
        signedContent.append(serverRandom)
        signedContent.append(parameters)
        let signature = try leafSigningKeyP256.signature(for: signedContent)
        let serverKeyExchange = TLSServerHelloBuilder.buildServerKeyExchange(
            params: parameters,
            signatureAlgorithm: TLSSignatureScheme.ecdsa_secp256r1_sha256,
            signature: signature.derRepresentation
        )
        handshake12.transcript.append(serverKeyExchange)

        let serverHelloDone = TLSServerHelloBuilder.buildServerHelloDone()
        handshake12.transcript.append(serverHelloDone)

        emitPlainHandshakeRecord(serverHello)
        emitPlainHandshakeRecord(cert)
        emitPlainHandshakeRecord(serverKeyExchange)
        emitPlainHandshakeRecord(serverHelloDone)

        transition(to: .sentServerHelloDone12)
    }

    package func processClientHandshakeMessages12() throws {
        while phase == .sentServerHelloDone12 {
            if let message = try handshakeMessages.next() {
                switch handshake12.flight {
                case .awaitingClientKeyExchange:
                    try handleClientKeyExchange12(message)
                    TLS12ServerHandshakeState.Flight.transition(&handshake12.flight, to: .awaitingChangeCipherSpec)
                case .awaitingChangeCipherSpec:
                    throw TLSError.peerViolation(.unexpectedMessage, reason: "unexpected handshake message between ClientKeyExchange and ChangeCipherSpec")
                case .awaitingFinished:
                    try handleClientFinished12(message)
                }
                continue
            }
            guard let record = try records.next() else { return }
            switch record.contentType {
            case TLSContentType.handshake:
                try handshakeMessages.append(try openClientRecord12(record))
            case TLSContentType.changeCipherSpec:
                switch handshake12.flight {
                case .awaitingClientKeyExchange:
                    throw TLSError.peerViolation(.unexpectedMessage, reason: "ChangeCipherSpec before ClientKeyExchange")
                case .awaitingChangeCipherSpec:
                    try consumeChangeCipherSpec(record)
                    guard handshakeMessages.isEmpty else {
                        throw TLSError.peerViolation(.unexpectedMessage, reason: "handshake message spans the key change")
                    }
                    TLS12ServerHandshakeState.Flight.transition(&handshake12.flight, to: .awaitingFinished)
                case .awaitingFinished:
                    try consumeChangeCipherSpec(record)
                }
            case TLSContentType.alert:
                throw TLSError.receivedAlert(try openClientRecord12(record))
            default:
                throw TLSError.peerViolation(.unexpectedMessage, reason: "unexpected content type \(record.contentType)")
            }
        }
    }

    private func openClientRecord12(_ record: TLSRecord) throws -> Data {
        guard handshake12.flight == .awaitingFinished else {
            return record.payload
        }
        guard let keys = handshake12.keys else {
            throw TLSError.internalFailure(reason: "TLS 1.2 keys unavailable")
        }
        let plaintext = try TLS12RecordProtection(
            cipherSuite: chosenCipherSuite, version: 0x0303,
            key: keys.clientKey, iv: keys.clientIV, macKey: keys.clientMACKey
        ).open(record.payload, contentType: record.contentType, sequence: handshake12.clientSequenceNumber)
        handshake12.clientSequenceNumber += 1
        return plaintext
    }

    private func handleClientKeyExchange12(_ message: TLSHandshakeMessage) throws {
        guard message.type == TLSHandshakeType.clientKeyExchange else {
            throw TLSError.peerViolation(.unexpectedMessage, reason: "expected ClientKeyExchange, got message type \(message.type)")
        }
        let body = message.body
        guard body.count >= 1 else {
            throw TLSError.peerViolation(.decodeError, reason: "ClientKeyExchange is empty")
        }
        let pubLen = Int(body[body.startIndex])
        guard body.count >= 1 + pubLen else {
            throw TLSError.peerViolation(.decodeError, reason: "ClientKeyExchange public key truncated")
        }
        let clientPubData = body.subdata(in: (body.startIndex + 1)..<(body.startIndex + 1 + pubLen))

        guard let serverPriv = ephemeralKey12 else {
            throw TLSError.internalFailure(reason: "server ephemeral key unavailable")
        }
        let preMaster: Data
        do {
            preMaster = try serverPriv.sharedSecret(with: clientPubData)
        } catch {
            throw TLSError.peerViolation(.illegalParameter, reason: "invalid client ECDHE key share")
        }

        handshake12.transcript.append(message.raw)

        guard let clientRandom = handshake12.clientRandom,
              let serverRandom = handshake12.serverRandom else {
            throw TLSError.internalFailure(reason: "handshake randoms unavailable at ClientKeyExchange")
        }

        let useSHA384 = TLSCipherSuite.usesSHA384(chosenCipherSuite)
        let masterSecret: Data
        if handshake12.extendedMasterSecret {
            let sessionHash = TLS12KeyDerivation.transcriptHash(handshake12.transcript, useSHA384: useSHA384)
            masterSecret = TLS12KeyDerivation.extendedMasterSecret(
                preMasterSecret: preMaster,
                sessionHash: sessionHash,
                useSHA384: useSHA384
            )
        } else {
            masterSecret = TLS12KeyDerivation.masterSecret(
                preMasterSecret: preMaster,
                clientRandom: clientRandom,
                serverRandom: serverRandom,
                useSHA384: useSHA384
            )
        }
        handshake12.masterSecret = masterSecret

        let macLen = TLSCipherSuite.macLength(chosenCipherSuite)
        let keyLen = TLSCipherSuite.keyLength(chosenCipherSuite)
        let ivLen = TLSCipherSuite.ivLength(chosenCipherSuite)
        handshake12.keys = TLS12KeyDerivation.keysFromMasterSecret(
            masterSecret: masterSecret,
            clientRandom: clientRandom,
            serverRandom: serverRandom,
            macLen: macLen,
            keyLen: keyLen,
            ivLen: ivLen,
            useSHA384: useSHA384
        )
    }

    private func handleClientFinished12(_ message: TLSHandshakeMessage) throws {
        guard let keys = handshake12.keys, let ms = handshake12.masterSecret else {
            throw TLSError.internalFailure(reason: "TLS 1.2 keys unavailable")
        }
        guard message.type == TLSHandshakeType.finished else {
            throw TLSError.peerViolation(.unexpectedMessage, reason: "expected Finished, got message type \(message.type)")
        }
        guard handshakeMessages.isEmpty else {
            throw TLSError.peerViolation(.unexpectedMessage, reason: "handshake data follows client Finished")
        }
        let received = message.body

        let useSHA384 = TLSCipherSuite.usesSHA384(chosenCipherSuite)
        let transcriptHash = TLS12KeyDerivation.transcriptHash(handshake12.transcript, useSHA384: useSHA384)
        let expected = TLS12KeyDerivation.finishedPayload(
            masterSecret: ms,
            label: "client finished",
            handshakeHash: transcriptHash,
            useSHA384: useSHA384
        )
        guard expected.count == received.count else {
            throw TLSError.peerViolation(.decodeError, reason: "Finished length mismatch")
        }
        var diff: UInt8 = 0
        for i in 0..<expected.count {
            diff |= expected[expected.startIndex + i] ^ received[received.startIndex + i]
        }
        guard diff == 0 else {
            throw TLSError.peerViolation(.decryptError, reason: "client Finished verification failed")
        }

        handshake12.transcript.append(message.raw)

        let serverTranscriptHash = TLS12KeyDerivation.transcriptHash(handshake12.transcript, useSHA384: useSHA384)
        let serverVerify = TLS12KeyDerivation.finishedPayload(
            masterSecret: ms,
            label: "server finished",
            handshakeHash: serverTranscriptHash,
            useSHA384: useSHA384
        )
        let finished = TLSServerHelloBuilder.buildFinished12(verifyData: serverVerify)
        var output = Data()
        output.append(contentsOf: [TLSContentType.changeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01])
        try TLS12RecordProtection(
            cipherSuite: chosenCipherSuite, version: 0x0303,
            key: keys.serverKey, iv: keys.serverIV, macKey: keys.serverMACKey
        ).seal(finished, contentType: TLSContentType.handshake, sequence: 0, into: &output)
        delegate?.tlsServer(self, didProduceOutput: output)

        completeHandshake12(keys: keys)
    }

    private func completeHandshake12(keys: TLS12HandshakeKeys) {
        let connection = TLSRecordConnection(
            tls12ClientKey: keys.clientKey,
            clientIV: keys.clientIV,
            serverKey: keys.serverKey,
            serverIV: keys.serverIV,
            clientMACKey: keys.clientMACKey,
            serverMACKey: keys.serverMACKey,
            cipherSuite: chosenCipherSuite,
            protocolVersion: 0x0303,
            initialClientSeqNum: handshake12.clientSequenceNumber,
            initialServerSeqNum: 1,
            direction: .server
        )
        connection.publishNegotiatedALPN(negotiatedALPN)

        let trailer = records.takeRemainder()

        transition(to: .established)
        delegate?.tlsServer(
            self,
            didCompleteHandshake: connection,
            sni: sni ?? "",
            alpn: negotiatedALPN,
            clientFinishedHandshakeTrailer: trailer
        )
    }
}
