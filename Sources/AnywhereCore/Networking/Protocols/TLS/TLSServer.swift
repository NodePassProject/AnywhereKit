//
//  TLSServer.swift
//  Anywhere
//
//  Created by NodePassProject on 5/3/26.
//

import Foundation
import CryptoKit
import AnywhereBase

package nonisolated protocol TLSServerDelegate: AnyObject {
    func tlsServer(_ server: TLSServer, didProduceOutput data: Data)

    func tlsServer(
        _ server: TLSServer,
        didCompleteHandshake record: TLSRecordConnection,
        sni: String,
        alpn: String,
        clientFinishedHandshakeTrailer: Data
    )

    func tlsServer(_ server: TLSServer, didFail error: TLSError)
}

package nonisolated final class TLSServer {

    // MARK: - State

    package enum Phase: PhaseTransitionable {
        case waitingClientHello
        case waitingClientHelloAfterHRR
        case sentServerHello
        case sentServerHelloDone12
        case established
        case failed

        package static func canTransition(from old: Phase, to new: Phase) -> Bool {
            switch (old, new) {
            case (.waitingClientHello, .waitingClientHelloAfterHRR),
                 (.waitingClientHello, .sentServerHello),
                 (.waitingClientHelloAfterHRR, .sentServerHello),
                 (.waitingClientHello, .sentServerHelloDone12),
                 (.sentServerHello, .established),
                 (.sentServerHelloDone12, .established):
                return true
            case (_, .failed):
                return old != .failed && old != .established
            default:
                return false
            }
        }
    }

    package weak var delegate: TLSServerDelegate?

    package let leafCertDER: Data
    package let leafSigningKeyP256: P256.Signing.PrivateKey
    private let preferredCipherSuites: [UInt16]
    package let preferredCipherSuites12: [UInt16]
    private let acceptableTLSVersions: Set<UInt16>

    private let acceptableALPNs: [String]

    package var negotiatedALPN: String = ""

    package private(set) var phase: Phase = .waitingClientHello

    @discardableResult
    package func transition(to new: Phase) -> Bool {
        Phase.transition(&phase, to: new)
    }

    private static let maxHandshakeMessageLength = 0xFFFF

    package var records = TLSRecordFramer()
    package var handshakeMessages = TLSHandshakeReassembler(maxMessageLength: TLSServer.maxHandshakeMessageLength)

    private var ccsBudget = 4

    package var sni: String?
    private var ephemeralKey: Curve25519.KeyAgreement.PrivateKey?
    package var ephemeralKey12: TLS12ECDHEKey?
    package var chosenCipherSuite: UInt16 = 0
    package var negotiatedTLSVersion: UInt16 = 0
    private var handshake = TLS13ServerHandshakeState()
    package var handshake12 = TLS12ServerHandshakeState()

    // MARK: - Init

    package init(
        leafCertDER: Data,
        leafSigningKeyP256: P256.Signing.PrivateKey,
        acceptableALPNs: [String] = ["http/1.1"],
        acceptableTLSVersions: Set<UInt16> = [0x0304],
        preferredCipherSuites: [UInt16] = [
            TLSCipherSuite.TLS_AES_128_GCM_SHA256,
            TLSCipherSuite.TLS_CHACHA20_POLY1305_SHA256,
            TLSCipherSuite.TLS_AES_256_GCM_SHA384,
        ],
        preferredCipherSuites12: [UInt16] = [
            TLSCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            TLSCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            TLSCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        ]
    ) {
        self.leafCertDER = leafCertDER
        self.leafSigningKeyP256 = leafSigningKeyP256
        self.acceptableALPNs = acceptableALPNs
        self.acceptableTLSVersions = acceptableTLSVersions
        self.preferredCipherSuites = preferredCipherSuites
        self.preferredCipherSuites12 = preferredCipherSuites12
    }

    // MARK: - Input

    package func feed(_ data: Data) {
        guard phase != .failed, phase != .established else {
            return
        }
        records.append(data)
        do {
            try runStateMachine()
        } catch let error as TLSError {
            failHandshake(error)
        } catch {
            failHandshake(.internalFailure(reason: error.localizedDescription))
        }
    }

    // MARK: - State Machine

    private func runStateMachine() throws {
        switch phase {
        case .waitingClientHello, .waitingClientHelloAfterHRR:
            try processClientHello()
        case .sentServerHello:
            try processClientFinished()
        case .sentServerHelloDone12:
            try processClientHandshakeMessages12()
        case .established, .failed:
            return
        }
    }

    private func processClientHello() throws {
        guard let message = try nextClientHello() else { return }
        guard message.type == TLSHandshakeType.clientHello else {
            throw TLSError.peerViolation(.unexpectedMessage, reason: "expected ClientHello, got handshake message type \(message.type)")
        }
        guard handshakeMessages.isEmpty else {
            throw TLSError.peerViolation(.unexpectedMessage, reason: "handshake data follows ClientHello")
        }

        let parsed = try TLSClientHelloParser.parseHandshakeBody(message.raw)

        if !parsed.alpnProtocols.isEmpty {
            guard let alpn = acceptableALPNs.first(where: { parsed.alpnProtocols.contains($0) }) else {
                sendAlertAndFail(.noApplicationProtocol, reason: "no overlapping ALPN")
                return
            }
            if negotiatedALPN.isEmpty {
                negotiatedALPN = alpn
            }
        }

        let clientWantsTLS13 = parsed.supportedVersions.contains(0x0304)
        let canDoTLS13 = acceptableTLSVersions.contains(0x0304) && clientWantsTLS13
        let clientWantsTLS12 = parsed.supportedVersions.isEmpty
            ? parsed.legacyVersion == 0x0303
            : parsed.supportedVersions.contains(0x0303)
        let canDoTLS12 = acceptableTLSVersions.contains(0x0303) && clientWantsTLS12

        if canDoTLS13 {
            try processClientHelloTLS13(parsed: parsed)
        } else if phase == .waitingClientHelloAfterHRR {
            sendAlertAndFail(.illegalParameter, reason: "second ClientHello dropped TLS 1.3")
        } else if canDoTLS12 {
            try processClientHelloTLS12(parsed: parsed)
        } else {
            sendAlertAndFail(.protocolVersion, reason: "no acceptable TLS version")
        }
    }

    private func nextClientHello() throws -> TLSHandshakeMessage? {
        while true {
            if let message = try handshakeMessages.next() {
                return message
            }
            guard let record = try records.next() else { return nil }
            switch record.contentType {
            case TLSContentType.handshake:
                try handshakeMessages.append(record.payload)
            case TLSContentType.changeCipherSpec where phase == .waitingClientHelloAfterHRR && handshakeMessages.isEmpty:
                try consumeChangeCipherSpec(record)
            case TLSContentType.alert:
                throw TLSError.receivedAlert(record.payload)
            default:
                throw TLSError.peerViolation(.unexpectedMessage, reason: "expected a handshake record, got content type \(record.contentType)")
            }
        }
    }

    package func consumeChangeCipherSpec(_ record: TLSRecord) throws {
        guard record.payload == Data([0x01]) else {
            throw TLSError.peerViolation(.unexpectedMessage, reason: "malformed ChangeCipherSpec")
        }
        ccsBudget -= 1
        guard ccsBudget > 0 else {
            throw TLSError.peerViolation(.unexpectedMessage, reason: "too many ChangeCipherSpec records")
        }
    }

    private func processClientHelloTLS13(parsed: TLSClientHelloParsed) throws {
        negotiatedTLSVersion = 0x0304

        // TLS 1.3 requires legacy_version == 0x0303 and legacy_compression_methods == {0}.
        guard parsed.legacyVersion == 0x0303, parsed.compressionMethods == [0] else {
            sendAlertAndFail(.illegalParameter, reason: "bad legacy version/compression")
            return
        }

        guard parsed.signatureAlgorithms.contains(TLSSignatureScheme.ecdsa_secp256r1_sha256) else {
            sendAlertAndFail(.handshakeFailure, reason: "ecdsa_secp256r1_sha256 required")
            return
        }

        let suite: UInt16
        if phase == .waitingClientHelloAfterHRR, let locked = handshake.keyDerivation?.cipherSuite {
            guard parsed.cipherSuites.contains(locked) else {
                sendAlertAndFail(.illegalParameter, reason: "second ClientHello dropped the HRR cipher suite")
                return
            }
            suite = locked
        } else {
            guard let selected = preferredCipherSuites.first(where: { parsed.cipherSuites.contains($0) }) else {
                sendAlertAndFail(.handshakeFailure, reason: "no shared cipher")
                return
            }
            suite = selected
        }
        chosenCipherSuite = suite

        guard parsed.supportedGroups.contains(TLSNamedGroup.x25519) else {
            sendAlertAndFail(.handshakeFailure, reason: "no shared group")
            return
        }

        if let clientKeyShare = parsed.keyShares[TLSNamedGroup.x25519] {
            try sendServerHello(
                parsed: parsed,
                clientKeyShare: clientKeyShare,
                cipherSuite: suite
            )
        } else {
            if phase == .waitingClientHelloAfterHRR {
                sendAlertAndFail(.handshakeFailure, reason: "client did not honor HRR")
                return
            }
            sendHelloRetryRequest(parsed: parsed, cipherSuite: suite)
        }
    }

    private func sendHelloRetryRequest(parsed: TLSClientHelloParsed, cipherSuite: UInt16) {
        let kd = TLS13KeyDerivation(cipherSuite: cipherSuite)
        let firstHash = kd.transcriptHash(parsed.handshakeMessage)
        let synthetic = synthesizeMessageHashRecord(hash: firstHash)

        handshake.transcript = synthetic

        let hrr = TLSServerHelloBuilder.buildHelloRetryRequest(
            legacySessionID: parsed.legacySessionID,
            cipherSuite: cipherSuite,
            requestedGroup: TLSNamedGroup.x25519
        )
        handshake.transcript.append(hrr)
        handshake.keyDerivation = kd

        emitPlainHandshakeRecord(hrr)
        emitChangeCipherSpec()
        transition(to: .waitingClientHelloAfterHRR)
    }

    private func sendServerHello(
        parsed: TLSClientHelloParsed,
        clientKeyShare: Data,
        cipherSuite: UInt16
    ) throws {
        sni = parsed.serverName

        let kd: TLS13KeyDerivation
        if let existing = handshake.keyDerivation {
            kd = existing
        } else {
            kd = TLS13KeyDerivation(cipherSuite: cipherSuite)
            handshake.keyDerivation = kd
        }

        let serverPriv = Curve25519.KeyAgreement.PrivateKey()
        ephemeralKey = serverPriv

        if phase == .waitingClientHello {
            handshake.transcript = parsed.handshakeMessage
        } else {
            handshake.transcript.append(parsed.handshakeMessage)
        }

        let serverHello = TLSServerHelloBuilder.buildServerHello(
            legacySessionID: parsed.legacySessionID,
            cipherSuite: cipherSuite,
            x25519PublicKey: serverPriv.publicKey.rawRepresentation
        )
        handshake.transcript.append(serverHello)

        emitPlainHandshakeRecord(serverHello)
        emitChangeCipherSpec()

        guard let clientPub = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: clientKeyShare) else {
            throw TLSError.peerViolation(.illegalParameter, reason: "invalid client X25519 key share")
        }
        let shared = try serverPriv.sharedSecretFromKeyAgreement(with: clientPub)
        let sharedData = shared.withUnsafeBytes { Data($0) }

        let (hsSecret, keys) = kd.deriveHandshakeKeys(sharedSecret: sharedData, transcript: handshake.transcript)
        handshake.handshakeSecret = hsSecret
        handshake.handshakeKeys = keys

        try emitServerEncryptedHandshake(keys: keys, kd: kd)

        transition(to: .sentServerHello)
    }

    private func emitServerEncryptedHandshake(keys: TLS13HandshakeKeys, kd: TLS13KeyDerivation) throws {
        let ee = TLSServerHelloBuilder.buildEncryptedExtensions(alpn: negotiatedALPN.isEmpty ? nil : negotiatedALPN)
        appendToTranscript(ee)

        let cert = TLSServerHelloBuilder.buildCertificate(leafCertDER: leafCertDER)
        appendToTranscript(cert)

        let transcriptHash = kd.transcriptHash(handshake.transcript)
        let cvContext = TLSServerHelloBuilder.certificateVerifyContext(transcriptHash: transcriptHash)
        let signature = try leafSigningKeyP256.signature(for: cvContext)

        let cv = TLSServerHelloBuilder.buildCertificateVerify(
            signatureAlgorithm: TLSSignatureScheme.ecdsa_secp256r1_sha256,
            signature: signature.derRepresentation
        )
        appendToTranscript(cv)

        let serverFinishedVerify = kd.serverFinishedPayload(
            serverTrafficSecret: keys.serverTrafficSecret,
            transcript: handshake.transcript
        )
        let fin = TLSServerHelloBuilder.buildFinished(verifyData: serverFinishedVerify)
        appendToTranscript(fin)

        var combined = Data()
        combined.append(ee)
        combined.append(cert)
        combined.append(cv)
        combined.append(fin)

        let encrypted = try encryptHandshakeRecord(content: combined, contentType: TLSContentType.handshake, keys: keys, kd: kd)
        delegate?.tlsServer(self, didProduceOutput: encrypted)
    }

    // MARK: - Client Finished

    private func processClientFinished() throws {
        guard let keys = handshake.handshakeKeys, let kd = handshake.keyDerivation,
              let hsSecret = handshake.handshakeSecret else {
            throw TLSError.internalFailure(reason: "handshake keys unavailable")
        }
        while phase == .sentServerHello {
            if let message = try handshakeMessages.next() {
                try handleClientHandshakeMessage(message, keys: keys, kd: kd, hsSecret: hsSecret)
                continue
            }
            guard let record = try records.next() else { return }
            switch record.contentType {
            case TLSContentType.changeCipherSpec:
                try consumeChangeCipherSpec(record)
            case TLSContentType.applicationData:
                let fragment = try TLSRecordCrypto.decryptHandshakeRecord(
                    ciphertext: record.payload,
                    key: SymmetricKey(data: keys.clientKey),
                    iv: keys.clientIV,
                    seqNum: handshake.clientHandshakeSeqNum,
                    recordHeader: record.header,
                    cipherSuite: chosenCipherSuite
                )
                handshake.clientHandshakeSeqNum &+= 1
                try handshakeMessages.append(fragment)
            case TLSContentType.alert:
                throw TLSError.receivedAlert(record.payload)
            default:
                throw TLSError.peerViolation(.unexpectedMessage, reason: "expected an encrypted handshake record, got content type \(record.contentType)")
            }
        }
    }

    private func handleClientHandshakeMessage(
        _ message: TLSHandshakeMessage,
        keys: TLS13HandshakeKeys,
        kd: TLS13KeyDerivation,
        hsSecret: Data
    ) throws {
        guard message.type == TLSHandshakeType.finished else {
            handshake.transcript.append(message.raw)
            return
        }

        let received = message.body
        let expected = kd.clientFinishedPayload(
            clientTrafficSecret: keys.clientTrafficSecret,
            transcript: handshake.transcript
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
        guard handshakeMessages.isEmpty else {
            throw TLSError.peerViolation(.unexpectedMessage, reason: "handshake data follows client Finished before the key change")
        }

        let appKeys = kd.deriveApplicationKeys(
            handshakeSecret: hsSecret,
            fullTranscript: handshake.transcript
        )
        handshake.applicationKeys = appKeys
        handshake.transcript.append(message.raw)

        completeHandshake(applicationKeys: appKeys)
    }

    private func completeHandshake(applicationKeys: TLS13ApplicationKeys) {
        let record = TLSRecordConnection(
            clientKey: applicationKeys.clientKey,
            clientIV: applicationKeys.clientIV,
            serverKey: applicationKeys.serverKey,
            serverIV: applicationKeys.serverIV,
            cipherSuite: chosenCipherSuite,
            clientAppSecret: applicationKeys.clientTrafficSecret,
            serverAppSecret: applicationKeys.serverTrafficSecret,
            direction: .server
        )
        record.publishNegotiatedALPN(negotiatedALPN)
        let trailer = records.takeRemainder()

        transition(to: .established)
        delegate?.tlsServer(
            self,
            didCompleteHandshake: record,
            sni: sni ?? "",
            alpn: negotiatedALPN,
            clientFinishedHandshakeTrailer: trailer
        )
    }

    // MARK: - Output Helpers

    package func emitPlainHandshakeRecord(_ payload: Data) {
        var record = Data(capacity: 5 + payload.count)
        record.append(TLSContentType.handshake)
        record.append(0x03); record.append(0x03)
        record.append(UInt8((payload.count >> 8) & 0xFF))
        record.append(UInt8(payload.count & 0xFF))
        record.append(payload)
        delegate?.tlsServer(self, didProduceOutput: record)
    }

    private func emitChangeCipherSpec() {
        let ccs = Data([TLSContentType.changeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01])
        delegate?.tlsServer(self, didProduceOutput: ccs)
    }

    private func encryptHandshakeRecord(
        content: Data,
        contentType: UInt8,
        keys: TLS13HandshakeKeys,
        kd: TLS13KeyDerivation
    ) throws -> Data {
        var inner = content
        inner.append(contentType)
        let encryptedLen = inner.count + 16
        var nonce = keys.serverIV
        let seqNum = handshake.serverHandshakeSeqNum
        handshake.serverHandshakeSeqNum &+= 1
        for i in 0..<8 {
            nonce[nonce.count - 8 + i] ^= UInt8((seqNum >> ((7 - i) * 8)) & 0xFF)
        }
        let aad = Data([
            TLSContentType.applicationData, 0x03, 0x03,
            UInt8((encryptedLen >> 8) & 0xFF),
            UInt8(encryptedLen & 0xFF),
        ])
        let symmetricKey = SymmetricKey(data: keys.serverKey)

        let (ct, tag) = try seal(plaintext: inner, nonce: nonce, aad: aad, key: symmetricKey)
        var record = Data(capacity: 5 + encryptedLen)
        record.append(aad)
        record.append(ct)
        record.append(tag)
        return record
    }

    private func seal(plaintext: Data, nonce: Data, aad: Data, key: SymmetricKey) throws -> (Data, Data) {
        if TLSCipherSuite.isChaCha20(chosenCipherSuite) {
            let n = try ChaChaPoly.Nonce(data: nonce)
            let box = try ChaChaPoly.seal(plaintext, using: key, nonce: n, authenticating: aad)
            return (Data(box.ciphertext), Data(box.tag))
        }
        let n = try AES.GCM.Nonce(data: nonce)
        let box = try AES.GCM.seal(plaintext, using: key, nonce: n, authenticating: aad)
        return (Data(box.ciphertext), Data(box.tag))
    }

    private func appendToTranscript(_ message: Data) {
        handshake.transcript.append(message)
    }

    private func synthesizeMessageHashRecord(hash: Data) -> Data {
        var out = Data()
        out.append(TLSHandshakeType.messageHash)
        out.append(0x00)
        out.append(UInt8((hash.count >> 8) & 0xFF))
        out.append(UInt8(hash.count & 0xFF))
        out.append(hash)
        return out
    }

    // MARK: - Failure

    private func failHandshake(_ error: TLSError) {
        let failedPhase = phase
        guard transition(to: .failed) else { return }
        if let alert = error.alert, let record = alertRecord(alert, in: failedPhase) {
            delegate?.tlsServer(self, didProduceOutput: record)
        }
        delegate?.tlsServer(self, didFail: error)
    }

    package func sendAlertAndFail(_ alert: TLSAlert, reason: String) {
        failHandshake(.peerViolation(alert, reason: reason))
    }

    private func alertRecord(_ alert: TLSAlert, in phase: Phase) -> Data? {
        let payload = TLSServerHelloBuilder.alert(level: TLSAlertLevel.fatal, description: alert.rawValue)
        if phase == .sentServerHello {
            guard let keys = handshake.handshakeKeys, let kd = handshake.keyDerivation else { return nil }
            return try? encryptHandshakeRecord(content: payload, contentType: TLSContentType.alert, keys: keys, kd: kd)
        }
        var record = Data(capacity: 5 + payload.count)
        record.append(TLSContentType.alert)
        record.append(0x03); record.append(0x03)
        record.append(UInt8((payload.count >> 8) & 0xFF))
        record.append(UInt8(payload.count & 0xFF))
        record.append(payload)
        return record
    }
}
