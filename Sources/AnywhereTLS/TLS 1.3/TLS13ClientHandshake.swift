//
//  TLS13ClientHandshake.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation
import CryptoKit
import Security
import AnywhereBase

// MARK: - TLS13SessionTicket

package nonisolated struct TLS13SessionTicket: Sendable {
    package let ticket: Data
    package let nonce: Data
    package let preSharedKey: Data
    package let cipherSuite: UInt16
    package let lifetime: UInt32
    package let ageAdd: UInt32
}

// MARK: - TLS13ClientHandshake

package nonisolated struct TLS13ClientHandshake {

    // MARK: Configuration

    package enum Epoch: Sendable, Equatable {
        case initial
        case handshake
        case application
    }

    package struct KeyShares {
        package var x25519: Curve25519.KeyAgreement.PrivateKey?
        package var p256: P256.KeyAgreement.PrivateKey?
        package var p384: P384.KeyAgreement.PrivateKey?
        package var p521: P521.KeyAgreement.PrivateKey?
        package var mlkem768: MLKEM768.PrivateKey?

        package init(
            x25519: Curve25519.KeyAgreement.PrivateKey? = nil,
            p256: P256.KeyAgreement.PrivateKey? = nil,
            p384: P384.KeyAgreement.PrivateKey? = nil,
            p521: P521.KeyAgreement.PrivateKey? = nil,
            mlkem768: MLKEM768.PrivateKey? = nil
        ) {
            self.x25519 = x25519
            self.p256 = p256
            self.p384 = p384
            self.p521 = p521
            self.mlkem768 = mlkem768
        }
    }

    package struct PreSharedKey {
        package var secret: Data
        package var cipherSuite: UInt16

        package init(secret: Data, cipherSuite: UInt16) {
            self.secret = secret
            self.cipherSuite = cipherSuite
        }
    }

    package struct EncryptedClientHello {
        package var innerClientHello: Data
        package var innerRandom: Data

        package init(innerClientHello: Data, innerRandom: Data) {
            self.innerClientHello = innerClientHello
            self.innerRandom = innerRandom
        }
    }

    package enum EncryptedClientHelloOutcome {
        case accepted
        case rejected(retryConfigList: Data?)
    }

    package struct Offer {
        package var clientHello: Data
        package var sessionID: Data
        package var keyShares: KeyShares
        package var applicationProtocols: [String]
        package var requiresApplicationProtocol: Bool
        package var signatureAlgorithms: Set<UInt16>
        package var acceptsCompressedCertificate: Bool
        package var preSharedKey: PreSharedKey?
        package var encryptedClientHello: EncryptedClientHello?

        package init(
            clientHello: Data,
            sessionID: Data,
            keyShares: KeyShares,
            applicationProtocols: [String],
            requiresApplicationProtocol: Bool,
            signatureAlgorithms: Set<UInt16>,
            acceptsCompressedCertificate: Bool,
            preSharedKey: PreSharedKey? = nil,
            encryptedClientHello: EncryptedClientHello? = nil
        ) {
            self.clientHello = clientHello
            self.sessionID = sessionID
            self.keyShares = keyShares
            self.applicationProtocols = applicationProtocols
            self.requiresApplicationProtocol = requiresApplicationProtocol
            self.signatureAlgorithms = signatureAlgorithms
            self.acceptsCompressedCertificate = acceptsCompressedCertificate
            self.preSharedKey = preSharedKey
            self.encryptedClientHello = encryptedClientHello
        }
    }

    package enum Authentication {
        case certificateChain
        case publicKey(@Sendable (_ certificates: [Data]) throws(TLSError) -> Data)
        case unverified
    }

    package enum Output {
        case send(Data, epoch: Epoch)
        case installHandshakeSecrets(cipherSuite: UInt16, client: Data, server: Data)
        case installApplicationSecrets(cipherSuite: UInt16, client: Data, server: Data, exporter: Data)
        case encryptedExtensions(TLSEncryptedExtensions)
        case authenticatePeer(certificates: [Data])
        case sessionTicket(TLS13SessionTicket)
        case complete
    }

    // MARK: State

    private enum State: CustomStringConvertible {
        case idle
        case awaitingServerHello
        case awaitingEncryptedExtensions
        case awaitingCertificateRequestOrCertificate
        case awaitingCertificate
        case awaitingCertificateVerify
        case awaitingFinished
        case awaitingPeerAuthentication
        case complete
        case failed

        var description: String {
            switch self {
            case .idle: "not started"
            case .awaitingServerHello: "awaiting ServerHello"
            case .awaitingEncryptedExtensions: "awaiting EncryptedExtensions"
            case .awaitingCertificateRequestOrCertificate: "awaiting Certificate"
            case .awaitingCertificate: "awaiting Certificate"
            case .awaitingCertificateVerify: "awaiting CertificateVerify"
            case .awaitingFinished: "awaiting Finished"
            case .awaitingPeerAuthentication: "authenticating the peer"
            case .complete: "after the handshake"
            case .failed: "after a failure"
            }
        }
    }

    private struct Retry {
        let group: UInt16?
        let cipherSuite: UInt16
    }

    private let offer: Offer
    private let authentication: Authentication
    private var state: State = .idle
    private var keyShares: KeyShares
    private var retry: Retry?

    private var transcript = Data()
    private var keyDerivation: TLS13KeyDerivation?
    private var handshakeSecret: Data?
    private var clientHandshakeTrafficSecret: Data?
    private var serverHandshakeTrafficSecret: Data?
    private var resumptionMasterSecret: Data?
    private var clientCertificateRequested = false
    private var peerPublicKey: Data?

    package private(set) var cipherSuite: UInt16 = 0
    package private(set) var applicationProtocol: String?
    package private(set) var isResumed = false
    package private(set) var peerCertificates: [Data] = []
    package private(set) var encryptedClientHelloOutcome: EncryptedClientHelloOutcome?

    package var isEncryptedClientHelloRejected: Bool {
        if case .rejected = encryptedClientHelloOutcome { return true }
        return false
    }

    package var isComplete: Bool {
        if case .complete = state { return true }
        return false
    }

    // MARK: Initialization

    package init(offer: Offer, authentication: Authentication) {
        self.offer = offer
        self.authentication = authentication
        self.keyShares = offer.keyShares
    }

    // MARK: - Driving

    package mutating func start() throws(TLSError) -> [Output] {
        guard case .idle = state else {
            throw .internalFailure(reason: "handshake already started")
        }
        transcript = offer.clientHello
        state = .awaitingServerHello
        return [.send(offer.clientHello, epoch: .initial)]
    }

    package mutating func receive(_ message: TLSHandshakeMessage, at epoch: Epoch) throws(TLSError) -> [Output] {
        do {
            return try process(message, at: epoch)
        } catch {
            state = .failed
            throw error
        }
    }

    package mutating func peerAuthenticated() throws(TLSError) -> [Output] {
        guard case .awaitingPeerAuthentication = state else {
            throw .internalFailure(reason: "unexpected peer authentication result")
        }
        do {
            return try finish()
        } catch {
            state = .failed
            throw error
        }
    }

    private mutating func process(_ message: TLSHandshakeMessage, at epoch: Epoch) throws(TLSError) -> [Output] {
        switch (state, message.type) {
        case (.awaitingServerHello, TLSHandshakeType.serverHello):
            try require(.initial, epoch, for: message)
            return try receiveServerHello(message)

        case (.awaitingEncryptedExtensions, TLSHandshakeType.encryptedExtensions):
            try require(.handshake, epoch, for: message)
            return try receiveEncryptedExtensions(message)

        case (.awaitingCertificateRequestOrCertificate, TLSHandshakeType.certificateRequest):
            try require(.handshake, epoch, for: message)
            return try receiveCertificateRequest(message)

        case (.awaitingCertificateRequestOrCertificate, TLSHandshakeType.certificate),
             (.awaitingCertificate, TLSHandshakeType.certificate):
            try require(.handshake, epoch, for: message)
            return try receiveCertificate(message, body: message.body)

        case (.awaitingCertificateRequestOrCertificate, TLSHandshakeType.compressedCertificate) where offer.acceptsCompressedCertificate,
             (.awaitingCertificate, TLSHandshakeType.compressedCertificate) where offer.acceptsCompressedCertificate:
            try require(.handshake, epoch, for: message)
            return try receiveCertificate(message, body: TLSCertificateMessage.decompress(message.body))

        case (.awaitingCertificateVerify, TLSHandshakeType.certificateVerify):
            try require(.handshake, epoch, for: message)
            return try receiveCertificateVerify(message)

        case (.awaitingFinished, TLSHandshakeType.finished):
            try require(.handshake, epoch, for: message)
            return try receiveFinished(message)

        case (.complete, TLSHandshakeType.newSessionTicket):
            try require(.application, epoch, for: message)
            return try receiveNewSessionTicket(message)

        default:
            throw .peerViolation(.unexpectedMessage, reason: "unexpected handshake message type \(message.type) \(state)")
        }
    }

    private func require(_ expected: Epoch, _ epoch: Epoch, for message: TLSHandshakeMessage) throws(TLSError) {
        guard epoch == expected else {
            throw .peerViolation(.unexpectedMessage, reason: "handshake message type \(message.type) at the \(epoch) level, expected \(expected)")
        }
    }

    // MARK: - ServerHello

    private mutating func receiveServerHello(_ message: TLSHandshakeMessage) throws(TLSError) -> [Output] {
        let hello = try TLSServerHello(body: message.body)
        if hello.isHelloRetryRequest {
            return try receiveHelloRetryRequest(message, hello)
        }
        let keyShare = try hello.keyShareForTLS13(echoing: offer.sessionID)
        if let retry {
            guard hello.cipherSuite == retry.cipherSuite else {
                throw .peerViolation(.illegalParameter, reason: String(format: "ServerHello cipher suite 0x%04x differs from the HelloRetryRequest", hello.cipherSuite))
            }
            if let group = retry.group, keyShare.group != group {
                throw .peerViolation(.illegalParameter, reason: String(format: "ServerHello key-share group 0x%04x differs from the HelloRetryRequest", keyShare.group))
            }
        }

        if let index = hello.preSharedKeyIndex {
            guard let preSharedKey = offer.preSharedKey, index == 0 else {
                throw .peerViolation(.illegalParameter, reason: "invalid pre_shared_key extension in ServerHello")
            }
            guard hello.cipherSuite == preSharedKey.cipherSuite else {
                throw .peerViolation(.illegalParameter, reason: String(format: "PSK accepted but cipher suite 0x%04x differs from ticket suite 0x%04x", hello.cipherSuite, preSharedKey.cipherSuite))
            }
            isResumed = true
        }

        let sharedSecret = try sharedSecret(with: keyShare)
        let keyDerivation = TLS13KeyDerivation(cipherSuite: hello.cipherSuite)
        var effectiveClientHello = offer.clientHello
        if let encryptedClientHello = offer.encryptedClientHello {
            if Self.confirmsAcceptance(of: encryptedClientHello, serverHello: message.raw, keyDerivation: keyDerivation) {
                encryptedClientHelloOutcome = .accepted
                effectiveClientHello = encryptedClientHello.innerClientHello
                transcript = effectiveClientHello
            } else {
                encryptedClientHelloOutcome = .rejected(retryConfigList: nil)
            }
        }
        try requireOffered(hello.cipherSuite, in: effectiveClientHello)
        transcript.append(message.raw)
        let (handshakeSecret, keys) = keyDerivation.deriveHandshakeKeys(
            sharedSecret: sharedSecret,
            transcript: transcript,
            psk: isResumed ? offer.preSharedKey?.secret : nil
        )

        self.cipherSuite = hello.cipherSuite
        self.keyDerivation = keyDerivation
        self.handshakeSecret = handshakeSecret
        self.clientHandshakeTrafficSecret = keys.clientTrafficSecret
        self.serverHandshakeTrafficSecret = keys.serverTrafficSecret
        state = .awaitingEncryptedExtensions

        return [.installHandshakeSecrets(
            cipherSuite: hello.cipherSuite,
            client: keys.clientTrafficSecret,
            server: keys.serverTrafficSecret
        )]
    }

    private func requireOffered(_ cipherSuite: UInt16, in clientHello: Data) throws(TLSError) {
        guard let offered = TLSClientHelloParser.offeredCipherSuites(in: clientHello) else {
            throw .internalFailure(reason: "ClientHello cannot be read back")
        }
        guard offered.contains(cipherSuite) else {
            throw .peerViolation(.illegalParameter, reason: String(format: "server selected cipher suite 0x%04x, which was not offered", cipherSuite))
        }
    }

    // MARK: - HelloRetryRequest

    private mutating func receiveHelloRetryRequest(_ message: TLSHandshakeMessage, _ hello: TLSServerHello) throws(TLSError) -> [Output] {
        guard retry == nil else {
            throw .peerViolation(.unexpectedMessage, reason: "second HelloRetryRequest")
        }
        guard offer.preSharedKey == nil, offer.encryptedClientHello == nil else {
            throw .helloRetryRequest
        }
        try hello.validateForTLS13(echoing: offer.sessionID)
        try requireOffered(hello.cipherSuite, in: offer.clientHello)
        guard let rewriter = TLSClientHelloRetry(clientHello: offer.clientHello) else {
            throw .internalFailure(reason: "ClientHello cannot be read back")
        }
        guard hello.retryGroup != nil || hello.cookie != nil else {
            throw .peerViolation(.illegalParameter, reason: "HelloRetryRequest changes nothing in the ClientHello")
        }

        var keyShare: TLSClientHelloRetry.KeyShare?
        if let group = hello.retryGroup {
            guard rewriter.supportedGroups.contains(group) else {
                throw .peerViolation(.illegalParameter, reason: String(format: "HelloRetryRequest selects group 0x%04x, which was not offered", group))
            }
            guard !rewriter.keyShareGroups.contains(group) else {
                throw .peerViolation(.illegalParameter, reason: String(format: "HelloRetryRequest selects group 0x%04x, which already had a key share", group))
            }
            keyShare = try makeKeyShare(for: group)
        }
        guard let clientHello = rewriter.clientHello(replacingKeyShareWith: keyShare, cookie: hello.cookie) else {
            throw .internalFailure(reason: "second ClientHello cannot be built")
        }

        let keyDerivation = TLS13KeyDerivation(cipherSuite: hello.cipherSuite)
        let digest = keyDerivation.transcriptHash(offer.clientHello)
        transcript = Self.message(TLSHandshakeType.messageHash, body: digest)
        transcript.append(message.raw)
        transcript.append(clientHello)
        retry = Retry(group: hello.retryGroup, cipherSuite: hello.cipherSuite)
        return [.send(clientHello, epoch: .initial)]
    }

    private mutating func makeKeyShare(for group: UInt16) throws(TLSError) -> TLSClientHelloRetry.KeyShare {
        var keys = KeyShares()
        let keyExchange: Data
        switch group {
        case TLSNamedGroup.x25519:
            let key = Curve25519.KeyAgreement.PrivateKey()
            keys.x25519 = key
            keyExchange = key.publicKey.rawRepresentation
        case TLSNamedGroup.secp256:
            let key = P256.KeyAgreement.PrivateKey()
            keys.p256 = key
            keyExchange = key.publicKey.x963Representation
        case TLSNamedGroup.secp384:
            let key = P384.KeyAgreement.PrivateKey()
            keys.p384 = key
            keyExchange = key.publicKey.x963Representation
        case TLSNamedGroup.secp521:
            let key = P521.KeyAgreement.PrivateKey()
            keys.p521 = key
            keyExchange = key.publicKey.x963Representation
        case TLSNamedGroup.x25519MLKEM768:
            guard let mlkemKey = try? MLKEM768.PrivateKey.seeded() else {
                throw .internalFailure(reason: "failed to generate the ML-KEM key")
            }
            let key = Curve25519.KeyAgreement.PrivateKey()
            keys.x25519 = key
            keys.mlkem768 = mlkemKey
            keyExchange = Data(mlkemKey.publicKey.rawRepresentation) + key.publicKey.rawRepresentation
        default:
            throw .peerViolation(.illegalParameter, reason: String(format: "HelloRetryRequest selects unsupported group 0x%04x", group))
        }
        keyShares = keys
        return TLSClientHelloRetry.KeyShare(group: group, keyExchange: keyExchange)
    }

    // MARK: - Key Agreement

    private func sharedSecret(with keyShare: TLSServerHello.KeyShare) throws(TLSError) -> Data {
        let keys = keyShares
        do {
            switch keyShare.group {
            case TLSNamedGroup.x25519:
                guard let privateKey = keys.x25519 else { break }
                let publicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: keyShare.keyExchange)
                return try privateKey.sharedSecretFromKeyAgreement(with: publicKey).withUnsafeBytes { Data($0) }

            case TLSNamedGroup.secp256:
                guard let privateKey = keys.p256 else { break }
                let publicKey = try P256.KeyAgreement.PublicKey(x963Representation: keyShare.keyExchange)
                return try privateKey.sharedSecretFromKeyAgreement(with: publicKey).withUnsafeBytes { Data($0) }

            case TLSNamedGroup.secp384:
                guard let privateKey = keys.p384 else { break }
                let publicKey = try P384.KeyAgreement.PublicKey(x963Representation: keyShare.keyExchange)
                return try privateKey.sharedSecretFromKeyAgreement(with: publicKey).withUnsafeBytes { Data($0) }

            case TLSNamedGroup.secp521:
                guard let privateKey = keys.p521 else { break }
                let publicKey = try P521.KeyAgreement.PublicKey(x963Representation: keyShare.keyExchange)
                return try privateKey.sharedSecretFromKeyAgreement(with: publicKey).withUnsafeBytes { Data($0) }

            case TLSNamedGroup.x25519MLKEM768:
                guard let privateKey = keys.x25519, let mlkemPrivateKey = keys.mlkem768 else { break }
                guard keyShare.keyExchange.count == 1120 else {
                    throw TLSError.peerViolation(.illegalParameter, reason: "X25519MLKEM768 key share has \(keyShare.keyExchange.count) bytes")
                }
                let publicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: keyShare.keyExchange.suffix(32))
                let classical = try privateKey.sharedSecretFromKeyAgreement(with: publicKey).withUnsafeBytes { Data($0) }
                let postQuantum = try mlkemPrivateKey.decapsulate(Data(keyShare.keyExchange.prefix(1088))).withUnsafeBytes { Data($0) }
                return postQuantum + classical

            default:
                break
            }
        } catch let error as TLSError {
            throw error
        } catch {
            throw .peerViolation(.illegalParameter, reason: String(format: "invalid server key share for group 0x%04x", keyShare.group))
        }
        throw .peerViolation(.illegalParameter, reason: String(format: "server chose unsupported key-share group 0x%04x", keyShare.group))
    }

    private static func confirmsAcceptance(
        of encryptedClientHello: EncryptedClientHello,
        serverHello: Data,
        keyDerivation: TLS13KeyDerivation
    ) -> Bool {
        let confirmationRange = 30..<38
        guard serverHello.count >= confirmationRange.upperBound else { return false }
        let bytes = [UInt8](serverHello)

        var input = encryptedClientHello.innerClientHello
        input.append(contentsOf: bytes[..<confirmationRange.lowerBound])
        input.append(Data(repeating: 0, count: confirmationRange.count))
        input.append(contentsOf: bytes[confirmationRange.upperBound...])

        let secret = keyDerivation.extract(inputKeyMaterial: encryptedClientHello.innerRandom, salt: Data()).key
        let expected = keyDerivation.expandLabel(
            secret: secret,
            label: "ech accept confirmation",
            context: keyDerivation.transcriptHash(input),
            length: confirmationRange.count
        )
        return constantTimeEqual(expected, Data(bytes[confirmationRange]))
    }

    // MARK: - EncryptedExtensions

    private mutating func receiveEncryptedExtensions(_ message: TLSHandshakeMessage) throws(TLSError) -> [Output] {
        let extensions = try TLSEncryptedExtensions(body: message.body)
        try TLSApplicationProtocol.check(
            extensions.applicationProtocol,
            offered: offer.applicationProtocols,
            isRequired: offer.requiresApplicationProtocol
        )
        applicationProtocol = extensions.applicationProtocol
        if isEncryptedClientHelloRejected {
            encryptedClientHelloOutcome = .rejected(retryConfigList: extensions.echRetryConfigList)
        }
        transcript.append(message.raw)
        state = isResumed ? .awaitingFinished : .awaitingCertificateRequestOrCertificate
        return [.encryptedExtensions(extensions)]
    }

    // MARK: - Certificate

    private mutating func receiveCertificateRequest(_ message: TLSHandshakeMessage) throws(TLSError) -> [Output] {
        var reader = TLSByteReader(message.body)
        guard let context = reader.readUInt8LengthPrefixed(),
              reader.readUInt16LengthPrefixed() != nil,
              reader.isEmpty else {
            throw .peerViolation(.decodeError, reason: "CertificateRequest malformed")
        }
        guard context.isEmpty else {
            throw .peerViolation(.illegalParameter, reason: "CertificateRequest carries a context during the handshake")
        }
        clientCertificateRequested = true
        transcript.append(message.raw)
        state = .awaitingCertificate
        return []
    }

    private mutating func receiveCertificate(_ message: TLSHandshakeMessage, body: Data) throws(TLSError) -> [Output] {
        let certificates = try TLSCertificateMessage(body: body).certificates
        guard !certificates.isEmpty else {
            throw .peerViolation(.decodeError, reason: "server sent an empty certificate list")
        }
        if case .publicKey(let publicKey) = authentication {
            peerPublicKey = try publicKey(certificates)
        }
        peerCertificates = certificates
        transcript.append(message.raw)
        state = .awaitingCertificateVerify
        return []
    }

    private mutating func receiveCertificateVerify(_ message: TLSHandshakeMessage) throws(TLSError) -> [Output] {
        let verify = try TLSCertificateVerify(body: message.body)
        guard offer.signatureAlgorithms.contains(verify.algorithm) else {
            throw .peerViolation(.illegalParameter, reason: String(format: "CertificateVerify uses signature algorithm 0x%04x, which is not acceptable", verify.algorithm))
        }

        let failure: TLSError?
        switch authentication {
        case .certificateChain:
            guard let leaf = peerCertificates.first.flatMap({ SecCertificateCreateWithData(nil, $0 as CFData) }) else {
                throw .peerViolation(.badCertificate, reason: "server certificate cannot be parsed")
            }
            failure = TLS13CertificateVerifier.verify(
                transcriptBeforeCertVerify: transcript,
                algorithm: verify.algorithm,
                signature: verify.signature,
                serverCertificates: [leaf],
                keyDerivation: keyDerivation
            )
        case .publicKey:
            failure = TLS13CertificateVerifier.verify(
                transcriptBeforeCertVerify: transcript,
                algorithm: verify.algorithm,
                signature: verify.signature,
                pinnedPublicKey: peerPublicKey,
                keyDerivation: keyDerivation
            )
        case .unverified:
            failure = nil
        }
        if let failure {
            throw failure
        }

        transcript.append(message.raw)
        state = .awaitingFinished
        return []
    }

    // MARK: - Finished

    private mutating func receiveFinished(_ message: TLSHandshakeMessage) throws(TLSError) -> [Output] {
        guard let keyDerivation, let serverHandshakeTrafficSecret else {
            throw .internalFailure(reason: "handshake secrets unavailable at server Finished")
        }
        let expected = keyDerivation.finishedPayload(trafficSecret: serverHandshakeTrafficSecret, transcript: transcript)
        guard Self.constantTimeEqual(message.body, expected) else {
            throw .peerViolation(.decryptError, reason: "server Finished verification failed")
        }
        transcript.append(message.raw)

        if case .certificateChain = authentication, !isResumed {
            state = .awaitingPeerAuthentication
            return [.authenticatePeer(certificates: peerCertificates)]
        }
        return try finish()
    }

    private mutating func finish() throws(TLSError) -> [Output] {
        guard let keyDerivation, let handshakeSecret, let clientHandshakeTrafficSecret else {
            throw .internalFailure(reason: "handshake secrets unavailable at server Finished")
        }
        if case .rejected(let retryConfigList) = encryptedClientHelloOutcome {
            throw .ech(.rejected(retryConfigList: retryConfigList))
        }
        let application = keyDerivation.deriveApplicationMaterial(handshakeSecret: handshakeSecret, fullTranscript: transcript)

        var flight = Data()
        if clientCertificateRequested {
            let certificate = Self.message(TLSHandshakeType.certificate, body: Data([0x00, 0x00, 0x00, 0x00]))
            transcript.append(certificate)
            flight.append(certificate)
        }
        let finished = Self.message(
            TLSHandshakeType.finished,
            body: keyDerivation.finishedPayload(trafficSecret: clientHandshakeTrafficSecret, transcript: transcript)
        )
        transcript.append(finished)
        flight.append(finished)

        let derived = keyDerivation.deriveSecret(secret: SymmetricKey(data: handshakeSecret), label: "derived", messages: Data())
        let masterKey = keyDerivation.extract(
            inputKeyMaterial: Data(repeating: 0, count: keyDerivation.hashLength),
            salt: derived
        ).key
        resumptionMasterSecret = keyDerivation.deriveSecret(secret: masterKey, label: "res master", messages: transcript)

        state = .complete
        return [
            .installApplicationSecrets(
                cipherSuite: cipherSuite,
                client: application.keys.clientTrafficSecret,
                server: application.keys.serverTrafficSecret,
                exporter: application.exporterMasterSecret
            ),
            .send(flight, epoch: .handshake),
            .complete,
        ]
    }

    // MARK: - Session Tickets

    private func receiveNewSessionTicket(_ message: TLSHandshakeMessage) throws(TLSError) -> [Output] {
        var reader = TLSByteReader(message.body)
        guard let lifetime = reader.readBytes(4),
              let ageAdd = reader.readBytes(4),
              let nonce = reader.readUInt8LengthPrefixed(),
              let ticket = reader.readUInt16LengthPrefixed(), !ticket.isEmpty,
              reader.readUInt16LengthPrefixed() != nil,
              reader.isEmpty else {
            throw .peerViolation(.decodeError, reason: "NewSessionTicket malformed")
        }
        guard let keyDerivation, let resumptionMasterSecret else {
            throw .internalFailure(reason: "resumption secret unavailable")
        }
        let preSharedKey = keyDerivation.expandLabel(
            secret: SymmetricKey(data: resumptionMasterSecret),
            label: "resumption",
            context: nonce,
            length: keyDerivation.hashLength
        )
        return [.sessionTicket(TLS13SessionTicket(
            ticket: ticket,
            nonce: nonce,
            preSharedKey: preSharedKey,
            cipherSuite: cipherSuite,
            lifetime: Self.uint32(lifetime),
            ageAdd: Self.uint32(ageAdd)
        ))]
    }

    // MARK: - Helpers

    private static func message(_ type: UInt8, body: Data) -> Data {
        var message = Data(capacity: TLSHandshakeMessage.headerLength + body.count)
        message.append(type)
        message.append(UInt8((body.count >> 16) & 0xFF))
        message.append(UInt8((body.count >> 8) & 0xFF))
        message.append(UInt8(body.count & 0xFF))
        message.append(body)
        return message
    }

    private static func uint32(_ data: Data) -> UInt32 {
        data.reduce(0) { $0 << 8 | UInt32($1) }
    }

    private static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var difference: UInt8 = 0
        for (left, right) in zip(lhs, rhs) {
            difference |= left ^ right
        }
        return difference == 0
    }
}
