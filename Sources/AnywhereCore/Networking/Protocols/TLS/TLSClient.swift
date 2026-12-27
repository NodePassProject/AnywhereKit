//
//  TLSClient.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation
import CryptoKit
import Security
import Synchronization
import AnywhereBase

// MARK: - TLSClientCustomization

package nonisolated struct TLSClientCustomization: Sendable {
    package var sessionID: @Sendable (_ random: Data, _ keyShare: Curve25519.KeyAgreement.PrivateKey, _ clientHello: Data) throws -> Data
    package var serverPublicKey: @Sendable (_ certificates: [Data]) throws(TLSError) -> Data
    package var signatureAlgorithms: Set<UInt16>
    package var describeFailure: @Sendable (_ error: any Error, _ endpoint: String?) -> any Error

    package init(
        sessionID: @escaping @Sendable (_ random: Data, _ keyShare: Curve25519.KeyAgreement.PrivateKey, _ clientHello: Data) throws -> Data,
        serverPublicKey: @escaping @Sendable (_ certificates: [Data]) throws(TLSError) -> Data,
        signatureAlgorithms: Set<UInt16>,
        describeFailure: @escaping @Sendable (_ error: any Error, _ endpoint: String?) -> any Error
    ) {
        self.sessionID = sessionID
        self.serverPublicKey = serverPublicKey
        self.signatureAlgorithms = signatureAlgorithms
        self.describeFailure = describeFailure
    }
}

// MARK: - TLSClient

package actor TLSClient {
    package let configuration: TLSConfiguration
    package let customization: TLSClientCustomization?

    // MARK: Lifecycle

    private enum Phase: PhaseTransitionable {
        case idle, connecting, established, failed, cancelled

        static func canTransition(from old: Phase, to new: Phase) -> Bool {
            switch (old, new) {
            case (.idle, .connecting),
                 (.connecting, .established),
                 (.connecting, .failed):
                return true
            case (_, .cancelled):
                return old != .cancelled
            default:
                return false
            }
        }
    }

    private struct State: PhaseHolding {
        var phase: Phase = .idle
        var connection: (any ByteTransport)?
    }
    private nonisolated let state = Mutex(State())

    package nonisolated var connection: (any ByteTransport)? { state.withLock { $0.connection } }

    private nonisolated func adoptTransport(_ transport: any ByteTransport) {
        let adopted = state.withLock { state -> Bool in
            switch state.phase {
            case .cancelled, .failed:
                return false
            case .idle, .connecting, .established:
                state.connection = transport
                return true
            }
        }
        if !adopted { transport.cancel() }
    }

    private func claimConnect() throws {
        try state.withLock { state in
            switch state.phase {
            case .idle:
                break
            case .cancelled:
                throw TLSError.cancelled
            case .connecting, .established, .failed:
                throw TLSError.internalFailure(reason: "client already used")
            }
            state.transition(to: .connecting)
        }
    }

    package func commitHandshake(_ record: TLSRecordConnection) throws {
        let (committed, taken): (Bool, (any ByteTransport)?) = state.withLock { state in
            let committed = state.transition(to: .established)
            let taken = state.connection
            state.connection = nil
            return (committed, taken)
        }
        guard committed else {
            taken?.cancel()
            record.cancel()
            throw TLSError.cancelled
        }
        record.adoptTransport(taken)
    }

    package var ephemeralPrivateKey: Curve25519.KeyAgreement.PrivateKey?
    private var offer: TLS13ClientHandshake.Offer?

    package var clientFinishedSent = false
    package var changeCipherSpecSent = false

    package var echContext: ECHClientContext?
    private var resolvedECHConfigList: Data?

    package var tls13Protection: TLS13HandshakeProtection?
    package var tls12ClientProtection: TLS12RecordProtection?

    package var clientRandom: Data?
    package var serverRandom: Data?
    package var masterSecret: Data?
    package var tls12CipherSuite: UInt16 = 0
    package var negotiatedVersion: UInt16 = 0
    package var useExtendedMasterSecret = false
    package var ecdhP256PrivateKey: P256.KeyAgreement.PrivateKey?
    package var ecdhP384PrivateKey: P384.KeyAgreement.PrivateKey?
    package var tls12Transcript: Data?

    package var serverCertificates: [SecCertificate] = []

    package var records = TLSRecordFramer()
    package var handshakeMessages = TLSHandshakeReassembler(maxMessageLength: TLSClient.maxHandshakeBufferSize)
    private var receivedHandshakeBytes = 0

    package var negotiatedALPN: String = ""

    private static let supportedTLS12CipherSuites: Set<UInt16> = [
        TLSCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TLSCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TLSCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TLSCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        TLSCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        TLSCipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        TLSCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
        TLSCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        TLSCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        TLSCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        TLSCipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256,
        TLSCipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384,
        TLSCipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA,
        TLSCipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA,
    ]

    // MARK: Initialization

    package init(configuration: TLSConfiguration, customization: TLSClientCustomization? = nil) {
        self.configuration = configuration
        self.customization = customization
    }

    // MARK: - Public API

    private static let handshakeDeadline: Duration = .seconds(30)

    private static let failureAlertDeadline: Duration = .seconds(1)
    
    package static let maxHandshakeBufferSize = 1 << 18
    
    private static let tls12DowngradeSentinel = Data([0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01])

    private func withHandshakeDeadline(
        endpoint: String? = nil,
        _ handshake: @escaping @Sendable () async throws -> TLSRecordConnection
    ) async throws -> TLSRecordConnection {
        do {
            return try await withDialDeadline(Self.handshakeDeadline, onExpiry: {
                self.cancel()
            }, error: {
                TLSError.timedOut
            }, discardingLateResult: { record in
                record.cancel()
            }, operation: handshake)
        } catch {
            await sendFailureAlert(for: error)
            releaseOnFailure()
            if let customization {
                throw customization.describeFailure(error, endpoint)
            }
            throw error.traced(.tls, "handshake", subject: endpoint)
        }
    }

    private func sendFailureAlert(for error: any Error) async {
        guard let alert = (error as? TLSError)?.alert,
              let connection,
              let record = failureAlertRecord(alert) else { return }
        let deadline = Task {
            do {
                try await Task.sleep(for: Self.failureAlertDeadline)
            } catch {
                return
            }
            connection.cancel()
        }
        try? await connection.send(record)
        deadline.cancel()
    }

    private func failureAlertRecord(_ alert: TLSAlert) -> Data? {
        let payload = Data([TLSAlertLevel.fatal, alert.rawValue])
        if clientFinishedSent {
            return tls12FailureAlertRecord(payload)
        }
        guard var protection = tls13Protection else {
            return Data([TLSContentType.alert, 0x03, 0x03, 0x00, 0x02]) + payload
        }
        guard let sealed = try? protection.seal(payload, contentType: TLSContentType.alert) else { return nil }
        return changeCipherSpecSent ? sealed : Self.changeCipherSpecRecord + sealed
    }

    package static let changeCipherSpecRecord = Data([TLSContentType.changeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01])

    package func connect(host: String, port: UInt16, resolution: DialResolution) async throws -> TLSRecordConnection {
        try claimConnect()
        return try await withHandshakeDeadline(endpoint: "\(host):\(port)") {
            try await self.performConnect(host: host, port: port, resolution: resolution)
        }
    }

    private func performConnect(host: String, port: UInt16, resolution: DialResolution) async throws -> TLSRecordConnection {
        try await prepareECH()

        ephemeralPrivateKey = Curve25519.KeyAgreement.PrivateKey()
        guard let privateKey = ephemeralPrivateKey else {
            throw TLSError.internalFailure(reason: "ephemeral key unavailable")
        }

        let offer = try makeOffer(privateKey: privateKey)
        self.offer = offer

        let transport = TCPTransport(host: host, port: port, resolution: resolution)
        adoptTransport(transport)
        try await transport.connect(initialData: TLSClientHelloBuilder.wrapInTLSRecord(clientHello: offer.clientHello))

        return try await receiveServerResponse()
    }

    package func connect(overTunnel tunnel: ProxyConnection) async throws -> TLSRecordConnection {
        try claimConnect()
        return try await withHandshakeDeadline {
            try await self.performConnect(overTunnel: tunnel)
        }
    }

    package func connect(transport: any ByteTransport) async throws -> TLSRecordConnection {
        try claimConnect()
        return try await withHandshakeDeadline {
            try await self.performConnect(transport: transport)
        }
    }

    private func performConnect(overTunnel tunnel: ProxyConnection) async throws -> TLSRecordConnection {
        try await performConnect(transport: TunneledTransport(tunnel: tunnel))
    }

    private func performConnect(transport: any ByteTransport) async throws -> TLSRecordConnection {
        try await prepareECH()

        ephemeralPrivateKey = Curve25519.KeyAgreement.PrivateKey()
        guard let privateKey = ephemeralPrivateKey else {
            throw TLSError.internalFailure(reason: "ephemeral key unavailable")
        }
        adoptTransport(transport)

        let offer = try makeOffer(privateKey: privateKey)
        self.offer = offer

        guard let connection = self.connection else {
            throw TLSError.cancelled
        }
        try await connection.send(TLSClientHelloBuilder.wrapInTLSRecord(clientHello: offer.clientHello))

        return try await receiveServerResponse()
    }

    package nonisolated func cancel() {
        let victim = state.withLock { state -> (any ByteTransport)? in
            _ = state.transition(to: .cancelled)
            let connection = state.connection
            state.connection = nil
            return connection
        }
        victim?.cancel()
    }

    private func releaseOnFailure() {
        let victim = state.withLock { state -> (any ByteTransport)? in
            _ = state.transition(to: .failed)
            let connection = state.connection
            state.connection = nil
            return connection
        }
        victim?.cancel()
        clearHandshakeState()
    }

    // MARK: - ClientHello

    private func prepareECH() async throws {
        guard configuration.echIsOpportunistic else { return }
        let serverName = configuration.serverName
        let config: Data? = await ECHResolver.shared.resolveConfigList(for: serverName)
        guard let config else {
            throw TLSError.ech(.noConfigDiscovered)
        }
        self.resolvedECHConfigList = config
    }

    private func makeOffer(privateKey: Curve25519.KeyAgreement.PrivateKey) throws -> TLS13ClientHandshake.Offer {
        var random = Data(count: 32)
        guard random.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }) == errSecSuccess else {
            throw TLSError.internalFailure(reason: "failed to generate random bytes")
        }
        clientRandom = random

        var sessionId = Data(count: 32)
        guard sessionId.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }) == errSecSuccess else {
            throw TLSError.internalFailure(reason: "failed to generate session ID")
        }

        let protocols = configuration.alpn ?? ["h2", "http/1.1"]

        if configuration.echEnabled,
           let echConfigData = ECHConfigResolver.resolveImmediate(configuration.echConfig) ?? resolvedECHConfigList {
            let configs = try ECHConfigParser.parseConfigList(echConfigData)
            guard let config = ECHConfig.pick(from: configs) else {
                throw TLSError.ech(.noCompatibleConfig)
            }
            guard let cipherSuite = config.pickCipherSuite() else {
                throw TLSError.ech(.noCompatibleCipherSuite)
            }

            var innerRandom = Data(count: 32)
            guard innerRandom.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }) == errSecSuccess else {
                throw TLSError.internalFailure(reason: "failed to generate ECH inner random")
            }

            let (outerMessage, context) = try TLSClientHelloBuilder.buildECHClientHello(
                outerRandom: random,
                innerRandom: innerRandom,
                sessionId: sessionId,
                innerServerName: configuration.serverName,
                publicKey: privateKey.publicKey.rawRepresentation,
                alpn: protocols,
                config: config,
                cipherSuite: cipherSuite
            )
            self.echContext = context
            return TLS13ClientHandshake.Offer(
                clientHello: outerMessage,
                sessionID: sessionId,
                keyShares: TLS13ClientHandshake.KeyShares(x25519: privateKey),
                applicationProtocols: protocols,
                requiresApplicationProtocol: false,
                signatureAlgorithms: TLSSignatureScheme.tls13HandshakeSignatureAlgorithms,
                acceptsCompressedCertificate: true,
                encryptedClientHello: TLS13ClientHandshake.EncryptedClientHello(
                    innerClientHello: context.innerTranscriptMessage,
                    innerRandom: context.innerRandom
                )
            )
        } else if configuration.echEnabled, configuration.echConfig != nil {
            throw TLSError.ech(.malformedConfigList)
        } else if configuration.echEnabled {
            throw TLSError.ech(.noConfigDiscovered)
        }

        guard let mlkemPrivateKey = try? CryptoKit.MLKEM768.PrivateKey.seeded() else {
            throw TLSError.internalFailure(reason: "failed to generate the ML-KEM key")
        }
        let p256PrivateKey = configuration.fingerprint.sendsP256KeyShare ? P256.KeyAgreement.PrivateKey() : nil
        var clientHello = TLSClientHelloBuilder.buildRawClientHello(
            fingerprint: configuration.fingerprint,
            random: random,
            sessionId: customization == nil ? sessionId : Data(count: sessionId.count),
            serverName: configuration.serverName,
            publicKey: privateKey.publicKey.rawRepresentation,
            alpn: protocols,
            mlkemEncapsulationKey: Data(mlkemPrivateKey.publicKey.rawRepresentation),
            p256PublicKey: p256PrivateKey?.publicKey.x963Representation
        )

        if let maxVersion = configuration.maxVersion, maxVersion.rawValue <= 0x0303 {
            clientHello = TLSClientHelloBuilder.clampSupportedVersionsToTLS12(clientHello)
        }

        if let customization {
            sessionId = try customization.sessionID(random, privateKey, clientHello)
            guard TLSClientHelloBuilder.replaceSessionID(in: &clientHello, with: sessionId) else {
                throw TLSError.internalFailure(reason: "session ID does not fit the ClientHello")
            }
        }

        return TLS13ClientHandshake.Offer(
            clientHello: clientHello,
            sessionID: sessionId,
            keyShares: TLS13ClientHandshake.KeyShares(x25519: privateKey, p256: p256PrivateKey, mlkem768: mlkemPrivateKey),
            applicationProtocols: protocols,
            requiresApplicationProtocol: false,
            signatureAlgorithms: customization?.signatureAlgorithms ?? TLSSignatureScheme.tls13HandshakeSignatureAlgorithms,
            acceptsCompressedCertificate: true
        )
    }

    // MARK: - Handshake Input

    package func nextRecord(during stage: TLSError.Stage) async throws -> TLSRecord {
        while true {
            if let record = try records.next() {
                return record
            }
            guard let connection else {
                throw TLSError.cancelled
            }
            switch try await connection.receive() {
            case .bytes(let data):
                receivedHandshakeBytes += data.count
                guard receivedHandshakeBytes <= Self.maxHandshakeBufferSize else {
                    throw TLSError.peerViolation(.illegalParameter, reason: "handshake flight exceeds \(Self.maxHandshakeBufferSize) bytes")
                }
                records.append(data)
            case .end:
                throw TLSError.peerClosed(stage)
            }
        }
    }

    package func nextPlaintextHandshakeMessage(
        during stage: TLSError.Stage,
        ignoringChangeCipherSpec: Bool = false
    ) async throws -> TLSHandshakeMessage {
        while true {
            if let message = try handshakeMessages.next() {
                return message
            }
            let record = try await nextRecord(during: stage)
            switch record.contentType {
            case TLSContentType.handshake:
                try handshakeMessages.append(record.payload)
            case TLSContentType.changeCipherSpec where ignoringChangeCipherSpec && handshakeMessages.isEmpty:
                guard record.payload == Data([0x01]) else {
                    throw TLSError.peerViolation(.unexpectedMessage, reason: "malformed ChangeCipherSpec")
                }
            case TLSContentType.alert:
                throw TLSError.receivedAlert(record.payload)
            default:
                throw TLSError.peerViolation(.unexpectedMessage, reason: "unexpected content type \(record.contentType)")
            }
        }
    }

    // MARK: - Server Response Processing

    private func receiveServerResponse() async throws -> TLSRecordConnection {
        guard let offer else {
            throw TLSError.internalFailure(reason: "ClientHello unavailable")
        }
        let serverHello = try await nextPlaintextHandshakeMessage(during: .serverHello)
        guard serverHello.type == TLSHandshakeType.serverHello else {
            throw TLSError.peerViolation(.unexpectedMessage, reason: "expected ServerHello, got handshake message type \(serverHello.type)")
        }
        let hello = try TLSServerHello(body: serverHello.body)

        if hello.isHelloRetryRequest || hello.selectedVersion == TLSVersion.tls13.rawValue {
            if let maxVersion = configuration.maxVersion, maxVersion.rawValue < TLSVersion.tls13.rawValue {
                throw TLSError.peerViolation(.illegalParameter, reason: "server selected TLS 1.3, above the configured maximum")
            }
            return try await handleTLS13Handshake(serverHello: serverHello, offer: offer)
        }

        try adoptTLS12ServerHello(hello, clientHello: offer.clientHello)
        return try await handleTLS12Handshake(
            serverHello: serverHello.raw,
            clientHello: offer.clientHello
        )
    }

    // MARK: - TLS 1.2 ServerHello

    private func adoptTLS12ServerHello(_ hello: TLSServerHello, clientHello: Data) throws(TLSError) {
        if echContext != nil {
            throw .ech(.tls12Negotiated)
        }
        let version = hello.selectedVersion ?? hello.legacyVersion
        guard version == TLSVersion.tls12.rawValue else {
            throw .peerViolation(.protocolVersion, reason: "server selected unsupported TLS version 0x\(String(version, radix: 16))")
        }
        if let minVersion = configuration.minVersion, minVersion.rawValue > version {
            throw .peerViolation(.protocolVersion, reason: "server selected TLS 1.2, below the configured minimum")
        }
        if (configuration.maxVersion?.rawValue ?? TLSVersion.tls13.rawValue) >= TLSVersion.tls13.rawValue,
           hello.random.suffix(8) == Self.tls12DowngradeSentinel {
            throw .peerViolation(.illegalParameter, reason: "TLS 1.3 downgrade detected")
        }
        guard let offered = TLSClientHelloParser.offeredCipherSuites(in: clientHello) else {
            throw .internalFailure(reason: "ClientHello cannot be read back")
        }
        guard offered.contains(hello.cipherSuite) else {
            throw .peerViolation(.illegalParameter, reason: String(format: "server selected cipher suite 0x%04x, which was not offered", hello.cipherSuite))
        }
        guard Self.supportedTLS12CipherSuites.contains(hello.cipherSuite) else {
            throw .peerViolation(.illegalParameter, reason: String(format: "server selected unsupported cipher suite 0x%04x", hello.cipherSuite))
        }
        if let selected = hello.applicationProtocol {
            try TLSApplicationProtocol.check(selected, offered: configuration.alpn ?? ["h2", "http/1.1"], isRequired: false)
            negotiatedALPN = selected
        }
        serverRandom = hello.random
        tls12CipherSuite = hello.cipherSuite
        negotiatedVersion = version
        useExtendedMasterSecret = hello.extendedMasterSecret
    }

    // MARK: - Certificate Validation

    package func validateCertificate() async throws {
        if configuration.insecureSkipVerify {
            return
        }
        try await validate(chain: serverCertificates, serverName: configuration.serverName)
    }

    package func certificateChain(from certificates: [Data]) throws(TLSError) -> [SecCertificate] {
        guard !certificates.isEmpty else {
            throw .peerViolation(.decodeError, reason: "server sent an empty certificate list")
        }
        var chain: [SecCertificate] = []
        chain.reserveCapacity(certificates.count)
        for certificate in certificates {
            guard let parsed = SecCertificateCreateWithData(nil, certificate as CFData) else {
                throw .peerViolation(.badCertificate, reason: "server certificate cannot be parsed")
            }
            chain.append(parsed)
        }
        return chain
    }

    package func validate(chain: [SecCertificate], serverName: String) async throws {
        switch await CertificatePolicy.verify(chain: chain, serverName: serverName) {
        case .trusted:
            return
        case .rejected(let reason):
            throw TLSError.certificateValidationFailed(.untrusted(detail: reason))
        }
    }

    // MARK: - Helpers

    package func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var result: UInt8 = 0
        for i in 0..<a.count {
            result |= a[a.startIndex + i] ^ b[b.startIndex + i]
        }
        return result == 0
    }
    
    package func clearHandshakeState() {
        ephemeralPrivateKey = nil
        offer = nil
        echContext = nil
        tls13Protection = nil
        tls12ClientProtection = nil
        records = TLSRecordFramer()
        handshakeMessages = TLSHandshakeReassembler(maxMessageLength: Self.maxHandshakeBufferSize)
        receivedHandshakeBytes = 0
        serverCertificates.removeAll()
        clientRandom = nil
        serverRandom = nil
        masterSecret = nil
        tls12Transcript = nil
        useExtendedMasterSecret = false
        ecdhP256PrivateKey = nil
        ecdhP384PrivateKey = nil
    }
}
