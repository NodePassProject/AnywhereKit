//
//  QUICTLSHandler.swift
//  Anywhere
//
//  Created by NodePassProject on 4/11/26.
//

import Foundation
import Synchronization
import CryptoKit
import Security
import AnywhereBase
import AnywhereTLS
import AnywhereQUIC

// MARK: - Session Ticket Cache

package nonisolated struct QUICSessionTicket {
    package let ticket: Data
    package let nonce: Data
    package let psk: Data
    package let cipherSuite: UInt16
    package let issued: CFAbsoluteTime
    package let lifetime: UInt32
    package let ticketAgeAdd: UInt32
    package let issuedInsecure: Bool
}

extension QUICSessionTicket {
    package nonisolated static let maxLifetime = UInt32(604800)
}

package nonisolated enum QUICSessionTicketCache {
    private static let cache = Mutex<[String: QUICSessionTicket]>([:])
    private static let maxEntries = 64

    private static func key(serverName: String, alpn: [String]) -> String {
        "\(serverName)\u{0}\(alpn.joined(separator: ","))"
    }

    package static func lookup(serverName: String, alpn: [String]) -> QUICSessionTicket? {
        let k = key(serverName: serverName, alpn: alpn)
        return cache.withLock { $0[k] }
    }

    package static func store(_ ticket: QUICSessionTicket, serverName: String, alpn: [String]) {
        let k = key(serverName: serverName, alpn: alpn)
        cache.withLock { cache in
            cache[k] = ticket
            guard cache.count > maxEntries else { return }
            let now = CFAbsoluteTimeGetCurrent()
            cache = cache.filter { now - $0.value.issued < Double($0.value.lifetime) }
            while cache.count > maxEntries,
                  let oldest = cache.min(by: { $0.value.issued < $1.value.issued })?.key {
                cache.removeValue(forKey: oldest)
            }
        }
    }

    package static func invalidate(serverName: String, alpn: [String]) {
        let k = key(serverName: serverName, alpn: alpn)
        cache.withLock { _ = $0.removeValue(forKey: k) }
    }
}

package nonisolated struct QUICServerKeyPin: Sendable {
    package let signatureAlgorithm: UInt16
    package let publicKey: @Sendable () -> Data?

    package static func ed25519(publicKey: @escaping @Sendable () -> Data?) -> QUICServerKeyPin {
        QUICServerKeyPin(signatureAlgorithm: TLSSignatureScheme.ed25519, publicKey: publicKey)
    }
}

package nonisolated final class QUICTLSHandler: QUICTLSProvider {

    // MARK: - Properties

    private static let maxHandshakeMessageLength = 0xFFFF

    private let serverName: String
    private let alpn: [String]
    private let serverKeyPin: QUICServerKeyPin?

    private var handshake: TLS13ClientHandshake?
    private var clientHello: Data?

    private var handshakeMessages = TLSHandshakeReassembler(maxMessageLength: QUICTLSHandler.maxHandshakeMessageLength)
    private var handshakeMessagesLevel: QUICEncryptionLevel?

    private var exporter: (keyDerivation: TLS13KeyDerivation, masterSecret: Data)?
    private var offeredTicketInsecure = false
    private var authenticatedInsecurely = false

    private var signatureAlgorithms: [UInt16] {
        serverKeyPin.map { [$0.signatureAlgorithm] } ?? TLSClientHelloBuilder.quicSignatureAlgorithms
    }

    // MARK: - Initialization

    package init(serverName: String, alpn: [String], serverKeyPin: QUICServerKeyPin? = nil) {
        self.serverName = serverName
        self.alpn = alpn
        self.serverKeyPin = serverKeyPin
    }

    package func exportKeyingMaterial(label: String, context: Data, length: Int) throws -> Data {
        guard handshake?.isComplete == true, let exporter, length > 0 else {
            throw AnywhereError.quic(.connectionFailed(detail: "keying material exporter unavailable"))
        }
        return exporter.keyDerivation.exportKeyingMaterial(
            exporterMasterSecret: exporter.masterSecret,
            label: label,
            context: context,
            length: length
        )
    }

    // MARK: - QUICTLSProvider

    package func startHandshake(localTransportParameters: Data) throws(QUICTLSFailure) -> [QUICHandshakeAction] {
        if let clientHello {
            return [.sendCryptoData(clientHello, level: .initial)]
        }
        do {
            var handshake = try makeHandshake(transportParameters: localTransportParameters)
            let outputs = try handshake.start()
            self.handshake = handshake
            return actions(for: outputs)
        } catch {
            throw failure(error)
        }
    }

    package func receiveCryptoData(_ data: Data, at level: QUICEncryptionLevel) throws(QUICTLSFailure) -> [QUICHandshakeAction] {
        do {
            return try process(data, at: level)
        } catch {
            throw failure(error)
        }
    }

    package func completePeerVerification(error: (any Error)?) throws(QUICTLSFailure) -> [QUICHandshakeAction] {
        if let error {
            throw failure(Self.verificationFailure(error))
        }
        do {
            return try finishPeerVerification()
        } catch {
            throw failure(error)
        }
    }

    private func finishPeerVerification() throws(TLSError) -> [QUICHandshakeAction] {
        guard var handshake else {
            throw .internalFailure(reason: "unexpected peer verification result")
        }
        defer { self.handshake = handshake }
        return actions(for: try handshake.peerAuthenticated())
    }

    // MARK: - Handshake Input

    private func process(_ data: Data, at level: QUICEncryptionLevel) throws(TLSError) -> [QUICHandshakeAction] {
        if !handshakeMessages.isEmpty, let bufferedLevel = handshakeMessagesLevel, bufferedLevel != level {
            throw .peerViolation(.unexpectedMessage, reason: "handshake message split across encryption levels (\(bufferedLevel) → \(level))")
        }
        handshakeMessagesLevel = level
        guard !data.isEmpty else {
            return []
        }
        guard var handshake else {
            throw .internalFailure(reason: "handshake data before the handshake started")
        }
        defer { self.handshake = handshake }

        let epoch: TLS13ClientHandshake.Epoch
        switch level {
        case .initial: epoch = .initial
        case .handshake: epoch = .handshake
        default: epoch = .application
        }

        var result: [QUICHandshakeAction] = []
        try handshakeMessages.append(data)
        while let message = try handshakeMessages.next() {
            result.append(contentsOf: actions(for: try handshake.receive(message, at: epoch)))
        }
        return result
    }

    // MARK: - Handshake Output

    private func actions(for outputs: [TLS13ClientHandshake.Output]) -> [QUICHandshakeAction] {
        var result: [QUICHandshakeAction] = []
        for output in outputs {
            switch output {
            case .send(let data, let epoch):
                let level: QUICEncryptionLevel
                switch epoch {
                case .initial: level = .initial
                case .handshake: level = .handshake
                case .application: level = .application
                }
                result.append(.sendCryptoData(data, level: level))

            case .installHandshakeSecrets(let cipherSuite, let client, let server):
                result.append(.installHandshakeKeys(
                    cipherSuite: QUICCipherSuite(rawValue: cipherSuite)!,
                    readSecret: server,
                    writeSecret: client
                ))

            case .installApplicationSecrets(let cipherSuite, let client, let server, let exporterMasterSecret):
                exporter = (TLS13KeyDerivation(cipherSuite: cipherSuite), exporterMasterSecret)
                result.append(.installApplicationKeys(
                    cipherSuite: QUICCipherSuite(rawValue: cipherSuite)!,
                    readSecret: server,
                    writeSecret: client
                ))

            case .encryptedExtensions(let extensions):
                if let parameters = extensions.quicTransportParameters {
                    result.append(.setRemoteTransportParameters(parameters))
                }

            case .authenticatePeer(let certificates):
                result.append(.verifyPeer(certificates: certificates))

            case .sessionTicket(let ticket):
                store(ticket)

            case .complete:
                result.append(.handshakeComplete)
            }
        }
        return result
    }

    private func store(_ ticket: TLS13SessionTicket) {
        guard serverKeyPin == nil else { return }
        QUICSessionTicketCache.store(
            QUICSessionTicket(
                ticket: ticket.ticket,
                nonce: ticket.nonce,
                psk: ticket.preSharedKey,
                cipherSuite: ticket.cipherSuite,
                issued: CFAbsoluteTimeGetCurrent(),
                lifetime: min(ticket.lifetime, QUICSessionTicket.maxLifetime),
                ticketAgeAdd: ticket.ageAdd,
                issuedInsecure: handshake?.isResumed == true ? offeredTicketInsecure : authenticatedInsecurely
            ),
            serverName: serverName,
            alpn: alpn
        )
    }

    // MARK: - Failure Reporting

    private func failure(_ error: TLSError) -> QUICTLSFailure {
        let alert = error.alert ?? .internalError
        return QUICTLSFailure(alert: QUICTLSAlert(alert: alert.rawValue), underlying: AnywhereError.tls(error))
    }

    private static func verificationFailure(_ error: any Error) -> TLSError {
        if case .tls(let failure)? = AnywhereError.normalized(error) { return failure }
        return .certificateValidationFailed(.untrusted(detail: AnywhereError.describe(error)))
    }

    // MARK: - ClientHello

    private func makeHandshake(transportParameters: Data) throws(TLSError) -> TLS13ClientHandshake {
        let x25519 = Curve25519.KeyAgreement.PrivateKey()
        let p256 = P256.KeyAgreement.PrivateKey()
        guard let mlkem768 = try? MLKEM768.PrivateKey.seeded() else {
            throw .internalFailure(reason: "failed to generate the ML-KEM key")
        }
        var random = Data(count: 32)
        guard random.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }) == errSecSuccess else {
            throw .internalFailure(reason: "failed to generate random bytes")
        }

        let x25519Public = x25519.publicKey.rawRepresentation
        let keyShares: [(group: UInt16, keyData: Data)] = [
            (TLSNamedGroup.x25519MLKEM768, Data(mlkem768.publicKey.rawRepresentation) + x25519Public),
            (TLSNamedGroup.x25519, x25519Public),
            (TLSNamedGroup.secp256, p256.publicKey.x963Representation),
        ]

        let allowInsecure = CertificatePolicy.allowInsecure
        var ticket: QUICSessionTicket?
        if serverKeyPin == nil,
           let cached = QUICSessionTicketCache.lookup(serverName: serverName, alpn: alpn),
           CFAbsoluteTimeGetCurrent() - cached.issued < Double(cached.lifetime),
           !cached.issuedInsecure || allowInsecure {
            ticket = cached
        }
        let pskExtension = ticket.map { buildPSKExtension(ticket: $0) }

        var clientHello = TLSClientHelloBuilder.buildQUICClientHello(
            random: random,
            serverName: serverName,
            alpn: alpn,
            keyShares: keyShares,
            quicTransportParams: transportParameters,
            pskExtension: pskExtension?.extensionData,
            signatureAlgorithms: signatureAlgorithms
        )
        if let ticket, let pskExtension {
            patchPSKBinder(clientHello: &clientHello, binderLen: pskExtension.binderLen, psk: ticket.psk, cipherSuite: ticket.cipherSuite)
            offeredTicketInsecure = ticket.issuedInsecure
        }
        self.clientHello = clientHello
        authenticatedInsecurely = allowInsecure

        let authentication: TLS13ClientHandshake.Authentication
        if let serverKeyPin {
            authentication = .publicKey { _ throws(TLSError) in
                guard let publicKey = serverKeyPin.publicKey() else {
                    throw .internalFailure(reason: "pinned server key unavailable")
                }
                return publicKey
            }
        } else if allowInsecure {
            authentication = .unverified
        } else {
            authentication = .certificateChain
        }

        return TLS13ClientHandshake(
            offer: TLS13ClientHandshake.Offer(
                clientHello: clientHello,
                sessionID: Data(),
                keyShares: TLS13ClientHandshake.KeyShares(x25519: x25519, p256: p256, mlkem768: mlkem768),
                applicationProtocols: alpn,
                requiresApplicationProtocol: !alpn.isEmpty,
                signatureAlgorithms: Set(signatureAlgorithms),
                acceptsCompressedCertificate: false,
                preSharedKey: ticket.map { TLS13ClientHandshake.PreSharedKey(secret: $0.psk, cipherSuite: $0.cipherSuite) }
            ),
            authentication: authentication
        )
    }

    // MARK: - PSK Extension Building
    
    private func buildPSKExtension(ticket: QUICSessionTicket) -> (extensionData: Data, binderLen: Int) {
        let ageMs = max(0, (CFAbsoluteTimeGetCurrent() - ticket.issued) * 1000)
        let ticketAgeMs = UInt32(min(ageMs, Double(UInt32.max)))
        let obfuscatedAge = ticketAgeMs &+ ticket.ticketAgeAdd

        var identities = Data()
        identities.append(UInt8(ticket.ticket.count >> 8))
        identities.append(UInt8(ticket.ticket.count & 0xFF))
        identities.append(ticket.ticket)
        identities.append(UInt8((obfuscatedAge >> 24) & 0xFF))
        identities.append(UInt8((obfuscatedAge >> 16) & 0xFF))
        identities.append(UInt8((obfuscatedAge >> 8) & 0xFF))
        identities.append(UInt8(obfuscatedAge & 0xFF))

        let kd = TLS13KeyDerivation(cipherSuite: ticket.cipherSuite)
        let binderLen = kd.hashLength

        var binders = Data()
        binders.append(UInt8(binderLen))
        binders.append(Data(repeating: 0, count: binderLen))

        var payload = Data()
        payload.append(UInt8(identities.count >> 8))
        payload.append(UInt8(identities.count & 0xFF))
        payload.append(identities)
        payload.append(UInt8(binders.count >> 8))
        payload.append(UInt8(binders.count & 0xFF))
        payload.append(binders)

        var ext = Data()
        ext.append(UInt8(TLSExtensionType.preSharedKey >> 8))
        ext.append(UInt8(TLSExtensionType.preSharedKey & 0xFF))
        ext.append(UInt8(payload.count >> 8))
        ext.append(UInt8(payload.count & 0xFF))
        ext.append(payload)

        return (ext, binderLen)
    }
    
    private func patchPSKBinder(clientHello: inout Data, binderLen: Int, psk: Data, cipherSuite ticketCipherSuite: UInt16) {
        let kd = TLS13KeyDerivation(cipherSuite: ticketCipherSuite)

        let (_, earlyKey) = kd.extract(inputKeyMaterial: psk, salt: Data())
        let binderKeySecret = kd.deriveSecret(secret: earlyKey, label: "res binder", messages: Data())
        let finishedKey = kd.expandLabel(
            secret: SymmetricKey(data: binderKeySecret),
            label: "finished",
            context: Data(),
            length: kd.hashLength
        )
        
        let truncatedSuffix = binderLen + 3
        guard clientHello.count >= truncatedSuffix else { return }
        let partial = Data(clientHello[0..<(clientHello.count - truncatedSuffix)])

        let transcriptHash = kd.transcriptHash(partial)

        let symKey = SymmetricKey(data: finishedKey)
        let binder: Data
        if ticketCipherSuite == TLSCipherSuite.TLS_AES_256_GCM_SHA384 {
            binder = Data(HMAC<SHA384>.authenticationCode(for: transcriptHash, using: symKey))
        } else {
            binder = Data(HMAC<SHA256>.authenticationCode(for: transcriptHash, using: symKey))
        }

        clientHello.replaceSubrange((clientHello.count - binderLen)..<clientHello.count, with: binder)
    }

    // MARK: - Certificate Validation

    package static func verifyPeer(certificates: [Data], serverName: String) async -> Error? {
        let chain = certificates.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
        switch await CertificatePolicy.verify(chain: chain, serverName: serverName) {
        case .trusted:
            return nil
        case .rejected(let reason):
            return AnywhereError.tls(.certificateValidationFailed(.untrusted(detail: reason)))
        }
    }
}
