//
//  TLSClient+TLS13.swift
//  Anywhere
//
//  Created by NodePassProject on 6/19/26.
//

import Foundation
import CryptoKit
import Security
import AnywhereBase

extension TLSClient {

    // MARK: - TLS 1.3 Handshake

    private struct ApplicationSecrets {
        let cipherSuite: UInt16
        let client: Data
        let server: Data
        let exporter: Data
    }

    package func handleTLS13Handshake(
        serverHello: TLSHandshakeMessage,
        offer: TLS13ClientHandshake.Offer
    ) async throws -> TLSRecordConnection {
        let authentication: TLS13ClientHandshake.Authentication
        if let customization {
            authentication = .publicKey(customization.serverPublicKey)
        } else if configuration.insecureSkipVerify || CertificatePolicy.allowInsecure {
            authentication = .unverified
        } else {
            authentication = .certificateChain
        }
        var handshake = TLS13ClientHandshake(offer: offer, authentication: authentication)
        _ = try handshake.start()

        var outputs = try handshake.receive(serverHello, at: .initial)[...]
        var applicationSecrets: ApplicationSecrets?

        while true {
            guard let output = outputs.popFirst() else {
                if tls13Protection == nil {
                    let message = try await nextPlaintextHandshakeMessage(during: .serverHello, ignoringChangeCipherSpec: true)
                    outputs = try handshake.receive(message, at: .initial)[...]
                } else {
                    let message = try await nextTLS13HandshakeMessage()
                    outputs = try handshake.receive(message, at: .handshake)[...]
                }
                continue
            }
            switch output {
            case .installHandshakeSecrets(let cipherSuite, let client, let server):
                guard handshakeMessages.isEmpty else {
                    throw TLSError.peerViolation(.unexpectedMessage, reason: "handshake data follows ServerHello before the key change")
                }
                tls13Protection = TLS13HandshakeProtection(cipherSuite: cipherSuite, sealSecret: client, openSecret: server)
                negotiatedVersion = TLSVersion.tls13.rawValue

            case .encryptedExtensions, .sessionTicket:
                break

            case .authenticatePeer(let certificates):
                let serverName = handshake.isEncryptedClientHelloRejected
                    ? echContext?.config.publicName ?? configuration.serverName
                    : configuration.serverName
                try await validate(chain: try certificateChain(from: certificates), serverName: serverName)
                outputs.append(contentsOf: try handshake.peerAuthenticated())

            case .installApplicationSecrets(let cipherSuite, let client, let server, let exporter):
                guard handshakeMessages.isEmpty else {
                    throw TLSError.peerViolation(.unexpectedMessage, reason: "handshake data follows server Finished before the key change")
                }
                applicationSecrets = ApplicationSecrets(cipherSuite: cipherSuite, client: client, server: server, exporter: exporter)

            case .send(let clientHello, .initial):
                try await sendTLS13SecondClientHello(clientHello)

            case .send(let flight, _):
                try await sendTLS13ClientFlight(flight)

            case .complete:
                guard let applicationSecrets else {
                    throw TLSError.internalFailure(reason: "application keys unavailable")
                }
                return try finishTLS13Handshake(applicationSecrets, applicationProtocol: handshake.applicationProtocol)
            }
        }
    }

    // MARK: - TLS 1.3 Records

    private func nextTLS13HandshakeMessage() async throws -> TLSHandshakeMessage {
        while true {
            if let message = try handshakeMessages.next() {
                return message
            }
            let record = try await nextRecord(during: .serverHandshake)
            switch record.contentType {
            case TLSContentType.changeCipherSpec:
                guard record.payload == Data([0x01]) else {
                    throw TLSError.peerViolation(.unexpectedMessage, reason: "malformed ChangeCipherSpec")
                }
            case TLSContentType.applicationData:
                guard var protection = tls13Protection else {
                    throw TLSError.internalFailure(reason: "handshake keys unavailable")
                }
                let fragment = try protection.open(record)
                tls13Protection = protection
                try handshakeMessages.append(fragment)
            case TLSContentType.alert:
                throw TLSError.receivedAlert(record.payload)
            default:
                throw TLSError.peerViolation(.unexpectedMessage, reason: "unexpected content type \(record.contentType) during the handshake")
            }
        }
    }

    private func sendTLS13SecondClientHello(_ clientHello: Data) async throws {
        guard clientHello.count <= TLSRecordFramer.maxPayloadLength - 256 else {
            throw TLSError.internalFailure(reason: "second ClientHello does not fit a record")
        }
        var record = Self.changeCipherSpecRecord
        record.append(contentsOf: [TLSContentType.handshake, 0x03, 0x03, UInt8(clientHello.count >> 8), UInt8(clientHello.count & 0xFF)])
        record.append(clientHello)

        guard let connection else {
            throw TLSError.cancelled
        }
        changeCipherSpecSent = true
        try await connection.send(record)
    }

    private func sendTLS13ClientFlight(_ flight: Data) async throws {
        guard var protection = tls13Protection else {
            throw TLSError.internalFailure(reason: "handshake keys unavailable")
        }
        let sealed = try protection.seal(flight)
        let record = changeCipherSpecSent ? sealed : Self.changeCipherSpecRecord + sealed
        tls13Protection = protection

        guard let connection else {
            throw TLSError.cancelled
        }
        clientFinishedSent = true
        try await connection.send(record)
    }

    // MARK: - TLS 1.3 Completion

    private func finishTLS13Handshake(
        _ secrets: ApplicationSecrets,
        applicationProtocol: String?
    ) throws -> TLSRecordConnection {
        let keyDerivation = TLS13KeyDerivation(cipherSuite: secrets.cipherSuite)
        let client = keyDerivation.trafficKeys(secret: secrets.client)
        let server = keyDerivation.trafficKeys(secret: secrets.server)

        let tlsConnection = TLSRecordConnection(
            clientKey: client.key,
            clientIV: client.iv,
            serverKey: server.key,
            serverIV: server.iv,
            cipherSuite: secrets.cipherSuite,
            clientAppSecret: secrets.client,
            serverAppSecret: secrets.server,
            exporterMasterSecret: secrets.exporter
        )
        try commitHandshake(tlsConnection)
        tlsConnection.publishNegotiatedALPN(applicationProtocol ?? "")

        let remaining = records.takeRemainder()
        if !remaining.isEmpty {
            tlsConnection.prependToReceiveBuffer(remaining)
        }

        clearHandshakeState()
        return tlsConnection
    }
}
