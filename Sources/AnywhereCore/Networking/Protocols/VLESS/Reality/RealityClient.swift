//
//  RealityClient.swift
//  Anywhere
//
//  Created by NodePassProject on 1/26/26.
//

import Foundation
import CryptoKit
import Synchronization
import AnywhereBase
import AnywhereTLS

// MARK: - RealityClient

package actor RealityClient {
    private let client: TLSClient

    // MARK: Initialization

    package init(configuration: RealityConfiguration) {
        let authentication = RealityAuthentication(configuration: configuration)
        client = TLSClient(
            configuration: TLSConfiguration(
                serverName: configuration.serverName,
                minVersion: .tls13,
                fingerprint: configuration.fingerprint
            ),
            customization: TLSClientCustomization(
                sessionID: { random, keyShare, clientHello in
                    try authentication.sessionID(random: random, keyShare: keyShare, clientHello: clientHello)
                },
                serverPublicKey: { certificates throws(TLSError) in
                    try authentication.serverPublicKey(for: certificates)
                },
                signatureAlgorithms: [TLSSignatureScheme.ed25519],
                describeFailure: { error, endpoint in
                    RealityAuthentication.failure(for: error).traced(.reality, "handshake", subject: endpoint)
                }
            )
        )
    }

    // MARK: - Public API

    package func connect(host: String, port: UInt16, resolution: DialResolution) async throws -> TLSRecordConnection {
        try await client.connect(host: host, port: port, resolution: resolution)
    }

    package func connect(overTunnel tunnel: ProxyConnection) async throws -> TLSRecordConnection {
        try await client.connect(overTunnel: tunnel)
    }

    package func cancel() {
        client.cancel()
    }
}

// MARK: - RealityAuthentication

private nonisolated final class RealityAuthentication: Sendable {
    private static let clientVersion: [UInt8] = [26, 9, 9]

    private let configuration: RealityConfiguration
    private let authKey = Mutex<Data?>(nil)

    init(configuration: RealityConfiguration) {
        self.configuration = configuration
    }

    // MARK: Session ID

    func sessionID(random: Data, keyShare: Curve25519.KeyAgreement.PrivateKey, clientHello: Data) throws -> Data {
        var token = Data(count: 16)
        token.replaceSubrange(0..<Self.clientVersion.count, with: Self.clientVersion)

        let timestamp = UInt32(Date().timeIntervalSince1970)
        token[4] = UInt8((timestamp >> 24) & 0xFF)
        token[5] = UInt8((timestamp >> 16) & 0xFF)
        token[6] = UInt8((timestamp >> 8) & 0xFF)
        token[7] = UInt8(timestamp & 0xFF)

        let shortID = configuration.shortId.prefix(8)
        token.replaceSubrange(8..<(8 + shortID.count), with: shortID)

        let serverPublicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: configuration.publicKey)
        let key = try keyShare.sharedSecretFromKeyAgreement(with: serverPublicKey).hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: random.prefix(20),
            sharedInfo: Data("REALITY".utf8),
            outputByteCount: 32
        )
        authKey.withLock { $0 = key.withUnsafeBytes { Data($0) } }

        return try TLSRecordCrypto.encryptAESGCM(
            plaintext: token,
            key: key,
            nonce: Data(random.suffix(12)),
            aad: clientHello
        )
    }

    // MARK: Certificate

    func serverPublicKey(for certificates: [Data]) throws(TLSError) -> Data {
        guard let authKey = authKey.withLock({ $0 }),
              let leaf = certificates.first,
              let (publicKey, signature) = Self.extractEd25519Components(from: leaf),
              Self.constantTimeEqual(Data(HMAC<SHA512>.authenticationCode(for: publicKey, using: SymmetricKey(data: authKey))), signature) else {
            throw .certificateValidationFailed(.untrusted(detail: "certificate does not carry the REALITY authentication"))
        }
        return publicKey
    }

    static func failure(for error: any Error) -> any Error {
        if case .tls(.certificateValidationFailed)? = AnywhereError.normalized(error) {
            return AnywhereError.reality(.authenticationFailed)
        }
        return error
    }

    private static func extractEd25519Components(from certDER: Data) -> (publicKey: Data, signature: Data)? {
        var offset = 0

        guard parseDERSequence(certDER, offset: &offset) != nil else { return nil }

        let tbsHeaderStart = offset
        guard let tbsLen = parseDERSequence(certDER, offset: &offset) else { return nil }
        let tbsEnd = offset + tbsLen
        guard tbsEnd <= certDER.count else { return nil }
        
        var publicKey: Data?
        for i in tbsHeaderStart..<tbsEnd {
            guard i + 40 <= tbsEnd else { break }
            if certDER[i] == 0x06 && certDER[i + 1] == 0x03 &&
               certDER[i + 2] == 0x2b && certDER[i + 3] == 0x65 && certDER[i + 4] == 0x70 &&
               certDER[i + 5] == 0x03 && certDER[i + 6] == 0x21 && certDER[i + 7] == 0x00 {
                publicKey = certDER.subdata(in: (i + 8)..<(i + 8 + 32))
                break
            }
        }
        guard let pubKey = publicKey else { return nil }

        offset = tbsEnd

        guard let sigAlgLen = parseDERSequence(certDER, offset: &offset) else { return nil }
        offset += sigAlgLen

        guard offset < certDER.count, certDER[offset] == 0x03 else { return nil }
        offset += 1
        guard let sigBitStringLen = parseDERLength(certDER, offset: &offset) else { return nil }
        guard sigBitStringLen >= 1, offset + sigBitStringLen <= certDER.count, certDER[offset] == 0x00 else { return nil }
        let signature = certDER.subdata(in: (offset + 1)..<(offset + sigBitStringLen))

        return (pubKey, signature)
    }

    private static func parseDERSequence(_ data: Data, offset: inout Int) -> Int? {
        guard offset < data.count, data[offset] == 0x30 else { return nil }
        offset += 1
        return parseDERLength(data, offset: &offset)
    }

    private static func parseDERLength(_ data: Data, offset: inout Int) -> Int? {
        guard offset < data.count else { return nil }
        let first = data[offset]
        offset += 1

        if first < 0x80 {
            return Int(first)
        }

        let numBytes = Int(first & 0x7F)
        guard numBytes > 0, numBytes <= 3, offset + numBytes <= data.count else { return nil }

        var length = 0
        for _ in 0..<numBytes {
            length = (length << 8) | Int(data[offset])
            offset += 1
        }
        return length
    }

    // MARK: - Helpers

    private static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var result: UInt8 = 0
        for i in 0..<a.count {
            result |= a[a.startIndex + i] ^ b[b.startIndex + i]
        }
        return result == 0
    }
}
