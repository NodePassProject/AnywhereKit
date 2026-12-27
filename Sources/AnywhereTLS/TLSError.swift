//
//  TLSError.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation

package nonisolated enum TLSError: Error, Sendable, Equatable {
    case peerAlert(TLSAlert)
    case peerViolation(TLSAlert, reason: String)
    case peerClosed(Stage)
    case internalFailure(reason: String)
    case timedOut
    case cancelled
    case certificateValidationFailed(CertificateFailure)
    case unsupportedVersion
    case helloRetryRequest
    case record(Record)
    case clientHello(ClientHello)
    case ech(ECH)

    package enum CertificateFailure: Sendable, Equatable {
        case untrusted(detail: String)
        case missing(detail: String)
        case unusableKey
        case algorithmNotPermitted
        case signatureInvalid(detail: String)
    }

    package enum Stage: Sendable, Equatable {
        case serverHello
        case serverHandshake
        case serverFinished
    }

    package enum Record: Sendable, Equatable {
        case ciphertextTooShort
        case emptyPlaintext
        case missingContentType
        case invalidPadding
        case encryptionFailed
        case ivGenerationFailed
        case authenticationFailed
        case macVerificationFailed
        case malformed(detail: String)
        case connectionUnavailable
    }

    package enum ClientHello: Sendable, Equatable {
        case truncated
        case notHandshake
        case notClientHello
        case lengthMismatch
        case malformed(detail: String)
    }

    package enum ECH: Sendable, Equatable {
        case malformedConfigList
        case malformedConfig
        case malformedInnerHello
        case noConfigDiscovered
        case noCompatibleConfig
        case noCompatibleCipherSuite
        case unsupportedKEM
        case unsupportedKDF
        case unsupportedAEAD
        case invalidPublicKey
        case hpkeSetupFailed
        case sealFailed
        case rejected(retryConfigList: Data?)
        case tls12Negotiated
    }
}

// MARK: - Received Alerts

nonisolated extension TLSError {
    package static func receivedAlert(_ content: Data) -> TLSError {
        guard content.count >= 2 else {
            return .peerViolation(.decodeError, reason: "alert record truncated")
        }
        return .peerAlert(TLSAlert(rawValue: content[content.startIndex + 1]))
    }
}

// MARK: - Alert

nonisolated extension TLSError {
    package var alert: TLSAlert? {
        switch self {
        case .peerViolation(let alert, _): alert
        case .peerAlert, .peerClosed: nil
        case .internalFailure: .internalError
        case .timedOut, .cancelled: .userCanceled
        case .certificateValidationFailed(let failure): failure.alert
        case .unsupportedVersion: .protocolVersion
        case .helloRetryRequest: .handshakeFailure
        case .record(let failure): failure.alert
        case .clientHello(let failure): failure.alert
        case .ech(let failure): failure.alert
        }
    }
}

nonisolated extension TLSError.CertificateFailure {
    package var alert: TLSAlert {
        switch self {
        case .untrusted: .badCertificate
        case .missing: .unexpectedMessage
        case .unusableKey: .unsupportedCertificate
        case .algorithmNotPermitted: .illegalParameter
        case .signatureInvalid: .decryptError
        }
    }
}

nonisolated extension TLSError.Record {
    package var alert: TLSAlert? {
        switch self {
        case .authenticationFailed, .macVerificationFailed, .invalidPadding: .badRecordMac
        case .ciphertextTooShort, .emptyPlaintext, .missingContentType, .malformed: .decodeError
        case .encryptionFailed, .ivGenerationFailed: .internalError
        case .connectionUnavailable: nil
        }
    }
}

nonisolated extension TLSError.ClientHello {
    package var alert: TLSAlert {
        switch self {
        case .notHandshake, .notClientHello: .unexpectedMessage
        case .truncated, .lengthMismatch, .malformed: .decodeError
        }
    }
}

nonisolated extension TLSError.ECH {
    package var alert: TLSAlert {
        switch self {
        case .rejected, .tls12Negotiated: .echRequired
        default: .internalError
        }
    }
}

// MARK: - Descriptions

nonisolated extension TLSError: LocalizedError {
    package var errorDescription: String? { description }
}

nonisolated extension TLSError: CustomStringConvertible {
    package var description: String {
        switch self {
        case .peerAlert(let alert): "peer sent alert \(alert) (\(alert.rawValue))"
        case .peerViolation(_, let reason): reason
        case .peerClosed(let stage): stage.description
        case .internalFailure(let reason): reason
        case .timedOut: "handshake timed out"
        case .cancelled: "connection cancelled"
        case .certificateValidationFailed(let failure): failure.description
        case .unsupportedVersion: "unsupported protocol version"
        case .helloRetryRequest: "server requested hello retry"
        case .record(let f): f.description
        case .clientHello(let f): f.description
        case .ech(let f): f.description
        }
    }
}

nonisolated extension TLSError.CertificateFailure: CustomStringConvertible {
    package var description: String {
        switch self {
        case .untrusted(let detail): detail
        case .missing(let detail): detail
        case .unusableKey: "failed to extract the public key from the certificate"
        case .algorithmNotPermitted: "CertificateVerify algorithm not permitted"
        case .signatureInvalid(let detail): detail
        }
    }
}

nonisolated extension TLSError.Stage: CustomStringConvertible {
    package var description: String {
        switch self {
        case .serverHello: "connection closed before ServerHello"
        case .serverHandshake: "connection closed before the handshake completed"
        case .serverFinished: "connection closed before server Finished"
        }
    }
}

nonisolated extension TLSError.Record: CustomStringConvertible {
    package var description: String {
        switch self {
        case .ciphertextTooShort: "record ciphertext too short"
        case .emptyPlaintext: "decrypted record is empty"
        case .missingContentType: "no content type in record"
        case .invalidPadding: "invalid record padding"
        case .encryptionFailed: "record encryption failed"
        case .ivGenerationFailed: "IV generation failed"
        case .authenticationFailed: "record authentication failed"
        case .macVerificationFailed: "record MAC verification failed"
        case .malformed(let detail): detail
        case .connectionUnavailable: "underlying connection is not attached"
        }
    }
}

nonisolated extension TLSError.ClientHello: CustomStringConvertible {
    package var description: String {
        switch self {
        case .truncated: "ClientHello truncated"
        case .notHandshake: "not a handshake record"
        case .notClientHello: "not a ClientHello"
        case .lengthMismatch: "ClientHello length mismatch"
        case .malformed(let detail): detail
        }
    }
}

nonisolated extension TLSError.ECH: CustomStringConvertible {
    package var description: String {
        switch self {
        case .malformedConfigList: "ECH config list malformed"
        case .malformedConfig: "ECH config malformed"
        case .malformedInnerHello: "ECH inner hello malformed"
        case .noConfigDiscovered: "no ECH config was discovered"
        case .noCompatibleConfig: "no compatible ECH config"
        case .noCompatibleCipherSuite: "no compatible ECH cipher suite"
        case .unsupportedKEM: "unsupported HPKE KEM"
        case .unsupportedKDF: "unsupported HPKE KDF"
        case .unsupportedAEAD: "unsupported HPKE AEAD"
        case .invalidPublicKey: "invalid ECH public key"
        case .hpkeSetupFailed: "HPKE sender setup failed"
        case .sealFailed: "HPKE seal failed"
        case .rejected(let retry):
            "ECH rejected by server" + (retry != nil ? " (retry configs provided)" : "")
        case .tls12Negotiated: "server negotiated TLS 1.2, so ECH did not apply"
        }
    }
}
