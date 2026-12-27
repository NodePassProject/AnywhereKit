//
//  TLSHandshakeMessages.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation
import Compression

// MARK: - Extensions

nonisolated private struct TLSExtension {
    let type: UInt16
    let data: Data
}

nonisolated private func readExtensions(_ reader: inout TLSByteReader, of message: String) throws(TLSError) -> [TLSExtension] {
    guard let block = reader.readUInt16LengthPrefixed() else {
        throw .peerViolation(.decodeError, reason: "\(message) truncated at extensions length")
    }
    guard reader.isEmpty else {
        throw .peerViolation(.decodeError, reason: "\(message) has trailing bytes")
    }
    var blockReader = TLSByteReader(block)
    var extensions: [TLSExtension] = []
    var observed = Set<UInt16>()
    while !blockReader.isEmpty {
        guard let type = blockReader.readUInt16() else {
            throw .peerViolation(.decodeError, reason: "\(message) extensions truncated")
        }
        guard let data = blockReader.readUInt16LengthPrefixed() else {
            throw .peerViolation(.decodeError, reason: String(format: "\(message) extension 0x%04x overruns message", type))
        }
        guard observed.insert(type).inserted else {
            throw .peerViolation(.illegalParameter, reason: String(format: "duplicate \(message) extension 0x%04x", type))
        }
        extensions.append(TLSExtension(type: type, data: data))
    }
    return extensions
}

nonisolated private func readSelectedProtocol(_ data: Data, in message: String) throws(TLSError) -> String? {
    var reader = TLSByteReader(data)
    guard let list = reader.readUInt16LengthPrefixed(), reader.isEmpty else {
        throw .peerViolation(.decodeError, reason: "\(message) ALPN extension malformed")
    }
    var listReader = TLSByteReader(list)
    guard let name = listReader.readUInt8LengthPrefixed(), !name.isEmpty, listReader.isEmpty else {
        throw .peerViolation(.decodeError, reason: "\(message) ALPN extension malformed")
    }
    return String(data: name, encoding: .utf8)
}

// MARK: - Application Protocol

package nonisolated enum TLSApplicationProtocol {
    package static func check(_ selected: String?, offered: [String], isRequired: Bool) throws(TLSError) {
        guard let selected else {
            if isRequired {
                throw .peerViolation(.noApplicationProtocol, reason: "server selected no application protocol, offered \(offered)")
            }
            return
        }
        guard offered.contains(selected) else {
            throw .peerViolation(.illegalParameter, reason: "server selected ALPN \(selected), offered \(offered)")
        }
    }
}

// MARK: - ServerHello

package nonisolated struct TLSServerHello: Sendable {
    package struct KeyShare: Sendable {
        package let group: UInt16
        package let keyExchange: Data
    }

    package let legacyVersion: UInt16
    package let random: Data
    package let sessionIDEcho: Data
    package let cipherSuite: UInt16
    package let selectedVersion: UInt16?
    package let keyShare: KeyShare?
    package let retryGroup: UInt16?
    package let cookie: Data?
    package let preSharedKeyIndex: UInt16?
    package let extendedMasterSecret: Bool
    package let applicationProtocol: String?

    package var isHelloRetryRequest: Bool { random == TLSRandom.helloRetryRequest }

    package init(body: Data) throws(TLSError) {
        var reader = TLSByteReader(body)
        guard body.count >= 35, let legacyVersion = reader.readUInt16(), let random = reader.readBytes(32) else {
            throw .peerViolation(.decodeError, reason: "ServerHello truncated (\(body.count) bytes)")
        }
        guard let sessionIDEcho = reader.readUInt8LengthPrefixed(), sessionIDEcho.count <= 32 else {
            throw .peerViolation(.decodeError, reason: "ServerHello truncated at session ID")
        }
        guard let cipherSuite = reader.readUInt16() else {
            throw .peerViolation(.decodeError, reason: "ServerHello truncated at cipher suite")
        }
        guard let compressionMethod = reader.readUInt8() else {
            throw .peerViolation(.decodeError, reason: "ServerHello truncated at compression method")
        }
        guard compressionMethod == 0 else {
            throw .peerViolation(.illegalParameter, reason: "ServerHello non-zero compression method")
        }

        var selectedVersion: UInt16?
        var keyShare: KeyShare?
        var retryGroup: UInt16?
        var cookie: Data?
        var preSharedKeyIndex: UInt16?
        var extendedMasterSecret = false
        var applicationProtocol: String?

        let extensions = reader.isEmpty ? [] : try readExtensions(&reader, of: "ServerHello")
        for entry in extensions {
            var data = TLSByteReader(entry.data)
            switch entry.type {
            case TLSExtensionType.supportedVersions:
                guard let version = data.readUInt16(), data.isEmpty else {
                    throw .peerViolation(.decodeError, reason: "ServerHello supported_versions extension malformed")
                }
                selectedVersion = version
            case TLSExtensionType.keyShare:
                guard let group = data.readUInt16() else {
                    throw .peerViolation(.decodeError, reason: "ServerHello key_share extension malformed")
                }
                if data.isEmpty {
                    retryGroup = group
                } else {
                    guard let keyExchange = data.readUInt16LengthPrefixed(), !keyExchange.isEmpty, data.isEmpty else {
                        throw .peerViolation(.decodeError, reason: "ServerHello key_share extension malformed")
                    }
                    keyShare = KeyShare(group: group, keyExchange: keyExchange)
                }
            case TLSExtensionType.cookie:
                guard let value = data.readUInt16LengthPrefixed(), !value.isEmpty, data.isEmpty else {
                    throw .peerViolation(.decodeError, reason: "ServerHello cookie extension malformed")
                }
                cookie = value
            case TLSExtensionType.preSharedKey:
                guard let index = data.readUInt16(), data.isEmpty else {
                    throw .peerViolation(.decodeError, reason: "ServerHello pre_shared_key extension malformed")
                }
                preSharedKeyIndex = index
            case TLSExtensionType.extendedMasterSecret:
                extendedMasterSecret = true
            case TLSExtensionType.applicationLayerProtocolNegotiation:
                applicationProtocol = try readSelectedProtocol(entry.data, in: "ServerHello")
            default:
                break
            }
        }

        self.legacyVersion = legacyVersion
        self.random = random
        self.sessionIDEcho = sessionIDEcho
        self.cipherSuite = cipherSuite
        self.selectedVersion = selectedVersion
        self.keyShare = keyShare
        self.retryGroup = retryGroup
        self.cookie = cookie
        self.preSharedKeyIndex = preSharedKeyIndex
        self.extendedMasterSecret = extendedMasterSecret
        self.applicationProtocol = applicationProtocol
    }

    package func keyShareForTLS13(echoing sessionID: Data) throws(TLSError) -> KeyShare {
        try validateForTLS13(echoing: sessionID)
        guard let keyShare else {
            throw .peerViolation(.missingExtension, reason: "ServerHello missing key_share extension")
        }
        return keyShare
    }

    package func validateForTLS13(echoing sessionID: Data) throws(TLSError) {
        guard legacyVersion == 0x0303 else {
            throw .peerViolation(.illegalParameter, reason: String(format: "ServerHello legacy version 0x%04x (expected 0x0303)", legacyVersion))
        }
        guard sessionIDEcho == sessionID else {
            throw .peerViolation(.illegalParameter, reason: "ServerHello legacy session ID echo mismatch")
        }
        switch cipherSuite {
        case TLSCipherSuite.TLS_AES_128_GCM_SHA256,
             TLSCipherSuite.TLS_AES_256_GCM_SHA384,
             TLSCipherSuite.TLS_CHACHA20_POLY1305_SHA256:
            break
        default:
            throw .peerViolation(.illegalParameter, reason: String(format: "server selected unsupported cipher suite 0x%04x", cipherSuite))
        }
        guard let selectedVersion else {
            throw .peerViolation(.protocolVersion, reason: "ServerHello missing supported_versions extension")
        }
        guard selectedVersion == 0x0304 else {
            throw .peerViolation(.protocolVersion, reason: String(format: "server negotiated 0x%04x, not TLS 1.3", selectedVersion))
        }
    }
}

// MARK: - EncryptedExtensions

package nonisolated struct TLSEncryptedExtensions: Sendable {
    package let applicationProtocol: String?
    package let quicTransportParameters: Data?
    package let echRetryConfigList: Data?

    package init(body: Data) throws(TLSError) {
        var reader = TLSByteReader(body)
        var applicationProtocol: String?
        var quicTransportParameters: Data?
        var echRetryConfigList: Data?

        for entry in try readExtensions(&reader, of: "EncryptedExtensions") {
            switch entry.type {
            case TLSExtensionType.applicationLayerProtocolNegotiation:
                applicationProtocol = try readSelectedProtocol(entry.data, in: "EncryptedExtensions")
            case TLSExtensionType.quicTransportParameters:
                quicTransportParameters = entry.data
            case echExtensionCodepoint:
                echRetryConfigList = entry.data
            default:
                break
            }
        }

        self.applicationProtocol = applicationProtocol
        self.quicTransportParameters = quicTransportParameters
        self.echRetryConfigList = echRetryConfigList
    }
}

// MARK: - Certificate

package nonisolated struct TLSCertificateMessage: Sendable {
    package let certificates: [Data]

    package init(body: Data) throws(TLSError) {
        var reader = TLSByteReader(body)
        guard reader.readUInt8LengthPrefixed() != nil,
              let list = reader.readUInt24LengthPrefixed(),
              reader.isEmpty else {
            throw .peerViolation(.decodeError, reason: "Certificate message malformed")
        }
        var listReader = TLSByteReader(list)
        var certificates: [Data] = []
        while !listReader.isEmpty {
            guard let certificate = listReader.readUInt24LengthPrefixed(), !certificate.isEmpty,
                  listReader.readUInt16LengthPrefixed() != nil else {
                throw .peerViolation(.decodeError, reason: "Certificate entry malformed")
            }
            certificates.append(certificate)
        }
        self.certificates = certificates
    }

    package init(tls12Body body: Data) throws(TLSError) {
        var reader = TLSByteReader(body)
        guard let list = reader.readUInt24LengthPrefixed(), reader.isEmpty else {
            throw .peerViolation(.decodeError, reason: "Certificate message malformed")
        }
        var listReader = TLSByteReader(list)
        var certificates: [Data] = []
        while !listReader.isEmpty {
            guard let certificate = listReader.readUInt24LengthPrefixed(), !certificate.isEmpty else {
                throw .peerViolation(.decodeError, reason: "Certificate entry malformed")
            }
            certificates.append(certificate)
        }
        self.certificates = certificates
    }

    package static func decompress(_ body: Data) throws(TLSError) -> Data {
        var reader = TLSByteReader(body)
        guard let algorithm = reader.readUInt16(),
              let uncompressedLength = reader.readUInt24(),
              let compressed = reader.readUInt24LengthPrefixed(), !compressed.isEmpty,
              reader.isEmpty else {
            throw .peerViolation(.decodeError, reason: "CompressedCertificate malformed")
        }
        guard uncompressedLength > 0, uncompressedLength <= 1 << 17 else {
            throw .peerViolation(.badCertificate, reason: "CompressedCertificate declares \(uncompressedLength) bytes")
        }

        let compressionAlgorithm: compression_algorithm
        switch algorithm {
        case 0x0001: compressionAlgorithm = COMPRESSION_ZLIB
        case 0x0002: compressionAlgorithm = COMPRESSION_BROTLI
        default:
            throw .peerViolation(.illegalParameter, reason: String(format: "unsupported certificate compression 0x%04x", algorithm))
        }

        var decompressed = Data(count: uncompressedLength)
        let decodedSize = decompressed.withUnsafeMutableBytes { destination in
            compressed.withUnsafeBytes { source in
                compression_decode_buffer(
                    destination.baseAddress!.assumingMemoryBound(to: UInt8.self),
                    uncompressedLength,
                    source.baseAddress!.assumingMemoryBound(to: UInt8.self),
                    compressed.count,
                    nil,
                    compressionAlgorithm
                )
            }
        }
        guard decodedSize == uncompressedLength else {
            throw .peerViolation(.badCertificate, reason: String(format: "certificate decompression failed for 0x%04x", algorithm))
        }
        return decompressed
    }
}

// MARK: - CertificateVerify

package nonisolated struct TLSCertificateVerify: Sendable {
    package let algorithm: UInt16
    package let signature: Data

    package init(body: Data) throws(TLSError) {
        var reader = TLSByteReader(body)
        guard let algorithm = reader.readUInt16() else {
            throw .peerViolation(.decodeError, reason: "CertificateVerify truncated (\(body.count) bytes)")
        }
        guard let signature = reader.readUInt16LengthPrefixed(), reader.isEmpty else {
            throw .peerViolation(.decodeError, reason: "CertificateVerify signature malformed")
        }
        self.algorithm = algorithm
        self.signature = signature
    }
}
