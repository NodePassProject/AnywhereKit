//
//  TLS12RecordProtection.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation
import CryptoKit
import CommonCrypto
import Security

package nonisolated struct TLS12RecordProtection: Sendable {

    // MARK: Cipher

    private enum Cipher: Sendable {
        case aesGCM
        case chaChaPoly
        case cbc
    }

    package static let maxPlaintextLength = 16384

    private static let tagLength = 16
    private static let explicitNonceLength = 8
    private static let blockLength = 16
    private static let macLength = 20

    private let cipher: Cipher
    private let version: UInt16
    private let key: Data
    private let symmetricKey: SymmetricKey
    private let iv: Data
    private let macKey: SymmetricKey

    // MARK: Initialization

    package init(cipherSuite: UInt16, version: UInt16, key: Data, iv: Data, macKey: Data) {
        if TLSCipherSuite.isChaCha20(cipherSuite) {
            cipher = .chaChaPoly
        } else if TLSCipherSuite.isAEAD(cipherSuite) {
            cipher = .aesGCM
        } else {
            cipher = .cbc
        }
        self.version = version
        self.key = key
        self.symmetricKey = SymmetricKey(data: key)
        self.iv = iv
        self.macKey = SymmetricKey(data: macKey)
    }

    // MARK: - Sealing

    package func seal(_ plaintext: Data, contentType: UInt8, sequence: UInt64, into records: inout Data) throws(TLSError) {
        switch cipher {
        case .aesGCM, .chaChaPoly:
            try sealAEAD(plaintext, contentType: contentType, sequence: sequence, into: &records)
        case .cbc:
            try sealCBC(plaintext, contentType: contentType, sequence: sequence, into: &records)
        }
    }

    private func sealAEAD(_ plaintext: Data, contentType: UInt8, sequence: UInt64, into records: inout Data) throws(TLSError) {
        let explicitNonce: Data
        let nonce: Data
        if case .chaChaPoly = cipher {
            explicitNonce = Data()
            nonce = Self.xor(sequence, into: iv)
        } else {
            explicitNonce = Self.bytes(of: sequence)
            nonce = iv + explicitNonce
        }
        let additionalData = self.additionalData(contentType: contentType, sequence: sequence, length: plaintext.count)

        appendHeader(contentType: contentType, length: explicitNonce.count + plaintext.count + Self.tagLength, to: &records)
        records.append(explicitNonce)
        do {
            if case .chaChaPoly = cipher {
                let box = try ChaChaPoly.seal(plaintext, using: symmetricKey, nonce: ChaChaPoly.Nonce(data: nonce), authenticating: additionalData)
                records.append(box.ciphertext)
                records.append(box.tag)
            } else {
                let box = try AES.GCM.seal(plaintext, using: symmetricKey, nonce: AES.GCM.Nonce(data: nonce), authenticating: additionalData)
                records.append(box.ciphertext)
                records.append(box.tag)
            }
        } catch {
            throw .record(.encryptionFailed)
        }
    }

    private func sealCBC(_ plaintext: Data, contentType: UInt8, sequence: UInt64, into records: inout Data) throws(TLSError) {
        var block = plaintext
        block.append(code(contentType: contentType, sequence: sequence, payload: plaintext))
        let paddingLength = Self.blockLength - (block.count % Self.blockLength)
        block.append(contentsOf: [UInt8](repeating: UInt8(paddingLength - 1), count: paddingLength))

        var recordIV = Data(count: Self.blockLength)
        guard recordIV.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, Self.blockLength, $0.baseAddress!) }) == errSecSuccess else {
            throw .record(.ivGenerationFailed)
        }
        guard let encrypted = crypt(CCOperation(kCCEncrypt), block, iv: recordIV) else {
            throw .record(.encryptionFailed)
        }

        appendHeader(contentType: contentType, length: recordIV.count + encrypted.count, to: &records)
        records.append(recordIV)
        records.append(encrypted)
    }

    // MARK: - Opening

    package func open(_ ciphertext: Data, contentType: UInt8, sequence: UInt64) throws(TLSError) -> Data {
        let plaintext: Data
        switch cipher {
        case .aesGCM, .chaChaPoly:
            plaintext = try openAEAD(ciphertext, contentType: contentType, sequence: sequence)
        case .cbc:
            plaintext = try openCBC(ciphertext, contentType: contentType, sequence: sequence)
        }
        guard plaintext.count <= Self.maxPlaintextLength else {
            throw .peerViolation(.recordOverflow, reason: "record plaintext is \(plaintext.count) bytes")
        }
        return plaintext
    }

    private func openAEAD(_ ciphertext: Data, contentType: UInt8, sequence: UInt64) throws(TLSError) -> Data {
        let isChaCha: Bool
        if case .chaChaPoly = cipher { isChaCha = true } else { isChaCha = false }
        let explicitNonceLength = isChaCha ? 0 : Self.explicitNonceLength

        guard ciphertext.count >= explicitNonceLength + Self.tagLength else {
            throw .record(.ciphertextTooShort)
        }
        let sealedStart = ciphertext.startIndex + explicitNonceLength
        let tagStart = ciphertext.endIndex - Self.tagLength
        let sealed = ciphertext[sealedStart..<tagStart]
        let tag = ciphertext[tagStart...]
        let nonce = isChaCha ? Self.xor(sequence, into: iv) : iv + ciphertext[ciphertext.startIndex..<sealedStart]
        let additionalData = self.additionalData(contentType: contentType, sequence: sequence, length: sealed.count)

        do {
            if isChaCha {
                let box = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: nonce), ciphertext: sealed, tag: tag)
                return try ChaChaPoly.open(box, using: symmetricKey, authenticating: additionalData)
            } else {
                let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: sealed, tag: tag)
                return try AES.GCM.open(box, using: symmetricKey, authenticating: additionalData)
            }
        } catch {
            throw .record(.authenticationFailed)
        }
    }

    private func openCBC(_ ciphertext: Data, contentType: UInt8, sequence: UInt64) throws(TLSError) -> Data {
        guard ciphertext.count >= Self.blockLength * 2 else {
            throw .record(.ciphertextTooShort)
        }
        let recordIV = Data(ciphertext.prefix(Self.blockLength))
        let encrypted = Data(ciphertext.dropFirst(Self.blockLength))
        guard encrypted.count % Self.blockLength == 0 else {
            throw .record(.malformed(detail: "CBC ciphertext not block-aligned"))
        }
        guard var decrypted = crypt(CCOperation(kCCDecrypt), encrypted, iv: recordIV), !decrypted.isEmpty else {
            throw .record(.malformed(detail: "CBC decryption failed"))
        }

        let paddingByte = decrypted[decrypted.endIndex - 1]
        let paddingLength = Int(paddingByte) + 1
        var paddingDifference: UInt8 = 0
        if paddingLength > decrypted.count {
            paddingDifference = 1
        } else {
            for byte in decrypted.suffix(paddingLength) {
                paddingDifference |= byte ^ paddingByte
            }
        }
        if paddingDifference == 0 {
            decrypted.removeLast(paddingLength)
        }

        guard decrypted.count >= Self.macLength else {
            throw .record(.malformed(detail: "decrypted record too short for MAC"))
        }
        let payload = Data(decrypted.dropLast(Self.macLength))
        let received = Data(decrypted.suffix(Self.macLength))
        let expected = code(contentType: contentType, sequence: sequence, payload: payload)

        guard Self.constantTimeEqual(received, expected), paddingDifference == 0 else {
            throw .record(.macVerificationFailed)
        }
        return payload
    }

    // MARK: - Helpers

    private func appendHeader(contentType: UInt8, length: Int, to records: inout Data) {
        records.append(contentType)
        records.append(UInt8(version >> 8))
        records.append(UInt8(version & 0xFF))
        records.append(UInt8((length >> 8) & 0xFF))
        records.append(UInt8(length & 0xFF))
    }

    private func additionalData(contentType: UInt8, sequence: UInt64, length: Int) -> Data {
        var data = Self.bytes(of: sequence)
        data.append(contentType)
        data.append(UInt8(version >> 8))
        data.append(UInt8(version & 0xFF))
        data.append(UInt8((length >> 8) & 0xFF))
        data.append(UInt8(length & 0xFF))
        return data
    }

    private func code(contentType: UInt8, sequence: UInt64, payload: Data) -> Data {
        var input = additionalData(contentType: contentType, sequence: sequence, length: payload.count)
        input.append(payload)
        return Data(HMAC<Insecure.SHA1>.authenticationCode(for: input, using: macKey))
    }

    private func crypt(_ operation: CCOperation, _ input: Data, iv recordIV: Data) -> Data? {
        var output = Data(count: input.count)
        var moved = 0
        let status = output.withUnsafeMutableBytes { outputPointer in
            input.withUnsafeBytes { inputPointer in
                key.withUnsafeBytes { keyPointer in
                    recordIV.withUnsafeBytes { ivPointer in
                        CCCrypt(
                            operation,
                            CCAlgorithm(kCCAlgorithmAES),
                            0,
                            keyPointer.baseAddress, key.count,
                            ivPointer.baseAddress,
                            inputPointer.baseAddress, input.count,
                            outputPointer.baseAddress, input.count,
                            &moved
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess else { return nil }
        return output.prefix(moved)
    }

    private static func bytes(of sequence: UInt64) -> Data {
        var data = Data(capacity: 13)
        for shift in stride(from: 56, through: 0, by: -8) {
            data.append(UInt8((sequence >> UInt64(shift)) & 0xFF))
        }
        return data
    }

    private static func xor(_ sequence: UInt64, into iv: Data) -> Data {
        var nonce = iv
        let base = nonce.count - 8
        guard base >= 0 else { return nonce }
        for index in 0..<8 {
            nonce[nonce.startIndex + base + index] ^= UInt8((sequence >> UInt64((7 - index) * 8)) & 0xFF)
        }
        return nonce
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
