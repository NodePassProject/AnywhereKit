//
//  TLSRecordConnection+TLS12.swift
//  Anywhere
//
//  Created by NodePassProject on 6/19/26.
//

import Foundation

nonisolated extension TLSRecordConnection {

    // MARK: - TLS 1.2 Record Crypto

    package func appendTLS12Record(plaintext: Data, contentType: UInt8, to records: inout Data) throws {
        let egress = nextEgressState()
        guard let tls12Egress else {
            throw TLSError.internalFailure(reason: "TLS 1.2 record protection unavailable")
        }
        try tls12Egress.seal(plaintext, contentType: contentType, sequence: egress.seqNum, into: &records)
    }

    package func decryptTLS12Record(ciphertext: Data, header: Data, ingress: DirectionState) throws -> Data {
        guard let tls12Ingress else {
            throw TLSError.internalFailure(reason: "TLS 1.2 record protection unavailable")
        }
        return try tls12Ingress.open(
            ciphertext,
            contentType: header.first ?? TLSContentType.applicationData,
            sequence: ingress.seqNum
        )
    }
}
