//
//  QUICTLSProvider.swift
//  AnywhereQUIC
//
//  Created by NodePassProject on 10/5/26.
//

import Foundation

public enum QUICHandshakeAction: Sendable {
    case sendCryptoData(Data, level: QUICEncryptionLevel)
    case installHandshakeKeys(cipherSuite: QUICCipherSuite, readSecret: Data, writeSecret: Data)
    case installApplicationKeys(cipherSuite: QUICCipherSuite, readSecret: Data, writeSecret: Data)
    case setRemoteTransportParameters(Data)
    case verifyPeer(certificates: [Data])
    case handshakeComplete
}

public struct QUICTLSFailure: Error, Sendable {
    public var alert: QUICTLSAlert
    public var underlying: any Error

    public init(alert: QUICTLSAlert, underlying: any Error) {
        self.alert = alert
        self.underlying = underlying
    }
}

public protocol QUICTLSProvider: AnyObject {
    func startHandshake(localTransportParameters: Data) throws(QUICTLSFailure) -> [QUICHandshakeAction]
    func receiveCryptoData(_ data: Data, at level: QUICEncryptionLevel) throws(QUICTLSFailure) -> [QUICHandshakeAction]
    func exportKeyingMaterial(label: String, context: Data, length: Int) throws -> Data
    func completePeerVerification(error: (any Error)?) throws(QUICTLSFailure) -> [QUICHandshakeAction]
}

extension QUICTLSProvider {
    public func exportKeyingMaterial(label: String, context: Data, length: Int) throws -> Data {
        throw QUICError.exporterUnavailable
    }

    public func completePeerVerification(error: (any Error)?) throws(QUICTLSFailure) -> [QUICHandshakeAction] {
        throw QUICTLSFailure(alert: .internalError, underlying: QUICError.invalidState)
    }
}
