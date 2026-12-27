//
//  QUICDialect.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

extension Testbed {
    package typealias QUIC = Service<QUICDialect>

    package enum QUICListener: String, CaseIterable, Sendable {
        case plain, retry, narrow, lossy
    }

    package enum QUICDialect: TestbedDialect {
        package typealias Listener = QUICListener

        package static let unused = Vocabulary(certificates: ["ed25519"], info: ["remote"])

        // MARK: - Command

        package enum Command: TestbedCommand {
            case echo
            case source(length: Int, seed: UInt64)
            case sink
            case reset(code: UInt64)
            case stop(code: UInt64)
            case close(code: UInt64, reason: String)
            case rekey
            case info

            package static let all: [Command] = [
                .echo, .source(length: 0, seed: 0), .sink, .reset(code: 0), .stop(code: 0),
                .close(code: 0, reason: ""), .rekey, .info,
            ]

            package var call: Call {
                switch self {
                case .echo: Call("echo")
                case .source(let length, let seed): Call("source", ["length": length, "seed": seed])
                case .sink: Call("sink")
                case .reset(let code): Call("reset", ["code": code])
                case .stop(let code): Call("stop", ["code": code])
                case .close(let code, let reason): Call("close", ["code": code, "reason": reason])
                case .rekey: Call("rekey")
                case .info: Call("info")
                }
            }
        }

        // MARK: - Info

        package struct Info: TestbedInfo {
            package let validated: Bool
            package let serverName: String
            package let applicationProtocol: String?

            package enum CodingKeys: String, CodingKey, CaseIterable {
                case validated
                case serverName = "server_name"
                case applicationProtocol = "protocol"
            }
        }
    }
}
