//
//  TLSDialect.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

extension Testbed {
    package typealias TLS = Service<TLSDialect>

    package enum TLSListener: String, CaseIterable, Sendable {
        case plain, tls12, tls13, retry, classic, fragmented, choppy
    }

    package enum TLSDialect: TestbedDialect {
        package typealias Listener = TLSListener

        package static let unused = Vocabulary(
            certificates: ["ed25519"],
            commands: ["close": [], "abort": []],
            info: ["remote"]
        )

        // MARK: - Command

        package enum Command: TestbedCommand {
            case echo
            case source(length: Int, seed: UInt64)
            case sink(length: Int)
            case rekey
            case info

            package static let all: [Command] = [.echo, .source(length: 0, seed: 0), .sink(length: 0), .rekey, .info]

            package var call: Call {
                switch self {
                case .echo: Call("echo")
                case .source(let length, let seed): Call("source", ["length": length, "seed": seed])
                case .sink(let length): Call("sink", ["length": length])
                case .rekey: Call("rekey")
                case .info: Call("info")
                }
            }
        }

        // MARK: - Info

        package struct Info: TestbedInfo {
            package enum Handshake: String, Decodable, Sendable {
                case full, retried, resumed
            }

            package let version: String
            package let cipherSuite: UInt16
            package let group: UInt16
            package let serverName: String
            package let applicationProtocol: String?
            package let handshake: Handshake

            package enum CodingKeys: String, CodingKey, CaseIterable {
                case version, group, handshake
                case cipherSuite = "cipher_suite"
                case serverName = "server_name"
                case applicationProtocol = "protocol"
            }
        }
    }
}
