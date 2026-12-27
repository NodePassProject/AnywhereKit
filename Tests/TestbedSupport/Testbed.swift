//
//  Testbed.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation
import Synchronization
import Testing
import TestSupport

package struct Testbed: Sendable {
    package enum Identity: String, CaseIterable, Sendable {
        case p256, rsa
    }

    package struct Certificate: Sendable {
        package let serverName: String
        package let der: Data
    }

    package enum Failure: Error {
        case notStarted(String)
        case unsupportedManifest(version: Int)
        case missing(String)
    }

    package struct Service<Dialect: TestbedDialect>: Sendable {
        package typealias Listener = Dialect.Listener
        package typealias Command = Dialect.Command
        package typealias Info = Dialect.Info

        package let address: String
        package let applicationProtocol: String
        package let offered: Vocabulary
        private let ports: [String: UInt16]
        private let certificates: [String: Certificate]

        fileprivate init(address: String, manifest: Manifest.Service) {
            self.address = address
            applicationProtocol = manifest.protocol
            ports = manifest.ports
            certificates = manifest.certificates.mapValues {
                Certificate(serverName: $0.serverName, der: Data([UInt8](hex: $0.der)))
            }
            offered = Vocabulary(
                listeners: Set(manifest.ports.keys),
                certificates: Set(manifest.certificates.keys),
                commands: manifest.commands,
                info: Set(manifest.info)
            )
        }

        package var disagreements: [String] {
            Dialect.known.differences(from: offered)
        }

        package func port(of listener: Listener) throws -> UInt16 {
            guard let port = ports[listener.rawValue] else {
                throw Failure.missing("listener \(listener.rawValue)")
            }
            return port
        }

        package func certificate(of identity: Identity) throws -> Certificate {
            guard let certificate = certificates[identity.rawValue] else {
                throw Failure.missing("certificate \(identity.rawValue)")
            }
            return certificate
        }
    }

    package let tls: TLS
    package let quic: QUIC

    // MARK: - Pattern

    package static func pattern(length: Int, seed: UInt64) -> Data {
        var generator = SeededRandom(seed: seed)
        var data = Data(capacity: length)
        for _ in 0..<length {
            data.append(UInt8(truncatingIfNeeded: generator.next()))
        }
        return data
    }

    // MARK: - Locating

    private static let environmentKey = "ANYWHERE_TESTBED"

    private static let executable: URL = {
        if let path = ProcessInfo.processInfo.environment[environmentKey], !path.isEmpty {
            return URL(fileURLWithPath: path)
        }
        return URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("anywhere-testbed/target/release/anywhere-testbed")
    }()

    package static let isAvailable: Bool = {
        ProcessInfo.processInfo.environment[environmentKey] != nil
            || FileManager.default.isExecutableFile(atPath: executable.path)
    }()

    package static let unavailableReason: Comment = """
        anywhere-testbed is not built: run "cargo build --release" in a checkout next to this package, \
        or point ANYWHERE_TESTBED at the executable
        """

    // MARK: - Launching

    package static func shared() throws -> Testbed {
        try launched.get()
    }

    private static let launched = Result { try launch() }

    private static let supportedManifestVersion = 1

    private static func launch() throws -> Testbed {
        let process = Process()
        let input = Pipe()
        let output = Pipe()
        process.executableURL = executable
        process.arguments = ["serve"]
        process.standardInput = input
        process.standardOutput = output
        do {
            try process.run()
        } catch {
            throw Failure.notStarted("\(executable.path): \(error.localizedDescription)")
        }
        keptOpen.withLock { $0 = input }

        var line = Data()
        while !line.contains(UInt8(ascii: "\n")) {
            let chunk = output.fileHandleForReading.availableData
            guard !chunk.isEmpty else {
                throw Failure.notStarted("\(executable.path) exited before printing its manifest")
            }
            line.append(chunk)
        }

        let manifest = try JSONDecoder().decode(Manifest.self, from: line)
        guard manifest.version == supportedManifestVersion else {
            throw Failure.unsupportedManifest(version: manifest.version)
        }
        return Testbed(
            tls: TLS(address: manifest.address, manifest: manifest.tls),
            quic: QUIC(address: manifest.address, manifest: manifest.quic)
        )
    }

    private static let keptOpen = Mutex<Pipe?>(nil)

    fileprivate struct Manifest: Decodable {
        struct Service: Decodable {
            struct Certificate: Decodable {
                let serverName: String
                let der: String

                enum CodingKeys: String, CodingKey {
                    case serverName = "server_name"
                    case der
                }
            }

            let `protocol`: String
            let certificates: [String: Certificate]
            let ports: [String: UInt16]
            let commands: [String: [String]]
            let info: [String]
        }

        let version: Int
        let address: String
        let tls: Service
        let quic: Service
    }
}
