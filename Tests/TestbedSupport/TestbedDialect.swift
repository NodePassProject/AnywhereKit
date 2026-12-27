//
//  TestbedDialect.swift
//  Anywhere
//
//  Created by NodePassProject on 12/26/26.
//

import Foundation

package protocol TestbedDialect: Sendable {
    associatedtype Listener: RawRepresentable<String> & CaseIterable & Sendable
    associatedtype Command: TestbedCommand
    associatedtype Info: TestbedInfo

    static var unused: Testbed.Vocabulary { get }
}

package protocol TestbedCommand: Sendable {
    static var all: [Self] { get }

    var call: Testbed.Call { get }
}

package protocol TestbedInfo: Decodable, Sendable {
    associatedtype CodingKeys: CodingKey & CaseIterable
}

// MARK: - Call

extension Testbed {
    package struct Call: Sendable {
        package let name: String
        package let arguments: [(name: String, value: String)]

        package init(_ name: String, _ arguments: KeyValuePairs<String, any CustomStringConvertible> = [:]) {
            self.name = name
            self.arguments = arguments.map { (name: $0.key, value: $0.value.description) }
        }
    }
}

extension TestbedCommand {
    package var line: Data {
        let words = [call.name] + call.arguments.map(\.value)
        return Data("\(words.joined(separator: " "))\n".utf8)
    }
}

// MARK: - Vocabulary

extension Testbed {
    package struct Vocabulary: Sendable {
        package var listeners: Set<String>
        package var certificates: Set<String>
        package var commands: [String: [String]]
        package var info: Set<String>

        package init(
            listeners: Set<String> = [],
            certificates: Set<String> = [],
            commands: [String: [String]] = [:],
            info: Set<String> = []
        ) {
            self.listeners = listeners
            self.certificates = certificates
            self.commands = commands
            self.info = info
        }

        package func differences(from offered: Vocabulary) -> [String] {
            let known = entries
            let offered = offered.entries
            return offered.subtracting(known).sorted().map { "\($0) is offered by the testbed and unknown here" }
                + known.subtracting(offered).sorted().map { "\($0) is known here and not offered by the testbed" }
        }

        fileprivate func union(_ other: Vocabulary) -> Vocabulary {
            Vocabulary(
                listeners: listeners.union(other.listeners),
                certificates: certificates.union(other.certificates),
                commands: commands.merging(other.commands) { known, _ in known },
                info: info.union(other.info)
            )
        }

        private var entries: Set<String> {
            var entries = Set(listeners.map { "listener \($0)" })
            entries.formUnion(certificates.map { "certificate \($0)" })
            entries.formUnion(commands.map { name, arguments in
                "command " + ([name] + arguments.map { "<\($0)>" }).joined(separator: " ")
            })
            entries.formUnion(info.map { "info field \($0)" })
            return entries
        }
    }
}

extension TestbedDialect {
    package static var known: Testbed.Vocabulary {
        let used = Testbed.Vocabulary(
            listeners: Set(Listener.allCases.map(\.rawValue)),
            certificates: Set(Testbed.Identity.allCases.map(\.rawValue)),
            commands: Dictionary(
                Command.all.map { ($0.call.name, $0.call.arguments.map(\.name)) },
                uniquingKeysWith: { known, _ in known }
            ),
            info: Set(Info.CodingKeys.allCases.map(\.stringValue))
        )
        return used.union(unused)
    }
}
