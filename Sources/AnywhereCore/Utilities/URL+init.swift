//
//  URL+init.swift
//  Anywhere
//
//  Created by NodePassProject on 12/28/26.
//

import Foundation

nonisolated extension URL {
    package init?(preservingEscapes string: String, relativeTo base: URL? = nil) {
        guard let url = URL(string: Self.escapingInvalidCharacters(in: string), relativeTo: base) else { return nil }
        self = url.absoluteURL
    }

    private static let validBytes = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@/?".utf8)

    private static func escapingInvalidCharacters(in string: String) -> String {
        let delimiters = Set("/?#".utf8)
        var pathStart = string.startIndex
        if let slashes = string.range(of: "//"), !string.utf8[..<slashes.lowerBound].contains(where: delimiters.contains) {
            pathStart = string.utf8[slashes.upperBound...].firstIndex(where: delimiters.contains) ?? string.endIndex
        }
        let bytes = Array(string.utf8[pathStart...])
        var escaped = String(string[..<pathStart])
        var isInFragment = false
        for (index, byte) in bytes.enumerated() {
            let isEscape = byte == UInt8(ascii: "%")
                && index + 2 < bytes.count
                && bytes[(index + 1)...(index + 2)].allSatisfy { Character(Unicode.Scalar($0)).isHexDigit }
            let startsFragment = byte == UInt8(ascii: "#") && !isInFragment
            if startsFragment { isInFragment = true }
            if isEscape || startsFragment || validBytes.contains(byte) {
                escaped.unicodeScalars.append(Unicode.Scalar(byte))
            } else {
                escaped += String(format: "%%%02X", byte)
            }
        }
        return escaped
    }
}
