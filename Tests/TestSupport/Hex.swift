//
//  Hex.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

extension Array where Element == UInt8 {
    package init(hex: String) {
        let digits = hex.filter { !$0.isWhitespace }
        precondition(digits.count.isMultiple(of: 2), "Odd number of hex digits")
        var bytes: [UInt8] = []
        bytes.reserveCapacity(digits.count / 2)
        var index = digits.startIndex
        while index < digits.endIndex {
            let next = digits.index(index, offsetBy: 2)
            guard let byte = UInt8(digits[index..<next], radix: 16) else {
                preconditionFailure("Invalid hex digits \(digits[index..<next])")
            }
            bytes.append(byte)
            index = next
        }
        self = bytes
    }
}

extension Sequence where Element == UInt8 {
    package var hex: String {
        map { byte in
            let digits = String(byte, radix: 16)
            return digits.count == 1 ? "0" + digits : digits
        }.joined()
    }
}
