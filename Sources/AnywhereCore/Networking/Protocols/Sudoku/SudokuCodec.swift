//
//  SudokuCodec.swift
//  Anywhere
//
//  Created by saba-futai on 12/15/26.
//

import Foundation
import CryptoKit

nonisolated enum SudokuLayout: Int, Sendable {
    case ascii = 0
    case entropy = 1
}

nonisolated final class SudokuTables: Sendable {
    static let shared = SudokuTables()

    static let templates: [[Int]] = [
        [0, 1, 4, 10, 15], [0, 1, 4, 11, 14], [0, 1, 5, 10, 15], [0, 1, 5, 11, 14],
        [0, 4, 5, 10, 15], [0, 4, 5, 11, 14], [0, 5, 10, 11, 14], [0, 5, 10, 11, 15],
        [0, 5, 10, 14, 15], [0, 5, 11, 14, 15], [1, 4, 5, 10, 15], [1, 4, 5, 11, 14],
        [1, 4, 10, 11, 14], [1, 4, 10, 11, 15], [1, 4, 10, 14, 15], [1, 4, 11, 14, 15],
        [2, 3, 6, 8, 13], [2, 3, 6, 9, 12], [2, 3, 7, 8, 13], [2, 3, 7, 9, 12],
        [2, 6, 7, 8, 13], [2, 6, 7, 9, 12], [2, 7, 8, 9, 12], [2, 7, 8, 9, 13],
        [2, 7, 8, 12, 13], [2, 7, 9, 12, 13], [3, 6, 7, 8, 13], [3, 6, 7, 9, 12],
        [3, 6, 8, 9, 12], [3, 6, 8, 9, 13], [3, 6, 8, 12, 13], [3, 6, 9, 12, 13],
    ]

    static let isPad: UInt8 = 64
    static let notHint: UInt8 = 0xFF
    static let inverse93Cubed = UInt64.max / (93 * 93 * 93) + 1
    static let inverse288Cubed = UInt64.max / (288 * 288 * 288) + 1

    let grids: [UInt8]
    let projected: [UInt16]
    let rankOf: [UInt16]
    let nonGrid: [UInt16]
    let hintGrids: [UInt64]
    let puzzles: [UInt32]
    let puzzleStart: [Int]
    let hints: [[UInt8]]
    let pads: [[UInt8]]
    let hintOf: [[UInt8]]
    let alphabet: [UInt8]
    let digit: [UInt8]
    let pairs: [UInt16]

    private init() {
        var grids: [UInt8] = []
        grids.reserveCapacity(288 * 16)
        var g = [UInt8](repeating: 0, count: 16)
        func fits(_ i: Int, _ v: UInt8) -> Bool {
            let r = i / 4, c = i % 4
            for k in 0..<i where g[k] == v {
                let otherRow = k / 4, otherColumn = k % 4
                if otherRow == r || otherColumn == c || (otherRow / 2 == r / 2 && otherColumn / 2 == c / 2) { return false }
            }
            return true
        }
        func fill(_ i: Int) {
            if i == 16 { grids += g; return }
            for v in UInt8(0)..<4 where fits(i, v) {
                g[i] = v
                fill(i + 1)
            }
        }
        fill(0)
        self.grids = grids

        var projected = [UInt16](repeating: 0, count: 32 * 288)
        var rankOf = [UInt16](repeating: 0, count: 32 * 288)
        var nonGrid = [UInt16](repeating: 0, count: 32 * 736)
        for (t, cells) in Self.templates.enumerated() {
            var gridOf = [Int](repeating: 288, count: 1024)
            for g in 0..<288 {
                var w = 0
                for (i, c) in cells.enumerated() { w |= Int(grids[16 * g + c]) << (2 * i) }
                projected[288 * t + g] = UInt16(w)
                gridOf[w] = g
            }
            var n = 0, r: UInt16 = 0
            for w in 0..<1024 {
                if gridOf[w] == 288 {
                    nonGrid[736 * t + n] = UInt16(w)
                    n += 1
                } else {
                    rankOf[288 * t + gridOf[w]] = r
                    r += 1
                }
            }
        }
        self.projected = projected
        self.rankOf = rankOf
        self.nonGrid = nonGrid

        var hintGrids = [UInt64](repeating: 0, count: 64 * 5)
        for g in 0..<288 {
            for c in 0..<16 { hintGrids[5 * (c << 2 | Int(grids[16 * g + c])) + g >> 6] |= 1 << UInt64(g & 63) }
        }
        self.hintGrids = hintGrids

        var quads: [[UInt8]: [Int]] = [:]
        var puzzles: [UInt32] = []
        puzzles.reserveCapacity(25728)
        var puzzleStart = [Int](repeating: 0, count: 289)
        for g in 0..<288 {
            let grid = Array(grids[16 * g..<16 * g + 16])
            var name = [UInt8](repeating: 0, count: 4)
            for i in 0..<4 { name[Int(grid[i])] = UInt8(i) }
            let key = grid.map { name[Int($0)] }
            let cellQuadruples: [Int]
            if let found = quads[key] {
                cellQuadruples = found
            } else {
                cellQuadruples = Self.quadruples(of: grid, hintGrids)
                quads[key] = cellQuadruples
            }
            puzzleStart[g] = puzzles.count
            for q in cellQuadruples {
                var p: UInt32 = 0
                for i in 0..<4 {
                    let c = q >> (4 * i) & 15
                    p |= UInt32(c << 2 | Int(grid[c])) << (8 * i)
                }
                puzzles.append(p)
            }
        }
        puzzleStart[288] = puzzles.count
        self.puzzles = puzzles
        self.puzzleStart = puzzleStart

        var hints = [[UInt8]](repeating: [UInt8](repeating: 0, count: 64), count: 2)
        var pads = [[UInt8]](repeating: [UInt8](repeating: 0, count: 32), count: 2)
        var hintOf = [[UInt8]](repeating: [UInt8](repeating: Self.notHint, count: 256), count: 2)
        for i in 0..<64 {
            let cell = UInt8(i >> 2), v = UInt8(i & 3)
            hints[0][i] = 0x40 | v << 4 | cell
            pads[0][i & 31] = 0x20 | UInt8(i & 31)
            hints[1][i] = v << 5 | cell
            pads[1][i & 31] = 0x10 << (3 * (i >> 3 & 1)) | UInt8(i & 7)
        }
        for l in 0..<2 {
            for (i, b) in hints[l].enumerated() { hintOf[l][Int(b)] = UInt8(i) }
            for b in pads[l] { hintOf[l][Int(b)] = Self.isPad }
        }
        hints[0][63] = 0x0A
        hintOf[0][0x0A] = 63
        self.hints = hints
        self.pads = pads
        self.hintOf = hintOf

        var alphabet: [UInt8] = []
        var digit = [UInt8](repeating: 0xFF, count: 256)
        for b in 0..<256 where b & 0x90 == 0 || b & 0xF8 == 0x10 || b & 0xF8 == 0x80 || (0x30...0x3C).contains(b) {
            digit[b] = UInt8(alphabet.count)
            alphabet.append(UInt8(b))
        }
        self.alphabet = alphabet
        self.digit = digit
        pairs = (0..<93 * 93).map { UInt16(alphabet[$0 / 93]) | UInt16(alphabet[$0 % 93]) << 8 }
    }

    private static func quadruples(of grid: [UInt8], _ hints: [UInt64]) -> [Int] {
        var out: [Int] = []
        for a in 0..<16 {
            for b in a + 1..<16 {
                for c in b + 1..<16 {
                    for d in c + 1..<16 {
                        var count = 0
                        for w in 0..<5 {
                            var s = ~UInt64(0)
                            for x in [a, b, c, d] { s &= hints[5 * (x << 2 | Int(grid[x])) + w] }
                            count += s.nonzeroBitCount
                        }
                        if count == 1 { out.append(a | b << 4 | c << 8 | d << 12) }
                    }
                }
            }
        }
        return out
    }

    func layout(of b: UInt8) -> SudokuLayout {
        hintOf[0][Int(b)] != Self.notHint ? .ascii : .entropy
    }

    @inline(__always)
    func base93(_ g: UInt64) -> UInt64 {
        let v = ((g & 1023) * 288 + (g >> 10 & 1023)) * (288 * 288) + (g >> 20 & 1023) * 288 + (g >> 30)
        let a = v.multipliedFullWidth(by: Self.inverse93Cubed)
        let b = a.low.multipliedFullWidth(by: 93)
        let c = b.low.multipliedFullWidth(by: 93 * 93)
        return UInt64(pairs[Int(a.high)]) | UInt64(alphabet[Int(b.high)]) << 16 | UInt64(pairs[Int(c.high)]) << 24
    }

    @inline(__always)
    func ranks(_ p: UnsafeRawPointer) -> (UInt64, UInt64, UInt64, UInt64)? {
        let b = p.assumingMemoryBound(to: UInt8.self)
        let d0 = digit[Int(b[0])], d1 = digit[Int(b[1])], d2 = digit[Int(b[2])], d3 = digit[Int(b[3])], d4 = digit[Int(b[4])]
        guard d0 | d1 | d2 | d3 | d4 < 0x80 else { return nil }
        let v = (UInt64(d0) * 93 + UInt64(d1)) * (93 * 93 * 93) + (UInt64(d2) * 93 + UInt64(d3)) * 93 + UInt64(d4)
        let r0 = v.multipliedFullWidth(by: Self.inverse288Cubed)
        guard r0.high < 288 else { return nil }
        let r1 = r0.low.multipliedFullWidth(by: 288)
        let r2 = r1.low.multipliedFullWidth(by: 288)
        let r3 = r2.low.multipliedFullWidth(by: 288)
        return (r0.high, r1.high, r2.high, r3.high)
    }
}

// MARK: - Deterministic stream

nonisolated struct SudokuStream {
    private let key: SymmetricKey
    private var counter: UInt64 = 0
    private var block = [UInt32](repeating: 0, count: 8)
    private var offset = 8

    init(key: Data, label: String) {
        self.key = SymmetricKey(data: HMAC<SHA256>.authenticationCode(for: Data(label.utf8), using: SymmetricKey(data: key)))
    }

    mutating func next() -> UInt32 {
        if offset == 8 {
            let mac = withUnsafeBytes(of: counter.bigEndian) { HMAC<SHA256>.authenticationCode(for: $0, using: key) }
            counter += 1
            mac.withUnsafeBytes { raw in
                for i in 0..<8 { block[i] = UInt32(bigEndian: raw.loadUnaligned(fromByteOffset: 4 * i, as: UInt32.self)) }
            }
            offset = 0
        }
        defer { offset += 1 }
        return block[offset]
    }

    mutating func nextInt(_ n: Int) -> Int {
        let limit = UInt32(truncatingIfNeeded: 0 &- (UInt64(1) << 32) % UInt64(n))
        while true {
            let v = next()
            if limit == 0 || v < limit { return Int(v % UInt32(n)) }
        }
    }

    mutating func permutation(_ n: Int) -> [Int] {
        var p = Array(0..<n)
        for i in stride(from: n - 1, to: 0, by: -1) { p.swapAt(i, nextInt(i + 1)) }
        return p
    }
}

nonisolated enum SudokuDirection: Int, Sendable {
    case up = 0
    case down = 1

    var suffix: String { self == .up ? " up" : " down" }
}

nonisolated struct SudokuKeys: Sendable {
    var up: Data
    var down: Data

    func mapping(_ direction: SudokuDirection, label: String) -> [UInt16] {
        var stream = SudokuStream(key: direction == .up ? up : down, label: label + direction.suffix)
        return stream.permutation(288).map(UInt16.init)
    }

    func templates(_ direction: SudokuDirection, label: String) -> SudokuTemplateDraws {
        SudokuTemplateDraws(stream: SudokuStream(key: up, label: label + " templates"), direction: direction)
    }
}

nonisolated struct SudokuTemplateDraws {
    var stream: SudokuStream
    let direction: SudokuDirection

    mutating func next() -> Int {
        let up = stream.nextInt(32)
        let down = (up + 1 + stream.nextInt(31)) % 32
        return direction == .up ? up : down
    }
}

// MARK: - Randomness and padding

nonisolated struct SudokuRandomGenerator {
    private var state = UInt64.random(in: .min ... .max)

    @inline(__always)
    mutating func next() -> UInt64 {
        state &+= 0xa0761d6478bd642f
        let r = state.multipliedFullWidth(by: state ^ 0xe7037ed1a0b428db)
        return r.high ^ r.low
    }
}

@inline(__always)
nonisolated func sudokuBelow(_ x: UInt64, _ n: Int) -> Int {
    Int(truncatingIfNeeded: ((x >> 32) &* UInt64(n)) >> 32)
}

nonisolated struct SudokuPadder {
    private var due: Int64
    private var u: Int64
    private let inverse: Int64
    let rate: Int64

    init(rate: Double, x: UInt64) {
        self.rate = Int64(min(max(rate, 0), 1) * 65536 + 0.5)
        inverse = self.rate > 0 ? ((1 << 32) + self.rate - 1) / self.rate : 0
        u = 1 + Int64(x >> 48)
        due = u &* inverse
    }

    @inline(__always)
    var gap: Int { inverse == 0 ? .max : Int((max(due, 0) + (1 << 32) - 1) >> 32) }

    @inline(__always)
    mutating func passed(_ n: Int) { due &-= Int64(n) << 32 }

    @inline(__always)
    mutating func spent(_ x: UInt64) {
        let next = 1 + Int64(x >> 48)
        due = min(due &+ ((1 << 16) + next - u) &* inverse, ((1 << 16) + next) &* inverse)
        u = next
    }
}

@inline(__always)
nonisolated private func sudokuLoadGroup(_ p: UnsafeRawPointer) -> UInt64 {
    UInt64(p.loadUnaligned(as: UInt32.self).littleEndian) | UInt64(p.load(fromByteOffset: 4, as: UInt8.self)) << 32
}

@inline(__always)
nonisolated private func sudokuStoreGroup(_ v: UInt64, _ p: UnsafeMutableRawPointer) {
    p.storeBytes(of: v.littleEndian, as: UInt64.self)
}

// MARK: - ASCII codec (handshake)

nonisolated final class SudokuASCII: Sendable {
    private let grid: [Int]
    private let byteOf: [Int16]
    private let rate: Double

    init(key: Data, label: String, rate: Double) {
        var stream = SudokuStream(key: key, label: label)
        let permutation = stream.permutation(288)
        var byteOf = [Int16](repeating: -1, count: 288)
        for b in 0..<256 { byteOf[permutation[b]] = Int16(b) }
        grid = Array(permutation[..<256])
        self.byteOf = byteOf
        self.rate = rate
    }

    func encode(_ plain: Data, layout: SudokuLayout) -> Data {
        let tables = SudokuTables.shared
        let hint = tables.hints[layout.rawValue], pads = tables.pads[layout.rawValue]
        var generator = SudokuRandomGenerator()
        var pad = SudokuPadder(rate: rate, x: generator.next())
        var out = Data(capacity: plain.count * 4 * 2 + 16)
        for b in plain {
            let g = grid[Int(b)]
            var x = generator.next()
            let lower = tables.puzzleStart[g], upper = tables.puzzleStart[g + 1]
            let q = Int(tables.puzzles[lower + sudokuBelow(x, upper - lower)])
            var h = [hint[q & 63], hint[q >> 8 & 63], hint[q >> 16 & 63], hint[q >> 24 & 63]]
            for i in stride(from: 3, to: 0, by: -1) {
                h.swapAt(i, Int(x & 0xff) % (i + 1))
                x >>= 8
            }
            for c in h {
                while pad.gap == 0 {
                    let y = generator.next()
                    pad.spent(y)
                    out.append(pads[Int(y & 31)])
                }
                pad.passed(1)
                out.append(c)
            }
        }
        if layout == .entropy, let first = out.first, tables.layout(of: first) == .ascii {
            out.insert(pads[Int(generator.next() & 31)], at: out.startIndex)
        }
        return out
    }

    struct Decoder {
        let ascii: SudokuASCII
        private let of: [UInt8]
        private var set = [UInt64](repeating: 0, count: 5)
        private var hint = 0

        init(_ ascii: SudokuASCII, layout: SudokuLayout) {
            self.ascii = ascii
            of = SudokuTables.shared.hintOf[layout.rawValue]
        }

        mutating func decode(_ src: UnsafeRawBufferPointer, into dst: inout Data, want: Int) throws -> Int {
            let hints = SudokuTables.shared.hintGrids
            var used = 0
            while used < src.count && dst.count < want {
                let c = of[Int(src[used])]
                used += 1
                if c == SudokuTables.isPad { continue }
                guard c != SudokuTables.notHint else { throw SudokuError.handshake }
                let h = 5 * Int(c)
                for w in 0..<5 { set[w] = hint == 0 ? hints[h + w] : set[w] & hints[h + w] }
                hint += 1
                guard hint == 4 else { continue }
                hint = 0
                var g = -1
                for w in 0..<5 where set[w] != 0 {
                    guard g < 0, set[w] & (set[w] - 1) == 0 else { throw SudokuError.handshake }
                    g = w << 6 | set[w].trailingZeroBitCount
                }
                guard g >= 0, ascii.byteOf[g] >= 0 else { throw SudokuError.handshake }
                dst.append(UInt8(ascii.byteOf[g]))
            }
            return used
        }
    }
}

// MARK: - Packed codec (session stream)

nonisolated private let sudokuEpochSymbols = 1 << 14
nonisolated private let sudokuChunk = 256

nonisolated final class SudokuPackedEncoder {
    private let grid: [UInt16]
    private let layout: SudokuLayout
    private var draws: SudokuTemplateDraws
    private let encodeTable = UnsafeMutablePointer<UInt16>.allocate(capacity: 1024)
    private let staged = UnsafeMutablePointer<UInt16>.allocate(capacity: sudokuChunk)
    private let before = UnsafeMutablePointer<UInt8>.allocate(capacity: sudokuChunk)
    private var pads: UInt64 = 0
    private var left = 0
    private var generator = SudokuRandomGenerator()
    private var pad: SudokuPadder

    init(keys: SudokuKeys, direction: SudokuDirection, layout: SudokuLayout, rate: Double) {
        grid = keys.mapping(direction, label: "\(sudokuLabel) packed")
        draws = keys.templates(direction, label: "\(sudokuLabel) packed")
        self.layout = layout
        pad = SudokuPadder(rate: rate, x: generator.next())
        rotate()
    }

    deinit {
        encodeTable.deallocate()
        staged.deallocate()
        before.deallocate()
    }

    private func rotate() {
        let t = draws.next()
        let tables = SudokuTables.shared
        let symbolTable = layout == .ascii ? tables.projected : tables.rankOf
        for b in 0..<256 { encodeTable[b] = symbolTable[288 * t + Int(grid[b])] }
        var n = 0
        if layout == .ascii {
            for i in 0..<736 { encodeTable[256 + i] = tables.nonGrid[736 * t + i] }
            n = 736
        }
        for i in 0..<32 { encodeTable[256 + n + i] = symbolTable[288 * t + Int(grid[256 + i])] }
        pads = UInt64(n + 32)
        left = sudokuEpochSymbols
    }

    func capacity(for n: Int, tail: Int = 0) -> Int {
        let symbols = n + tail + Int((Int64(n) * pad.rate) >> 16) + 6
        return (symbols + 3) / 4 * 5 + 8
    }

    func tail() -> Int { Int(generator.next() >> 56) }

    @inline(__always)
    private func pack(_ g: UInt64, _ tables: SudokuTables, _ dst: UnsafeMutableRawPointer) {
        sudokuStoreGroup(layout == .ascii ? g : tables.base93(g), dst)
    }

    func encode(_ src: UnsafeRawBufferPointer, tail: Int = 0, into dst: UnsafeMutableRawPointer) -> Int {
        guard var p = src.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return 0 }
        var rest = src.count, w = 0, tail = tail
        let encodeTable = encodeTable, tables = SudokuTables.shared
        if pad.rate == 0 {
            while rest >= 4 {
                pack(UInt64(encodeTable[Int(p[0])]) | UInt64(encodeTable[Int(p[1])]) << 10 |
                    UInt64(encodeTable[Int(p[2])]) << 20 | UInt64(encodeTable[Int(p[3])]) << 30, tables, dst + w)
                w += 5
                p += 4
                rest -= 4
                left -= 4
                if left == 0 { rotate() }
            }
        }
        var pad = pad, generator = generator
        let stagedSymbols = staged, before = before, pool = encodeTable + 256, pads = pads
        while rest > 0 || tail > 0 {
            let limit = min(sudokuChunk, left)
            before.initialize(repeating: 0, count: sudokuChunk)
            var n = 0, m = 0, at = 0
            while true {
                n = min(rest, limit - m)
                let k = at + min(pad.gap, n - at)
                if k >= n && !(n == rest && ((n + m) % 4 != 0 || tail > 0 && n + m < limit)) { break }
                if k == n { tail -= 1 }
                pad.passed(k - at)
                at = k
                let x = generator.next()
                pad.spent(x)
                stagedSymbols[k + m] = pool[Int(((x & 0xffff_ffff) &* pads) >> 32)]
                before[k] &+= 1
                m += 1
            }
            pad.passed(n - at)
            var shift = 0
            for j in 0..<n {
                shift += Int(before[j])
                stagedSymbols[j + shift] = encodeTable[Int(p[j])]
            }
            p += n
            rest -= n
            var i = 0
            while i < n + m {
                pack(UInt64(stagedSymbols[i]) | UInt64(stagedSymbols[i + 1]) << 10 |
                    UInt64(stagedSymbols[i + 2]) << 20 | UInt64(stagedSymbols[i + 3]) << 30, tables, dst + w)
                w += 5
                i += 4
            }
            left -= n + m
            if left == 0 { rotate() }
        }
        self.pad = pad
        self.generator = generator
        return w
    }
}

nonisolated final class SudokuPackedDecoder {
    private let grid: [UInt16]
    private let layout: SudokuLayout
    private var draws: SudokuTemplateDraws
    private let decodeTable = UnsafeMutablePointer<Int16>.allocate(capacity: 1024)
    private var left = 0

    init(keys: SudokuKeys, direction: SudokuDirection, layout: SudokuLayout) {
        grid = keys.mapping(direction, label: "\(sudokuLabel) packed")
        draws = keys.templates(direction, label: "\(sudokuLabel) packed")
        self.layout = layout
        rotate()
    }

    deinit { decodeTable.deallocate() }

    private func rotate() {
        let t = draws.next()
        let tables = SudokuTables.shared
        let symbolTable = layout == .ascii ? tables.projected : tables.rankOf
        decodeTable.initialize(repeating: -1, count: 1024)
        for b in 0..<256 { decodeTable[Int(symbolTable[288 * t + Int(grid[b])])] = Int16(b) }
        left = sudokuEpochSymbols
    }

    func decode(_ buffer: UnsafeMutableRawPointer, groups: Int) throws -> Int {
        let decodeTable = decodeTable, out = buffer.assumingMemoryBound(to: UInt8.self), tables = SudokuTables.shared
        var j = 0
        for g in 0..<groups {
            let s0, s1, s2, s3: UInt64
            if layout == .ascii {
                let x = sudokuLoadGroup(buffer + 5 * g)
                (s0, s1, s2, s3) = (x & 1023, x >> 10 & 1023, x >> 20 & 1023, x >> 30)
            } else {
                guard let r = tables.ranks(buffer + 5 * g) else { throw SudokuError.violation("sudoku: malformed group") }
                (s0, s1, s2, s3) = r
            }
            var v = decodeTable[Int(s0)]
            out[j] = UInt8(truncatingIfNeeded: v)
            var n = 1 + Int(v >> 15)
            v = decodeTable[Int(s1)]
            out[j + n] = UInt8(truncatingIfNeeded: v)
            n += 1 + Int(v >> 15)
            v = decodeTable[Int(s2)]
            out[j + n] = UInt8(truncatingIfNeeded: v)
            n += 1 + Int(v >> 15)
            v = decodeTable[Int(s3)]
            out[j + n] = UInt8(truncatingIfNeeded: v)
            j += n + 1 + Int(v >> 15)
            left -= 4
            if left == 0 { rotate() }
        }
        return j
    }
}

// MARK: - Errors

nonisolated enum SudokuError {
    static let handshake = AnywhereError.proxy(.sudoku, .protocolViolation(detail: "sudoku handshake failed"))
    static let key = AnywhereError.proxy(.sudoku, .invalidConfiguration(detail: "sudoku: malformed key"))
    static let closed = AnywhereError.proxy(.sudoku, .connectionClosed(detail: nil))
    static func violation(_ detail: String) -> AnywhereError { .proxy(.sudoku, .protocolViolation(detail: detail)) }
}
