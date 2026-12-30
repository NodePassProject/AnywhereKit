//
//  TLSRecordConnection.swift
//  Anywhere
//
//  Created by NodePassProject on 1/26/26.
//

import Foundation
import CryptoKit
import CommonCrypto
import Synchronization
import AnywhereBase

private nonisolated protocol PlaintextCursor {
    mutating func take(_ count: Int) -> Data
    mutating func copy(_ count: Int, to destination: UnsafeMutableRawPointer)
}

package nonisolated final class TLSRecordConnection: Sendable {

    // MARK: Properties

    private enum Phase: PhaseTransitionable {
        case unattached
        case attached(any ByteTransport)
        case cancelled

        static func canTransition(from old: Phase, to new: Phase) -> Bool {
            switch (old, new) {
            case (.unattached, .attached):
                return true
            case (_, .cancelled):
                return !old.isCancelled
            default:
                return false
            }
        }

        var isCancelled: Bool { if case .cancelled = self { true } else { false } }
    }
    private let phase = Mutex<Phase>(.unattached)

    package var connection: (any ByteTransport)? {
        phase.withLock { if case .attached(let transport) = $0 { transport } else { nil } }
    }

    private func attachedTransport() throws -> any ByteTransport {
        try phase.withLock { phase in
            switch phase {
            case .attached(let transport): transport
            case .cancelled: throw TLSError.cancelled
            case .unattached: throw TLSError.record(.connectionUnavailable)
            }
        }
    }
    
    package func adoptTransport(_ transport: (any ByteTransport)?) {
        guard let transport else { return }
        let adopted: Bool = phase.withLock { Phase.transition(&$0, to: .attached(transport)) }
        if !adopted {
            transport.cancel()
        }
    }
    
    private let sendChain = SerialSender()
    package func chainedSend(
        startingImmediately: Bool = false,
        _ body: @escaping @Sendable () async throws -> Void
    ) async throws {
        try await sendChain.run(startingImmediately: startingImmediately, body)
    }
    
    package func enqueueChainedSend(_ body: @escaping @Sendable () async throws -> Void) {
        _ = sendChain.submit(body)
    }

    package let tlsVersion: UInt16
    
    private let negotiatedALPNBox = Mutex<String>("")
    package var negotiatedALPN: String { negotiatedALPNBox.withLock { $0 } }
    package func publishNegotiatedALPN(_ alpn: String) {
        negotiatedALPNBox.withLock { $0 = alpn }
    }

    package let cipherSuite: UInt16
    
    private let exporterMasterSecret: Data?

    // MARK: - Per-direction Record State
    
    package struct DirectionState {
        package var key: Data
        package var iv: Data
        package var symmetricKey: SymmetricKey
        package var appSecret: Data? = nil
        package var seqNum: UInt64 = 0
    }
    
    private let egressState: Mutex<DirectionState>
    private let ingressState: Mutex<DirectionState>
    
    package let tls12Egress: TLS12RecordProtection?
    package let tls12Ingress: TLS12RecordProtection?
    
    package func nextEgressState() -> DirectionState {
        egressState.withLock { state in
            defer { state.seqNum += 1 }
            return state
        }
    }
    
    package func nextIngressState() -> DirectionState {
        ingressState.withLock { state in
            defer { state.seqNum += 1 }
            return state
        }
    }
    
    package func mutateEgressState(_ mutate: (inout DirectionState) -> Void) {
        egressState.withLock { mutate(&$0) }
    }
    
    package func mutateIngressState(_ mutate: (inout DirectionState) -> Void) {
        ingressState.withLock { mutate(&$0) }
    }

    private static let maxRecordPlaintext = 16384
    private static let maxRecordOverhead = 96

    // MARK: - Receive State
    
    package struct ReceiveState {
        package var buffer: Data
        package var overflow: Data?
        package var keyUpdateResponsePending = false
        package var receivedCloseNotify = false
        package var pendingError: Error?
        package var postHandshakeMessages = TLSHandshakeReassembler(maxMessageLength: 1 << 17)

        package mutating func append(_ data: Data) {
            if let overflow {
                self.overflow = overflow + data
                return
            }
            guard !buffer.isEmpty else {
                buffer = data
                return
            }
            let held = buffer.count
            var header = Data(capacity: 5)
            header.append(buffer.prefix(5))
            header.append(data.prefix(5 - header.count))
            let total = header.count == 5 ? 5 + (Int(header[3]) << 8 | Int(header[4])) : 5
            let take = min(max(total - held, 0), data.count)
            var record = Data(capacity: held + take)
            record.append(buffer)
            record.append(data.prefix(take))
            buffer = record
            if take < data.count {
                overflow = data.dropFirst(take)
            }
        }

        package mutating func drain(from offset: Int = 0) -> Data {
            var data = offset == 0 && buffer.startIndex == 0 ? buffer : Data(buffer.dropFirst(offset))
            if let overflow {
                data.append(overflow)
            }
            removeAll()
            return data
        }

        package mutating func removeAll() {
            buffer.removeAll()
            overflow = nil
        }
    }

    private let receiveState = Mutex<ReceiveState>(ReceiveState(buffer: Data()))

    package var receivedCloseNotify: Bool { receiveState.withLock { $0.receivedCloseNotify } }

    // MARK: Initialization

    package enum Direction {
        case client
        case server
    }

    package let direction: Direction

    package init(clientKey: Data, clientIV: Data, serverKey: Data, serverIV: Data,
         cipherSuite: UInt16 = TLSCipherSuite.TLS_AES_128_GCM_SHA256,
         clientAppSecret: Data? = nil, serverAppSecret: Data? = nil,
         exporterMasterSecret: Data? = nil,
         direction: Direction = .client) {
        self.tlsVersion = 0x0304
        self.cipherSuite = cipherSuite
        self.direction = direction
        self.exporterMasterSecret = exporterMasterSecret
        let client = DirectionState(
            key: clientKey, iv: clientIV,
            symmetricKey: SymmetricKey(data: clientKey),
            appSecret: clientAppSecret
        )
        let server = DirectionState(
            key: serverKey, iv: serverIV,
            symmetricKey: SymmetricKey(data: serverKey),
            appSecret: serverAppSecret
        )
        self.egressState = Mutex(direction == .server ? server : client)
        self.ingressState = Mutex(direction == .server ? client : server)
        self.tls12Egress = nil
        self.tls12Ingress = nil
    }

    package init(
        tls12ClientKey clientKey: Data,
        clientIV: Data,
        serverKey: Data,
        serverIV: Data,
        clientMACKey: Data,
        serverMACKey: Data,
        cipherSuite: UInt16,
        protocolVersion: UInt16 = 0x0303,
        initialClientSeqNum: UInt64 = 0,
        initialServerSeqNum: UInt64 = 0,
        direction: Direction = .client
    ) {
        self.tlsVersion = protocolVersion
        self.cipherSuite = cipherSuite
        self.direction = direction
        self.exporterMasterSecret = nil
        let client = DirectionState(
            key: clientKey, iv: clientIV,
            symmetricKey: SymmetricKey(data: clientKey),
            seqNum: initialClientSeqNum
        )
        let server = DirectionState(
            key: serverKey, iv: serverIV,
            symmetricKey: SymmetricKey(data: serverKey),
            seqNum: initialServerSeqNum
        )
        self.egressState = Mutex(direction == .server ? server : client)
        self.ingressState = Mutex(direction == .server ? client : server)
        let clientProtection = TLS12RecordProtection(
            cipherSuite: cipherSuite, version: protocolVersion,
            key: clientKey, iv: clientIV, macKey: clientMACKey
        )
        let serverProtection = TLS12RecordProtection(
            cipherSuite: cipherSuite, version: protocolVersion,
            key: serverKey, iv: serverIV, macKey: serverMACKey
        )
        self.tls12Egress = direction == .server ? serverProtection : clientProtection
        self.tls12Ingress = direction == .server ? clientProtection : serverProtection
    }
    
    package func exportKeyingMaterial(label: String, context: Data, length: Int) throws -> Data {
        guard tlsVersion == 0x0304, let exporterMasterSecret, length > 0 else {
            throw TLSError.internalFailure(reason: "keying material exporter unavailable")
        }
        return TLS13KeyDerivation(cipherSuite: cipherSuite).exportKeyingMaterial(
            exporterMasterSecret: exporterMasterSecret,
            label: label,
            context: context,
            length: length
        )
    }
    
    package func prependToReceiveBuffer(_ data: Data) {
        guard !data.isEmpty else { return }
        receiveState.withLock { state in
            if state.buffer.isEmpty {
                state.buffer = data
            } else {
                var merged = Data(capacity: data.count + state.buffer.count)
                merged.append(data)
                merged.append(state.buffer)
                state.buffer = merged
            }
        }
    }

    // MARK: - Send / Receive (Raw, Unencrypted)
    
    package func sendRaw(_ data: Data) async throws {
        usesPassthrough.store(true, ordering: .relaxed)
        try await chainedSend { [self] in
            let connection = try attachedTransport()
            try await connection.send(data)
        }
    }

    package func sendRaw(_ regions: ByteRegions) async throws {
        usesPassthrough.store(true, ordering: .relaxed)
        try await chainedSend { [self] in
            let connection = try attachedTransport()
            try await connection.send(regions)
        }
    }
    
    package func receiveRaw() async throws -> Data? {
        usesPassthrough.store(true, ordering: .relaxed)
        let buffered: Data? = receiveState.withLock { state in
            guard !state.buffer.isEmpty else { return nil }
            return state.drain()
        }
        if let buffered { return buffered }

        let connection = try attachedTransport()
        switch try await connection.receive() {
        case .bytes(let data): return data
        case .end: return nil
        }
    }

    // MARK: - Async Surface
    
    package func send(_ data: Data) async throws {
        try await send(contentsOf: [data])
    }

    package func send(contentsOf parts: [Data]) async throws {
        let byteCount = parts.reduce(0) { $0 + $1.count }
        try await chainedSend(startingImmediately: byteCount <= Self.maxRecordPlaintext) { [self] in
            let connection = try attachedTransport()
            var cursor = PartsCursor(parts)
            let record = try buildTLSRecords(byteCount: byteCount, from: &cursor)
            try await connection.send(record)
        }
    }

    package func send(_ regions: ByteRegions) async throws {
        try await chainedSend(startingImmediately: regions.byteCount <= Self.maxRecordPlaintext) { [self] in
            let connection = try attachedTransport()
            var cursor = RegionCursor(regions.vectors)
            let record = try withExtendedLifetime(regions) {
                try buildTLSRecords(byteCount: regions.byteCount, from: &cursor)
            }
            try await connection.send(record)
        }
    }
    
    package func receive() async throws -> Data? {
        while true {
            let (processed, needsKeyUpdateResponse) = receiveState.withLock { state -> (BufferResult?, Bool) in
                let processed = processBuffer(&state)
                let needsKeyUpdateResponse = state.keyUpdateResponsePending
                state.keyUpdateResponsePending = false
                return (processed, needsKeyUpdateResponse)
            }

            if needsKeyUpdateResponse {
                enqueueKeyUpdateResponseAndRekeyEgress()
            }

            if let result = processed {
                switch result {
                case .data(let data):
                    return data
                case .error(let error):
                    noteFailure(error)
                    throw error
                case .needMore:
                    break
                case .skip:
                    continue
                case .closed:
                    return nil
                }
            }

            let connection = try attachedTransport()
            switch try await connection.receive() {
            case .bytes(let data):
                receiveState.withLock { $0.append(data) }
                continue
            case .end:
                return nil
            }
        }
    }

    // MARK: - Cancel

    package func cancel() {
        guard let closing = detach() else { return }
        Task { await Self.deliver(closing.finalAlert, over: closing.transport) }
    }

    package func close() async {
        guard let closing = detach() else { return }
        await Self.deliver(closing.finalAlert, over: closing.transport)
    }

    private func detach() -> (transport: any ByteTransport, finalAlert: Data)? {
        let transport = phase.withLock { phase -> (any ByteTransport)? in
            let attached: (any ByteTransport)? = if case .attached(let transport) = phase { transport } else { nil }
            Phase.transition(&phase, to: .cancelled)
            return attached
        }

        let hadUnfinishedSends = sendChain.cancel(throwing: TLSError.cancelled)

        let undelivered = receiveState.withLock { state -> (any Error)? in
            state.removeAll()
            return state.pendingError
        }
        if let undelivered {
            noteFailure(undelivered)
        }

        guard let transport else { return nil }
        guard !hadUnfinishedSends, let finalAlert = finalAlertRecord() else {
            transport.cancel()
            return nil
        }
        return (transport, finalAlert)
    }

    private static func deliver(_ finalAlert: Data, over transport: any ByteTransport) async {
        let sending = Task { try? await transport.send(finalAlert) }
        let deadline = Task {
            do {
                try await Task.sleep(for: finalAlertDeadline)
            } catch {
                return
            }
            sending.cancel()
            transport.cancel()
        }
        _ = await sending.value
        deadline.cancel()
        transport.cancel()
    }

    // MARK: - Final Alert

    private enum Failure {
        case none
        case silent
        case alert(TLSAlert)
    }

    private static let finalAlertDeadline: Duration = .seconds(1)

    private let usesPassthrough = Atomic<Bool>(false)
    private let failure = Mutex<Failure>(.none)

    private func noteFailure(_ error: any Error) {
        let alert: TLSAlert?
        switch error as? TLSError {
        case nil, .cancelled?, .timedOut?: alert = nil
        case let failure?: alert = failure.alert
        }
        failure.withLock { failure in
            guard case .none = failure else { return }
            failure = alert.map(Failure.alert) ?? .silent
        }
    }

    private func finalAlertRecord() -> Data? {
        guard !usesPassthrough.load(ordering: .relaxed) else {
            return nil
        }
        let alert: Data
        switch failure.withLock({ $0 }) {
        case .none: alert = Data([TLSAlertLevel.warning, TLSAlert.closeNotify.rawValue])
        case .alert(let description): alert = Data([TLSAlertLevel.fatal, description.rawValue])
        case .silent: return nil
        }
        if tlsVersion >= 0x0304 {
            return try? encryptTLS13Record(plaintext: alert, contentType: TLSContentType.alert)
        }
        var record = Data()
        guard (try? appendTLS12Record(plaintext: alert, contentType: TLSContentType.alert, to: &record)) != nil else {
            return nil
        }
        return record
    }

    // MARK: - Internal Buffer Processing

    private enum BufferResult {
        case data(Data)
        case error(Error)
        case needMore
        case skip
        case closed
    }
    
    private static func startsWithCompleteRecord(_ bytes: Data) -> Bool {
        guard bytes.count >= 5 else { return false }
        let length = bytes.withUnsafeBytes { pointer -> Int in
            let p = pointer.bindMemory(to: UInt8.self)
            return Int(p[3]) << 8 | Int(p[4])
        }
        return bytes.count >= 5 + length
    }

    private func processBuffer(_ state: inout ReceiveState) -> BufferResult? {
        if let error = state.pendingError {
            return .error(error)
        }

        if state.receivedCloseNotify {
            return .closed
        }

        if state.buffer.count == 0 {
            return nil
        }

        var batchedData = Data()
        var batchedRecords = 0
        var hasError: Error? = nil
        var recordsProcessed = 0
        var bytesPendingReplay: Data? = nil

        var consumed = 0

        while true {
            if state.buffer.count - consumed < 5 {
                guard consumed == state.buffer.count, let next = state.overflow else { break }
                state.buffer = next
                state.overflow = nil
                consumed = 0
                continue
            }

            var contentType: UInt8 = 0
            var recordLen: UInt16 = 0

            state.buffer.withUnsafeBytes { pointer in
                let p = pointer.bindMemory(to: UInt8.self)
                contentType = p[consumed]
                recordLen = UInt16(p[consumed + 3]) << 8 | UInt16(p[consumed + 4])
            }

            let maxCiphertext = tlsVersion >= 0x0304 ? 16384 + 256 : 16384 + 2048
            guard Int(recordLen) <= maxCiphertext else {
                state.removeAll()
                return .error(TLSError.peerViolation(.recordOverflow, reason: "record of \(recordLen) bytes exceeds the limit"))
            }

            let totalLen = 5 + Int(recordLen)
            guard state.buffer.count - consumed >= totalLen else { break }

            let base = state.buffer.startIndex
            let headerStart = base + consumed
            let headerEnd = headerStart + 5
            let bodyEnd = headerStart + totalLen

            let header = state.buffer[headerStart..<headerEnd]
            let body = state.buffer[headerEnd..<bodyEnd]

            recordsProcessed += 1

            if contentType == TLSContentType.applicationData {
                let ingress = nextIngressState()

                do {
                    let decrypted = try decryptTLSRecord(ciphertext: body, header: header, ingress: ingress, receive: &state)
                    consumed += totalLen
                    if !decrypted.isEmpty {
                        if batchedRecords == 0 {
                            let upcoming = consumed < state.buffer.count ? state.buffer.dropFirst(consumed) : state.overflow ?? Data()
                            if Self.startsWithCompleteRecord(upcoming) {
                                batchedData = Data(capacity: decrypted.count + upcoming.count)
                                batchedData.append(decrypted)
                            } else {
                                batchedData = decrypted.startIndex == 0 ? decrypted : Data(decrypted)
                            }
                        } else {
                            batchedData.append(decrypted)
                        }
                        batchedRecords += 1
                    }
                    if state.receivedCloseNotify { break }
                } catch {
                    if case TLSError.peerAlert = error {
                        state.removeAll()
                        consumed = 0
                        hasError = error
                        break
                    }
                    let pending = state.drain(from: consumed)
                    consumed = 0
                    bytesPendingReplay = pending
                    hasError = error
                    break
                }
            } else if contentType == TLSContentType.alert {
                if tlsVersion < 0x0304 {
                    let ingress = nextIngressState()

                    consumed += totalLen
                    if let alert = try? decryptTLSRecord(ciphertext: body, header: header, ingress: ingress, receive: &state),
                       alert.count >= 2 {
                        if alert[alert.startIndex + 1] == TLSAlert.closeNotify.rawValue {
                            state.receivedCloseNotify = true
                        } else {
                            hasError = TLSError.peerAlert(TLSAlert(rawValue: alert[alert.startIndex + 1]))
                        }
                    } else {
                        hasError = TLSError.peerViolation(.badRecordMac, reason: "peer sent an alert that could not be read")
                    }
                } else {
                    consumed += totalLen
                    hasError = TLSError.peerViolation(.unexpectedMessage, reason: "peer sent an alert that could not be read")
                }
                break
            } else {
                if tlsVersion < 0x0304, contentType == TLSContentType.handshake {
                    _ = nextIngressState()
                }
                consumed += totalLen
            }
        }

        if consumed > 0 {
            if consumed >= state.buffer.count {
                state.buffer = Data()
            } else {
                state.buffer = state.buffer.suffix(from: state.buffer.startIndex + consumed)
            }
        }

        if let error = hasError {
            if !batchedData.isEmpty {
                if let pending = bytesPendingReplay {
                    state.buffer = pending
                } else {
                    state.pendingError = error
                }
                return .data(batchedData)
            }
            return .error(error)
        }

        if state.receivedCloseNotify {
            if !batchedData.isEmpty {
                return .data(batchedData)
            }
            return .closed
        }

        if !batchedData.isEmpty {
            return .data(batchedData)
        }

        if recordsProcessed > 0 {
            return .skip
        }

        return nil
    }

    // MARK: - TLS Record Crypto

    private func buildTLSRecords<Cursor: PlaintextCursor>(byteCount: Int, from cursor: inout Cursor) throws -> Data {
        var remaining = byteCount
        let recordCount = max(1, (remaining + Self.maxRecordPlaintext - 1) / Self.maxRecordPlaintext)
        var records = Data(capacity: remaining + recordCount * Self.maxRecordOverhead)
        var innerPlaintext = tlsVersion >= 0x0304 ? Data(count: min(remaining, Self.maxRecordPlaintext) + 1) : Data()
        repeat {
            let length = min(remaining, Self.maxRecordPlaintext)
            if tlsVersion >= 0x0304 {
                innerPlaintext.withUnsafeMutableBytes { buffer in
                    cursor.copy(length, to: buffer.baseAddress!)
                    buffer[length] = TLSContentType.applicationData
                }
                try appendTLS13Record(innerPlaintext: innerPlaintext.prefix(length + 1), to: &records)
            } else {
                try appendTLS12Record(plaintext: cursor.take(length), contentType: TLSContentType.applicationData, to: &records)
            }
            remaining -= length
        } while remaining > 0
        return records
    }

    private struct PartsCursor: PlaintextCursor {
        private let parts: [Data]
        private var index = 0
        private var offset: Int

        init(_ parts: [Data]) {
            self.parts = parts
            self.offset = parts.first?.startIndex ?? 0
        }

        mutating func take(_ count: Int) -> Data {
            skipExhaustedParts()
            if index < parts.count, parts[index].endIndex - offset >= count {
                let slice = parts[index][offset..<(offset + count)]
                offset += count
                return slice
            }
            var gathered = Data(capacity: count)
            append(count, to: &gathered)
            return gathered
        }

        mutating func copy(_ count: Int, to destination: UnsafeMutableRawPointer) {
            var copied = 0
            while copied < count {
                skipExhaustedParts()
                let part = parts[index]
                let length = min(count - copied, part.endIndex - offset)
                let start = offset - part.startIndex
                part.withUnsafeBytes { source in
                    (destination + copied).copyMemory(from: source.baseAddress! + start, byteCount: length)
                }
                offset += length
                copied += length
            }
        }

        mutating func append(_ count: Int, to data: inout Data) {
            var needed = count
            while needed > 0 {
                skipExhaustedParts()
                let part = parts[index]
                let length = min(needed, part.endIndex - offset)
                data.append(part[offset..<(offset + length)])
                offset += length
                needed -= length
            }
        }

        private mutating func skipExhaustedParts() {
            while index < parts.count, offset >= parts[index].endIndex {
                index += 1
                if index < parts.count { offset = parts[index].startIndex }
            }
        }
    }

    private struct RegionCursor: PlaintextCursor {
        private let vectors: [iovec]
        private var index = 0
        private var offset = 0

        init(_ vectors: [iovec]) {
            self.vectors = vectors
        }

        mutating func take(_ count: Int) -> Data {
            var data = Data(count: count)
            if count > 0 {
                data.withUnsafeMutableBytes { copy(count, to: $0.baseAddress!) }
            }
            return data
        }

        mutating func copy(_ count: Int, to destination: UnsafeMutableRawPointer) {
            var copied = 0
            while copied < count {
                while offset >= vectors[index].iov_len {
                    index += 1
                    offset = 0
                }
                let vector = vectors[index]
                let length = min(count - copied, vector.iov_len - offset)
                (destination + copied).copyMemory(from: vector.iov_base! + offset, byteCount: length)
                offset += length
                copied += length
            }
        }
    }

    private func decryptTLSRecord(ciphertext: Data, header: Data, ingress: DirectionState, receive state: inout ReceiveState) throws -> Data {
        if tlsVersion >= 0x0304 {
            return try decryptTLS13Record(ciphertext: ciphertext, header: header, ingress: ingress, receive: &state)
        } else {
            return try decryptTLS12Record(ciphertext: ciphertext, header: header, ingress: ingress)
        }
    }

    // MARK: - AEAD Helpers

    package func appendSealedAEAD(plaintext: Data, nonce: Data, aad: Data, key: SymmetricKey, to record: inout Data) throws {
        if TLSCipherSuite.isChaCha20(cipherSuite) {
            let nonceObj = try ChaChaPoly.Nonce(data: nonce)
            let sealedBox = try ChaChaPoly.seal(plaintext, using: key, nonce: nonceObj, authenticating: aad)
            record.append(sealedBox.ciphertext)
            record.append(sealedBox.tag)
        } else {
            let nonceObj = try AES.GCM.Nonce(data: nonce)
            let sealedBox = try AES.GCM.seal(plaintext, using: key, nonce: nonceObj, authenticating: aad)
            record.append(sealedBox.ciphertext)
            record.append(sealedBox.tag)
        }
    }

    package func openAEAD(ciphertext: Data, tag: Data, nonce: Data, aad: Data, key: SymmetricKey) throws -> Data {
        do {
            if TLSCipherSuite.isChaCha20(cipherSuite) {
                let nonceObj = try ChaChaPoly.Nonce(data: nonce)
                let sealedBox = try ChaChaPoly.SealedBox(nonce: nonceObj, ciphertext: ciphertext, tag: tag)
                return Data(try ChaChaPoly.open(sealedBox, using: key, authenticating: aad))
            } else {
                let nonceObj = try AES.GCM.Nonce(data: nonce)
                let sealedBox = try AES.GCM.SealedBox(nonce: nonceObj, ciphertext: ciphertext, tag: tag)
                return Data(try AES.GCM.open(sealedBox, using: key, authenticating: aad))
            }
        } catch CryptoKitError.authenticationFailure {
            throw TLSError.record(.authenticationFailed)
        }
    }

    @inline(__always)
    package func xorSeqIntoNonce(_ nonce: inout Data, seqNum: UInt64) {
        nonce.withUnsafeMutableBytes { pointer in
            let p = pointer.bindMemory(to: UInt8.self)
            let base = p.count - 8
            for i in 0..<8 {
                p[base + i] ^= UInt8((seqNum >> ((7 - i) * 8)) & 0xFF)
            }
        }
    }
}
