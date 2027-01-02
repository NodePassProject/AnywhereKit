//
//  MITMBridgeClientLeg.swift
//  Anywhere
//
//  Created by NodePassProject on 6/15/26.
//

import Foundation
import AnywhereBase
import AnywhereCore

nonisolated private let logger = AnywhereLogger(category: "MITMBridgeClientLeg")

package nonisolated protocol MITMBridgeClientLegDelegate: AnyObject {
    func clientLegSendRequestHead(_ head: MITMRequestHead, url: String?, endStream: Bool)
    func clientLegSendRequestData(streamID: UInt32, _ data: Data, endStream: Bool)
    func clientLegSendRequestTrailers(streamID: UInt32, _ trailers: [(name: String, value: String)])
    func clientLegAbortRequest(streamID: UInt32)
    func clientLegResponseComplete(streamID: UInt32)
    func clientLegWriteToClient(_ data: Data)
    func clientLegWriteReplyToClient(_ data: Data)
    func clientLegWriteResponseBody(_ frames: [Data], streamID: UInt32, count: Int)
    func clientLegFatalError(_ message: String)
    func clientLegResponseDrained(streamID: UInt32, byteCount: Int)
    func clientLegConnectionWindowOpened()
    func clientLegStreamReset(streamID: UInt32)
}

package actor MITMBridgeClientLeg: MITMResponseSink {
    package nonisolated var unownedExecutor: UnownedSerialExecutor {
        sessionContext.executor.asUnownedSerialExecutor()
    }

    package weak var delegate: MITMBridgeClientLegDelegate?

    private let host: String
    private let rewriter: MITMHTTP2Rewriter
    private let flowController: MITMHTTP2FlowController
    private let sessionContext: SessionExecutionContext
    private let decoder = HPACKDecoder()

    private typealias Codec = MITMHTTP2FrameCodec

    private static let maxHeaderBlockBytes = 256 * 1024
    private static let maxTrackedStreams = 256
    private static let advertisedMaxConcurrentStreams = 128
    private static let maxClientBufferedBytes = 8 * 1024 * 1024
    private static let maxClientBufferedBytesTotal = 16 * 1024 * 1024

    private static let receiveWindow = 4 * 1024 * 1024

    private static let creditAnnouncementThreshold = receiveWindow / 2

    private static let bufferingOverflowCredit = max(0, MITMBodyCodec.maxBufferedBodyBytes - receiveWindow) + 1024 * 1024

    private static let responseBacklogLimit = 512 * 1024

    // MARK: Connection state

    package enum Phase: PhaseTransitionable {
        case idle
        case prefaceSent
        case failed
        case torn

        package static func canTransition(from old: Phase, to new: Phase) -> Bool {
            switch (old, new) {
            case (.idle, .prefaceSent):
                return true
            case (_, .failed):
                return old != .failed && old != .torn
            case (_, .torn):
                return old != .torn
            default:
                return false
            }
        }
    }

    package private(set) var phase: Phase = .idle

    @discardableResult
    private func transition(to new: Phase) -> Bool {
        Phase.transition(&phase, to: new)
    }

    private var prefaceRemaining = Codec.clientPrefaceLength
    private var receiveBuffer = MITMByteBuffer()
    private var goAwaySent = false

    private var parkedContinuation: CheckedContinuation<Void, Never>?

    private var highestStreamID: UInt32 = 0

    private struct Pending {
        let streamID: UInt32
        var fragments: Data
        let endStream: Bool
        var continuationCount = 0
    }
    private var pending: Pending?
    private static let maxContinuationFrames = 1024

    // MARK: Request streams

    private struct BufferedRequest {
        var rewrittenHeaders: [(name: String, value: String)]
        let codec: MITMBodyCodec.Plan
        var data: Data
        let indexing: HPACKIndexingHints
        let isScripted: Bool
        let resolvedUpstream: (host: String, port: UInt16?)?
        let originalURL: String?
        var overflowCredit = 0
    }

    private enum RequestStream {
        case streaming(remaining: Int?)
        case buffering(BufferedRequest)
        case abandoned(errorCode: UInt32)
    }
    private var requestStreams: [UInt32: RequestStream] = [:]
    private var streamMethods: [UInt32: String] = [:]

    // MARK: Client-bound (response) state

    private struct PaceState {
        var pending = MITMByteQueue()
        var streamWindow: Int
        var sawEnd = false
        var isFinished = false
        var pendingTrailers: [(name: String, value: String)]?
    }
    private var paceStates: [UInt32: PaceState] = [:]

    private var pendingStreamCredit: [UInt32: Int] = [:]

    private var unannouncedConnCredit = 0
    private var unannouncedStreamCredit: [UInt32: Int] = [:]

    private var responseCapacityWaiters: [UInt32: CheckedContinuation<Void, Never>] = [:]
    private var unwrittenResponseBytes = 0

    // MARK: Upload backpressure

    package enum UpstreamBinding {
        case undetermined
        case h1
        case h2

        fileprivate var uploadBudget: Int {
            switch self {
            case .undetermined: 4 * 1024 * 1024
            case .h1, .h2: 8 * 1024 * 1024
            }
        }
    }

    private struct Upload {
        var undrained = 0
        var prepaidCredit = 0
        var hasEnded = false
    }

    private var upstreamBinding: UpstreamBinding = .undetermined
    private var uploads: [UInt32: Upload] = [:]
    private var undrainedUploadBytes = 0
    private var unwrittenUploadBytes = 0
    private var withheldConnCredit = 0

    private var uploadBacklog: Int {
        upstreamBinding == .h2 ? unwrittenUploadBytes : undrainedUploadBytes
    }

    package init(
        host: String,
        rewriter: MITMHTTP2Rewriter,
        flowController: MITMHTTP2FlowController,
        sessionContext: SessionExecutionContext
    ) {
        self.host = host
        self.rewriter = rewriter
        self.flowController = flowController
        self.sessionContext = sessionContext
    }

    package func markTorn() {
        transition(to: .torn)
        let continuation = parkedContinuation
        parkedContinuation = nil
        receiveBuffer = MITMByteBuffer()
        requestStreams.removeAll()
        streamMethods.removeAll()
        paceStates.removeAll()
        pendingStreamCredit.removeAll()
        unannouncedConnCredit = 0
        unannouncedStreamCredit.removeAll()
        uploads.removeAll()
        undrainedUploadBytes = 0
        unwrittenUploadBytes = 0
        withheldConnCredit = 0
        pending = nil
        let waiters = responseCapacityWaiters
        responseCapacityWaiters.removeAll()
        unwrittenResponseBytes = 0
        continuation?.resume()
        for waiter in waiters.values { waiter.resume() }
    }

    package func bindUpstream(_ binding: UpstreamBinding) {
        guard phase != .torn else { return }
        upstreamBinding = binding
        releaseWithheldConnCredit()
    }

    package func releaseUpstream(_ streamID: UInt32) {
        discardUpload(streamID)
        resumeResponseCapacityWaiter(streamID)
    }

    package func rejectStream(_ streamID: UInt32, errorCode: UInt32) {
        guard phase != .torn else { return }
        rstToClient(streamID, errorCode: errorCode, abortUpstream: false)
    }

    package func failStream(streamID: UInt32, status: Int, message: String) {
        guard phase != .torn else { return }
        let body = Data(message.utf8)
        let headers: [(name: String, value: String)] = [
            (name: "content-type", value: "text/plain; charset=utf-8"),
            (name: "content-length", value: String(body.count)),
        ]
        deliverLocalResponse(streamID: streamID, status: status, headers: headers, body: body)
    }

    // MARK: - Client → MITM

    package func feed(_ data: Data) async {
        await withCheckedContinuation { feedOnQueue(data, continuation: $0) }
    }

    private func feedOnQueue(_ data: Data, continuation: CheckedContinuation<Void, Never>) {
        guard parkedContinuation == nil else {
            fail("feed re-entered while a script hop is outstanding", code: Codec.ErrorCode.internalError)
            continuation.resume()
            return
        }
        if phase == .failed || phase == .torn {
            continuation.resume()
            return
        }
        var input = data
        if prefaceRemaining > 0, !input.isEmpty {
            let take = min(prefaceRemaining, input.count)
            input = take == input.count ? Data() : input[(input.startIndex + take)...]
            prefaceRemaining -= take
        }
        ensureServerPrefaceSent()
        parkedContinuation = continuation
        let parked = pump(&input)
        if !input.isEmpty, phase != .failed, phase != .torn { receiveBuffer.append(input) }
        finishPass(parked: parked)
    }

    private func ensureServerPrefaceSent() {
        guard phase == .idle else { return }
        transition(to: .prefaceSent)
        var preface = Data()
        Codec.appendFrameHeader(typeCode: Codec.FrameType.settings, flags: 0, streamID: 0, payloadLength: 24, into: &preface)
        preface.append(contentsOf: [0x00, 0x02, 0x00, 0x00, 0x00, 0x00])
        let maxStreams = UInt32(Self.advertisedMaxConcurrentStreams)
        preface.append(
            contentsOf: [
                0x00, 0x03,
                UInt8((maxStreams >> 24) & 0xFF), UInt8((maxStreams >> 16) & 0xFF),
                UInt8((maxStreams >> 8) & 0xFF), UInt8(maxStreams & 0xFF)
            ]
        )
        let window = UInt32(Self.receiveWindow)
        preface.append(
            contentsOf: [
                0x00, 0x04,
                UInt8((window >> 24) & 0xFF), UInt8((window >> 16) & 0xFF),
                UInt8((window >> 8) & 0xFF), UInt8(window & 0xFF)
            ]
        )
        let maxHeaderList = UInt32(HPACKDecoder.maxDecodedHeaderListSize)
        preface.append(
            contentsOf: [
                0x00, 0x06,
                UInt8((maxHeaderList >> 24) & 0xFF), UInt8((maxHeaderList >> 16) & 0xFF),
                UInt8((maxHeaderList >> 8) & 0xFF), UInt8(maxHeaderList & 0xFF)
            ]
        )
        delegate?.clientLegWriteToClient(preface)
        delegate?.clientLegWriteToClient(Codec.windowUpdate(streamID: 0, increment: Self.receiveWindow - 65_535))
    }

    private func pump() -> Bool {
        var input = Data()
        return pump(&input)
    }

    private func pump(_ input: inout Data) -> Bool {
        while true {
            switch Codec.parseFrame(from: &receiveBuffer, then: &input) {
            case .needMore:
                return false
            case .error:
                fail("frame length exceeded receive cap", code: Codec.ErrorCode.frameSizeError)
                return false
            case .frame(let frame):
                if handleFrame(frame) { return true }
                if phase == .failed || phase == .torn { return false }
            }
        }
    }

    private func finishPass(parked: Bool) {
        announceDueCredits()
        if parked { return }
        let continuation = parkedContinuation
        parkedContinuation = nil
        continuation?.resume()
    }

    private func announceDueCredits() {
        announceConnCreditIfDue()
        var announced: [UInt32] = []
        for (streamID, credit) in unannouncedStreamCredit where credit >= Self.creditAnnouncementThreshold {
            delegate?.clientLegWriteToClient(Codec.windowUpdate(streamID: streamID, increment: credit))
            announced.append(streamID)
        }
        for streamID in announced { unannouncedStreamCredit.removeValue(forKey: streamID) }
    }

    private func announceConnCreditIfDue() {
        guard phase != .torn, unannouncedConnCredit >= Self.creditAnnouncementThreshold else { return }
        let credit = unannouncedConnCredit
        unannouncedConnCredit = 0
        delegate?.clientLegWriteToClient(Codec.windowUpdate(streamID: 0, increment: credit))
    }

    private func announceStreamCreditIfDue(_ streamID: UInt32) {
        guard let credit = unannouncedStreamCredit[streamID], credit >= Self.creditAnnouncementThreshold else { return }
        unannouncedStreamCredit.removeValue(forKey: streamID)
        delegate?.clientLegWriteToClient(Codec.windowUpdate(streamID: streamID, increment: credit))
    }

    private func fail(_ message: String, code: UInt32 = Codec.ErrorCode.protocolError) {
        guard transition(to: .failed) else { return }
        receiveBuffer = MITMByteBuffer()
        pending = nil
        sendGoAwayToClient(code: code)
        delegate?.clientLegFatalError(message)
    }

    package func sendGoAwayToClient(code: UInt32) {
        guard phase != .torn, !goAwaySent else { return }
        goAwaySent = true
        delegate?.clientLegWriteToClient(Codec.goAway(lastStreamID: highestStreamID, errorCode: code))
    }

    private func handleFrame(_ frame: Codec.RawFrame) -> Bool {
        if let pendingHeaders = pending, frame.typeCode != Codec.FrameType.continuation {
            fail("frame interleaved with pending HEADERS on stream \(pendingHeaders.streamID)")
            return false
        }
        switch frame.typeCode {
        case Codec.FrameType.headers:      return handleHeaders(frame)
        case Codec.FrameType.continuation: return handleContinuation(frame)
        case Codec.FrameType.data:         return handleData(frame)
        case Codec.FrameType.settings:     handleSettings(frame)
        case Codec.FrameType.windowUpdate: handleWindowUpdate(frame)
        case Codec.FrameType.ping:
            if frame.flags & 0x1 == 0 { delegate?.clientLegWriteReplyToClient(Codec.pingAck(opaque: frame.payload)) }
        case Codec.FrameType.rstStream:    handleClientRST(frame)
        case Codec.FrameType.priority:     break
        case Codec.FrameType.goaway:       break
        case Codec.FrameType.pushPromise:  fail("client sent PUSH_PROMISE")
        default:                           break
        }
        return false
    }

    // MARK: SETTINGS / WINDOW_UPDATE / RST

    private func handleSettings(_ frame: Codec.RawFrame) {
        guard frame.streamID == 0 else {
            fail("SETTINGS on non-zero stream")
            return
        }
        if frame.flags & 0x1 != 0 { return }
        let payload = frame.payload
        var i = payload.startIndex
        while i + 6 <= payload.endIndex {
            let identifier = (UInt16(payload[i]) << 8) | UInt16(payload[i + 1])
            let value = (UInt32(payload[i + 2]) << 24)
                | (UInt32(payload[i + 3]) << 16)
                | (UInt32(payload[i + 4]) << 8)
                | UInt32(payload[i + 5])
            if identifier == 0x4 { applyClientInitialWindowSize(Int(value)) }
            i += 6
        }
        delegate?.clientLegWriteReplyToClient(Codec.settingsAck())
    }

    private func applyClientInitialWindowSize(_ newValue: Int) {
        let delta = flowController.updateInitialStreamWindow(newValue)
        guard delta != 0 else { return }
        for id in paceStates.keys { paceStates[id]?.streamWindow += delta }
        if delta > 0 { distributeClientConnectionWindow() }
    }

    private func handleWindowUpdate(_ frame: Codec.RawFrame) {
        guard let increment = Codec.windowUpdateIncrement(frame.payload), increment > 0 else { return }
        if frame.streamID == 0 {
            flowController.creditConnection(increment)
            distributeClientConnectionWindow()
            delegate?.clientLegConnectionWindowOpened()
        } else if paceStates[frame.streamID] != nil {
            let current = paceStates[frame.streamID]?.streamWindow ?? 0
            paceStates[frame.streamID]?.streamWindow = min(MITMHTTP2FlowController.maxWindow, current + increment)
            flushResponse(frame.streamID)
        } else if streamMethods[frame.streamID] != nil {
            let accumulated = (pendingStreamCredit[frame.streamID] ?? 0) + increment
            pendingStreamCredit[frame.streamID] = min(MITMHTTP2FlowController.maxWindow, accumulated)
        }
    }

    private func makePaceState(_ streamID: UInt32) -> PaceState {
        let seed = flowController.clientInitialStreamWindow + (pendingStreamCredit.removeValue(forKey: streamID) ?? 0)
        return PaceState(streamWindow: min(MITMHTTP2FlowController.maxWindow, max(0, seed)))
    }

    private func handleClientRST(_ frame: Codec.RawFrame) {
        guard frame.streamID != 0 else { return }
        dropClientStream(frame.streamID)
    }

    package func endClientInput() {
        guard phase != .torn else { return }
        for (streamID, stream) in requestStreams {
            if case .abandoned = stream { continue }
            dropClientStream(streamID)
        }
    }

    private func dropClientStream(_ id: UInt32) {
        let wasOpen = requestStreams[id] != nil || isLiveResponseStream(id)
        requestStreams.removeValue(forKey: id)
        streamMethods.removeValue(forKey: id)
        paceStates.removeValue(forKey: id)
        pendingStreamCredit.removeValue(forKey: id)
        unannouncedStreamCredit.removeValue(forKey: id)
        resumeResponseCapacityWaiter(id)
        releaseUpstream(id)
        if wasOpen { delegate?.clientLegAbortRequest(streamID: id) }
    }

    // MARK: HEADERS

    private func handleHeaders(_ frame: Codec.RawFrame) -> Bool {
        guard frame.streamID != 0 else {
            fail("HEADERS on stream 0")
            return false
        }
        guard frame.streamID % 2 == 1 else {
            fail("client HEADERS with even stream id")
            return false
        }
        guard let block = Codec.stripHeadersPadding(payload: frame.payload, flags: frame.flags) else {
            fail("HEADERS with invalid padding")
            return false
        }
        if block.count > Self.maxHeaderBlockBytes {
            fail("HEADERS block over cap")
            return false
        }
        let endStream = frame.flags & 0x1 != 0
        if frame.flags & 0x4 != 0 {
            return finalizeHeaders(streamID: frame.streamID, fragments: block, endStream: endStream)
        }
        pending = Pending(streamID: frame.streamID, fragments: block, endStream: endStream)
        return false
    }

    private func handleContinuation(_ frame: Codec.RawFrame) -> Bool {
        guard var pendingHeaders = pending, pendingHeaders.streamID == frame.streamID else {
            fail("stray CONTINUATION")
            return false
        }
        pending = nil
        let isFinal = frame.flags & 0x4 != 0
        if frame.payload.isEmpty && !isFinal {
            fail("zero-length CONTINUATION without END_HEADERS")
            return false
        }
        pendingHeaders.continuationCount += 1
        if pendingHeaders.continuationCount > Self.maxContinuationFrames {
            fail("too many CONTINUATION frames")
            return false
        }
        if pendingHeaders.fragments.count + frame.payload.count > Self.maxHeaderBlockBytes {
            fail("header block over cap")
            return false
        }
        pendingHeaders.fragments.append(frame.payload)
        if isFinal {
            return finalizeHeaders(streamID: pendingHeaders.streamID, fragments: pendingHeaders.fragments, endStream: pendingHeaders.endStream)
        }
        pending = pendingHeaders
        return false
    }

    private func finalizeHeaders(streamID: UInt32, fragments: Data, endStream: Bool) -> Bool {
        guard let result = decoder.decodeHeadersWithIndexing(from: fragments) else {
            fail("HPACK decode failure (table desync)", code: Codec.ErrorCode.compressionError)
            return false
        }
        let decoded = result.fields
        let indexing = result.indexing

        let isNewStream = streamID > highestStreamID
        if isNewStream { highestStreamID = streamID }

        guard MITMBridgeHeaders.pseudoHeadersValid(decoded, isRequest: true) else {
            logger.warning(.mitm, "HTTP/2 client", cause: "malformed pseudo-headers", subject: host)
            rstToClient(streamID, errorCode: Codec.ErrorCode.protocolError,
                        abortUpstream: requestStreams[streamID] != nil)
            return false
        }

        if let invalidOctet = HTTPHeader.firstInvalidOctet(decoded) {
            logger.warning(.mitm, "HTTP/2 client", cause: "invalid header \(HTTPHeader.escapedForLog(invalidOctet.name)) (\(invalidOctet.reason))", subject: host)
            rstToClient(streamID, errorCode: Codec.ErrorCode.protocolError,
                        abortUpstream: requestStreams[streamID] != nil)
            return false
        }

        guard MITMBridgeHeaders.h2ConnectionHeadersAbsent(decoded) else {
            logger.warning(.mitm, "HTTP/2 client", cause: "connection-specific header", subject: host)
            rstToClient(streamID, errorCode: Codec.ErrorCode.protocolError,
                        abortUpstream: requestStreams[streamID] != nil)
            return false
        }

        if HTTPHeader.firstValue(in: decoded, named: ":method") == nil {
            guard requestStreams[streamID] != nil else {
                logger.warning(.mitm, "HTTP/2 client", cause: "missing :method", subject: host)
                rstToClient(streamID, errorCode: Codec.ErrorCode.protocolError, abortUpstream: false)
                return false
            }
            guard endStream else {
                logger.warning(.mitm, "HTTP/2 client", cause: "trailers without END_STREAM", subject: host)
                rstToClient(streamID, errorCode: Codec.ErrorCode.protocolError, abortUpstream: true)
                return false
            }
            guard !decoded.contains(where: { $0.name.hasPrefix(":") }) else {
                logger.warning(.mitm, "HTTP/2 client", cause: "pseudo-header in trailers", subject: host)
                rstToClient(streamID, errorCode: Codec.ErrorCode.protocolError, abortUpstream: true)
                return false
            }
            let trailers = MITMBridgeHeaders.upstreamRequestHeaders(decoded: decoded)
            return endRequestBody(streamID, trailers: trailers)
        }

        guard isNewStream else {
            fail("non-increasing stream id \(streamID)")
            return false
        }

        let method = HTTPHeader.firstValue(in: decoded, named: ":method") ?? "GET"
        let path = HTTPHeader.firstValue(in: decoded, named: ":path")
        let requestURL = path.map { "https://\(host)\($0)" }
        streamMethods[streamID] = method.uppercased()

        if method.uppercased() == "CONNECT" {
            rstToClient(streamID, errorCode: Codec.ErrorCode.http11Required, abortUpstream: false)
            return false
        }

        guard MITMBridgeHeaders.requestPseudoHeadersComplete(decoded) else {
            logger.warning(.mitm, "HTTP/2 client", cause: "incomplete pseudo-headers", subject: host)
            rstToClient(streamID, errorCode: Codec.ErrorCode.protocolError, abortUpstream: false)
            return false
        }

        if requestStreams.count + paceStates.count >= Self.maxTrackedStreams {
            logger.warning(.mitm, "Bridge stream limit reached", subject: host)
            rstToClient(streamID, errorCode: Codec.ErrorCode.refusedStream, abortUpstream: false)
            return false
        }

        let head = PendingRequestHead(
            streamID: streamID, decoded: decoded, indexing: indexing,
            endStream: endStream, method: method.uppercased(), requestURL: requestURL, originalPath: path
        )
        if let gates = rewriter.peekRequestHeadGates(originalPath: path) {
            return applyRequestHead(head, gates: gates)
        }
        return parkForRequestGates(head)
    }

    private struct PendingRequestHead: Sendable {
        let streamID: UInt32
        let decoded: [(name: String, value: String)]
        let indexing: HPACKIndexingHints
        let endStream: Bool
        let method: String
        let requestURL: String?
        let originalPath: String?
    }

    private func applyRequestHead(_ head: PendingRequestHead, gates: MITMHTTP2Rewriter.RequestHeadGates) -> Bool {
        let streamID = head.streamID
        let endStream = head.endStream
        let requestURL = head.requestURL
        let indexing = head.indexing

        if rewriter.requestDisconnects(gates: gates) {
            rstToClient(streamID, errorCode: Codec.ErrorCode.cancel, abortUpstream: false)
            return false
        }

        if let synthesized = rewriter.requestSynthesizedResponse(gates: gates) {
            if !endStream { requestStreams[streamID] = .abandoned(errorCode: Codec.ErrorCode.noError) }
            answerWithSynthesizedResponse(streamID: streamID, response: synthesized)
            return false
        }

        var rewritten: [(name: String, value: String)]
        let resolvedUpstream: (host: String, port: UInt16?)?
        (rewritten, resolvedUpstream) = rewriter.transformRequestHeaders(head.decoded, gates: gates)
        let gateURL = MITMHTTP2Rewriter.requestPath(in: rewritten).map { "https://\(host)\($0)" } ?? requestURL

        if rewriter.hasBodyAccessingRule(phase: .httpResponse, verdicts: gates.responseGates) {
            rewritten = MITMBridgeHeaders.clampingAcceptEncoding(rewritten)
        }

        if rewriter.hasStreamScriptRule(phase: .httpRequest, verdicts: gates.post) {
            logger.warning(.mitm, "streamScript unsupported on bridged request", subject: host)
        }

        let hasBufferedRule = rewriter.hasBufferedBodyRule(phase: .httpRequest, verdicts: gates.post)
        let method = head.method
        let willBufferBody = hasBufferedRule && (endStream || shouldBuffer(headers: rewritten))

        if willBufferBody, !endStream, Self.expectsContinue(rewritten) {
            sendInterimContinue(streamID)
            rewritten = rewritten.filter { !ASCII.equalsIgnoringCase($0.name, "expect") }
        }

        if willBufferBody {
            let codec = MITMBodyCodec.plan(for: HTTPHeader.firstValue(in: rewritten, named: "content-encoding"))
            requestStreams[streamID] = .buffering(
                BufferedRequest(
                    rewrittenHeaders: rewritten,
                    codec: codec,
                    data: Data(),
                    indexing: indexing,
                    isScripted: true,
                    resolvedUpstream: resolvedUpstream,
                    originalURL: requestURL
                )
            )
            if endStream { return finishBufferedRequest(streamID) }
            return false
        }

        let framing: MITMBridgeBodyFraming
        if endStream {
            framing = Self.declaredLength(rewritten) == 0 ? .contentLength(0) : .none
        } else if let length = Self.declaredLength(rewritten) {
            framing = .contentLength(length)
        } else if Self.bodylessMethods.contains(method) {
            let codec = MITMBodyCodec.plan(for: HTTPHeader.firstValue(in: rewritten, named: "content-encoding"))
            requestStreams[streamID] = .buffering(
                BufferedRequest(
                    rewrittenHeaders: rewritten,
                    codec: codec,
                    data: Data(),
                    indexing: indexing,
                    isScripted: false,
                    resolvedUpstream: resolvedUpstream,
                    originalURL: requestURL
                )
            )
            return false
        } else {
            framing = .chunked
        }
        guard let head = makeRequestHead(
            streamID: streamID,
            rewritten: rewritten,
            framing: framing,
            indexing: indexing,
            resolvedUpstream: resolvedUpstream,
            originalURL: requestURL
        ) else {
            rstToClient(streamID, errorCode: Codec.ErrorCode.protocolError, abortUpstream: false)
            return false
        }
        let remaining: Int?
        switch framing {
        case .none: remaining = 0
        case .contentLength(let length): remaining = length
        case .chunked: remaining = nil
        }
        if !endStream { requestStreams[streamID] = .streaming(remaining: remaining) }
        delegate?.clientLegSendRequestHead(head, url: gateURL, endStream: endStream)
        return false
    }

    private func parkForRequestGates(_ head: PendingRequestHead) -> Bool {
        let rewriter = self.rewriter
        Task { [weak self] in
            let gates = await rewriter.resolveRequestHeadGates(originalPath: head.originalPath)
            guard let self else { return }
            self.sessionContext.enqueue {
                self.assumeIsolated { leg in
                    guard leg.phase != .torn, leg.phase != .failed else {
                        let continuation = leg.parkedContinuation
                        leg.parkedContinuation = nil
                        continuation?.resume()
                        return
                    }
                    _ = leg.applyRequestHead(head, gates: gates)
                    let parked = leg.pump()
                    leg.finishPass(parked: parked)
                }
            }
        }
        return true
    }

    private func makeRequestHead(
        streamID: UInt32,
        rewritten: [(name: String, value: String)],
        framing: MITMBridgeBodyFraming,
        indexing: HPACKIndexingHints,
        resolvedUpstream: (host: String, port: UInt16?)?,
        originalURL: String?
    ) -> MITMRequestHead? {
        guard let method = HTTPHeader.firstValue(in: rewritten, named: ":method"),
              let path = HTTPHeader.firstValue(in: rewritten, named: ":path"),
              !method.isEmpty, !path.isEmpty else { return nil }
        let scheme = HTTPHeader.firstValue(in: rewritten, named: ":scheme") ?? "https"
        let authority = HTTPHeader.firstValue(in: rewritten, named: ":authority") ?? host
        guard HTTPHeader.isValidName(method),
              HTTPHeader.isValidValue(path), !path.utf8.contains(0x20),
              HTTPHeader.isValidValue(authority) else {
            logger.warning(.mitm, "HTTP/2 client", cause: "malformed pseudo-headers", subject: host)
            return nil
        }
        return MITMRequestHead(
            clientStreamID: streamID,
            method: method,
            scheme: scheme,
            authority: authority,
            path: path,
            headers: MITMBridgeHeaders.upstreamRequestHeaders(decoded: rewritten),
            framing: framing,
            indexing: indexing,
            resolvedUpstream: resolvedUpstream,
            originalURL: originalURL
        )
    }

    private static let bodylessMethods: Set<String> = ["GET", "HEAD", "DELETE", "OPTIONS", "TRACE"]

    private static func declaredLength(_ headers: [(name: String, value: String)]) -> Int? {
        guard let raw = HTTPHeader.firstValue(in: headers, named: "content-length"),
              let length = Int(raw.trimmingCharacters(in: .whitespaces)), length >= 0 else { return nil }
        return length
    }

    private static func framing(ofBuffered body: Data, headers: [(name: String, value: String)]) -> MITMBridgeBodyFraming {
        let method = HTTPHeader.firstValue(in: headers, named: ":method")?.uppercased() ?? ""
        let omitsLength = body.isEmpty && bodylessMethods.contains(method) && declaredLength(headers) == nil
        return omitsLength ? .none : .contentLength(body.count)
    }

    private func shouldBuffer(headers: [(name: String, value: String)]) -> Bool {
        let codec = MITMBodyCodec.plan(for: HTTPHeader.firstValue(in: headers, named: "content-encoding"))
        guard codec.isSupported else { return false }
        if let raw = HTTPHeader.firstValue(in: headers, named: "content-length"),
           let length = Int(raw.trimmingCharacters(in: .whitespaces)) {
            return length <= MITMBodyCodec.maxBufferedBodyBytes
        }
        return !codec.requiresDecompression
    }

    // MARK: DATA

    private func handleData(_ frame: Codec.RawFrame) -> Bool {
        guard frame.streamID != 0 else {
            fail("DATA on stream 0")
            return false
        }
        let onWireLength = frame.payload.count
        guard let body = Codec.stripDataPadding(payload: frame.payload, flags: frame.flags) else {
            fail("DATA with invalid padding")
            return false
        }
        guard withheldConnCredit + unannouncedConnCredit + onWireLength <= Self.receiveWindow else {
            fail("DATA beyond the connection window", code: Codec.ErrorCode.flowControlError)
            return false
        }
        let endStream = frame.flags & 0x1 != 0
        let id = frame.streamID
        defer { if endStream { unannouncedStreamCredit.removeValue(forKey: id) } }

        switch requestStreams[id] {
        case .streaming(let remaining):
            creditClientUpload(streamID: id, length: onWireLength - body.count)
            holdUpload(streamID: id, length: body.count)
            if let remaining {
                guard body.count <= remaining else {
                    logger.warning(.mitm, "HTTP/2 client", cause: "body exceeds Content-Length", subject: host)
                    rstToClient(id, errorCode: Codec.ErrorCode.protocolError, abortUpstream: true)
                    return false
                }
                let left = remaining - body.count
                guard !(endStream && left != 0) else {
                    logger.warning(.mitm, "HTTP/2 client", cause: "body shorter than Content-Length", subject: host)
                    rstToClient(id, errorCode: Codec.ErrorCode.protocolError, abortUpstream: true)
                    return false
                }
                if !endStream { requestStreams[id] = .streaming(remaining: left) }
            }
            if endStream { markUploadEnded(id) }
            delegate?.clientLegSendRequestData(streamID: id, body, endStream: endStream)
            if endStream { finishRequestUpload(id) }
            return false

        case .buffering:
            creditClientUpload(streamID: id, length: onWireLength - body.count)
            withheldConnCredit += body.count
            releaseWithheldConnCredit()
            return appendBufferedRequest(streamID: id, body: body, endStream: endStream)

        case .abandoned:
            unannouncedConnCredit += onWireLength
            if endStream { finishRequestUpload(id) }
            return false

        case nil:
            if id > highestStreamID {
                fail("DATA on idle stream \(id)")
                return false
            }
            if onWireLength > 0 { unannouncedConnCredit += onWireLength }
            return false
        }
    }

    private func appendBufferedRequest(streamID: UInt32, body: Data, endStream: Bool) -> Bool {
        guard case .buffering(var buffer)? = requestStreams.removeValue(forKey: streamID) else { return false }
        buffer.data.append(body)
        if !endStream, buffer.data.count > MITMBodyCodec.maxBufferedBodyBytes {
            return abandonBufferedToChunked(streamID: streamID, buffer: buffer)
        }
        if !endStream, buffer.overflowCredit == 0, buffer.data.count >= Self.creditAnnouncementThreshold {
            buffer.overflowCredit = Self.bufferingOverflowCredit
            delegate?.clientLegWriteToClient(Codec.windowUpdate(streamID: streamID, increment: Self.bufferingOverflowCredit))
        }
        requestStreams[streamID] = .buffering(buffer)
        if endStream { return finishBufferedRequest(streamID) }
        return false
    }

    private func endRequestBody(_ streamID: UInt32, trailers: [(name: String, value: String)] = []) -> Bool {
        unannouncedStreamCredit.removeValue(forKey: streamID)
        switch requestStreams[streamID] {
        case .streaming(let remaining):
            if let remaining, remaining != 0 {
                logger.warning(.mitm, "HTTP/2 client", cause: "body shorter than Content-Length", subject: host)
                rstToClient(streamID, errorCode: Codec.ErrorCode.protocolError, abortUpstream: true)
                return false
            }
            markUploadEnded(streamID)
            if trailers.isEmpty {
                delegate?.clientLegSendRequestData(streamID: streamID, Data(), endStream: true)
            } else {
                delegate?.clientLegSendRequestTrailers(streamID: streamID, trailers)
            }
            finishRequestUpload(streamID)
            return false
        case .buffering:
            return finishBufferedRequest(streamID)
        case .abandoned:
            finishRequestUpload(streamID)
            return false
        default:
            return false
        }
    }

    private func abandonBufferedToChunked(streamID: UInt32, buffer: BufferedRequest) -> Bool {
        logger.warning(.mitm, "Body too large for rewrite", subject: host)
        guard let head = makeRequestHead(
            streamID: streamID,
            rewritten: buffer.rewrittenHeaders,
            framing: .chunked,
            indexing: buffer.indexing,
            resolvedUpstream: buffer.resolvedUpstream,
            originalURL: buffer.originalURL
        ) else {
            rstToClient(streamID, errorCode: Codec.ErrorCode.protocolError, abortUpstream: true)
            return false
        }
        let url = HTTPHeader.firstValue(in: buffer.rewrittenHeaders, named: ":path").map { "https://\(host)\($0)" }
        requestStreams[streamID] = .streaming(remaining: nil)
        beginUpload(streamID, Upload(undrained: buffer.data.count, prepaidCredit: buffer.overflowCredit))
        delegate?.clientLegSendRequestHead(head, url: url, endStream: false)
        if !buffer.data.isEmpty { delegate?.clientLegSendRequestData(streamID: streamID, buffer.data, endStream: false) }
        return false
    }

    private func creditClientUpload(streamID: UInt32, length: Int) {
        guard length > 0 else { return }
        unannouncedStreamCredit[streamID, default: 0] += length
        unannouncedConnCredit += length
    }

    private func holdUpload(streamID: UInt32, length: Int) {
        guard length > 0 else { return }
        uploads[streamID, default: Upload()].undrained += length
        undrainedUploadBytes += length
        withheldConnCredit += length
        releaseWithheldConnCredit()
    }

    private func beginUpload(_ streamID: UInt32, _ upload: Upload) {
        uploads[streamID] = upload
        undrainedUploadBytes += upload.undrained
    }

    private func markUploadEnded(_ streamID: UInt32) {
        guard let upload = uploads[streamID] else { return }
        if upload.undrained > 0 {
            uploads[streamID]?.hasEnded = true
        } else {
            uploads.removeValue(forKey: streamID)
        }
    }

    private func discardUpload(_ streamID: UInt32) {
        guard let upload = uploads.removeValue(forKey: streamID) else { return }
        undrainedUploadBytes -= upload.undrained
        releaseWithheldConnCredit()
    }

    private func releaseWithheldConnCredit() {
        guard withheldConnCredit > 0, uploadBacklog <= upstreamBinding.uploadBudget else { return }
        unannouncedConnCredit += withheldConnCredit
        withheldConnCredit = 0
        announceConnCreditIfDue()
    }

    package func creditUploadDrained(_ clientStreamID: UInt32, _ byteCount: Int) {
        guard phase != .torn, byteCount > 0, var upload = uploads[clientStreamID] else { return }
        let drained = min(byteCount, upload.undrained)
        upload.undrained -= drained
        undrainedUploadBytes -= drained
        if upload.hasEnded {
            uploads[clientStreamID] = upload.undrained > 0 ? upload : nil
        } else {
            let prepaid = min(drained, upload.prepaidCredit)
            upload.prepaidCredit -= prepaid
            uploads[clientStreamID] = upload
            if drained > prepaid { unannouncedStreamCredit[clientStreamID, default: 0] += drained - prepaid }
            announceStreamCreditIfDue(clientStreamID)
        }
        releaseWithheldConnCredit()
    }

    package func noteUploadQueued(_ byteCount: Int) {
        guard phase != .torn else { return }
        unwrittenUploadBytes += byteCount
    }

    package func creditUploadWritten(_ clientStreamID: UInt32, _ byteCount: Int) {
        guard phase != .torn else { return }
        unwrittenUploadBytes = max(0, unwrittenUploadBytes - byteCount)
        creditUploadDrained(clientStreamID, byteCount)
        releaseWithheldConnCredit()
    }

    // MARK: Buffered request script application

    private func finishBufferedRequest(_ streamID: UInt32) -> Bool {
        guard case .buffering(let buffer)? = requestStreams[streamID] else { return false }
        guard buffer.isScripted else {
            requestStreams.removeValue(forKey: streamID)
            emitBufferedRequest(
                streamID: streamID,
                headers: buffer.rewrittenHeaders,
                body: buffer.data,
                indexing: buffer.indexing,
                resolvedUpstream: buffer.resolvedUpstream,
                originalURL: buffer.originalURL
            )
            return false
        }
        return runRequestScripts(streamID)
    }

    private func runRequestScripts(_ streamID: UInt32) -> Bool {
        guard case .buffering(let buffer)? = requestStreams[streamID] else { return false }
        requestStreams.removeValue(forKey: streamID)

        let plaintext: Data
        if buffer.codec.requiresDecompression {
            guard let decoded = MITMBodyCodec.decompress(buffer.data, plan: buffer.codec, host: host) else {
                emitBufferedRequest(
                    streamID: streamID,
                    headers: buffer.rewrittenHeaders,
                    body: buffer.data,
                    indexing: buffer.indexing,
                    resolvedUpstream: buffer.resolvedUpstream,
                    originalURL: buffer.originalURL
                )
                return false
            }
            plaintext = decoded
        } else {
            plaintext = buffer.data
        }
        let scriptedHeaders = buffer.codec.requiresDecompression
            ? buffer.rewrittenHeaders.filter { !ASCII.equalsIgnoringCase($0.name, "content-encoding") }
            : buffer.rewrittenHeaders
        let url = HTTPHeader.firstValue(in: buffer.rewrittenHeaders, named: ":path").map { "https://\(host)\($0)" }
        let message = HTTPMessage(
            phase: .httpRequest,
            method: HTTPHeader.firstValue(in: scriptedHeaders, named: ":method"),
            url: url,
            originalURL: buffer.originalURL,
            status: nil,
            headers: scriptedHeaders.filter { !$0.name.hasPrefix(":") },
            body: plaintext,
            ruleSetID: rewriter.ruleSetID
        )
        let rewriter = self.rewriter
        Task { [weak self] in
            let outcome = await rewriter.applyScripts(message, phase: .httpRequest)
            guard let self else { return }
            self.sessionContext.enqueue {
                self.assumeIsolated { leg in
                    guard leg.phase != .torn else { return }
                    guard leg.streamMethods[streamID] != nil else { return }
                    switch outcome {
                    case .message(let updated) where updated.body == plaintext:
                        leg.emitBufferedRequest(
                            streamID: streamID,
                            headers: buffer.rewrittenHeaders,
                            body: buffer.data,
                            indexing: buffer.indexing,
                            resolvedUpstream: buffer.resolvedUpstream,
                            originalURL: buffer.originalURL
                        )
                    case .message(let updated):
                        leg.emitBufferedRequest(
                            streamID: streamID,
                            headers: scriptedHeaders,
                            body: updated.body,
                            indexing: buffer.indexing,
                            resolvedUpstream: buffer.resolvedUpstream,
                            originalURL: buffer.originalURL
                        )
                    case .synthesizedResponse(let response):
                        leg.answerWithSynthesizedResponse(streamID: streamID, response: response)
                    }
                }
            }
        }
        return false
    }

    private func emitBufferedRequest(
        streamID: UInt32,
        headers: [(name: String, value: String)],
        body: Data,
        indexing: HPACKIndexingHints,
        resolvedUpstream: (host: String, port: UInt16?)?,
        originalURL: String?
    ) {
        guard let head = makeRequestHead(
            streamID: streamID,
            rewritten: headers,
            framing: Self.framing(ofBuffered: body, headers: headers),
            indexing: indexing,
            resolvedUpstream: resolvedUpstream,
            originalURL: originalURL
        ) else {
            rstToClient(streamID, errorCode: Codec.ErrorCode.protocolError, abortUpstream: true)
            return
        }
        let url = HTTPHeader.firstValue(in: headers, named: ":path").map { "https://\(host)\($0)" }
        if !body.isEmpty { beginUpload(streamID, Upload(undrained: body.count, hasEnded: true)) }
        delegate?.clientLegSendRequestHead(head, url: url, endStream: body.isEmpty)
        if !body.isEmpty { delegate?.clientLegSendRequestData(streamID: streamID, body, endStream: true) }
    }

    // MARK: Local (synth) responses

    private func answerWithSynthesizedResponse(streamID: UInt32, response: MITMScriptEngine.SynthesizedResponse) {
        let sanitized = response.sanitizedHeaders(lowercaseNames: true) { name in
            logger.warning(.script, "Anywhere.respond", cause: "invalid header \(name)")
        }
        let headers = response.withDateStamp(sanitized, lowercaseName: true)
        let body = response.truncatedBody(cap: MITMBodyCodec.maxBufferedBodyBytes) {
            logger.warning(.script, "Anywhere.respond", cause: "body too large")
        }
        deliverLocalResponse(streamID: streamID, status: response.status, headers: headers, body: body)
    }

    private func deliverLocalResponse(streamID: UInt32, status: Int, headers: [(name: String, value: String)], body: Data) {
        if requestStreams[streamID] != nil {
            requestStreams[streamID] = .abandoned(errorCode: Codec.ErrorCode.noError)
            releaseUpstream(streamID)
        }
        let hasBody = !body.isEmpty && streamMethods[streamID] != "HEAD" && status != 204 && status != 304
        deliverResponseHead(streamID: streamID, status: status, headers: headers, endStream: !hasBody)
        if hasBody { deliverResponseData(streamID: streamID, body, endStream: true) }
    }

    // MARK: Expect: 100-continue

    private static func expectsContinue(_ headers: [(name: String, value: String)]) -> Bool {
        headers.contains { entry in
            ASCII.equalsIgnoringCase(entry.name, "expect")
                && ASCII.equalsIgnoringCase(
                    entry.value.trimmingCharacters(in: CharacterSet.whitespaces),
                    "100-continue"
                )
        }
    }

    private func sendInterimContinue(_ streamID: UInt32) {
        let block: [(name: String, value: String)] = [(name: ":status", value: "100")]
        delegate?.clientLegWriteToClient(Codec.emitHeaders(
            streamID: streamID,
            block: HPACKEncoder.encodeHeaderBlock(block),
            endStream: false
        ))
    }

    // MARK: - MITMResponseSink (upstream → client)

    private func isLiveResponseStream(_ streamID: UInt32) -> Bool {
        streamMethods[streamID] != nil || paceStates[streamID] != nil
    }

    package nonisolated func deliverResponseHead(streamID: UInt32, status: Int, headers: [(name: String, value: String)], endStream: Bool, neverIndexed: Set<String>) {
        assumeIsolated { $0.deliverResponseHeadOnQueue(streamID: streamID, status: status, headers: headers, endStream: endStream, neverIndexed: neverIndexed) }
    }

    private func deliverResponseHeadOnQueue(streamID: UInt32, status: Int, headers: [(name: String, value: String)], endStream: Bool, neverIndexed: Set<String>) {
        guard phase != .torn, isLiveResponseStream(streamID) else { return }
        var block: [(name: String, value: String)] = [(name: ":status", value: String(status))]
        block.append(contentsOf: MITMBridgeHeaders.responseHeadersToH2(headers))
        delegate?.clientLegWriteToClient(Codec.emitHeaders(
            streamID: streamID,
            block: HPACKEncoder.encodeHeaderBlock(block, neverIndexed: neverIndexed),
            endStream: endStream
        ))
        if endStream {
            finishClientStream(streamID, notifyUpstream: true)
        } else if paceStates[streamID] == nil {
            paceStates[streamID] = makePaceState(streamID)
        }
    }

    package nonisolated func deliverResponseInterim(streamID: UInt32, status: Int, headers: [(name: String, value: String)]) {
        assumeIsolated { $0.deliverResponseInterimOnQueue(streamID: streamID, status: status, headers: headers) }
    }

    private func deliverResponseInterimOnQueue(streamID: UInt32, status: Int, headers: [(name: String, value: String)]) {
        guard phase != .torn, isLiveResponseStream(streamID) else { return }
        var block: [(name: String, value: String)] = [(name: ":status", value: String(status))]
        block.append(contentsOf: MITMBridgeHeaders.responseHeadersToH2(headers))
        delegate?.clientLegWriteToClient(Codec.emitHeaders(
            streamID: streamID,
            block: HPACKEncoder.encodeHeaderBlock(block),
            endStream: false
        ))
    }

    package nonisolated func deliverResponseData(streamID: UInt32, _ data: Data, endStream: Bool) {
        assumeIsolated { $0.deliverResponseDataOnQueue(streamID: streamID, data, endStream: endStream) }
    }

    private func deliverResponseDataOnQueue(streamID: UInt32, _ data: Data, endStream: Bool) {
        guard phase != .torn, isLiveResponseStream(streamID) else { return }
        appendClientBody(streamID: streamID, data: data, endStream: endStream)
    }

    package nonisolated func deliverResponseTrailers(streamID: UInt32, _ trailers: [(name: String, value: String)]) {
        assumeIsolated { $0.deliverResponseTrailersOnQueue(streamID: streamID, trailers) }
    }

    private func deliverResponseTrailersOnQueue(streamID: UInt32, _ trailers: [(name: String, value: String)]) {
        guard phase != .torn, isLiveResponseStream(streamID) else { return }
        if paceStates[streamID] == nil { paceStates[streamID] = makePaceState(streamID) }
        paceStates[streamID]?.sawEnd = true
        let normalized = MITMBridgeHeaders.responseHeadersToH2(trailers)
        if !normalized.isEmpty { paceStates[streamID]?.pendingTrailers = normalized }
        flushResponse(streamID)
    }

    package nonisolated func deliverResponseReset(streamID: UInt32, errorCode: UInt32) {
        assumeIsolated { $0.deliverResponseResetOnQueue(streamID: streamID, errorCode: errorCode) }
    }

    private func deliverResponseResetOnQueue(streamID: UInt32, errorCode: UInt32) {
        guard phase != .torn else { return }
        guard isLiveResponseStream(streamID) || requestStreams[streamID] != nil else {
            releaseUpstream(streamID)
            return
        }
        rstToClient(streamID, errorCode: errorCode, abortUpstream: false)
    }

    package nonisolated func deliverRequestAbandoned(streamID: UInt32, errorCode: UInt32) {
        assumeIsolated { $0.abandonRequest(streamID: streamID, errorCode: errorCode) }
    }

    package func abandonRequest(streamID: UInt32, errorCode: UInt32) {
        guard phase != .torn else { return }
        releaseUpstream(streamID)
        guard isRequestUploading(streamID) else { return }
        if isLiveResponseStream(streamID) {
            requestStreams[streamID] = .abandoned(errorCode: errorCode)
        } else {
            rstToClient(streamID, errorCode: errorCode, abortUpstream: false)
        }
    }

    // MARK: - Upstream response failure

    package func acceptResponseAborted(streamID: UInt32) {
        guard phase != .torn, paceStates[streamID]?.sawEnd != true else { return }
        deliverResponseReset(streamID: streamID)
    }

    package func failUnfinishedResponse(streamID: UInt32) {
        guard phase != .torn, isLiveResponseStream(streamID) else { return }
        if paceStates[streamID] == nil {
            logger.warning(.mitm, "Upstream closed without a response", subject: host)
            failStream(streamID: streamID, status: 502, message: "Bad Gateway")
        } else {
            acceptResponseAborted(streamID: streamID)
        }
    }

    package func hasOpenResponses(besides excluded: Set<UInt32> = []) -> Bool {
        Set(streamMethods.keys).union(paceStates.keys).subtracting(excluded).contains { streamID in
            if case .buffering = requestStreams[streamID] { return false }
            return true
        }
    }

    // MARK: Client-bound body pacing

    private func appendClientBody(streamID: UInt32, data: Data, endStream: Bool) {
        if paceStates[streamID] == nil { paceStates[streamID] = makePaceState(streamID) }
        paceStates[streamID]?.pending.append(data)
        if endStream { paceStates[streamID]?.sawEnd = true }
        flushResponse(streamID)
        guard let backlog = paceStates[streamID]?.pending.count, backlog > 0 else { return }
        if backlog > Self.maxClientBufferedBytes {
            logger.warning(.mitm, "Downstream buffer full", subject: host)
            rstToClient(streamID, errorCode: Codec.ErrorCode.internalError, abortUpstream: true)
            return
        }
        let total = paceStates.values.reduce(0) { $0 + $1.pending.count }
        if total > Self.maxClientBufferedBytesTotal,
           let victim = paceStates.max(by: { $0.value.pending.count < $1.value.pending.count })?.key {
            logger.warning(.mitm, "Downstream buffer full", subject: host)
            rstToClient(victim, errorCode: Codec.ErrorCode.internalError, abortUpstream: true)
        }
    }

    @discardableResult
    private func flushResponse(_ streamID: UInt32, cap: Int = .max) -> Bool {
        guard var paceState = paceStates.removeValue(forKey: streamID) else { return false }
        var progressed = false
        let available = flowController.takeConnection(
            upTo: min(paceState.streamWindow, paceState.pending.count, cap)
        )
        if available > 0 {
            let bodyDrained = paceState.sawEnd && available == paceState.pending.count
            let endOnData = bodyDrained && paceState.pendingTrailers == nil
            let chunks = paceState.pending.popChunks(available)
            unwrittenResponseBytes += available
            delegate?.clientLegWriteResponseBody(
                Codec.dataFrames(streamID: streamID, payload: chunks, endStream: endOnData),
                streamID: streamID,
                count: available
            )
            paceState.streamWindow -= available
            if endOnData { paceState.isFinished = true }
            progressed = true
        }
        if paceState.sawEnd, paceState.pending.isEmpty, !paceState.isFinished {
            if let trailers = paceState.pendingTrailers {
                let block = HPACKEncoder.encodeHeaderBlock(trailers)
                delegate?.clientLegWriteToClient(Codec.emitHeaders(streamID: streamID, block: block, endStream: true))
                paceState.pendingTrailers = nil
            } else {
                delegate?.clientLegWriteToClient(Codec.frameData(streamID: streamID, payload: Data(), endStream: true))
            }
            paceState.isFinished = true
            progressed = true
        }
        if paceState.isFinished {
            finishClientStream(streamID, notifyUpstream: true)
        } else {
            paceStates[streamID] = paceState
            if !isResponseBacklogged(streamID) { resumeResponseCapacityWaiter(streamID) }
        }
        return progressed
    }

    package func creditResponseWritten(_ streamID: UInt32, _ byteCount: Int) {
        guard phase != .torn else { return }
        unwrittenResponseBytes = max(0, unwrittenResponseBytes - byteCount)
        delegate?.clientLegResponseDrained(streamID: streamID, byteCount: byteCount)
        for waiting in responseCapacityWaiters.keys.filter({ !isResponseBacklogged($0) }) {
            resumeResponseCapacityWaiter(waiting)
        }
    }

    private func isResponseBacklogged(_ streamID: UInt32) -> Bool {
        guard let backlog = paceStates[streamID]?.pending.count else { return false }
        return backlog + unwrittenResponseBytes > Self.responseBacklogLimit
    }

    package func waitForResponseCapacity(_ streamID: UInt32) async {
        guard phase != .torn, responseCapacityWaiters[streamID] == nil, isResponseBacklogged(streamID) else { return }
        await withCheckedContinuation { responseCapacityWaiters[streamID] = $0 }
    }

    private func resumeResponseCapacityWaiter(_ streamID: UInt32) {
        responseCapacityWaiters.removeValue(forKey: streamID)?.resume()
    }

    private func distributeClientConnectionWindow() {
        var waiting = paceStates.keys.filter { paceStates[$0]?.pending.isEmpty == false }.sorted()
        while !waiting.isEmpty, flowController.connectionWindow > 0 {
            let share = max(Codec.maxFramePayloadSize, flowController.connectionWindow / waiting.count)
            waiting = waiting.filter { flushResponse($0, cap: share) && paceStates[$0]?.pending.isEmpty == false }
        }
    }

    private func finishClientStream(_ streamID: UInt32, notifyUpstream: Bool) {
        streamMethods.removeValue(forKey: streamID)
        paceStates.removeValue(forKey: streamID)
        pendingStreamCredit.removeValue(forKey: streamID)
        resumeResponseCapacityWaiter(streamID)
        switch requestStreams[streamID] {
        case .abandoned(let errorCode):
            rstToClient(streamID, errorCode: errorCode, abortUpstream: false)
        case .streaming where upstreamBinding == .h2:
            return
        case .streaming, .buffering:
            rstToClient(streamID, errorCode: Codec.ErrorCode.noError, abortUpstream: false)
        case nil:
            unannouncedStreamCredit.removeValue(forKey: streamID)
            if upstreamBinding != .h2 { discardUpload(streamID) }
        }
        if notifyUpstream { delegate?.clientLegResponseComplete(streamID: streamID) }
    }

    private func isRequestUploading(_ streamID: UInt32) -> Bool {
        if case .streaming = requestStreams[streamID] { return true }
        return false
    }

    private func finishRequestUpload(_ streamID: UInt32) {
        requestStreams.removeValue(forKey: streamID)
        if !isLiveResponseStream(streamID) {
            delegate?.clientLegResponseComplete(streamID: streamID)
        }
    }

    private func rstToClient(_ streamID: UInt32, errorCode: UInt32, abortUpstream: Bool) {
        delegate?.clientLegWriteToClient(Codec.rstStream(streamID: streamID, errorCode: errorCode))
        streamMethods.removeValue(forKey: streamID)
        paceStates.removeValue(forKey: streamID)
        pendingStreamCredit.removeValue(forKey: streamID)
        unannouncedStreamCredit.removeValue(forKey: streamID)
        requestStreams.removeValue(forKey: streamID)
        resumeResponseCapacityWaiter(streamID)
        releaseUpstream(streamID)
        if abortUpstream {
            delegate?.clientLegAbortRequest(streamID: streamID)
        } else {
            delegate?.clientLegStreamReset(streamID: streamID)
        }
    }
}
