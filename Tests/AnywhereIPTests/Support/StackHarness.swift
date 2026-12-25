//
//  StackHarness.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Synchronization
import AnywhereIP

final class StackHarness: Sendable {
    private struct Recording {
        var packets: [Data] = []
        var pending: [PendingConnection] = []
        var datagrams: [InboundDatagram] = []
    }

    private final class Recorder: Sendable {
        let recording = Mutex(Recording())
    }

    let stack: IPStack
    private let recorder: Recorder
    private let timer: Task<Void, Never>

    init(
        configuration: IPStack.Configuration = IPStack.Configuration(),
        synFilter: @escaping @Sendable (IPEndpoint, IPEndpoint) -> AcceptVerdict = { _, _ in .accept }
    ) {
        let recorder = Recorder()
        let stack = IPStack(
            configuration: configuration,
            output: { packets in
                let copies = packets.map { Data(bytes: $0.data.bytes, count: $0.data.length) }
                recorder.recording.withLock { $0.packets.append(contentsOf: copies) }
            },
            accept: { pending in
                recorder.recording.withLock { $0.pending.append(pending) }
            },
            datagrams: { datagrams in
                recorder.recording.withLock { $0.datagrams.append(contentsOf: datagrams) }
            },
            synFilter: synFilter
        )
        self.stack = stack
        self.recorder = recorder
        timer = Task { await stack.runTimer() }
    }

    deinit {
        timer.cancel()
        stack.shutdown()
    }

    func takeOutput() -> [Data] {
        recorder.recording.withLock { recording in
            defer { recording.packets = [] }
            return recording.packets
        }
    }

    func takePending() -> PendingConnection? {
        recorder.recording.withLock { $0.pending.isEmpty ? nil : $0.pending.removeFirst() }
    }

    func takeDatagrams() -> [InboundDatagram] {
        recorder.recording.withLock { recording in
            defer { recording.datagrams = [] }
            return recording.datagrams
        }
    }
}

func read(_ byteCount: Int, from stream: AnywhereIP.Stream) async throws -> [UInt8] {
    var bytes: [UInt8] = []
    while bytes.count < byteCount, let data = try await stream.receive() {
        bytes.append(contentsOf: data)
        stream.didConsume(data.count)
    }
    return bytes
}
