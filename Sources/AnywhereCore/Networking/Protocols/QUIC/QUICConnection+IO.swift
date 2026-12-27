//
//  QUICConnection+IO.swift
//  Anywhere
//
//  Created by NodePassProject on 7/18/26.
//

import Foundation
import AnywhereRuntime
import AnywhereQUIC

extension QUICConnectionCore {

    // MARK: Path-aware carrier I/O

    package func armActiveCarrier(_ carrier: QUICDatagramCarrier, localAddr: sockaddr_storage) {
        let path = quicPath(local: localAddr)
        carrier.startReceiving(
            onPacket: { [weak owner, weak carrier] packet in
                guard let carrier else { return }
                owner?.update { core in
                    guard core.isReceiving(from: carrier) else { return }
                    core.handleReceivedPacket(packet, path: path)
                }
            },
            onError: { [weak owner, weak carrier] errno in
                guard let carrier else { return }
                owner?.update { core in
                    guard core.carrier === carrier else { return }
                    core.close(error: AnywhereError.quic(.connectionFailed(detail: "\(AnywhereError.posixMessage(errno)) while waiting for data")))
                }
            }
        )
        installMigrationTriggers(on: carrier)
    }

    package func installMigrationTriggers(on carrier: QUICDatagramCarrier) {
        guard migrationEnabled else { return }
        carrier.onPathDown = { [weak owner, weak carrier] in
            guard let carrier else { return }
            owner?.update { core in
                guard core.carrier === carrier else { return }
                core.attemptReactiveMigration()
            }
        }
    }

    private func isReceiving(from source: QUICDatagramCarrier) -> Bool {
        phase != .closed && carrier === source
    }

    // MARK: Packet processing

    package func handleReceivedPacket(_ packet: UnsafeRawBufferPointer, localAddr: sockaddr_storage) {
        handleReceivedPacket(packet, path: quicPath(local: localAddr))
    }

    package func handleReceivedPacket(_ packet: UnsafeRawBufferPointer, path: QUICPath) {
        guard let engine, !packet.isEmpty else { return }
        if let dialAttempt {
            self.dialAttempt = nil
            dialAttempt.noteServerResponse()
        }
        engine.receive(packet, from: path, now: currentTimestamp())
        scheduleEventDrain()
    }

    private func scheduleEventDrain() {
        guard !eventDrainScheduled, phase != .closed else { return }
        eventDrainScheduled = true
        publish { [weak owner] in
            owner?.update { core in
                core.eventDrainScheduled = false
                guard let engine = core.engine, core.phase != .closed else { return }
                core.drainEngineEvents(engine)
                if core.phase != .closed { core.scheduleFlush() }
            }
        }
    }

    package func pumpDatagrams(_ engine: AnywhereQUIC.QUICConnection) {
        guard !pendingDatagrams.isEmpty, engine.state == .established else { return }
        var consumed = 0
        defer { pendingDatagrams.removeFirst(consumed) }
        while consumed < pendingDatagrams.count {
            let head = pendingDatagrams[consumed]
            do {
                try engine.sendDatagram(head.data)
            } catch QUICError.sendBufferFull {
                return
            } catch {
                consumed += 1
                let failure: Error
                switch error {
                case .datagramTooLarge:
                    failure = AnywhereError.quic(.datagramTooLarge(limit: engine.maxDatagramPayloadSize))
                case .invalidState:
                    failure = AnywhereError.quic(.closed(graceful: false))
                default:
                    failure = AnywhereError.quic(.connectionFailed(detail: String(describing: error)))
                }
                head.latch?.settle(failure)
                continue
            }
            consumed += 1
            head.latch?.settle(nil)
        }
    }

    package func writeToUDP() {
        guard let engine, let outbound, phase != .closed else { return }
        let now = currentTimestamp()
        pumpStreamQueues(engine)
        pumpDatagrams(engine)
        while let outgoing = outbound.write({ engine.write(into: $0, now: now) }) {
            if outgoing.count > 0 {
                outbound.commit(outgoing.count, to: carrier)
            }
            pumpDatagrams(engine)
        }
        for run in outbound.takeRuns() {
            sendDatagrams(run.datagrams, to: run.carrier)
        }
        engine.finishWriting(now: now)
        drainEngineEvents(engine)
        updateReceiveDelayBudget(engine)
        rescheduleTimer()
    }

    package func updateReceiveDelayBudget(_ engine: AnywhereQUIC.QUICConnection) {
        guard let carrier, let minimumRTT = engine.congestionState.minRTT else { return }
        let budget = max(UInt64(clamping: minimumRTT.nanosecondsClamped) / Self.receiveDelayDivisor, Self.minimumReceiveDelayBudget)
        guard budget != receiveDelayBudget else { return }
        receiveDelayBudget = budget
        carrier.setReceiveDelayBudget(budget)
    }

    // MARK: Timer

    package func makeRetransmitTimer() -> BridgeDeadlineTimer {
        BridgeDeadlineTimer(queue: executor.queue, handlerFlags: .assignCurrentContext) { [weak owner] in
            owner?.update { $0.handleTimerFired() }
        }
    }

    package func handleTimerFired() {
        guard phase != .closed, let engine else { return }
        armedExpiry = UInt64.max
        engine.handleTimeout(now: currentTimestamp())
        drainEngineEvents(engine)
        writeToUDP()
    }

    package func rescheduleTimer() {
        guard let engine, let retransmitTimer, phase != .closed else { return }
        let expiry = engine.nextTimeout?.nanoseconds ?? UInt64.max
        guard expiry < armedExpiry else { return }
        armedExpiry = expiry
        let now = currentTimestamp().nanoseconds
        let remaining = expiry > now ? expiry - now : 0
        if remaining >= Self.coarseTimeoutHorizon {
            coarseExpiry = expiry
            if expiry < coarseQueuedExpiry, let coarseRegistration {
                coarseQueuedExpiry = expiry
                publish { coarseRegistration.poke() }
            }
        } else {
            coarseExpiry = nil
            retransmitTimer.arm(
                at: MonotonicClock.Instant(nanoseconds: expiry),
                precision: remaining >= Self.promptTimeoutHorizon ? .prompt : .exact
            )
        }
    }

    package func coarseDeadline() -> Deadline? {
        guard phase != .closed else { return nil }
        coarseQueuedExpiry = coarseExpiry ?? UInt64.max
        return coarseExpiry.map { Deadline(at: MonotonicClock.Instant(nanoseconds: $0), precision: .relaxed) }
    }

    package func coarseTimerFired() {
        guard coarseExpiry != nil else { return }
        coarseExpiry = nil
        handleTimerFired()
    }
}
