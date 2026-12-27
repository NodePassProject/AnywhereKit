//
//  Task+withoutVoucher.swift
//  Anywhere
//
//  Created by NodePassProject on 12/3/26.
//

import Dispatch
import Synchronization

extension Task where Failure == any Error {
    package nonisolated static func withoutVoucher(
        priority: TaskPriority? = nil,
        operation: @escaping @Sendable () async throws -> Success
    ) -> Task<Success, any Error> {
        let created = Mutex<Task<Success, any Error>?>(nil)
        DispatchWorkItem(flags: .detached) {
            created.withLock { $0 = Task(priority: priority) { try await operation() } }
        }.perform()
        return created.withLock { $0 } ?? Task(priority: priority) { try await operation() }
    }
}
