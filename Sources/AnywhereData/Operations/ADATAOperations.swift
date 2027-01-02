//
//  ADATAOperations.swift
//  Anywhere
//
//  Created by NodePassProject on 1/1/27.
//

import Foundation
import AnywhereCore

@MainActor
package struct ADATAOperations {
    package let exchange: ADATAExchange
    package let container: AppContainer
    package let operations: Operations

    package func exportData() async throws -> Data {
        try await Task.detached { [exchange] in try exchange.export().encoded() }.value
    }

    package func read(_ data: Data) async throws -> ADATADocument {
        try await Task.detached { try ADATADocument.decode(data) }.value
    }

    package func preview(_ document: ADATADocument, mode: ADATAImportMode) async -> ADATAImportSummary {
        await Task.detached { [exchange] in exchange.preview(document, mode: mode) }.value
    }

    @discardableResult
    package func importDocument(_ document: ADATADocument, mode: ADATAImportMode) async -> ADATAImportSummary {
        let result = await Task.detached { [exchange] in exchange.apply(document, mode: mode) }.value
        if result.wroteSettings {
            container.syncedSettingsDidImport(result.changedSettings)
        }
        if result.changedKeys.isEmpty {
            container.mutationReaction.run()
        } else {
            await operations.reload(result.changedKeys)
        }
        return result.summary
    }
}
