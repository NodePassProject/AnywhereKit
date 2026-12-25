//
//  SyncStore+deliver.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import AnywhereCore

extension SyncStore {
    func deliverPendingChanges(to receiver: SyncStore) {
        let snapshots = snapshots(for: refsNeedingUpload())
        let systemFields = Data("server".utf8)
        _ = receiver.applyRemote(
            saves: snapshots.map { ref, snapshot in
                RemoteItem(
                    ref: ref, payload: snapshot.payload, updatedAt: snapshot.updatedAt,
                    deletedAt: snapshot.deletedAt, systemFields: systemFields
                )
            },
            deletes: []
        )
        recordUploadOutcomes(snapshots.map { ref, snapshot in
            (ref, .saved(systemFields: systemFields, version: snapshot.version))
        })
    }
}
