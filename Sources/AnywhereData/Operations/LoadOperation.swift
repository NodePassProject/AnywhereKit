//
//  LoadOperation.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct LoadOperation {
    package let proxyStore: ProxyStore
    package let reaction: StoreMutationReaction

    package func run() async {
        await proxyStore.loadInitial()
        reaction.run()
    }
}
