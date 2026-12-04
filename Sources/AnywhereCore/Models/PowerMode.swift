//
//  PowerMode.swift
//  Anywhere
//
//  Created by NodePassProject on 12/3/26.
//

import Foundation

package nonisolated enum PowerMode: String, CaseIterable, Sendable {
    case blaze
    case breeze

    package var title: String {
        switch self {
        case .blaze: return String(localized: "Blaze", bundle: .module)
        case .breeze: return String(localized: "Breeze", bundle: .module)
        }
    }
}
