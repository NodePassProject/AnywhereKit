//
//  MITMRespondBuilder.swift
//  Anywhere
//
//  Created by NodePassProject on 6/1/26.
//

import Foundation
import AnywhereCore

package nonisolated enum MITMRespondBuilder {
    private static let defaultJSON = "{}"
    private static let tinyGIF = Data([
        0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x21, 0xF9, 0x04, 0x01, 0x00, 0x00, 0x01,
        0x00, 0x2C, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02,
        0x4C, 0x01, 0x00, 0x3B
    ])

    package static func text(_ content: String) -> StaticResponse {
        StaticResponse(status: 200, contentType: "text/plain; charset=utf-8", body: Data(content.utf8))
    }

    package static let gif = StaticResponse(status: 200, contentType: "image/gif", body: tinyGIF)

    package static func data(base64: String) -> StaticResponse? {
        guard let body = Data(base64Encoded: base64) else { return nil }
        return StaticResponse(status: 200, contentType: "application/octet-stream", body: body)
    }

    package static func json(_ content: String) -> StaticResponse {
        StaticResponse(status: 200, contentType: "application/json", body: Data((content.isEmpty ? defaultJSON : content).utf8))
    }

    package static func empty(status: Int) -> StaticResponse {
        StaticResponse(status: status, contentType: nil, body: Data())
    }

    package static func response(for action: ResolvedRewriteAction) -> MITMScriptEngine.SynthesizedResponse? {
        switch action {
        case .transparent:
            return nil
        case .redirect302(let location):
            return MITMScriptEngine.SynthesizedResponse(
                status: 302,
                headers: [(name: "Location", value: location)],
                body: Data()
            )
        case .respond(let response):
            return MITMScriptEngine.SynthesizedResponse(
                status: response.status,
                headers: response.contentType.map { [(name: "Content-Type", value: $0)] } ?? [],
                body: response.body
            )
        }
    }
}
