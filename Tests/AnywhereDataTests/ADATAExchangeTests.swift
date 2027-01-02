//
//  ADATAExchangeTests.swift
//  Anywhere
//
//  Created by NodePassProject on 1/1/27.
//

import Foundation
import Testing
import TestSupport
import AnywhereCore
import AnywhereData

@Suite(.tags(.important))
struct ADATAExchangeTests {
    private struct Device {
        let syncStore = SyncStore.ephemeral()
        let settings = SyncedSettings(store: PropertyListStore(
            url: FileManager.default.temporaryDirectory.appendingPathComponent("ADATATests-\(UUID().uuidString).plist")
        ))

        var exchange: ADATAExchange { ADATAExchange(syncStore: syncStore, settings: settings) }

        func save<Item: SyncedItem>(_ key: SyncStore.Key, _ items: [Item]) {
            syncStore.save(key, items: SyncCodec.encodeItems(items), order: SyncCodec.order(of: items))
        }

        func stored<Item: SyncedItem>(_ key: SyncStore.Key, as type: Item.Type = Item.self) -> [Item] {
            syncStore.loadItems(key).map { try! JSONDecoder().decode(Item.self, from: $0) }
        }

        func live<Item: SyncedItem>(_ key: SyncStore.Key, as type: Item.Type = Item.self) -> [Item] {
            stored(key, as: type).filter { $0.deletedAt == nil }
        }

        func payloads(_ key: SyncStore.Key) -> [String] {
            syncStore.loadItems(key).map { String(decoding: $0, as: UTF8.self) }
        }
    }

    private static let start = Date(timeIntervalSinceReferenceDate: 820_000_000)

    private static func time(_ offset: TimeInterval) -> Date {
        start.addingTimeInterval(offset)
    }

    private static func document(_ text: String) throws -> ADATADocument {
        try ADATADocument.decode(Data(text.utf8))
    }

    @Test
    func anExportedFileBringsEveryCategoryToAnotherDevice() throws {
        let source = Device()
        let subscription = Subscription(name: "Cloud", url: "https://example.com/sub", updatedAt: Self.time(1))
        let first = Proxy(
            name: "Tokyo", serverAddress: "jp.example.com", serverPort: 443, subscriptionId: subscription.id,
            outbound: .socks5(SOCKS5Configuration(username: "user", password: "secret")), updatedAt: Self.time(2)
        )
        let second = Proxy(
            name: "Osaka", serverAddress: "192.0.2.7", serverPort: 1080,
            outbound: .socks5(SOCKS5Configuration()), updatedAt: Self.time(3)
        )
        let chain = Chain(name: "Relay", proxyIds: [second.id, first.id], updatedAt: Self.time(4))
        let group = Group(name: "Asia", kind: .servers, memberIds: [first.id], updatedAt: Self.time(5))
        var ruleSet = CustomRoutingRuleSet(name: "Office", rules: [RoutingRule(type: .domainSuffix, value: "corp.example")])
        ruleSet.updatedAt = Self.time(6)
        let mitm = MITMRuleSet(name: "Cleaner", domainSuffixes: ["api.example.com"], updatedAt: Self.time(7))
        let module = Module(
            name: "Streaming",
            routingRuleSets: [ModuleRoutingRuleSet(name: "Video", rules: [RoutingRule(type: .domainKeyword, value: "video")])],
            updatedAt: Self.time(8)
        )
        source.save(.subscriptions, [subscription])
        source.save(.proxies, [second, first])
        source.save(.chains, [chain])
        source.save(.groups, [group])
        source.save(.customRuleSets, [ruleSet])
        source.save(.mitm, [mitm])
        source.save(.modules, [module])
        source.settings.set(true, for: .blockUDP)
        source.settings.set([ruleSet.id.uuidString: first.id.uuidString], for: .ruleSetAssignments)

        let file = try source.exchange.export(now: Self.time(10)).encoded()
        let target = Device()
        let result = target.exchange.apply(try ADATADocument.decode(file), mode: .merge, now: Self.time(20))

        for key in SyncStore.Key.allCases where key != .settings {
            #expect(target.payloads(key) == source.payloads(key), "\(key)")
            #expect(!target.payloads(key).isEmpty, "\(key)")
        }
        #expect(target.settings.items().sorted { $0.id < $1.id } == source.settings.items().sorted { $0.id < $1.id })
        #expect(result.changedSettings == [.blockUDP, .ruleSetAssignments])
        #expect(result.summary.counts[.proxies] == ADATAImportCounts(added: 2))
        #expect(!String(decoding: file, as: UTF8.self).contains("deletedAt"))
    }

    @Test
    func aHandWrittenFileNeedsNoTimestampsAndLeavesTheRestAlone() throws {
        let device = Device()
        let subscription = Subscription(name: "Cloud", url: "https://example.com/sub", updatedAt: Self.time(1))
        device.save(.subscriptions, [subscription])
        device.settings.set(true, for: .blockWebRTC)
        let stampBefore = device.settings.item(id: "blockWebRTC")?.updatedAt

        let document = try Self.document("""
            {
              // written by hand
              adata: 1,
              chains: [
                { id: "1F0E5A9C-52D1-4C44-9C2B-0E6C1F6A7B01", name: "Relay",
                  proxyIds: ["6F9C2B1E-0A4D-4E7B-8C11-2D3E4F5A6B7C", "0B8E7D6C-5A4F-4E3D-9C2B-1A0F9E8D7C6B"] },
              ],
              settings: [
                { id: "blockUDP", value: true },
                { id: "ruleSetAssignments/Streaming", value: "DIRECT" },
              ],
            }
            """)

        let summary = device.exchange.apply(document, mode: .restore, now: Self.time(30)).summary
        #expect(summary.counts == [
            .chains: ADATAImportCounts(added: 1),
            .settings: ADATAImportCounts(updated: 2),
        ])

        let chains = device.live(.chains, as: Chain.self)
        #expect(chains.map(\.name) == ["Relay"])
        #expect(chains.first?.updatedAt == Self.time(30))
        #expect(chains.first?.proxyIds.count == 2)
        #expect(device.live(.subscriptions, as: Subscription.self).map(\.id) == [subscription.id])
        #expect(device.settings.item(id: "blockUDP") == SyncedSettingItem(id: "blockUDP", value: .bool(true), updatedAt: Self.time(30)))
        #expect(device.settings.item(id: "ruleSetAssignments/Streaming")?.value == .string("DIRECT"))
        #expect(device.settings.item(id: "blockWebRTC")?.updatedAt == stampBefore)

        let again = device.exchange.apply(document, mode: .restore, now: Self.time(40))
        #expect(again.summary.counts == [
            .chains: ADATAImportCounts(unchanged: 1),
            .settings: ADATAImportCounts(unchanged: 2),
        ])
        #expect(again.changedKeys.isEmpty)
        #expect(device.live(.chains, as: Chain.self).first?.updatedAt == Self.time(30))
    }

    @Test
    func mergingKeepsWhatIsNewerOnThisDevice() throws {
        let device = Device()
        let editedHere = Chain(name: "Edited here", updatedAt: Self.time(50))
        let editedInFile = Chain(name: "Before", updatedAt: Self.time(10))
        var deletedHere = Chain(name: "Deleted here", updatedAt: Self.time(10)).tombstone(deletedAt: Self.time(50))
        deletedHere.updatedAt = Self.time(10)
        device.save(.chains, [editedHere, editedInFile, deletedHere])
        device.settings.set("doh", for: .proxyDNSMode)
        let settingStamp = try #require(device.settings.item(id: "proxyDNSMode")?.updatedAt)

        var file = ADATADocument()
        file.chains = ADATAList([
            Chain(id: editedHere.id, name: "Older copy", updatedAt: Self.time(20)),
            Chain(id: editedInFile.id, name: "After", updatedAt: Self.time(40)),
            Chain(id: deletedHere.id, name: "Deleted here", updatedAt: Self.time(20)),
        ])
        file.settings = ADATAList([
            ADATASetting(id: "proxyDNSMode", value: .string("udp"), updatedAt: settingStamp.addingTimeInterval(-60)),
        ])
        let document = try ADATADocument.decode(try file.encoded())

        let summary = device.exchange.apply(document, mode: .merge, now: Self.time(60)).summary
        #expect(summary.counts == [
            .chains: ADATAImportCounts(updated: 1, skipped: 2),
            .settings: ADATAImportCounts(skipped: 1),
        ])
        let chains = device.live(.chains, as: Chain.self)
        #expect(chains.map(\.name) == ["Edited here", "After"])
        #expect(chains.last?.updatedAt == Self.time(40))
        #expect(device.settings.item(id: "proxyDNSMode")?.value == .string("doh"))
    }

    @Test
    func restoringReplacesTheListedCategoriesAndSparesMalformedEntries() throws {
        let device = Device()
        let dropped = Chain(name: "Dropped", updatedAt: Self.time(50))
        let rewritten = Chain(name: "Newer here", updatedAt: Self.time(50))
        let malformed = Chain(name: "Malformed in file", updatedAt: Self.time(50))
        let group = Group(name: "Untouched", kind: .chains, memberIds: [dropped.id], updatedAt: Self.time(50))
        var ruleSet = CustomRoutingRuleSet(name: "Office")
        ruleSet.updatedAt = Self.time(50)
        device.save(.chains, [dropped, rewritten, malformed])
        device.save(.groups, [group])
        device.save(.customRuleSets, [ruleSet])
        let assignment = "ruleSetAssignments/\(ruleSet.id.uuidString)"
        device.settings.set([ruleSet.id.uuidString: "DIRECT"], for: .ruleSetAssignments)

        let added = UUID()
        let document = try Self.document("""
            {
              "adata": 1,
              "chains": [
                { "id": "\(added.uuidString)", "name": "Added", "proxyIds": [] },
                { "id": "\(malformed.id.uuidString)", "name": 7, "proxyIds": [] },
                { "id": "\(rewritten.id.uuidString)", "name": "From file", "proxyIds": [], "updatedAt": \(Self.time(10).timeIntervalSinceReferenceDate) }
              ],
              "routingRuleSets": []
            }
            """)

        let summary = device.exchange.apply(document, mode: .restore, now: Self.time(60)).summary
        #expect(summary.counts == [
            .chains: ADATAImportCounts(added: 1, updated: 1, removed: 1, invalid: 1),
            .routingRuleSets: ADATAImportCounts(removed: 1),
        ])
        let chains = device.live(.chains, as: Chain.self)
        #expect(chains.map(\.name) == ["Added", "From file", "Malformed in file"])
        #expect(chains.first { $0.id == rewritten.id }?.updatedAt == Self.time(60))
        #expect(device.stored(.chains, as: Chain.self).first { $0.id == dropped.id }?.deletedAt == Self.time(60))
        #expect(device.live(.groups, as: Group.self) == [group])
        #expect(device.live(.customRuleSets, as: CustomRoutingRuleSet.self).isEmpty)
        #expect(device.settings.item(id: assignment)?.value == .null)
    }

    @Test
    func filesOfAnotherVersionOrShapeAreRefused() {
        #expect(throws: ADATAError.unsupportedVersion(2)) {
            try Self.document(#"{ "adata": 2, "chains": [] }"#)
        }
        #expect(throws: ADATAError.unreadable(detail: "missing 'adata' version")) {
            try Self.document(#"{ "anywhere": 1, "proxies": [] }"#)
        }
        #expect(throws: ADATAError.self) {
            try Self.document(#"{ "adata": 1, "chains": { "id": "not a list" } }"#)
        }
        #expect(throws: ADATAError.self) {
            try Self.document("name = Office")
        }
    }
}
