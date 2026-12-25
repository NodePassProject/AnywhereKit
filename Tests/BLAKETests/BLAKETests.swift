//
//  BLAKETests.swift
//  Anywhere
//
//  Created by NodePassProject on 12/25/26.
//

import Foundation
import Testing
import TestSupport
import BLAKE

@Suite(.tags(.supporting))
struct BLAKETests {
    struct BLAKE3Vector: Sendable {
        let inputByteCount: Int
        let hash: String
        let keyedHash: String
        let derivedKey: String
    }

    private static let blake3Key = Array("whats the Elvish word for friend".utf8)
    private static let blake3Context = "BLAKE3 2019-12-27 16:29:52 test vectors context"

    private static func input(_ byteCount: Int) -> [UInt8] {
        (0..<byteCount).map { UInt8($0 % 251) }
    }

    // MARK: - BLAKE3

    @Test(arguments: [
        BLAKE3Vector(
            inputByteCount: 0,
            hash: "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            keyedHash: "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26",
            derivedKey: "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d"
        ),
        BLAKE3Vector(
            inputByteCount: 1,
            hash: "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
            keyedHash: "6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b",
            derivedKey: "b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c"
        ),
        BLAKE3Vector(
            inputByteCount: 64,
            hash: "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
            keyedHash: "ba8ced36f327700d213f120b1a207a3b8c04330528586f414d09f2f7d9ccb7e6",
            derivedKey: "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e"
        ),
        BLAKE3Vector(
            inputByteCount: 65,
            hash: "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
            keyedHash: "c0a4edefa2d2accb9277c371ac12fcdbb52988a86edc54f0716e1591b4326e72",
            derivedKey: "51fd05c3c1cfbc8ed67d139ad76f5cf8236cd2acd26627a30c104dfd9d3ff8a8"
        ),
        BLAKE3Vector(
            inputByteCount: 1024,
            hash: "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
            keyedHash: "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4",
            derivedKey: "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a689684302706"
        ),
        BLAKE3Vector(
            inputByteCount: 1025,
            hash: "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
            keyedHash: "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69",
            derivedKey: "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb"
        ),
        BLAKE3Vector(
            inputByteCount: 31_744,
            hash: "62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47",
            keyedHash: "efa53b389ab67c593dba624d898d0f7353ab99e4ac9d42302ee64cbf9939a419",
            derivedKey: "39772aef80e0ebe60596361e45b061e8f417429d529171b6764468c22928e28e"
        ),
    ])
    func blake3MatchesOfficialVectors(_ vector: BLAKE3Vector) {
        let input = Self.input(vector.inputByteCount)
        var keyed = BLAKE3(key: Self.blake3Key)
        keyed.update(data: input)

        #expect(BLAKE3.hash(data: input).hex == vector.hash)
        #expect(keyed.finalize().hex == vector.keyedHash)
        #expect(BLAKE3.deriveKey(context: Self.blake3Context, keyMaterial: input).hex == vector.derivedKey)
    }

    @Test
    func blake3ExtendsOutputBeyondOneBlock() {
        let extended = BLAKE3.hash(data: [UInt8](), outputByteCount: 131)

        #expect(extended.hex == """
            af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262\
            e00f03e7b69af26b7faaf09fcd333050338ddfe085b8cc869ca98b206c08243a\
            26f5487789e8f660afe6c99ef9e0c52b92e7393024a80459cf91f476f9ffdbda\
            7001c22e159b402631f277ca96f2defdf1078282314e763699a31c5363165421\
            cce14d
            """)
    }

    // MARK: - BLAKE2

    @Test
    func blake2bMatchesReferenceDigests() {
        let sequence = Self.input(1_000)
        var keyed = BLAKE2b(key: Array(UInt8(0)..<64))
        keyed.update(data: sequence)

        #expect(BLAKE2b.hash(data: Array("abc".utf8)).hex == "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923")
        #expect(BLAKE2b.hash(data: [UInt8]()).hex == "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce")
        #expect(BLAKE2b.hash(data: sequence, digestByteCount: 32).hex == "b372d0608f720c8c3dd41e9c8eecb10143b41abe520b616607e754bf79c08331")
        #expect(keyed.finalize().hex == "715377e0611515b904d259ce52fc8e5d2c50468b1680b2984786b6949cc571f453d28cfb6969cb523ec84e06bf2a4465f3f37511db7792228d038942935750c1")
    }

    @Test
    func blake2sMatchesReferenceDigests() {
        let sequence = Self.input(1_000)
        var keyed = BLAKE2s(key: Array(UInt8(0)..<32))
        keyed.update(data: sequence)

        #expect(BLAKE2s.hash(data: Array("abc".utf8)).hex == "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
        #expect(BLAKE2s.hash(data: [UInt8]()).hex == "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9")
        #expect(BLAKE2s.hash(data: sequence, digestByteCount: 16).hex == "f308bf57110a2e5f3c81a0ef22925035")
        #expect(keyed.finalize().hex == "d5c42863172fb2424de520ff25866bf2ac9201ce81b6a8b703f67ea4c6735767")
    }

    // MARK: - Streaming

    @Test
    func hashingInPiecesMatchesHashingAtOnce() {
        var generator = SeededRandom(seed: 0xB1A4E)
        let input = generator.bytes(count: 20_000)
        var blake2b = BLAKE2b(), blake2s = BLAKE2s(), blake3 = BLAKE3()

        var offset = 0
        while offset < input.count {
            let piece = input[offset..<min(offset + Int.random(in: 1...700, using: &generator), input.count)]
            blake2b.update(data: piece)
            blake2s.update(data: piece)
            blake3.update(data: piece)
            offset = piece.endIndex
        }

        #expect(blake2b.finalize() == BLAKE2b.hash(data: input))
        #expect(blake2s.finalize() == BLAKE2s.hash(data: input))
        #expect(blake3.finalize() == BLAKE3.hash(data: input))
    }
}
