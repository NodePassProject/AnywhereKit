//
//  BLAKE2s+ChainingValue.swift
//  BLAKE
//
//  Created by NodePassProject on 12/2/26.
//

extension BLAKE2s {
    struct ChainingValue: Sendable {
        var h0, h1, h2, h3, h4, h5, h6, h7: UInt32

        static var initializationVector: ChainingValue {
            ChainingValue(
                h0: 0x6A09_E667, h1: 0xBB67_AE85,
                h2: 0x3C6E_F372, h3: 0xA54F_F53A,
                h4: 0x510E_527F, h5: 0x9B05_688C,
                h6: 0x1F83_D9AB, h7: 0x5BE0_CD19
            )
        }

        func storeLittleEndianBytes(to bytes: UnsafeMutableRawPointer) {
            bytes.storeLittleEndian(h0, toByteOffset: 0)
            bytes.storeLittleEndian(h1, toByteOffset: 4)
            bytes.storeLittleEndian(h2, toByteOffset: 8)
            bytes.storeLittleEndian(h3, toByteOffset: 12)
            bytes.storeLittleEndian(h4, toByteOffset: 16)
            bytes.storeLittleEndian(h5, toByteOffset: 20)
            bytes.storeLittleEndian(h6, toByteOffset: 24)
            bytes.storeLittleEndian(h7, toByteOffset: 28)
        }
    }
}
