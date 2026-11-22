@preconcurrency import CryptoTokenKit
import Foundation

/// Converts between what a PIV card works with and the raw forms PKCS#11 specifies.
enum SignatureEncoding {
    private static let tagSequence: TKTLVTag = 0x30
    private static let tagInteger: TKTLVTag = 0x02

    /// Converts a DER `ECDSA-Sig-Value`, as the card returns it, into `r || s`, each
    /// `coordinateLength` bytes.
    static func rawECDSA(fromDER der: Data, coordinateLength: Int) -> Data? {
        guard let sequence = TKBERTLVRecord(from: der), sequence.tag == tagSequence,
            let parts = TKBERTLVRecord.sequenceOfRecords(from: sequence.value), parts.count == 2,
            parts.allSatisfy({ $0.tag == tagInteger })
        else { return nil }

        var raw = Data()
        for part in parts {
            // DER adds a zero byte to keep a positive integer's top bit clear.
            let value = part.value.drop { $0 == 0 }
            guard value.count <= coordinateLength else { return nil }
            raw += Data(repeating: 0, count: coordinateLength - value.count) + value
        }
        return raw
    }

    /// Pads a `DigestInfo` for a raw RSA private key operation, as `CKM_RSA_PKCS` signing does
    /// (EMSA-PKCS1-v1_5, RFC 8017 section 9.2, from step 4).
    static func pkcs1v15Padded(digestInfo: Data, length: Int) -> Data? {
        guard digestInfo.count + 11 <= length else { return nil }
        return Data([0x00, 0x01]) + Data(repeating: 0xFF, count: length - digestInfo.count - 3) + Data([0x00])
            + digestInfo
    }
}
