import Foundation

/// The NIST curves the module offers.
enum ECCurve {
    case p256
    case p384

    init?(pointLength: Int) {
        switch pointLength {
        case 65: self = .p256
        case 97: self = .p384
        default: return nil
        }
    }

    /// DER-encoded named curve OID, the value of `CKA_EC_PARAMS`.
    var parameters: Data {
        switch self {
        case .p256: Data([0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07])
        case .p384: Data([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22])
        }
    }

    /// The DER OCTET STRING wrapping that `CKA_EC_POINT` requires.
    static func encodedPoint(_ point: Data) -> Data {
        Data([0x04, UInt8(point.count)]) + point
    }
}
