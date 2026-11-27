import CryptoKit
import Foundation

/// How a signature request is hashed, signed and encoded, chosen by key type and request flags as
/// `ssh-agent` chooses it.
enum SigningAlgorithm {
    case ecdsa(ECDSACurve)
    case rsaSHA256
    case rsaSHA512

    /// Nil when the request cannot be served: `ssh-rsa`, which is SHA-1, is refused, and Ed25519
    /// signs the whole message, which the backend cannot do yet.
    init?(key: SSHPublicKey, flags: SignFlags) {
        switch key.plain {
        case .ecdsa(let curve, _):
            self = .ecdsa(curve)
        case .rsa:
            if flags.contains(.rsaSHA256) {
                self = .rsaSHA256
            } else if flags.contains(.rsaSHA512) {
                self = .rsaSHA512
            } else {
                return nil
            }
        case .ed25519, .certificate:
            return nil
        }
    }

    var signatureType: String {
        switch self {
        case .ecdsa(let curve): curve.keyType
        case .rsaSHA256: "rsa-sha2-256"
        case .rsaSHA512: "rsa-sha2-512"
        }
    }

    /// What the backend signs: the digest for ECDSA, or the `DigestInfo` for RSA.
    func input(for message: Data) -> Data {
        switch self {
        case .ecdsa(.p256): Data(SHA256.hash(data: message))
        case .ecdsa(.p384): Data(SHA384.hash(data: message))
        case .ecdsa(.p521): Data(SHA512.hash(data: message))
        case .rsaSHA256: Self.sha256DigestInfoPrefix + Data(SHA256.hash(data: message))
        case .rsaSHA512: Self.sha512DigestInfoPrefix + Data(SHA512.hash(data: message))
        }
    }

    /// Encodes the backend's raw signature as the agent returns it: a type and a type-specific
    /// blob (RFC 4253 section 6.6 and RFC 5656 section 3.1.2).
    func signatureBlob(raw: Data) throws -> Data {
        var inner = WireWriter()
        switch self {
        case .ecdsa(let curve):
            let length = curve.coordinateLength
            guard raw.count == 2 * length else { throw AgentBackendError.failed("malformed ECDSA signature") }
            inner.mpint(raw.prefix(length))
            inner.mpint(raw.suffix(length))
        case .rsaSHA256, .rsaSHA512:
            guard !raw.isEmpty else { throw AgentBackendError.failed("empty RSA signature") }
            inner.raw(raw)
        }
        var writer = WireWriter()
        writer.text(signatureType)
        writer.string(inner.data)
        return writer.data
    }

    // DER prefixes of DigestInfo, RFC 8017 section 9.2 note 1.
    private static let sha256DigestInfoPrefix = Data([
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
    ])
    private static let sha512DigestInfoPrefix = Data([
        0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
    ])
}
