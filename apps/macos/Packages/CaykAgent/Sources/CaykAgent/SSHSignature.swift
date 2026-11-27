import CryptoKit
import Foundation
import Security

/// Verifies SSH signatures (RFC 4253 section 6.6, RFC 5656, RFC 8332 and RFC 8709), as
/// `sshkey_verify` does, for host keys and certificate authorities.
public enum SSHSignature {
    /// The algorithms a CA may sign with, `SSH_ALLOWED_CA_SIGALGS` without the key types the agent
    /// does not know. `ssh-rsa`, which is SHA-1, is not among them.
    public static let caSignatureTypes: Set<String> = [
        "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512",
        "rsa-sha2-256",
    ]

    /// The algorithm named in a signature blob.
    public static func type(of signature: Data) -> String? {
        var reader = WireReader(signature)
        return try? reader.text()
    }

    /// Whether `signature` is `key`'s signature over `data`. A certificate verifies with its
    /// certified key. `ssh-rsa`, which is SHA-1, is accepted only when `allowSHA1` is set, as for
    /// a host key.
    public static func verify(_ signature: Data, over data: Data, with key: SSHPublicKey, allowSHA1: Bool = false) -> Bool {
        var reader = WireReader(signature)
        guard let type = try? reader.text(), let blob = try? reader.string(), reader.isAtEnd else { return false }

        switch key.plain {
        case .ed25519(let raw):
            guard type == SSHPublicKey.ed25519Type, let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: raw)
            else { return false }
            return publicKey.isValidSignature(blob, for: data)

        case .ecdsa(let curve, let point):
            guard type == curve.keyType, let rawSignature = rawECDSA(from: blob, coordinateLength: curve.coordinateLength)
            else { return false }
            do {
                switch curve {
                case .p256:
                    return try P256.Signing.PublicKey(x963Representation: point)
                        .isValidSignature(P256.Signing.ECDSASignature(rawRepresentation: rawSignature), for: SHA256.hash(data: data))
                case .p384:
                    return try P384.Signing.PublicKey(x963Representation: point)
                        .isValidSignature(P384.Signing.ECDSASignature(rawRepresentation: rawSignature), for: SHA384.hash(data: data))
                case .p521:
                    return try P521.Signing.PublicKey(x963Representation: point)
                        .isValidSignature(P521.Signing.ECDSASignature(rawRepresentation: rawSignature), for: SHA512.hash(data: data))
                }
            } catch {
                return false
            }

        case .rsa(let exponent, let modulus):
            let algorithm: SecKeyAlgorithm
            switch type {
            case "rsa-sha2-256": algorithm = .rsaSignatureMessagePKCS1v15SHA256
            case "rsa-sha2-512": algorithm = .rsaSignatureMessagePKCS1v15SHA512
            case SSHPublicKey.rsaType where allowSHA1: algorithm = .rsaSignatureMessagePKCS1v15SHA1
            default: return false
            }
            guard let publicKey = rsaKey(exponent: exponent, modulus: modulus) else { return false }
            return SecKeyVerifySignature(publicKey, algorithm, data as CFData, blob as CFData, nil)

        case .certificate:
            return false
        }
    }

    /// `r || s` from the `mpint r, mpint s` of an ECDSA signature blob.
    static func rawECDSA(from blob: Data, coordinateLength: Int) -> Data? {
        var reader = WireReader(blob)
        guard let r = try? reader.mpint(), let s = try? reader.mpint(), reader.isAtEnd,
            r.count <= coordinateLength, s.count <= coordinateLength
        else { return nil }
        return Data(repeating: 0, count: coordinateLength - r.count) + r + Data(repeating: 0, count: coordinateLength - s.count) + s
    }

    /// A Security framework key from PKCS#1 `RSAPublicKey` DER.
    private static func rsaKey(exponent: Data, modulus: Data) -> SecKey? {
        let der = DER.sequence(DER.integer(modulus) + DER.integer(exponent))
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic]
        return SecKeyCreateWithData(der as CFData, attributes as CFDictionary, nil)
    }
}

/// Just enough DER to describe an RSA public key.
enum DER {
    static func integer(_ magnitude: Data) -> Data {
        var value = Data(magnitude.drop { $0 == 0 })
        if value.isEmpty || value[value.startIndex] & 0x80 != 0 {
            value.insert(0, at: value.startIndex)
        }
        return Data([0x02]) + length(value.count) + value
    }

    static func sequence(_ content: Data) -> Data {
        Data([0x30]) + length(content.count) + content
    }

    private static func length(_ count: Int) -> Data {
        if count < 0x80 { return Data([UInt8(count)]) }
        var bytes: [UInt8] = []
        var remaining = count
        while remaining > 0 {
            bytes.insert(UInt8(remaining & 0xff), at: 0)
            remaining >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)]) + bytes
    }
}
